//! Where the other nodes of the cluster connect from.
//!
//! For some of what the nodes do together, Proxmox's settings have only a
//! network and not each node's address on it. Dropping one of those would show
//! up long after the block, because what is open already goes on.

use std::{
    collections::BTreeMap,
    io::ErrorKind,
    net::IpAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use serde_json::Value;

use crate::addresses::Subnet;

/// How long looking up a node's name may take.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

/// How long all of it may take. `/etc/pve` can hang, and the heartbeat waits
/// for whoever is reading here.
const READ_TIMEOUT: Duration = Duration::from_secs(15);

/// The other nodes. Empty on a node that isn't in a cluster.
#[derive(Clone, Debug, Default)]
pub struct Cluster {
    /// The addresses known for each, by name: the one Proxmox uses, and each
    /// link of corosync's, which can be on a network of its own.
    others: BTreeMap<String, Vec<IpAddr>>,
    /// Where the software-defined networks have their peers.
    peers: Vec<IpAddr>,
    uses: Vec<Use>,
}

/// Something the other nodes connect to this one for, besides at the addresses
/// above.
#[derive(Clone, Debug)]
struct Use {
    purpose: String,
    at: At,
}

#[derive(Clone, Copy, Debug)]
enum At {
    /// The address this node has on a network.
    Network(Subnet),
    /// This address, if it is the node's own.
    Address(IpAddr),
}

impl Cluster {
    /// Fails when something can't be read that says where the nodes are. Only
    /// a file that isn't there says nothing.
    pub async fn read(pve_dir: &Path) -> Result<Self, String> {
        tokio::time::timeout(READ_TIMEOUT, Self::read_all(pve_dir))
            .await
            .unwrap_or_else(|_| Err(format!("{} doesn't answer", pve_dir.display())))
    }

    async fn read_all(pve_dir: &Path) -> Result<Self, String> {
        let members = pve_dir.join(".members");
        let contents = read(&members)
            .await?
            .ok_or_else(|| format!("{} is missing", members.display()))?;
        let members: Value = serde_json::from_str(&contents)
            .map_err(|error| format!("{} is not valid: {error}", members.display()))?;
        let this = members["nodename"].as_str().unwrap_or_default();

        let mut others = BTreeMap::<String, Vec<IpAddr>>::new();
        for (name, member) in members["nodelist"].as_object().into_iter().flatten() {
            if name != this {
                // A node that was never online has none yet.
                let address = member["ip"]
                    .as_str()
                    .and_then(|ip| ip.parse::<IpAddr>().ok());
                others.entry(name.clone()).or_default().extend(address);
            }
        }
        let corosync = read(&pve_dir.join("corosync.conf"))
            .await?
            .unwrap_or_default();
        for (name, link) in corosync_links(&corosync) {
            if name != this {
                let addresses = lookup(&link)
                    .await
                    .map_err(|error| format!("could not look up corosync's {link}: {error}"))?;
                others.entry(name).or_default().extend(addresses);
            }
        }
        if others.is_empty() {
            return Ok(Self::default());
        }

        let mut peers = Vec::new();
        for file in ["sdn/zones.cfg", "sdn/controllers.cfg"] {
            let sections = read(&pve_dir.join(file)).await?.unwrap_or_default();
            peers.extend(
                properties(&sections, "peers")
                    .flat_map(|(_, listed)| listed.split(','))
                    .filter_map(|peer| peer.trim().parse::<IpAddr>().ok()),
            );
        }

        let mut uses = Vec::new();
        for (file, parse) in [
            ("datacenter.cfg", migration_networks as fn(&str) -> _),
            ("ceph.conf", ceph_networks),
        ] {
            let path = pve_dir.join(file);
            for (purpose, network) in parse(&read(&path).await?.unwrap_or_default()) {
                uses.push(Use {
                    purpose,
                    at: At::Network(network.parse().map_err(|()| {
                        format!(
                            "{} has a network that is not valid: {network}",
                            path.display()
                        )
                    })?),
                });
            }
        }
        let storages = read(&pve_dir.join("storage.cfg"))
            .await?
            .unwrap_or_default();
        let servers = properties(&storages, "server")
            .map(|(storage, server)| async move { (storage, lookup(server).await) });
        for (storage, found) in futures_util::future::join_all(servers).await {
            // One whose name nobody can look up isn't in use.
            uses.extend(found.unwrap_or_default().into_iter().map(|address| Use {
                purpose: format!("the storage {storage}"),
                at: At::Address(address),
            }));
        }

        Ok(Self {
            others,
            peers,
            uses,
        })
    }

    /// Every address another node is known to connect from.
    pub fn addresses(&self) -> impl Iterator<Item = &IpAddr> {
        self.others.values().flatten().chain(&self.peers)
    }

    /// What dropping everything but [`Self::addresses`] would cut off on an
    /// interface where this node has `own`, if anything.
    pub fn cut_off(&self, own: &[Subnet]) -> Option<String> {
        self.uses.iter().find_map(|Use { purpose, at }| {
            let network = own.iter().find_map(|own| match at {
                At::Network(network) => network.contains(own.address).then_some(*network),
                At::Address(address) => (own.address == *address).then_some(*own),
            })?;
            let (unknown, _) = self.others.iter().find(|(_, addresses)| {
                !addresses.iter().any(|address| network.contains(*address))
            })?;

            Some(format!(
                "the cluster uses {network} on it for {purpose}, and Anchor doesn't know the address {unknown} has there"
            ))
        })
    }
}

/// `None` when there is no such file.
async fn read(path: &PathBuf) -> Result<Option<String>, String> {
    match tokio::fs::read_to_string(path).await {
        Ok(contents) => Ok(Some(contents)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("could not read {}: {error}", path.display())),
    }
}

/// The addresses of `host`, which can be one itself.
async fn lookup(host: &str) -> std::io::Result<Vec<IpAddr>> {
    if let Ok(address) = host.parse() {
        return Ok(vec![address]);
    }

    let found = tokio::time::timeout(LOOKUP_TIMEOUT, tokio::net::lookup_host((host, 0)))
        .await
        .map_err(|_| std::io::Error::from(ErrorKind::TimedOut))??;
    Ok(found.map(|address| address.ip()).collect())
}

/// Each `ring<n>_addr` of corosync.conf with the name of its node.
fn corosync_links(contents: &str) -> Vec<(String, String)> {
    let mut links = Vec::new();
    for node in contents.split("node {").skip(1) {
        let settings: Vec<_> = node
            .lines()
            .take_while(|line| line.trim() != "}")
            .filter_map(|line| line.split_once(':'))
            .map(|(key, value)| (key.trim(), value.trim()))
            .collect();
        let addresses: Vec<_> = settings
            .iter()
            .filter(|(key, _)| key.starts_with("ring") && key.ends_with("_addr"))
            .map(|(_, address)| *address)
            .collect();
        // Clusters made before Proxmox VE 5 have only the address, which is
        // the name there.
        let name = settings
            .iter()
            .find(|(key, _)| *key == "name")
            .map(|(_, name)| *name)
            .or(addresses.first().copied());
        links.extend(
            addresses
                .iter()
                .filter_map(|address| Some((name?.to_owned(), (*address).to_owned()))),
        );
    }

    links
}

/// `migration: secure,network=10.1.2.0/24` in datacenter.cfg, and the same for
/// `replication`.
fn migration_networks(contents: &str) -> Vec<(String, String)> {
    contents
        .lines()
        .filter_map(|line| {
            let (key, options) = line.split_once(':')?;
            let purpose = match key.trim() {
                "migration" => "migrations",
                "replication" => "replication",
                _ => return None,
            };
            let network = options
                .split(',')
                .find_map(|option| option.trim().strip_prefix("network="))?;
            Some((purpose.to_owned(), network.to_owned()))
        })
        .collect()
}

/// `public_network` and `cluster_network` in ceph.conf, which can each have
/// more than one. Ceph takes spaces for the underscores as well.
fn ceph_networks(contents: &str) -> Vec<(String, String)> {
    contents
        .lines()
        .filter_map(|line| line.split(['#', ';']).next()?.split_once('='))
        .filter(|(key, _)| {
            let key = key.trim().replace([' ', '-'], "_");
            key == "public_network" || key == "cluster_network"
        })
        .flat_map(|(_, networks)| networks.split([',', ' ', '\t']))
        .filter(|network| !network.is_empty())
        .map(|network| ("Ceph".to_owned(), network.to_owned()))
        .collect()
}

/// The property `name` of each section of a Proxmox configuration file, with
/// the section's id: `nfs: nas`, and the properties indented under it.
fn properties<'a>(contents: &'a str, name: &'a str) -> impl Iterator<Item = (&'a str, &'a str)> {
    let mut section = "";
    contents.lines().filter_map(move |line| {
        if !line.starts_with(char::is_whitespace) {
            section = line.split_once(':').map_or("", |(_, id)| id.trim());
            return None;
        }
        let (key, value) = line.trim().split_once(char::is_whitespace)?;
        (key == name).then_some((section, value.trim()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const COROSYNC: &str = "logging {
  debug: off
}

nodelist {
  node {
    name: pve-a
    nodeid: 1
    ring0_addr: 10.0.0.10
    ring1_addr: 10.30.10.8
  }
  node {
    name: pve-b
    nodeid: 2
    ring0_addr: 10.0.0.11
    ring1_addr: 10.30.10.9
  }
}

totem {
  interface {
    linknumber: 0
  }
}
";

    /// A cluster of pve-a, which this is, and pve-b.
    async fn cluster(files: &[(&str, &str)]) -> Result<Cluster, String> {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("sdn")).unwrap();
        let members = r#"{"nodename":"pve-a","version":4,"cluster":{"name":"c","nodes":2},
            "nodelist":{"pve-a":{"id":1,"online":1,"ip":"10.0.0.10"},"pve-b":{"id":2,"online":0}}}"#;
        for (name, contents) in [(".members", members), ("corosync.conf", COROSYNC)]
            .iter()
            .chain(files)
        {
            std::fs::write(dir.path().join(name), contents).unwrap();
        }

        Cluster::read(dir.path()).await
    }

    fn own(networks: &[&str]) -> Vec<Subnet> {
        networks
            .iter()
            .map(|network| network.parse().unwrap())
            .collect()
    }

    #[tokio::test]
    async fn finds_the_other_nodes() {
        let cluster = cluster(&[
            (
                "sdn/zones.cfg",
                "vxlan: vx\n\tpeers 10.0.0.10,10.77.0.11\n\tmtu 1450\n",
            ),
            ("datacenter.cfg", "keyboard: en-us\nmigration: insecure\n"),
        ])
        .await
        .unwrap();

        let addresses: Vec<_> = cluster.addresses().map(IpAddr::to_string).collect();
        assert_eq!(
            addresses,
            ["10.0.0.11", "10.30.10.9", "10.0.0.10", "10.77.0.11"]
        );
        assert_eq!(cluster.cut_off(&own(&["10.0.0.10/24"])), None);
    }

    #[tokio::test]
    async fn a_standalone_node_has_nobody_to_cut_off() {
        let cluster = cluster(&[
            (".members", r#"{"nodename":"pve-a","version":1}"#),
            ("corosync.conf", ""),
            ("datacenter.cfg", "migration: secure,network=10.40.0.0/24\n"),
        ])
        .await
        .unwrap();

        assert_eq!(cluster.addresses().count(), 0);
        assert_eq!(cluster.cut_off(&own(&["10.40.0.1/24"])), None);
    }

    #[tokio::test]
    async fn names_what_a_network_without_known_addresses_is_for() {
        for (file, contents, purpose) in [
            (
                "datacenter.cfg",
                "migration: type=secure,network=10.40.0.0/24\n",
                "migrations",
            ),
            (
                "datacenter.cfg",
                "replication: network=10.40.0.0/24,type=insecure\n",
                "replication",
            ),
            (
                "ceph.conf",
                "[global]\n\tcluster_network = 10.0.0.0/24, 10.40.0.0/24\n",
                "Ceph",
            ),
            (
                "ceph.conf",
                "[global]\npublic network=10.40.0.0/24\n",
                "Ceph",
            ),
            (
                "storage.cfg",
                "dir: local\n\tpath /var/lib/vz\n\nnfs: shared\n\texport /srv\n\tserver 10.40.0.1\n",
                "the storage shared",
            ),
        ] {
            let cluster = cluster(&[(file, contents)]).await.unwrap();

            assert_eq!(
                cluster.cut_off(&own(&["10.30.10.8/24", "10.40.0.1/24"])),
                Some(format!(
                    "the cluster uses 10.40.0.0/24 on it for {purpose}, and Anchor doesn't know the address pve-b has there"
                )),
                "{contents}"
            );
            // Another interface of the node.
            assert_eq!(cluster.cut_off(&own(&["10.50.0.1/24"])), None);
        }
    }

    /// Corosync's second link is on it, so the rule for the nodes covers it.
    #[tokio::test]
    async fn a_network_with_known_addresses_is_not_cut_off() {
        let cluster = cluster(&[
            (
                "datacenter.cfg",
                "migration: secure,network=10.30.10.0/24\n",
            ),
            ("storage.cfg", "nfs: shared\n\tserver 10.30.10.8\n"),
        ])
        .await
        .unwrap();

        assert_eq!(cluster.cut_off(&own(&["10.30.10.8/24"])), None);
    }

    #[tokio::test]
    async fn an_ipv6_network_counts_as_well() {
        let cluster = cluster(&[("ceph.conf", "public_network = fd00:40::/64\n")])
            .await
            .unwrap();

        assert!(cluster.cut_off(&own(&["fd00:40::1/64"])).is_some());
        assert_eq!(cluster.cut_off(&own(&["fd00:41::1/64"])), None);
    }

    #[tokio::test]
    async fn looks_up_a_link_with_a_name() {
        let corosync = "node {\n name: pve-b\n ring0_addr: localhost\n}\n";
        let found = cluster(&[("corosync.conf", corosync)]).await.unwrap();
        assert!(found.addresses().any(IpAddr::is_loopback));

        let corosync = corosync.replace("localhost", "pve-b.invalid");
        let error = cluster(&[("corosync.conf", &corosync)]).await.unwrap_err();
        assert!(error.contains("pve-b.invalid"), "{error}");
    }

    #[tokio::test]
    async fn fails_when_the_settings_do_not_say() {
        for (file, contents) in [
            (".members", ""),
            ("datacenter.cfg", "migration: secure,network=storage\n"),
            ("ceph.conf", "public_network = 10.40.0.0\n"),
        ] {
            assert!(cluster(&[(file, contents)]).await.is_err(), "{file}");
        }
        // The cluster file system isn't there.
        let empty = tempfile::tempdir().unwrap();
        assert!(Cluster::read(empty.path()).await.is_err());
    }
}
