//! Which forwards this node may apply.
//!
//! A DNAT rule comes before the node's own sockets, so a forward on a port the
//! node listens on takes that service away, and one on a port that another NAT
//! rule has makes one of the two do nothing. One that points back at the node,
//! or past the guests into the network behind a router, publishes a service
//! the admin may have kept private. The panel checks its port ranges for the
//! first and knows nothing of the rest, so the node checks them all itself.

use std::{
    collections::{BTreeSet, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::Path,
};

use serde::Serialize;

use super::{
    Existing, Forward, PortForwards, Protocol,
    nat::{self, Rule},
};
use crate::{
    addresses::{Route, local_networks, routes},
    config::{AgentConfig, Config},
};

/// Ports Proxmox listens on, some of them only while a console or a migration
/// is open, when a look at the open sockets would miss them. The same list as
/// the panel's `NetworkInterface::RESERVED_PORTS`, which its port ranges can't
/// include, so no forward the panel accepts is refused for these.
const RESERVED: &[(u16, u16)] = &[
    (22, 22),       // SSH
    (111, 111),     // rpcbind
    (2115, 2115),   // Anchor
    (3128, 3128),   // spiceproxy
    (5900, 5999),   // VNC consoles
    (8006, 8006),   // pveproxy
    (60000, 60050), // live migration
];

/// A forward left out of the set, and why, in words the panel can show.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Refused {
    pub protocol: Protocol,
    pub port: u16,
    pub reason: String,
}

/// What this node listens on and which addresses are its own.
#[derive(Debug, Default)]
pub struct Host {
    /// Anchor's own port, which `anchor.toml` can change.
    pub anchor_port: u16,
    /// The networks in the kernel's local table: each address of the node,
    /// and 127.0.0.0/8.
    local: Vec<(Ipv4Addr, u8)>,
    listening: HashSet<(Protocol, u16)>,
    /// The main routing table, the most specific route first.
    routes: Vec<Route>,
    /// The interfaces that carry Ethernet frames, as every bridge a guest can
    /// be on does and a VPN's doesn't.
    ethernet: HashSet<String>,
    /// The NAT rules that aren't Anchor's.
    nat: Vec<Rule>,
}

impl Host {
    pub async fn read(config: &Config) -> Self {
        Self::read_from(
            Path::new(&config.agent.proc_net_dir),
            Path::new(&config.agent.sys_net_dir),
            config.listener().port(),
        )
        .await
    }

    async fn read_from(proc_net: &Path, sys_net: &Path, anchor_port: u16) -> Self {
        let mut listening = HashSet::new();
        for (file, protocol) in [
            ("tcp", Protocol::Tcp),
            ("tcp6", Protocol::Tcp),
            ("udp", Protocol::Udp),
            ("udp6", Protocol::Udp),
        ] {
            let sockets = read(&proc_net.join(file)).await;
            listening.extend(listeners(&sockets, protocol).map(|port| (protocol, port)));
        }

        let routes = routes(proc_net).await;
        let mut ethernet = HashSet::new();
        for route in &routes {
            // `ARPHRD_ETHER`.
            if read(&sys_net.join(&route.interface).join("type"))
                .await
                .trim()
                == "1"
            {
                ethernet.insert(route.interface.clone());
            }
        }

        Self {
            anchor_port,
            local: local_networks(&read(&proc_net.join("fib_trie")).await),
            listening,
            routes,
            ethernet,
            nat: Vec::new(),
        }
    }

    /// Read the node's other NAT rules too, which only a new forward is
    /// checked against.
    pub async fn read_nat_rules(&mut self, agent: &AgentConfig) {
        self.nat = nat::rules(agent).await;
    }

    fn is_local(&self, address: Ipv4Addr) -> bool {
        self.local.iter().any(|(network, length)| {
            let mask = u32::MAX
                .checked_shl(32 - u32::from(*length))
                .unwrap_or_default();
            u32::from(address) & mask == u32::from(*network) & mask
        })
    }

    /// Why a forward may not lead to `destination`, or `None`: it has to be on
    /// a network this node is attached to, which is where its guests are.
    /// Behind a gateway is a network that has its own way in.
    fn unreachable(&self, destination: Ipv4Addr) -> Option<String> {
        let route = self
            .routes
            .iter()
            .find(|route| route.contains(destination))
            .filter(|route| {
                route.length > 0
                    && route.gateway.is_none()
                    && self.ethernet.contains(&route.interface)
            });

        match route {
            None => Some(format!(
                "{destination} is not on a network attached to this node"
            )),
            Some(route) if route.is_network_or_broadcast(destination) => Some(format!(
                "{destination} is the network or broadcast address of a network on {}",
                route.interface
            )),
            Some(_) => None,
        }
    }

    /// The other NAT rule that takes what `forward` would, if there is one.
    fn nat_rule(&self, forward: &Forward) -> Option<&Rule> {
        let address = forward.address.filter(|address| self.is_local(*address));

        self.nat.iter().find(|rule| {
            let same_address = match (rule.address, address) {
                (None, _) => true,
                (Some(theirs), None) => self.is_local(theirs),
                (Some(theirs), Some(ours)) => theirs == ours,
            };
            // A rule for every port of an address takes only that address: it
            // must not cost the node's others their forwards.
            let same_port = match rule.ports.as_slice() {
                [] => rule.address.is_some() && rule.address == address,
                ports => ports
                    .iter()
                    .any(|(from, to)| (*from..=*to).contains(&forward.port)),
            };

            rule.protocol
                .is_none_or(|protocol| protocol == forward.protocol)
                && same_address
                && same_port
        })
    }

    /// Why `forward` can't be applied here, or `None`. `existing` is where its
    /// port already leads.
    fn refusal(&self, forward: &Forward, existing: Option<Ipv4Addr>) -> Option<String> {
        let port = forward.port;
        if port == self.anchor_port {
            return Some(format!("port {port} is Anchor's own"));
        }
        if RESERVED
            .iter()
            .any(|(from, to)| (*from..=*to).contains(&port))
        {
            return Some(format!("port {port} is reserved for this node's services"));
        }

        let destination = forward.destination;
        if destination.is_loopback()
            || destination.is_link_local()
            || destination.is_multicast()
            || destination.is_broadcast()
            || destination.octets()[0] == 0
        {
            return Some(format!("{destination} is not an address a guest can have"));
        }
        if self.is_local(destination) {
            return Some(format!("{destination} is this node's own address"));
        }

        // One already in place stays: dropping a customer's working forward,
        // because some service has since taken the port, would only move the
        // surprise from one to the other. And at boot the bridge its guest is
        // on may not be up yet.
        if existing != Some(destination)
            && let Some(reason) = self.unreachable(destination)
        {
            return Some(reason);
        }
        if existing.is_some() {
            return None;
        }
        if self.listening.contains(&(forward.protocol, port)) {
            return Some(format!(
                "a service on this node already listens on port {port}"
            ));
        }

        self.nat_rule(forward).map(|rule| {
            format!(
                "another NAT rule on this node, in {}, already takes port {port}",
                rule.found_in
            )
        })
    }

    /// Split `forwards` into the ones this node may apply and the ones it
    /// refuses. One bad entry costs only itself: refusing the whole set would
    /// freeze every other customer's forwards at the last good one.
    ///
    /// `existing` has the forwards already applied.
    pub fn check(
        &self,
        forwards: PortForwards,
        existing: &Existing,
    ) -> (PortForwards, Vec<Refused>) {
        let mut refused = Vec::new();
        let mut accepted = forwards.0;
        accepted.retain(|forward| {
            let known = existing.get(&(forward.protocol, forward.port)).copied();
            let Some(reason) = self.refusal(forward, known) else {
                return true;
            };
            refused.push(Refused {
                protocol: forward.protocol,
                port: forward.port,
                reason,
            });
            false
        });

        (PortForwards(accepted), refused)
    }

    /// The addresses `forwards` are for that this node has, or is known from
    /// `before` to have had. One of those isn't up at the moment.
    pub fn own_addresses(
        &self,
        forwards: &PortForwards,
        before: &BTreeSet<Ipv4Addr>,
    ) -> BTreeSet<Ipv4Addr> {
        forwards
            .0
            .iter()
            .filter_map(|forward| forward.address)
            .filter(|address| self.is_local(*address) || before.contains(address))
            .collect()
    }

    /// Widen each forward whose `address` isn't one of this node's `own` to
    /// all of the node's addresses. Behind a 1:1 NAT the public address never
    /// appears in a packet that arrives here, and a rule for it would match
    /// nothing.
    pub fn resolve(&self, forwards: PortForwards, own: &BTreeSet<Ipv4Addr>) -> PortForwards {
        PortForwards(
            forwards
                .0
                .into_iter()
                .map(|forward| Forward {
                    address: forward.address.filter(|address| own.contains(address)),
                    ..forward
                })
                .collect(),
        )
    }
}

/// Empty when the file can't be read. `tcp6` and `udp6` are missing on a node
/// booted without IPv6, and nothing else is expected to be.
async fn read(path: &Path) -> String {
    match tokio::fs::read_to_string(path).await {
        Ok(contents) => contents,
        Err(error) => {
            if error.kind() != std::io::ErrorKind::NotFound {
                tracing::warn!(path = %path.display(), %error, "could not read this node's sockets and addresses");
            }
            String::new()
        }
    }
}

/// The ports with a listening socket in one of `/proc/net/{tcp,udp}{,6}`,
/// leaving out those on loopback, which a forward can't take over.
fn listeners(contents: &str, protocol: Protocol) -> impl Iterator<Item = u16> {
    // `TCP_LISTEN`; a UDP socket that isn't connected to a peer is `TCP_CLOSE`.
    let state = match protocol {
        Protocol::Tcp => "0A",
        Protocol::Udp => "07",
    };

    contents.lines().skip(1).filter_map(move |line| {
        let mut fields = line.split_whitespace().skip(1);
        let (address, port) = fields.next()?.split_once(':')?;
        if fields.nth(1)? != state {
            return None;
        }
        let address = parse_address(address)?.to_canonical();
        // An IPv6 address of its own never sees IPv4 traffic. `::` usually
        // does.
        let takes_ipv4 = match address {
            IpAddr::V4(address) => !address.is_loopback(),
            IpAddr::V6(address) => address.is_unspecified(),
        };

        takes_ipv4.then(|| u16::from_str_radix(port, 16).ok())?
    })
}

/// An address as `/proc/net` prints it: 32-bit words in hex, each in the
/// host's byte order.
fn parse_address(hex: &str) -> Option<IpAddr> {
    let mut bytes = Vec::with_capacity(16);
    for word in hex.as_bytes().chunks(8) {
        let word = u32::from_str_radix(std::str::from_utf8(word).ok()?, 16).ok()?;
        bytes.extend(word.to_ne_bytes());
    }

    match bytes.len() {
        4 => Some(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?).into()),
        16 => Some(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?).into()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addresses::testing::ROUTES;

    /// From a Proxmox VE 9 node, shortened: sshd on every address, pvedaemon
    /// on loopback, corosync on the node's address, and an SSH session.
    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 9120 1 0 100 0 0 10 0
   1: 0100007F:0055 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 9471 1 0 100 0 0 10 0
   2: 0A00000A:7530 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 9472 1 0 100 0 0 10 0
   3: 0A00000A:9C40 0B00000A:01BB 01 00000000:00000000 00:00000000 00000000     0        0 9473 1 0 100 0 0 10 0
";
    /// `*:20443`, `[::1]:20444`, `[::ffff:10.0.0.10]:20445` and
    /// `[2001:db8::1]:20446`.
    const TCP6: &str = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:4FDB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 9130 1 0 100 0 0 10 0
   1: 00000000000000000000000001000000:4FDC 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 9131 1 0 100 0 0 10 0
   2: 0000000000000000FFFF00000A00000A:4FDD 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 9132 1 0 100 0 0 10 0
   3: B80D0120000000000000000001000000:4FDE 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 9133 1 0 100 0 0 10 0
";
    /// Corosync on 5405, and a resolver's connected socket.
    const UDP: &str = "   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  101: 0A00000A:151D 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 9140 2 0 0
  102: 0A00000A:A000 01010101:0035 01 00000000:00000000 00:00000000 00000000     0        0 9141 2 0 0
";
    const FIB_TRIE: &str = "Main:
  +-- 0.0.0.0/0 3 0 5
     |-- 0.0.0.0
        /0 universe UNICAST
     |-- 10.0.0.0
        /24 link UNICAST
Local:
  +-- 0.0.0.0/0 3 0 5
     +-- 10.0.0.0/24 2 0 2
        |-- 10.0.0.10
           /32 host LOCAL
        |-- 10.0.0.255
           /32 link BROADCAST
     +-- 127.0.0.0/8 2 0 2
        +-- 127.0.0.0/31 1 0 0
           |-- 127.0.0.0
              /8 host LOCAL
           |-- 127.0.0.1
              /32 host LOCAL
     |-- 10.30.10.1
        /32 host LOCAL
     |-- 45.8.22.180
        /32 host LOCAL
";

    async fn host() -> Host {
        let proc = tempfile::tempdir().unwrap();
        // The fixtures are little-endian, as amd64 and arm64 nodes print them.
        for (file, contents) in [
            ("tcp", TCP),
            ("tcp6", TCP6),
            ("udp", UDP),
            ("fib_trie", FIB_TRIE),
            ("route", ROUTES),
        ] {
            std::fs::write(proc.path().join(file), contents).unwrap();
        }
        let sys = tempfile::tempdir().unwrap();
        for (interface, kind) in [
            ("vmbr0", "1\n"),
            ("vmbr1", "1\n"),
            ("tailscale0", "65534\n"),
        ] {
            std::fs::create_dir(sys.path().join(interface)).unwrap();
            std::fs::write(sys.path().join(interface).join("type"), kind).unwrap();
        }

        Host::read_from(proc.path(), sys.path(), 2215).await
    }

    fn forward(protocol: Protocol, port: u16, destination: &str) -> Forward {
        Forward {
            protocol,
            port,
            address: None,
            destination: destination.parse().unwrap(),
            destination_port: 22,
        }
    }

    #[tokio::test]
    async fn finds_the_services_ipv4_traffic_reaches() {
        let mut listening: Vec<_> = host().await.listening.into_iter().collect();
        listening.sort();

        assert_eq!(
            listening,
            [
                (Protocol::Tcp, 22),
                (Protocol::Tcp, 20443),
                (Protocol::Tcp, 20445),
                (Protocol::Tcp, 30000),
                (Protocol::Udp, 5405),
            ]
        );
    }

    #[tokio::test]
    async fn refuses_the_nodes_own_ports_and_addresses() {
        let host = host().await;

        for (protocol, port, destination, reason) in [
            (Protocol::Tcp, 22, "10.30.10.3", "reserved"),
            (Protocol::Udp, 2115, "10.30.10.3", "reserved"),
            (Protocol::Tcp, 2215, "10.30.10.3", "Anchor's own"),
            (Protocol::Tcp, 5901, "10.30.10.3", "reserved"),
            (Protocol::Tcp, 8006, "10.30.10.3", "reserved"),
            (Protocol::Tcp, 60050, "10.30.10.3", "reserved"),
            (Protocol::Udp, 5405, "10.30.10.3", "already listens"),
            (Protocol::Tcp, 30000, "10.30.10.3", "already listens"),
            (Protocol::Tcp, 39997, "127.0.0.1", "guest"),
            (Protocol::Tcp, 39997, "127.1.2.3", "guest"),
            (Protocol::Tcp, 39997, "169.254.169.254", "guest"),
            (Protocol::Tcp, 39997, "0.0.0.0", "guest"),
            (Protocol::Tcp, 39997, "224.0.0.1", "guest"),
            (Protocol::Tcp, 39997, "255.255.255.255", "guest"),
            (Protocol::Tcp, 39998, "10.30.10.1", "own address"),
            (Protocol::Tcp, 39998, "45.8.22.180", "own address"),
            (Protocol::Tcp, 39998, "10.30.10.0", "network or broadcast"),
            (Protocol::Tcp, 39998, "10.30.10.255", "network or broadcast"),
            // Behind a router on the guests' network, over the VPN, and past
            // the default gateway.
            (Protocol::Tcp, 39998, "10.51.0.9", "not on a network"),
            (Protocol::Tcp, 39998, "100.64.0.9", "not on a network"),
            (Protocol::Tcp, 39998, "192.168.1.4", "not on a network"),
        ] {
            let set = PortForwards(vec![
                forward(protocol, port, destination),
                forward(Protocol::Tcp, 40000, "10.30.10.3"),
            ]);
            let (accepted, refused) = host.check(set, &Existing::new());

            // The rest of the set goes through.
            assert_eq!(accepted.count(), 1, "{protocol:?} {port} -> {destination}");
            assert_eq!((refused[0].protocol, refused[0].port), (protocol, port));
            assert!(refused[0].reason.contains(reason), "{}", refused[0].reason);
        }
    }

    #[tokio::test]
    async fn accepts_what_the_panel_sends() {
        let set = PortForwards(vec![
            forward(Protocol::Tcp, 1024, "10.30.10.3"),
            // The other protocol's port is free.
            forward(Protocol::Tcp, 5405, "10.30.10.3"),
            forward(Protocol::Tcp, 20444, "10.30.10.3"),
            forward(Protocol::Udp, 30000, "10.30.10.254"),
            forward(Protocol::Tcp, 65535, "10.30.10.2"),
            // An outgoing connection from this port, not a service.
            forward(Protocol::Tcp, 40000, "10.0.0.11"),
            // A guest with a public address of its own.
            forward(Protocol::Udp, 40960, "203.0.113.20"),
        ]);

        let (accepted, refused) = host().await.check(set, &Existing::new());

        assert_eq!(refused, []);
        assert_eq!(accepted.count(), 7);
    }

    /// A service that took the port later doesn't cost a customer a forward
    /// that works, nor does a bridge that isn't up yet, but the node's
    /// reserved ports are never exempt.
    #[tokio::test]
    async fn keeps_a_forward_already_in_place() {
        let mut host = host().await;
        host.nat = vec![taken(Some(Protocol::Tcp), &[(1024, 65535)], None)];
        let set = || {
            PortForwards(vec![
                forward(Protocol::Tcp, 22, "10.30.10.3"),
                forward(Protocol::Tcp, 30000, "10.30.10.3"),
                forward(Protocol::Tcp, 30001, "192.168.1.4"),
            ])
        };

        let (accepted, refused) = host.check(set(), &set().destinations());

        assert_eq!(accepted.count(), 2);
        assert_eq!(refused[0].port, 22);

        // The same port to somewhere else is a new forward as far as the
        // destination goes.
        let (_, refused) = host.check(
            PortForwards(vec![forward(Protocol::Tcp, 30000, "192.168.1.5")]),
            &set().destinations(),
        );
        assert!(refused[0].reason.contains("not on a network"));
    }

    fn taken(protocol: Option<Protocol>, ports: &[(u16, u16)], address: Option<&str>) -> Rule {
        Rule {
            protocol,
            ports: ports.to_vec(),
            address: address.map(|address| address.parse().unwrap()),
            found_in: "iptables' nat table".into(),
        }
    }

    #[tokio::test]
    async fn refuses_a_port_another_nat_rule_takes() {
        let mut host = host().await;
        host.nat = vec![
            taken(Some(Protocol::Tcp), &[(8080, 8080), (9000, 9010)], None),
            taken(None, &[(7000, 7000)], Some("45.8.22.180")),
            taken(None, &[(7001, 7001)], Some("198.51.100.4")),
            taken(None, &[], Some("45.8.22.180")),
        ];
        let at = |mut forward: Forward, address: &str| {
            forward.address = Some(address.parse().unwrap());
            forward
        };
        let to = |protocol, port| forward(protocol, port, "10.30.10.3");

        for (forward, free) in [
            (to(Protocol::Tcp, 8080), false),
            (to(Protocol::Tcp, 9005), false),
            (to(Protocol::Udp, 8080), true),
            (to(Protocol::Tcp, 9011), true),
            // On every address, so also on the one the rule is for.
            (to(Protocol::Udp, 7000), false),
            (at(to(Protocol::Udp, 7000), "10.30.10.1"), true),
            // For an address that isn't on this node.
            (to(Protocol::Udp, 7001), true),
            // All of one address goes elsewhere.
            (at(to(Protocol::Tcp, 1234), "45.8.22.180"), false),
            (to(Protocol::Tcp, 1234), true),
        ] {
            let (_, refused) = host.check(PortForwards(vec![forward.clone()]), &Existing::new());
            assert_eq!(refused.is_empty(), free, "{forward:?}");
            if let Some(refused) = refused.first() {
                assert!(refused.reason.contains("iptables"), "{}", refused.reason);
            }
        }
    }

    #[tokio::test]
    async fn an_address_not_on_the_node_matches_any_of_its_own() {
        let mut here = forward(Protocol::Tcp, 20022, "10.30.10.3");
        here.address = Some("45.8.22.180".parse().unwrap());
        let mut elsewhere = here.clone();
        elsewhere.address = Some("198.51.100.4".parse().unwrap());

        let host = host().await;
        let forwards = PortForwards(vec![here.clone(), elsewhere]);

        let own = host.own_addresses(&forwards, &BTreeSet::new());
        let resolved = host.resolve(forwards, &own);

        assert_eq!(resolved.0[0].address, here.address);
        assert_eq!(resolved.0[1].address, None);
    }
}
