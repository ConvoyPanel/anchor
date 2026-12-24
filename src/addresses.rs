//! This host's addresses and routes, read from `/proc/net`.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::Path,
};

use serde_json::Value;

use crate::nft;

/// Every address on an interface of this host, loopback ones included.
pub async fn own() -> Vec<IpAddr> {
    own_from(Path::new("/proc/net")).await
}

async fn own_from(proc_net: &Path) -> Vec<IpAddr> {
    let fib_trie = tokio::fs::read_to_string(proc_net.join("fib_trie"))
        .await
        .unwrap_or_default();
    // Missing on a host booted without IPv6.
    let if_inet6 = tokio::fs::read_to_string(proc_net.join("if_inet6"))
        .await
        .unwrap_or_default();

    local_networks(&fib_trie)
        .into_iter()
        .filter(|(_, length)| *length == 32)
        .map(|(address, _)| IpAddr::V4(address))
        .chain(ipv6_addresses(&if_inet6).map(IpAddr::V6))
        .collect()
}

/// Whether `address` is only reachable from this host or a private network:
/// loopback, link-local, RFC 1918, a unique local IPv6 address, or
/// 100.64.0.0/10, where a VPN such as Tailscale has its addresses.
pub fn is_private(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(address) => {
            let [first, second, ..] = address.octets();
            address.is_private()
                || address.is_loopback()
                || address.is_link_local()
                || (first == 100 && second & 0xC0 == 64)
        }
        IpAddr::V6(address) => {
            address.is_loopback() || address.is_unique_local() || address.is_unicast_link_local()
        }
    }
}

/// The `host LOCAL` entries of `/proc/net/fib_trie`: each address is on a line
/// of its own, followed by a line for each route it has. That is each address
/// of the host, and 127.0.0.0/8.
pub fn local_networks(fib_trie: &str) -> Vec<(Ipv4Addr, u8)> {
    let mut networks = Vec::new();
    let mut address = None;

    for line in fib_trie.lines().map(str::trim) {
        if let Some(leaf) = line.strip_prefix("|-- ") {
            address = leaf.parse::<Ipv4Addr>().ok();
        } else if let Some((length, "host LOCAL")) =
            line.strip_prefix('/').and_then(|line| line.split_once(' '))
            && let (Some(address), Ok(length)) = (address, length.parse::<u8>())
            && length <= 32
            && !networks.contains(&(address, length))
        {
            networks.push((address, length));
        }
    }

    networks
}

/// The first column of `/proc/net/if_inet6`: 32 hex digits without colons.
fn ipv6_addresses(if_inet6: &str) -> impl Iterator<Item = Ipv6Addr> {
    if_inet6.lines().filter_map(|line| {
        let digits = line.split_whitespace().next()?;
        u128::from_str_radix(digits, 16).ok().map(Ipv6Addr::from)
    })
}

/// A route of the main table, from `/proc/net/route`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub interface: String,
    pub network: Ipv4Addr,
    pub length: u8,
    /// Where it leads next. `None` for a network the interface is on.
    pub gateway: Option<Ipv4Addr>,
    metric: u32,
}

impl Route {
    pub fn contains(&self, address: Ipv4Addr) -> bool {
        u32::from(address) & self.mask() == u32::from(self.network)
    }

    fn mask(&self) -> u32 {
        u32::MAX
            .checked_shl(32 - u32::from(self.length))
            .unwrap_or_default()
    }

    /// Whether `address` stands for the whole network: its first or last
    /// address. A /31 and a /32 have none.
    pub fn is_network_or_broadcast(&self, address: Ipv4Addr) -> bool {
        let host = u32::from(address) & !self.mask();
        self.length < 31 && (host == 0 || host == !self.mask())
    }
}

/// The main table's routes, the most specific first, as the kernel picks one.
pub async fn routes(proc_net: &Path) -> Vec<Route> {
    let mut routes = match tokio::fs::read_to_string(proc_net.join("route")).await {
        Ok(contents) => parse_routes(&contents),
        Err(error) => {
            tracing::warn!(%error, "could not read this node's routes");
            Vec::new()
        }
    };
    routes.sort_by_key(|route| (u8::MAX - route.length, route.metric));

    routes
}

fn parse_routes(contents: &str) -> Vec<Route> {
    const UP: u32 = 0x1;
    const GATEWAY: u32 = 0x2;
    const REJECT: u32 = 0x200;

    contents
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            let hex = |index: usize| u32::from_str_radix(fields.get(index)?, 16).ok();
            // Hex in the host's byte order.
            let address = |index: usize| Some(Ipv4Addr::from(hex(index)?.to_ne_bytes()));
            let flags = hex(3)?;

            (flags & UP != 0 && flags & REJECT == 0).then_some(Route {
                interface: (*fields.first()?).to_owned(),
                network: address(1)?,
                length: u32::from(address(7)?).count_ones() as u8,
                gateway: address(2).filter(|_| flags & GATEWAY != 0),
                metric: fields.get(6)?.parse().ok()?,
            })
        })
        .collect()
}

/// A route of any table, from `ip route`. `/proc/net` has the IPv4 ones of the
/// main table only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableRoute {
    pub interface: String,
    /// The length of the network it is for, 0 for a default route.
    pub length: u8,
    pub gateway: Option<IpAddr>,
    pub in_main_table: bool,
}

/// Every route on this node, but for its own addresses' ones.
pub async fn all_routes(ip_path: &str) -> std::io::Result<Vec<TableRoute>> {
    let mut routes = Vec::new();
    for (family, whole) in [("-4", 32), ("-6", 128)] {
        let printed = nft::read(ip_path, &[family, "-j", "route", "show", "table", "all"]).await?;
        // Nothing at all without IPv6.
        if printed.is_empty() {
            continue;
        }
        let entries: Vec<Value> = serde_json::from_slice(&printed)?;
        routes.extend(entries.iter().flat_map(|entry| table_routes(entry, whole)));
    }

    Ok(routes)
}

fn table_routes(entry: &Value, whole: u8) -> Vec<TableRoute> {
    let table = entry["table"].as_str();
    if table == Some("local") {
        return Vec::new();
    }
    let length = match entry["dst"].as_str() {
        None | Some("default") => 0,
        Some(network) => network
            .split_once('/')
            .map_or(Some(whole), |(_, length)| length.parse().ok())
            .unwrap_or(whole),
    };

    // More than one way to the same network, each with its own interface.
    let ways = entry["nexthops"].as_array().map(Vec::as_slice);
    ways.unwrap_or(std::slice::from_ref(entry))
        .iter()
        .filter_map(|way| {
            Some(TableRoute {
                interface: way["dev"].as_str()?.to_owned(),
                length,
                gateway: way["gateway"]
                    .as_str()
                    .and_then(|gateway| gateway.parse().ok()),
                in_main_table: table.is_none_or(|table| table == "main"),
            })
        })
        .collect()
}

#[cfg(test)]
pub(crate) mod testing {
    /// A node with 10.0.0.10/24 on vmbr0, a guest with a routed public address
    /// there, guests on 10.30.10.0/24, and a network behind one of them.
    pub const ROUTES: &str =
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
vmbr0\t00000000\t0100000A\t0003\t0\t0\t0\t00000000\t0\t0\t0
vmbr0\t0000000A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
vmbr1\t000A1E0A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
vmbr0\t147100CB\t00000000\t0005\t0\t0\t0\tFFFFFFFF\t0\t0\t0
vmbr1\t0000330A\t020A1E0A\t0003\t0\t0\t0\t0000FFFF\t0\t0\t0
tailscale0\t00004064\t00000000\t0001\t0\t0\t0\t0000C0FF\t0\t0\t0
";
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn finds_every_address_of_the_host() {
        let proc = tempfile::tempdir().unwrap();
        std::fs::write(
            proc.path().join("fib_trie"),
            "Local:
  +-- 0.0.0.0/0 3 0 5
     |-- 10.0.0.10
        /32 host LOCAL
     |-- 10.0.0.255
        /32 link BROADCAST
     |-- 127.0.0.0
        /8 host LOCAL
",
        )
        .unwrap();
        std::fs::write(
            proc.path().join("if_inet6"),
            "00000000000000000000000000000001 01 80 10 80       lo
20010db8000000000000000000000007 02 40 00 80    vmbr0
",
        )
        .unwrap();

        assert_eq!(
            own_from(proc.path()).await,
            ["10.0.0.10", "::1", "2001:db8::7"].map(|address| address.parse::<IpAddr>().unwrap())
        );
    }

    /// As iproute2 6.15 prints them.
    #[test]
    fn reads_the_routes_of_every_table() {
        let printed = serde_json::json!([
            {"dst":"default","gateway":"10.0.0.1","dev":"vmbr0","protocol":"kernel","flags":["onlink"]},
            {"dst":"default","dev":"wg0","table":"51820","scope":"link","flags":[]},
            {"dst":"10.50.0.0/16","dev":"wg1","scope":"link","flags":[]},
            {"dst":"203.0.113.7","dev":"vmbr0","scope":"link","flags":[]},
            {"type":"local","dst":"10.0.0.10","dev":"vmbr0","table":"local","flags":[]},
            {"type":"unreachable","dst":"10.9.0.0/16","flags":[]},
            {"dst":"10.60.0.0/16","flags":[],"nexthops":[
                {"gateway":"10.0.0.2","dev":"vmbr0","weight":1,"flags":[]},
                {"dev":"tun0","weight":1,"flags":[]},
            ]},
        ]);

        let routes: Vec<_> = printed
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|entry| table_routes(entry, 32))
            .map(|route| {
                let gateway = route.gateway.map(|gateway| gateway.to_string());
                (route.interface, route.length, gateway, route.in_main_table)
            })
            .collect();
        let route = |interface: &str, length, gateway: Option<&str>, main| {
            (
                interface.to_owned(),
                length,
                gateway.map(str::to_owned),
                main,
            )
        };
        assert_eq!(
            routes,
            [
                route("vmbr0", 0, Some("10.0.0.1"), true),
                route("wg0", 0, None, false),
                route("wg1", 16, None, true),
                route("vmbr0", 32, None, true),
                route("vmbr0", 16, Some("10.0.0.2"), true),
                route("tun0", 16, None, true),
            ]
        );
    }

    #[test]
    fn tells_private_addresses_from_public_ones() {
        for private in [
            "127.0.0.1",
            "10.1.2.3",
            "172.17.0.2",
            "192.168.1.4",
            "100.64.0.9",
            "169.254.1.1",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(is_private(private.parse().unwrap()), "{private}");
        }
        for public in [
            "203.0.113.7",
            "100.128.0.1",
            "2001:db8::1",
            "::ffff:1.1.1.1",
        ] {
            assert!(!is_private(public.parse().unwrap()), "{public}");
        }
    }

    #[tokio::test]
    async fn reads_the_routes_the_kernel_would_pick_from() {
        let proc = tempfile::tempdir().unwrap();
        std::fs::write(proc.path().join("route"), testing::ROUTES).unwrap();

        let routes = routes(proc.path()).await;
        let named: Vec<_> = routes
            .iter()
            .map(|route| (route.interface.as_str(), route.length, route.gateway))
            .collect();
        assert_eq!(
            named,
            [
                ("vmbr0", 32, None),
                ("vmbr0", 24, None),
                ("vmbr1", 24, None),
                ("vmbr1", 16, Some("10.30.10.2".parse().unwrap())),
                ("tailscale0", 10, None),
                ("vmbr0", 0, Some("10.0.0.1".parse().unwrap())),
            ]
        );
        let guests = &routes[2];
        assert!(guests.contains("10.30.10.3".parse().unwrap()));
        assert!(!guests.contains("10.30.11.3".parse().unwrap()));
        for (address, whole) in [
            ("10.30.10.0", true),
            ("10.30.10.255", true),
            ("10.30.10.254", false),
        ] {
            assert_eq!(
                guests.is_network_or_broadcast(address.parse().unwrap()),
                whole
            );
        }
        assert!(!routes[0].is_network_or_broadcast("203.0.113.20".parse().unwrap()));
    }
}
