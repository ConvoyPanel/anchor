//! The addresses this host has, read from `/proc/net`.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::Path,
};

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
}
