//! Hand-made NAT that lets guests into a network the node is on by a tunnel.
//!
//! `iptables -t nat -A POSTROUTING -s 10.0.0.0/24 -j MASQUERADE` is in many
//! guides. Without `-o vmbr0` it also holds for what leaves through Tailscale's
//! interface or a WireGuard tunnel, so a guest reaches the other side with the
//! node's own address, and whatever that lets the node do.

use std::{net::Ipv4Addr, path::Path};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    addresses::{self, Route, TableRoute, routes},
    config::AgentConfig,
    nft,
};

type Network = (Ipv4Addr, u8);

/// Tailscale's addresses.
const TAILNET: Network = (Ipv4Addr::new(100, 64, 0, 0), 10);

const TAILSCALE: &str = "tailscale";

/// Any address out there.
const INTERNET: Network = (Ipv4Addr::new(1, 1, 1, 1), 32);

/// A bridge whose guests a NAT rule does something to that its admin didn't
/// mean.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Exposed {
    pub bridge: String,
    /// The rule that does it, to be shown as it is.
    pub rule: String,
}

/// The same for a tunnel that isn't Tailscale's.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct ExposedTunnel {
    pub bridge: String,
    pub interface: String,
    pub rule: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Exposure {
    /// The bridges whose guests leave through Tailscale's interface as the
    /// node. `None` when none was found, but not every rule could be read.
    pub tailnet: Option<Vec<Exposed>>,
    /// Without the tunnels guests may be meant to use. `None` when there is
    /// no telling.
    pub tunnels: Option<Vec<ExposedTunnel>>,
    /// The bridges whose guests don't get out at all if they have the Proxmox
    /// firewall on.
    pub cut_off: Vec<Exposed>,
}

/// An interface that leads somewhere, and the networks there.
struct Way {
    interface: String,
    networks: Vec<Network>,
}

/// A rule that gives traffic the node's address.
#[derive(Debug, PartialEq, Eq)]
struct Rule {
    /// The networks it is for. Empty for all of them.
    sources: Vec<Network>,
    /// The way out it names, and whether it is for every other one instead.
    out: Option<(String, bool)>,
    /// The same for where the traffic goes.
    destination: Option<(Network, bool)>,
    text: String,
}

impl Rule {
    fn is_for(&self, guests: Network, way: &Way) -> bool {
        let from =
            self.sources.is_empty() || self.sources.iter().any(|source| overlap(*source, guests));
        let out = self
            .out
            .as_ref()
            .is_none_or(|(name, others)| matches(name, &way.interface) != *others);
        let to = self.destination.is_none_or(|(destination, others)| {
            way.networks.iter().any(|network| match others {
                false => overlap(destination, *network),
                true => !contains(destination, *network),
            })
        });

        from && out && to
    }
}

/// Look at every rule, bridge and tunnel there is.
pub async fn read(agent: &AgentConfig) -> Exposure {
    let interfaces = Path::new(&agent.sys_net_dir);
    let names = names(interfaces).await;
    let tailscale = names.iter().find(|name| name.starts_with(TAILSCALE));
    let mut tunnels = Vec::new();
    for name in &names {
        if !name.starts_with(TAILSCALE) && is_tunnel(&interfaces.join(name)).await {
            tunnels.push(name);
        }
    }
    let firewalled = firewalled(agent, &names).await;
    if tailscale.is_none() && tunnels.is_empty() && firewalled.is_empty() {
        return Exposure {
            tailnet: Some(Vec::new()),
            tunnels: Some(Vec::new()),
            cut_off: Vec::new(),
        };
    }

    let proc_net = Path::new(&agent.proc_net_dir);
    let nat = nft::nat_rules(agent).await;
    // iptables first: its rules read like the ones an admin typed.
    let mut rules: Vec<_> = nat
        .iptables
        .iter()
        .flat_map(|saved| saved.lines().filter_map(iptables_rule))
        .collect();
    rules.extend(nftables(&nat.nftables));
    let routes = routes(proc_net).await;
    let bridges = guest_networks(&routes, interfaces);

    // What such a guest sends passes the rules on its own bridge first, which
    // has no address to give it.
    let behind: Vec<_> = bridges
        .iter()
        .filter(|(bridge, _)| {
            let bridge = bridge.split('.').next().unwrap_or(bridge);
            firewalled.iter().any(|name| name == bridge)
        })
        .cloned()
        .collect();
    let way = Way {
        interface: FIREWALL_BRIDGE.into(),
        networks: vec![INTERNET],
    };
    let cut_off = exposed_to(&way, &behind, &rules);

    let tailnet: Vec<_> = tailscale
        .map(|interface| Way {
            interface: interface.clone(),
            networks: vec![TAILNET],
        })
        .iter()
        .flat_map(|way| exposed_to(way, &bridges, &rules))
        .collect();
    let known = tailscale.is_none() || !nat.incomplete || !tailnet.is_empty();
    let tailnet = known.then_some(tailnet);
    if nat.incomplete && !tunnels.is_empty() {
        // One of the others may be for a tunnel.
        return Exposure {
            tailnet,
            tunnels: None,
            cut_off,
        };
    }
    let tables = match tunnels.is_empty() {
        true => Ok(Vec::new()),
        false => addresses::all_routes(&agent.ip_path).await,
    };
    let tunnels = match tables {
        Ok(tables) => Some(
            tunnels
                .into_iter()
                .filter(|name| !is_on_purpose(name, &tables, &nat))
                .map(|name| Way {
                    interface: name.clone(),
                    networks: networks(&routes, name),
                })
                .filter(|way| !way.networks.is_empty())
                .flat_map(|way| {
                    exposed_to(&way, &bridges, &rules)
                        .into_iter()
                        .map(|Exposed { bridge, rule }| ExposedTunnel {
                            bridge,
                            interface: way.interface.clone(),
                            rule,
                        })
                        .collect::<Vec<_>>()
                })
                .collect(),
        ),
        Err(error) => {
            tracing::warn!(%error, "could not read this node's routes, so its tunnels stay open to guests");
            None
        }
    };

    Exposure {
        tailnet,
        tunnels,
        cut_off,
    }
}

/// How Proxmox names the bridge between a guest that has its firewall on and
/// the guest's own bridge, and that bridge's end of the link.
const FIREWALL_BRIDGE: &str = "fwbr";
const FIREWALL_PORT: &str = "fwpr";

/// The bridges with guests that have the Proxmox firewall on, if frames that
/// only cross a bridge pass the NAT rules here. They still do after the
/// firewall is off again, until a reboot.
async fn firewalled(agent: &AgentConfig, names: &[String]) -> Vec<String> {
    let filtered = tokio::fs::read_to_string(&agent.bridge_filter_path).await;
    if !filtered.is_ok_and(|filtered| filtered.trim() == "1") {
        return Vec::new();
    }

    let mut bridges = Vec::new();
    for name in names.iter().filter(|name| name.starts_with(FIREWALL_PORT)) {
        let master = Path::new(&agent.sys_net_dir).join(name).join("master");
        if let Ok(bridge) = tokio::fs::read_link(master).await
            && let Some(bridge) = bridge.file_name()
        {
            bridges.push(bridge.to_string_lossy().into_owned());
        }
    }

    bridges
}

/// Each bridge once, with the first rule that lets its guests out by `way`.
fn exposed_to(way: &Way, bridges: &[(String, Network)], rules: &[Rule]) -> Vec<Exposed> {
    let mut exposed: Vec<Exposed> = Vec::new();
    for (bridge, network) in bridges {
        if exposed.iter().any(|found| found.bridge == *bridge) {
            continue;
        }
        if let Some(rule) = rules.iter().find(|rule| rule.is_for(*network, way)) {
            exposed.push(Exposed {
                bridge: bridge.clone(),
                rule: rule.text.clone(),
            });
        }
    }

    exposed
}

/// Whether guests may be meant to use this tunnel. What can't be told apart
/// from that counts as well: a guest network that worked must go on working.
fn is_on_purpose(tunnel: &str, tables: &[TableRoute], nat: &nft::NatRules) -> bool {
    let carries_more = tables.iter().any(|route| {
        // A default route, which some tunnels split into halves, or a table
        // that only what a rule picks goes by.
        route.interface == tunnel && (route.length <= 1 || !route.in_main_table)
    });

    carries_more
        || nat
            .iptables
            .iter()
            .flat_map(|saved| saved.lines())
            .any(|line| iptables_names(line, tunnel))
        || nftables_names(&nat.nftables, tunnel)
}

/// Whether a line of `iptables-save` is for what leaves by `interface`.
fn iptables_names(line: &str, interface: &str) -> bool {
    let words = nft::words(line);

    words.windows(2).enumerate().any(|(index, pair)| {
        let others = index > 0 && words[index - 1] == "!";
        pair[0] == "-o" && !others && pair[1] != "+" && matches(&pair[1], interface)
    })
}

/// Whether a rule of anybody but Anchor in `nft -j list ruleset` is for what
/// leaves by `interface`.
fn nftables_names(ruleset: &Value, interface: &str) -> bool {
    objects(ruleset)
        .filter_map(|object| object.get("rule"))
        .filter(|rule| !rule["table"].as_str().is_some_and(nft::is_own_table))
        .filter_map(|rule| rule["expr"].as_array())
        .flatten()
        .any(|expression| match expression.get("match") {
            Some(test) if is_way_out(&test["left"]) => {
                test["op"] != "!=" && mentions(&test["right"], interface)
            }
            // A verdict map or a set with more than the interface in it.
            _ => has_way_out(expression) && mentions(expression, interface),
        })
}

fn is_way_out(expression: &Value) -> bool {
    matches!(expression["meta"]["key"].as_str(), Some("oifname" | "oif"))
}

fn has_way_out(value: &Value) -> bool {
    is_way_out(value) || children(value).any(has_way_out)
}

/// Whether `interface` is in `value`. A named set isn't looked up, and could
/// have it.
fn mentions(value: &Value, interface: &str) -> bool {
    match value.as_str() {
        Some(text) => {
            text.starts_with('@') || (!matches!(text, "*" | "+") && matches(text, interface))
        }
        None => children(value).any(|child| mentions(child, interface)),
    }
}

fn children(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_array().into_iter().flatten().chain(
        value
            .as_object()
            .into_iter()
            .flat_map(|object| object.values()),
    )
}

/// The names of this node's interfaces, sorted.
async fn names(interfaces: &Path) -> Vec<String> {
    let mut names = Vec::new();
    if let Ok(mut entries) = tokio::fs::read_dir(interfaces).await {
        while let Ok(Some(entry)) = entries.next_entry().await {
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    names.sort();

    names
}

/// Whether `interface`, a folder of `/sys/class/net`, is WireGuard's or one a
/// program such as ZeroTier or OpenVPN made. A guest's own is as well, but it
/// is a port of a bridge.
async fn is_tunnel(interface: &Path) -> bool {
    if interface.join("master").exists() {
        return false;
    }

    interface.join("tun_flags").exists()
        || tokio::fs::read_to_string(interface.join("uevent"))
            .await
            .is_ok_and(|uevent| uevent.lines().any(|line| line == "DEVTYPE=wireguard"))
}

/// The networks guests are on: those of a bridge, or of a VLAN on one.
fn guest_networks(routes: &[Route], interfaces: &Path) -> Vec<(String, Network)> {
    let is_bridge = |name: &str| interfaces.join(name).join("bridge").exists();
    let mut networks: Vec<_> = routes
        .iter()
        .filter(|route| route.gateway.is_none() && route.length > 0)
        .filter(|route| {
            is_bridge(&route.interface)
                || route.interface.rsplit_once('.').is_some_and(|(bridge, _)| {
                    let below = format!("lower_{bridge}");
                    is_bridge(bridge) && interfaces.join(&route.interface).join(below).exists()
                })
        })
        .map(|route| (route.interface.clone(), (route.network, route.length)))
        .collect();
    networks.sort();

    networks
}

/// Where `interface` leads.
fn networks(routes: &[Route], interface: &str) -> Vec<Network> {
    routes
        .iter()
        .filter(|route| route.interface == interface)
        .map(|route| (route.network, route.length))
        .collect()
}

/// Whether two networks have an address in common.
fn overlap(a: Network, b: Network) -> bool {
    let length = a.1.min(b.1);
    let mask = u32::MAX
        .checked_shl(32 - u32::from(length))
        .unwrap_or_default();

    u32::from(a.0) & mask == u32::from(b.0) & mask
}

/// Whether every address of `inner` is in `outer`.
fn contains(outer: Network, inner: Network) -> bool {
    outer.1 <= inner.1 && overlap(outer, inner)
}

fn network(text: &str) -> Option<Network> {
    let (address, length) = text.split_once('/').unwrap_or((text, "32"));

    Some((
        address.parse().ok()?,
        length.parse().ok().filter(|length| *length <= 32)?,
    ))
}

/// Whether `name` in a rule is for `interface`. `+` and `*` end a prefix.
fn matches(name: &str, interface: &str) -> bool {
    match name.strip_suffix(['+', '*']) {
        Some(prefix) => interface.starts_with(prefix),
        None => name == interface,
    }
}

/// A line of `iptables-save`. A rule with a match this doesn't know, such as
/// Tailscale's own, which goes by a packet mark, is left out: it may not hold
/// for guests at all.
fn iptables_rule(line: &str) -> Option<Rule> {
    let words = nft::words(line);
    let mut words = words.iter().map(String::as_str);
    if words.next() != Some("-A") || words.next() != Some("POSTROUTING") {
        return None;
    }

    let mut rule = Rule {
        sources: Vec::new(),
        out: None,
        destination: None,
        text: line.trim().to_owned(),
    };
    let mut translates = false;
    let mut negated = false;
    while let Some(option) = words.next() {
        let known = match option {
            "!" => {
                negated = true;
                continue;
            }
            "-s" => {
                rule.sources.push(network(words.next()?)?);
                !negated
            }
            "-d" => {
                rule.destination = Some((network(words.next()?)?, negated));
                true
            }
            "-o" => {
                rule.out = Some((words.next()?.to_owned(), negated));
                true
            }
            "-j" => {
                translates = matches!(words.next()?, "MASQUERADE" | "SNAT");
                true
            }
            "-m" => matches!(words.next()?, "comment" | "tcp" | "udp"),
            // Part of the traffic is enough.
            "-p" | "--comment" | "--to-source" | "--to-ports" => words.next().is_some(),
            "--random" | "--random-fully" | "--persistent" => true,
            _ => false,
        };
        if !known {
            return None;
        }
        negated = false;
    }

    translates.then_some(rule)
}

fn objects(ruleset: &Value) -> impl Iterator<Item = &serde_json::Map<String, Value>> {
    ruleset["nftables"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_object)
}

/// The rules in the output of `nft -j list ruleset`, in chains on the
/// postrouting hook. Again only those whose every match is known.
fn nftables(ruleset: &Value) -> Vec<Rule> {
    let chain_of = |object: &Value, name: &str| {
        [&object["family"], &object["table"], &object[name]]
            .map(|value| value.as_str().map(str::to_owned))
    };
    let postrouting: Vec<_> = objects(ruleset)
        .filter_map(|object| object.get("chain"))
        .filter(|chain| chain["hook"] == "postrouting")
        .map(|chain| chain_of(chain, "name"))
        .collect();

    objects(ruleset)
        .filter_map(|object| object.get("rule"))
        .filter(|rule| matches!(rule["family"].as_str(), Some("ip" | "inet")))
        .filter(|rule| postrouting.contains(&chain_of(rule, "chain")))
        .filter_map(nftables_rule)
        .collect()
}

fn nftables_rule(rule: &Value) -> Option<Rule> {
    let mut found = Rule {
        sources: Vec::new(),
        out: None,
        destination: None,
        text: String::new(),
    };
    let mut target = None;
    let mut matches = String::new();
    for expression in rule["expr"].as_array()? {
        if let Some(test) = expression.get("match") {
            let equal = matches!(test["op"].as_str(), Some("==" | "in"));
            let (left, right) = (&test["left"], &test["right"]);
            let field = match left["payload"]["protocol"].as_str() {
                Some("ip") => left["payload"]["field"].as_str(),
                _ => None,
            };
            if field == Some("saddr") && equal {
                let source = nftables_network(right)?;
                matches.push_str(&format!("ip saddr {}/{} ", source.0, source.1));
                found.sources.push(source);
            } else if field == Some("daddr") {
                let destination = nftables_network(right)?;
                let not = if equal { "" } else { "!= " };
                matches.push_str(&format!(
                    "ip daddr {not}{}/{} ",
                    destination.0, destination.1
                ));
                found.destination = Some((destination, !equal));
            } else if left["meta"]["key"] == "oifname" {
                let name = right.as_str()?;
                let not = if equal { "" } else { "!= " };
                matches.push_str(&format!("oifname {not}\"{name}\" "));
                found.out = Some((name.to_owned(), !equal));
            } else {
                return None;
            }
        } else if expression.get("masquerade").is_some() {
            target = Some("masquerade");
        } else if expression.get("snat").is_some() {
            target = Some("snat");
        } else if expression.get("counter").is_none() {
            return None;
        }
    }
    found.text = format!(
        "nftables table {} {}, chain {}: {matches}{}",
        rule["family"].as_str()?,
        rule["table"].as_str()?,
        rule["chain"].as_str()?,
        target?
    );

    Some(found)
}

fn nftables_network(value: &Value) -> Option<Network> {
    if let Some(address) = value.as_str() {
        return network(address);
    }
    let prefix = value.get("prefix")?;

    Some((
        prefix["addr"].as_str()?.parse().ok()?,
        u8::try_from(prefix["len"].as_u64()?).ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::{addresses::testing::ROUTES, port_forwards::testing::FakeNft};

    const GUESTS: Network = (Ipv4Addr::new(10, 30, 10, 0), 24);

    fn way(interface: &str, network: &str) -> Way {
        Way {
            interface: interface.into(),
            networks: vec![super::network(network).unwrap()],
        }
    }

    /// Whether `line` gives the guests the node's address in the tailnet.
    fn lets_in(line: &str) -> bool {
        iptables_rule(line).is_some_and(|rule| {
            assert_eq!(rule.text, line);
            rule.is_for(GUESTS, &way("tailscale0", "100.64.0.0/10"))
        })
    }

    #[test]
    fn finds_the_iptables_rules_that_hold_for_every_way_out() {
        for line in [
            "-A POSTROUTING -j MASQUERADE",
            "-A POSTROUTING -s 10.30.10.0/24 -j MASQUERADE",
            "-A POSTROUTING -s 10.30.10.0/24 ! -d 10.0.0.0/8 -j MASQUERADE",
            "-A POSTROUTING -s 10.30.10.0/24 ! -o vmbr1 -j MASQUERADE",
            "-A POSTROUTING -s 10.30.10.0/24 -o tailscale0 -j MASQUERADE",
            "-A POSTROUTING -s 10.30.10.0/24 -o + -j MASQUERADE",
            "-A POSTROUTING -s 10.30.10.0/24 -p tcp -m tcp -j MASQUERADE --to-ports 1024-65535 --random",
            "-A POSTROUTING -s 10.30.10.0/24 -m comment --comment \"guests -o vmbr0\" -j SNAT --to-source 203.0.113.7",
        ] {
            assert!(lets_in(line), "{line}");
        }

        for line in [
            "-A POSTROUTING -s 10.40.0.0/16 -j MASQUERADE",
            "-A POSTROUTING -s 10.30.10.0/24 -o vmbr0 -j MASQUERADE",
            "-A POSTROUTING -s 10.30.10.0/24 ! -o tailscale0 -j MASQUERADE",
            "-A POSTROUTING -s 10.30.10.0/24 -d 192.168.0.0/16 -j MASQUERADE",
            "-A POSTROUTING -s 10.30.10.0/24 ! -d 100.64.0.0/10 -j MASQUERADE",
            "-A POSTROUTING -s 10.30.10.0/24 -j RETURN",
            "-A PREROUTING -s 10.30.10.0/24 -j DNAT --to-destination 10.0.0.1",
            // Tailscale's own, for traffic that came out of the tailnet.
            "-A ts-postrouting -m mark --mark 0x40000/0xff0000 -j MASQUERADE",
            "-A POSTROUTING -m mark --mark 0x40000/0xff0000 -j MASQUERADE",
            ":POSTROUTING ACCEPT [0:0]",
        ] {
            assert!(!lets_in(line), "{line}");
        }
    }

    fn ruleset(expr: &Value) -> Value {
        json!({ "nftables": [
            { "chain": { "family": "ip", "table": "nat", "name": "post", "type": "nat",
                "hook": "postrouting", "prio": 100, "policy": "accept" } },
            { "chain": { "family": "ip", "table": "nat", "name": "other" } },
            { "rule": { "family": "ip", "table": "nat", "chain": "post", "expr": expr } },
            { "rule": { "family": "ip", "table": "nat", "chain": "other", "expr": expr } },
        ]})
    }

    fn matches(op: &str, left: &Value, right: &Value) -> Value {
        json!({ "match": { "op": op, "left": left, "right": right } })
    }

    #[test]
    fn finds_the_nftables_rules_that_hold_for_every_way_out() {
        let out = json!({ "meta": { "key": "oifname" } });
        let from = matches(
            "==",
            &json!({ "payload": { "protocol": "ip", "field": "saddr" } }),
            &json!({ "prefix": { "addr": "10.30.10.0", "len": 24 } }),
        );
        let masquerade = json!({ "masquerade": null });

        let tailnet = way("tailscale0", "100.64.0.0/10");
        let found = |expr: &Value| {
            nftables(&ruleset(expr))
                .into_iter()
                .filter(|rule| rule.is_for(GUESTS, &tailnet))
                .map(|rule| rule.text)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            found(&json!([
                from,
                matches("!=", &out, &json!("vmbr1")),
                { "counter": { "packets": 1, "bytes": 2 } },
                masquerade,
            ])),
            [
                "nftables table ip nat, chain post: ip saddr 10.30.10.0/24 oifname != \"vmbr1\" masquerade"
            ]
        );

        for expr in [
            json!([from, matches("==", &out, &json!("vmbr0")), masquerade]),
            json!([from, matches("!=", &out, &json!("tailscale0")), masquerade]),
            json!([
                from,
                matches("==", &json!({ "meta": { "key": "mark" } }), &json!(1)),
                masquerade
            ]),
            json!([from, { "accept": null }]),
        ] {
            assert!(found(&expr).is_empty(), "{expr}");
        }
    }

    #[tokio::test]
    async fn names_the_bridge_whose_guests_get_out() {
        let nft = FakeNft::recording();
        let config = nft.config();
        let dir = nft.dir.path();
        std::fs::write(dir.join("route"), ROUTES).unwrap();
        std::fs::write(
            dir.join("ruleset"),
            ruleset(&json!([
                matches(
                    "==",
                    &json!({ "payload": { "protocol": "ip", "field": "saddr" } }),
                    &json!({ "prefix": { "addr": "10.30.0.0", "len": 16 } }),
                ),
                { "masquerade": null },
            ]))
            .to_string(),
        )
        .unwrap();
        for bridge in ["vmbr0", "vmbr1"] {
            std::fs::create_dir_all(dir.join(bridge).join("bridge")).unwrap();
        }

        // Nowhere to get out to.
        assert_eq!(read(&config.agent).await.tailnet, Some(Vec::new()));

        std::fs::create_dir(dir.join("tailscale0")).unwrap();
        assert_eq!(
            read(&config.agent).await.tailnet,
            Some(vec![Exposed {
                bridge: "vmbr1".into(),
                rule: "nftables table ip nat, chain post: ip saddr 10.30.0.0/16 masquerade".into(),
            }])
        );
    }

    /// One of vmbr1's guests has the Proxmox firewall on, and none of vmbr2's.
    #[tokio::test]
    async fn names_the_rule_that_cuts_guests_with_the_firewall_off() {
        let nft = FakeNft::recording();
        let config = nft.config();
        let dir = nft.dir.path();
        std::fs::write(
            dir.join("route"),
            format!("{ROUTES}vmbr2\t00141E0A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"),
        )
        .unwrap();
        for folder in ["vmbr1/bridge", "vmbr2/bridge", "fwpr101p0"] {
            std::fs::create_dir_all(dir.join(folder)).unwrap();
        }
        std::os::unix::fs::symlink("../vmbr1", dir.join("fwpr101p0/master")).unwrap();
        let filtered = dir.join("bridge-nf-call-iptables");
        std::fs::write(&filtered, "1\n").unwrap();

        for (rule, cuts) in [
            ("-A POSTROUTING -s 10.30.0.0/16 -j MASQUERADE", true),
            (
                "-A POSTROUTING -s 10.30.10.0/24 ! -d 10.30.10.0/24 -j MASQUERADE",
                true,
            ),
            (
                "-A POSTROUTING -s 10.30.10.0/24 ! -o vmbr1 -j MASQUERADE",
                true,
            ),
            (
                "-A POSTROUTING -s 10.30.10.0/24 -o vmbr0 -j MASQUERADE",
                false,
            ),
            ("-A POSTROUTING -s 10.40.0.0/24 -j MASQUERADE", false),
        ] {
            nft.write_tool("iptables-nft-save", &format!("echo '{rule}'"));
            let expected: Vec<_> = cuts
                .then(|| Exposed {
                    bridge: "vmbr1".into(),
                    rule: rule.into(),
                })
                .into_iter()
                .collect();
            assert_eq!(read(&config.agent).await.cut_off, expected, "{rule}");
        }

        nft.write_tool(
            "iptables-nft-save",
            "echo '-A POSTROUTING -s 10.30.0.0/16 -j MASQUERADE'",
        );
        std::fs::write(&filtered, "0\n").unwrap();
        assert_eq!(read(&config.agent).await.cut_off, []);
    }

    /// Without CAP_NET_RAW `iptables-legacy-save` fails, and an empty list
    /// would say that guests can't get out.
    #[tokio::test]
    async fn does_not_say_none_when_it_could_not_read_every_rule() {
        let (nft, config) = node_with_tunnels();
        let dir = nft.dir.path();
        std::fs::create_dir(dir.join("tailscale0")).unwrap();
        std::fs::write(dir.join("ip_tables_names"), "nat\n").unwrap();
        nft.write_tool("iptables-legacy-save", "exit 1");

        // The rule it does see is still worth naming.
        let found = read(&config.agent).await;
        assert_eq!(found.tailnet.unwrap()[0].bridge, "vmbr1");
        assert_eq!(found.tunnels, None);

        rules(&nft, &[]);
        assert_eq!(read(&config.agent).await, Exposure::default());

        nft.write_tool(
            "iptables-legacy-save",
            "echo '-A POSTROUTING -s 10.30.10.0/24 -j MASQUERADE'",
        );
        let found = read(&config.agent).await;
        assert_eq!(
            found.tailnet.unwrap()[0].rule,
            "-A POSTROUTING -s 10.30.10.0/24 -j MASQUERADE"
        );
        assert_eq!(found.tunnels.unwrap().len(), 2);
    }

    /// Guests on vmbr1 and a VLAN of it, masqueraded wherever they go, with a
    /// WireGuard tunnel to an office and a ZeroTier network.
    fn node_with_tunnels() -> (FakeNft, crate::config::Config) {
        let nft = FakeNft::recording();
        let config = nft.config();
        let dir = nft.dir.path();
        std::fs::write(
            dir.join("route"),
            format!(
                "{ROUTES}wg0\t0000320A\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n\
                 zt5u4y\t0000930A\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n\
                 vmbr1.20\t00141E0A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
            ),
        )
        .unwrap();
        rules(&nft, &[json!([{ "masquerade": null }])]);
        for folder in [
            "vmbr1/bridge",
            "vmbr1.20/lower_vmbr1",
            "wg0",
            "zt5u4y",
            "tap100i0/master",
        ] {
            std::fs::create_dir_all(dir.join(folder)).unwrap();
        }
        std::fs::write(dir.join("wg0/uevent"), "DEVTYPE=wireguard\nINTERFACE=wg0\n").unwrap();
        for tap in ["zt5u4y", "tap100i0"] {
            std::fs::write(dir.join(tap).join("tun_flags"), "0x1002\n").unwrap();
        }

        (nft, config)
    }

    fn rules(nft: &FakeNft, rules: &[Value]) {
        let mut ruleset = ruleset(&json!([{ "accept": null }]));
        let objects = ruleset["nftables"].as_array_mut().unwrap();
        objects.extend(rules.iter().map(|expr| {
            json!({ "rule": { "family": "ip", "table": "nat", "chain": "post", "expr": expr } })
        }));
        std::fs::write(nft.dir.path().join("ruleset"), ruleset.to_string()).unwrap();
    }

    async fn exposed_tunnels(config: &crate::config::Config) -> Option<Vec<(String, String)>> {
        let found = read(&config.agent).await.tunnels?;
        Some(
            found
                .into_iter()
                .map(|tunnel| (tunnel.interface, tunnel.bridge))
                .collect(),
        )
    }

    fn pairs(pairs: &[(&str, &str)]) -> Option<Vec<(String, String)>> {
        Some(
            pairs
                .iter()
                .map(|(interface, bridge)| ((*interface).into(), (*bridge).into()))
                .collect(),
        )
    }

    #[tokio::test]
    async fn names_the_tunnels_guests_get_into_by_accident() {
        let (_nft, config) = node_with_tunnels();

        assert_eq!(
            exposed_tunnels(&config).await,
            pairs(&[
                ("wg0", "vmbr1"),
                ("wg0", "vmbr1.20"),
                ("zt5u4y", "vmbr1"),
                ("zt5u4y", "vmbr1.20"),
            ])
        );
    }

    /// A tunnel guests are routed through has to go on working.
    #[tokio::test]
    async fn leaves_out_a_tunnel_guests_may_be_meant_to_use() {
        let (nft, config) = node_with_tunnels();
        let dir = nft.dir.path();
        let everything = || json!([{ "masquerade": null }]);
        let out = json!({ "meta": { "key": "oifname" } });
        let others = pairs(&[("zt5u4y", "vmbr1"), ("zt5u4y", "vmbr1.20")]);

        // The node's way to the internet, or that of the traffic a rule picks.
        for (file, routes) in [
            ("ip-4", r#"[{"dst":"default","dev":"wg0"}]"#),
            ("ip-4", r#"[{"dst":"128.0.0.0/1","dev":"wg0"}]"#),
            (
                "ip-4",
                r#"[{"dst":"10.50.0.0/16","dev":"wg0","table":"100"}]"#,
            ),
            ("ip-6", r#"[{"dst":"default","dev":"wg0","table":"51820"}]"#),
        ] {
            std::fs::write(dir.join(file), routes).unwrap();
            assert_eq!(exposed_tunnels(&config).await, others, "{routes}");
            std::fs::remove_file(dir.join(file)).unwrap();
        }

        // A rule for it, whatever it does.
        for expression in [
            matches("==", &out, &json!("wg0")),
            matches("==", &out, &json!("wg*")),
            matches("==", &out, &json!({ "set": ["vmbr0", "wg0"] })),
            json!({ "vmap": { "key": out, "data": { "set": [["wg0", { "accept": null }]] } } }),
        ] {
            rules(
                &nft,
                &[everything(), json!([expression, { "accept": null }])],
            );
            assert_eq!(exposed_tunnels(&config).await, others, "{expression}");
        }

        // These say nothing about guests in the tunnel.
        for expression in [
            matches(
                "==",
                &json!({ "meta": { "key": "iifname" } }),
                &json!("wg0"),
            ),
            matches("==", &out, &json!("vmbr0")),
        ] {
            rules(
                &nft,
                &[everything(), json!([expression, { "accept": null }])],
            );
            assert_eq!(
                exposed_tunnels(&config).await.unwrap().len(),
                4,
                "{expression}"
            );
        }

        // Guests arrive with their own address, or not at all.
        rules(
            &nft,
            &[json!([matches("==", &out, &json!("vmbr0")), { "masquerade": null }])],
        );
        assert_eq!(exposed_tunnels(&config).await, pairs(&[]));
    }

    #[tokio::test]
    async fn names_no_tunnel_when_it_cannot_read_the_routes() {
        let (nft, config) = node_with_tunnels();
        std::fs::write(nft.dir.path().join("ip-4"), "not JSON").unwrap();

        assert_eq!(exposed_tunnels(&config).await, None);
    }

    #[test]
    fn finds_an_interface_in_an_iptables_rule() {
        for line in [
            "-A FORWARD -o wg0 -j ACCEPT",
            "-A POSTROUTING -s 10.30.10.0/24 -o wg+ -j MASQUERADE",
        ] {
            assert!(iptables_names(line, "wg0"), "{line}");
        }
        for line in [
            "-A FORWARD -i wg0 -j ACCEPT",
            "-A POSTROUTING ! -o wg0 -j MASQUERADE",
            "-A POSTROUTING -o + -j MASQUERADE",
            "-A POSTROUTING -o wg01 -j MASQUERADE",
        ] {
            assert!(!iptables_names(line, "wg0"), "{line}");
        }
    }
}
