//! Hand-made NAT that lets guests into the node's tailnet.
//!
//! `iptables -t nat -A POSTROUTING -s 10.0.0.0/24 -j MASQUERADE` is in many
//! guides. Without `-o vmbr0` it also holds for what leaves through
//! Tailscale's interface, so a guest reaches the tailnet with the node's own
//! address, and whatever the tailnet lets the node do.

use std::{net::Ipv4Addr, path::Path};

use serde::Serialize;
use serde_json::Value;

use crate::{addresses::routes, config::AgentConfig, nft};

/// Tailscale's addresses.
const TAILNET: (Ipv4Addr, u8) = (Ipv4Addr::new(100, 64, 0, 0), 10);

const INTERFACE_PREFIX: &str = "tailscale";

/// A bridge whose guests leave through Tailscale's interface as the node.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Exposed {
    pub bridge: String,
    /// The rule that does it, to be shown as it is.
    pub rule: String,
}

/// A rule that gives traffic to the tailnet the node's address.
#[derive(Debug, PartialEq, Eq)]
struct Rule {
    /// The networks it is for. Empty for all of them.
    sources: Vec<(Ipv4Addr, u8)>,
    text: String,
}

/// Every bridge with such a rule, once. None on a node without Tailscale.
pub async fn read(agent: &AgentConfig) -> Vec<Exposed> {
    let interfaces = Path::new(&agent.sys_net_dir);
    if !has_tailscale(interfaces).await {
        return Vec::new();
    }
    let proc_net = Path::new(&agent.proc_net_dir);
    let nat = nft::nat_rules(&agent.nft_path, proc_net).await;
    // iptables first: its rules read like the ones an admin typed.
    let mut rules: Vec<_> = nat
        .iptables
        .iter()
        .flat_map(|saved| saved.lines().filter_map(iptables_rule))
        .collect();
    rules.extend(nftables(&nat.nftables));

    let routes = routes(proc_net).await;
    let mut exposed: Vec<Exposed> = Vec::new();
    for route in &routes {
        let attached = route.gateway.is_none() && route.length > 0;
        if !attached
            || exposed.iter().any(|found| found.bridge == route.interface)
            || !interfaces.join(&route.interface).join("bridge").exists()
        {
            continue;
        }
        let network = (route.network, route.length);
        if let Some(rule) = rules.iter().find(|rule| {
            rule.sources.is_empty() || rule.sources.iter().any(|source| overlap(*source, network))
        }) {
            exposed.push(Exposed {
                bridge: route.interface.clone(),
                rule: rule.text.clone(),
            });
        }
    }
    exposed.sort_by(|a, b| a.bridge.cmp(&b.bridge));

    exposed
}

async fn has_tailscale(interfaces: &Path) -> bool {
    let Ok(mut entries) = tokio::fs::read_dir(interfaces).await else {
        return false;
    };
    while let Ok(Some(entry)) = entries.next_entry().await {
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with(INTERFACE_PREFIX)
        {
            return true;
        }
    }

    false
}

/// Whether two networks have an address in common.
fn overlap(a: (Ipv4Addr, u8), b: (Ipv4Addr, u8)) -> bool {
    let length = a.1.min(b.1);
    let mask = u32::MAX
        .checked_shl(32 - u32::from(length))
        .unwrap_or_default();

    u32::from(a.0) & mask == u32::from(b.0) & mask
}

fn network(text: &str) -> Option<(Ipv4Addr, u8)> {
    let (address, length) = text.split_once('/').unwrap_or((text, "32"));

    Some((
        address.parse().ok()?,
        length.parse().ok().filter(|length| *length <= 32)?,
    ))
}

/// Whether traffic leaving by an interface called `name` can be on its way to
/// the tailnet. `+` and `*` end a prefix.
fn is_tailscale(name: &str) -> bool {
    match name.strip_suffix(['+', '*']) {
        Some(prefix) => {
            INTERFACE_PREFIX.starts_with(prefix) || prefix.starts_with(INTERFACE_PREFIX)
        }
        None => name.starts_with(INTERFACE_PREFIX),
    }
}

/// A line of `iptables-save -t nat`. A rule with a match this doesn't know,
/// such as Tailscale's own, which goes by a packet mark, is left out: it may
/// not hold for guests at all.
fn iptables_rule(line: &str) -> Option<Rule> {
    let words = nft::words(line);
    let mut words = words.iter().map(String::as_str);
    if words.next() != Some("-A") || words.next() != Some("POSTROUTING") {
        return None;
    }

    let mut sources = Vec::new();
    let mut translates = false;
    let mut negated = false;
    while let Some(option) = words.next() {
        let applies = match option {
            "!" => {
                negated = true;
                continue;
            }
            "-s" => {
                sources.push(network(words.next()?)?);
                !negated
            }
            "-d" => overlap(network(words.next()?)?, TAILNET) != negated,
            "-o" => is_tailscale(words.next()?) != negated,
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
        if !applies {
            return None;
        }
        negated = false;
    }

    translates.then(|| Rule {
        sources,
        text: line.trim().to_owned(),
    })
}

/// The rules in the output of `nft -j list ruleset`, in chains on the
/// postrouting hook. Again only those whose every match is known.
fn nftables(ruleset: &Value) -> Vec<Rule> {
    let objects = || {
        ruleset["nftables"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_object)
    };
    let chain_of = |object: &Value, name: &str| {
        [&object["family"], &object["table"], &object[name]]
            .map(|value| value.as_str().map(str::to_owned))
    };
    let postrouting: Vec<_> = objects()
        .filter_map(|object| object.get("chain"))
        .filter(|chain| chain["hook"] == "postrouting")
        .map(|chain| chain_of(chain, "name"))
        .collect();

    objects()
        .filter_map(|object| object.get("rule"))
        .filter(|rule| matches!(rule["family"].as_str(), Some("ip" | "inet")))
        .filter(|rule| postrouting.contains(&chain_of(rule, "chain")))
        .filter_map(nftables_rule)
        .collect()
}

fn nftables_rule(rule: &Value) -> Option<Rule> {
    let mut sources = Vec::new();
    let mut target = None;
    let mut matches = String::new();
    for expression in rule["expr"].as_array()? {
        if let Some(test) = expression.get("match") {
            let equal = matches!(test["op"].as_str(), Some("==" | "in"));
            let (left, right) = (&test["left"], &test["right"]);
            if left["payload"]["protocol"] == "ip" && left["payload"]["field"] == "saddr" && equal {
                let source = nftables_network(right)?;
                matches.push_str(&format!("ip saddr {}/{} ", source.0, source.1));
                sources.push(source);
            } else if left["payload"]["protocol"] == "ip" && left["payload"]["field"] == "daddr" {
                if overlap(nftables_network(right)?, TAILNET) != equal {
                    return None;
                }
            } else if left["meta"]["key"] == "oifname" {
                if is_tailscale(right.as_str()?) != equal {
                    return None;
                }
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

    Some(Rule {
        sources,
        text: format!(
            "nftables table {} {}, chain {}: {matches}{}",
            rule["family"].as_str()?,
            rule["table"].as_str()?,
            rule["chain"].as_str()?,
            target?
        ),
    })
}

fn nftables_network(value: &Value) -> Option<(Ipv4Addr, u8)> {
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

    fn sources(line: &str) -> Option<Vec<(Ipv4Addr, u8)>> {
        iptables_rule(line).map(|rule| rule.sources)
    }

    #[test]
    fn finds_the_iptables_rules_that_hold_for_every_way_out() {
        let guests = Some(vec![("10.30.10.0".parse().unwrap(), 24)]);

        for line in [
            "-A POSTROUTING -s 10.30.10.0/24 -j MASQUERADE",
            "-A POSTROUTING -s 10.30.10.0/24 ! -d 10.0.0.0/8 -j MASQUERADE",
            "-A POSTROUTING -s 10.30.10.0/24 ! -o vmbr1 -j MASQUERADE",
            "-A POSTROUTING -s 10.30.10.0/24 -o tailscale0 -j MASQUERADE",
            "-A POSTROUTING -s 10.30.10.0/24 -o + -j MASQUERADE",
            "-A POSTROUTING -s 10.30.10.0/24 -p tcp -m tcp -j MASQUERADE --to-ports 1024-65535 --random",
            "-A POSTROUTING -s 10.30.10.0/24 -m comment --comment \"guests -o vmbr0\" -j SNAT --to-source 203.0.113.7",
        ] {
            assert_eq!(sources(line), guests, "{line}");
        }
        assert_eq!(sources("-A POSTROUTING -j MASQUERADE"), Some(Vec::new()));

        for line in [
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
            assert_eq!(sources(line), None, "{line}");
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

        let found = nftables(&ruleset(&json!([
            from,
            { "counter": { "packets": 1, "bytes": 2 } },
            masquerade,
        ])));
        assert_eq!(
            found,
            [Rule {
                sources: vec![("10.30.10.0".parse().unwrap(), 24)],
                text: "nftables table ip nat, chain post: ip saddr 10.30.10.0/24 masquerade".into(),
            }]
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
            assert_eq!(nftables(&ruleset(&expr)), [], "{expr}");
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
        assert_eq!(read(&config.agent).await, []);

        std::fs::create_dir(dir.join("tailscale0")).unwrap();
        assert_eq!(
            read(&config.agent).await,
            [Exposed {
                bridge: "vmbr1".into(),
                rule: "nftables table ip nat, chain post: ip saddr 10.30.0.0/16 masquerade".into(),
            }]
        );
    }
}
