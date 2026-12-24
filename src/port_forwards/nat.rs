//! The NAT rules on this node that somebody else made: Docker's published
//! ports, an admin's `iptables` lines, another tool's nftables table.
//!
//! nftables runs every NAT chain on the prerouting hook until one of them
//! changes the packet. Two rules for a port therefore don't fail, and only one
//! of them works, whichever comes first.

use std::{collections::HashMap, net::Ipv4Addr, path::Path};

use serde_json::Value;

use super::Protocol;
use crate::nft;

const IPTABLES_NFT: &str = "/usr/sbin/iptables-nft-save";
const IPTABLES_LEGACY: &str = "/usr/sbin/iptables-legacy-save";

/// Tables with this prefix are Anchor's own.
const OWN_PREFIX: &str = "convoy_";

/// A rule that redirects traffic arriving at this node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    /// `None` when it takes both.
    pub protocol: Option<Protocol>,
    /// The destination ports it takes, first and last. Empty for every port.
    pub ports: Vec<(u16, u16)>,
    /// The one destination address it is for, if it names one.
    pub address: Option<Ipv4Addr>,
    /// Where it is, for the reason a forward is refused with.
    pub found_in: String,
}

/// Every such rule there is. A tool that is missing or fails has no rules to
/// report: port forwards worked before anybody looked.
pub async fn rules(nft_path: &str, proc_net: &Path) -> Vec<Rule> {
    let mut rules = Vec::new();

    match nft::read(nft_path, &["-j", "list", "ruleset"]).await {
        Ok(ruleset) => match serde_json::from_slice(&ruleset) {
            Ok(ruleset) => rules.extend(nftables(&ruleset)),
            Err(error) => tracing::warn!(%error, "could not read this node's nftables ruleset"),
        },
        Err(error) => tracing::warn!(%error, "could not list this node's nftables ruleset"),
    }

    // nft shows these rules as well, but the ports of some only as "xt".
    if let Ok(saved) = nft::read(IPTABLES_NFT, &["-t", "nat"]).await {
        rules.extend(iptables(&String::from_utf8_lossy(&saved)));
    }
    // The old kernel tables, which nft doesn't show. Only when they are in
    // use, because asking for one creates it.
    let legacy = tokio::fs::read_to_string(proc_net.join("ip_tables_names"))
        .await
        .unwrap_or_default();
    if legacy.lines().any(|table| table.trim() == "nat")
        && let Ok(saved) = nft::read(IPTABLES_LEGACY, &["-t", "nat"]).await
    {
        rules.extend(iptables(&String::from_utf8_lossy(&saved)));
    }

    rules
}

/// The rules in the output of `nft -j list ruleset`.
fn nftables(ruleset: &Value) -> Vec<Rule> {
    let objects = || {
        ruleset["nftables"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_object)
    };
    // The elements of named sets and maps, by family, table and name.
    let sets: HashMap<_, _> = objects()
        .filter_map(|object| object.get("set").or_else(|| object.get("map")))
        .map(|set| {
            let key = [&set["family"], &set["table"], &set["name"]].map(Value::as_str);
            (key, &set["elem"])
        })
        .collect();
    // Chains on another hook, such as the one for what the node itself sends.
    let elsewhere: Vec<_> = objects()
        .filter_map(|object| object.get("chain"))
        .filter(|chain| {
            chain["hook"]
                .as_str()
                .is_some_and(|hook| hook != "prerouting")
        })
        .map(|chain| [&chain["family"], &chain["table"], &chain["name"]].map(Value::as_str))
        .collect();

    objects()
        .filter_map(|object| object.get("rule"))
        .filter(|rule| matches!(rule["family"].as_str(), Some("ip" | "inet")))
        .filter(|rule| {
            !rule["table"]
                .as_str()
                .is_some_and(|table| table.starts_with(OWN_PREFIX))
        })
        .filter(|rule| {
            let chain = [&rule["family"], &rule["table"], &rule["chain"]].map(Value::as_str);
            !elsewhere.contains(&chain)
        })
        .filter_map(|rule| {
            let expressions = rule["expr"].as_array()?;
            if !expressions.iter().any(redirects) {
                return None;
            }

            let mut found = Rule {
                protocol: None,
                ports: Vec::new(),
                address: None,
                found_in: format!(
                    "the nftables table {} {}",
                    rule["family"].as_str()?,
                    rule["table"].as_str()?
                ),
            };
            let resolve = |value: &'_ Value| -> Value {
                let Some(name) = value.as_str().and_then(|value| value.strip_prefix('@')) else {
                    return value.clone();
                };
                sets.get(&[rule["family"].as_str(), rule["table"].as_str(), Some(name)])
                    .map(|elements| (*elements).clone())
                    .unwrap_or_default()
            };
            for expression in expressions {
                if let Some(test) = expression.get("match") {
                    read_match(test, &mut found, &resolve)?;
                }
                read_maps(expression, &mut found, &resolve);
            }

            Some(found)
        })
        .collect()
}

/// Whether an expression changes the destination.
fn redirects(expression: &Value) -> bool {
    expression.get("dnat").is_some()
        || expression.get("redirect").is_some()
        || expression["xt"]["name"]
            .as_str()
            .is_some_and(|name| matches!(name, "DNAT" | "REDIRECT"))
}

/// Narrow `found` by one match. `None` when the rule can't take a port of this
/// node's: it is for another protocol, or for every port but some.
fn read_match(test: &Value, found: &mut Rule, resolve: &impl Fn(&Value) -> Value) -> Option<()> {
    let payload = &test["left"]["payload"];
    let equal = matches!(test["op"].as_str(), Some("==" | "in"));

    match (payload["protocol"].as_str(), payload["field"].as_str()) {
        (Some(protocol @ ("tcp" | "udp" | "th")), Some("dport")) => {
            if !equal {
                return None;
            }
            found.protocol = named(protocol).or(found.protocol);
            ports_in(&resolve(&test["right"]), &mut found.ports);
        }
        (Some("ip"), Some("daddr")) if equal => {
            found.address = test["right"].as_str().and_then(|text| text.parse().ok());
        }
        _ => {
            if test["left"]["meta"]["key"] == "l4proto"
                && equal
                && let Some(protocol) = test["right"].as_str()
            {
                found.protocol = Some(named(protocol)?);
            }
        }
    }

    Some(())
}

/// The ports a `dnat to tcp dport map { 80 : 10.0.0.2 }` looks up.
fn read_maps(value: &Value, found: &mut Rule, resolve: &impl Fn(&Value) -> Value) {
    match value {
        Value::Object(fields) => {
            if let Some(map) = fields.get("map") {
                let key = &map["key"]["payload"];
                if key["field"] == "dport" {
                    found.protocol = key["protocol"].as_str().and_then(named).or(found.protocol);
                    let data = resolve(&map["data"]);
                    let pairs = data.get("set").unwrap_or(&data).as_array().cloned();
                    for pair in pairs.into_iter().flatten() {
                        ports_in(&pair[0], &mut found.ports);
                    }
                }
            }
            for field in fields.values() {
                read_maps(field, found, resolve);
            }
        }
        Value::Array(values) => {
            for value in values {
                read_maps(value, found, resolve);
            }
        }
        _ => {}
    }
}

/// Every port in a number, a range, or a set of them.
fn ports_in(value: &Value, ports: &mut Vec<(u16, u16)>) {
    let port = |value: &Value| value.as_u64().and_then(|port| u16::try_from(port).ok());

    if let Some(port) = port(value) {
        ports.push((port, port));
    } else if let Some([from, to]) = value["range"].as_array().map(Vec::as_slice) {
        if let (Some(from), Some(to)) = (port(from), port(to)) {
            ports.push((from, to));
        }
    } else if let Some(values) = value.get("set").unwrap_or(value).as_array() {
        for value in values {
            ports_in(value, ports);
        }
    } else if let Some(value) = value["elem"].get("val") {
        ports_in(value, ports);
    }
}

fn named(protocol: &str) -> Option<Protocol> {
    match protocol {
        "tcp" => Some(Protocol::Tcp),
        "udp" => Some(Protocol::Udp),
        _ => None,
    }
}

/// The rules in the output of `iptables-save -t nat`.
fn iptables(saved: &str) -> Vec<Rule> {
    saved.lines().filter_map(iptables_rule).collect()
}

fn iptables_rule(line: &str) -> Option<Rule> {
    let words = words(line);
    let mut words = words.iter().map(String::as_str);
    if words.next() != Some("-A") || matches!(words.next()?, "OUTPUT" | "INPUT" | "POSTROUTING") {
        return None;
    }

    let mut rule = Rule {
        protocol: None,
        ports: Vec::new(),
        address: None,
        found_in: "iptables' nat table".into(),
    };
    let mut redirects = false;
    let mut negated = false;
    while let Some(option) = words.next() {
        match option {
            "!" => {
                negated = true;
                continue;
            }
            "-p" if !negated => rule.protocol = Some(named(words.next()?)?),
            "-d" if !negated => {
                rule.address = words.next()?.strip_suffix("/32")?.parse().ok();
            }
            "--dport" | "--dports" => {
                // Every port but these says nothing about any one port.
                if negated {
                    return None;
                }
                for ports in words.next()?.split(',') {
                    let (from, to) = ports.split_once(':').unwrap_or((ports, ports));
                    rule.ports.push((from.parse().ok()?, to.parse().ok()?));
                }
            }
            "-j" => redirects = matches!(words.next()?, "DNAT" | "REDIRECT"),
            _ => {}
        }
        negated = false;
    }

    redirects.then_some(rule)
}

/// `line` split at spaces, with a quoted comment kept as one word.
fn words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quoted = false;
    let mut characters = line.chars();
    while let Some(character) = characters.next() {
        match character {
            '"' => quoted = !quoted,
            '\\' if quoted => word.extend(characters.next()),
            ' ' if !quoted => {
                words.extend(Some(std::mem::take(&mut word)).filter(|w| !w.is_empty()))
            }
            character => word.push(character),
        }
    }
    words.extend(Some(word).filter(|word| !word.is_empty()));

    words
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn rule(protocol: Option<Protocol>, ports: &[(u16, u16)], address: Option<&str>) -> Rule {
        Rule {
            protocol,
            ports: ports.to_vec(),
            address: address.map(|address| address.parse().unwrap()),
            found_in: "iptables' nat table".into(),
        }
    }

    /// As Docker and an admin's `post-up` lines leave it.
    #[test]
    fn reads_iptables_rules() {
        let saved = "# Generated by iptables-nft-save v1.8.11 (nf_tables)
*nat
:PREROUTING ACCEPT [0:0]
:DOCKER - [0:0]
-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER
-A OUTPUT ! -d 127.0.0.0/8 -m addrtype --dst-type LOCAL -j DOCKER
-A DOCKER ! -i docker0 -p tcp -m tcp --dport 8080 -j DNAT --to-destination 172.17.0.2:80
-A PREROUTING -d 203.0.113.7/32 -p udp -m multiport --dports 53,1000:2000 -j DNAT --to-destination 10.0.0.2
-A PREROUTING -p tcp -m comment --comment \"not --dport 1 -j DNAT\" -m tcp --dport 443 -j REDIRECT --to-ports 8443
-A PREROUTING -d 203.0.113.8/32 -j DNAT --to-destination 10.0.0.3
-A PREROUTING -p tcp -m tcp ! --dport 22 -j DNAT --to-destination 10.0.0.4
-A PREROUTING -p icmp -j DNAT --to-destination 10.0.0.4
-A OUTPUT -p tcp -m tcp --dport 9 -j DNAT --to-destination 10.0.0.5
-A POSTROUTING -s 10.0.0.0/24 -o vmbr0 -j MASQUERADE
COMMIT
";

        assert_eq!(
            iptables(saved),
            [
                rule(Some(Protocol::Tcp), &[(8080, 8080)], None),
                rule(
                    Some(Protocol::Udp),
                    &[(53, 53), (1000, 2000)],
                    Some("203.0.113.7")
                ),
                rule(Some(Protocol::Tcp), &[(443, 443)], None),
                rule(None, &[], Some("203.0.113.8")),
            ]
        );
    }

    #[test]
    fn reads_nftables_rules() {
        let dport = |protocol: &str, right: Value| {
            json!({ "match": {
                "op": "==",
                "left": { "payload": { "protocol": protocol, "field": "dport" } },
                "right": right,
            }})
        };
        let dnat = json!({ "dnat": { "addr": "10.0.0.2", "port": 80 } });
        let in_chain = |table: &str, chain: &str, expr: Value| {
            json!({ "rule": {
                "family": "ip", "table": table, "chain": chain, "handle": 4, "expr": expr,
            }})
        };
        let ruleset = json!({ "nftables": [
            { "metainfo": { "version": "1.1.3", "json_schema_version": 1 } },
            { "table": { "family": "ip", "name": "mine", "handle": 1 } },
            { "chain": { "family": "ip", "table": "mine", "name": "pre", "type": "nat",
                "hook": "prerouting", "prio": -100, "policy": "accept" } },
            { "chain": { "family": "ip", "table": "mine", "name": "out", "type": "nat",
                "hook": "output", "prio": -100, "policy": "accept" } },
            { "set": { "family": "ip", "table": "mine", "name": "web", "type": "inet_service",
                "elem": [80, { "elem": { "val": 443, "comment": "tls" } }] } },
            in_chain("mine", "pre", json!([dport("tcp", json!(8080)), dnat])),
            in_chain("mine", "pre", json!([
                { "match": { "op": "==",
                    "left": { "payload": { "protocol": "ip", "field": "daddr" } },
                    "right": "203.0.113.7" } },
                dport("udp", json!({ "set": [53, { "range": [1000, 2000] }] })),
                { "counter": { "packets": 1, "bytes": 2 } },
                dnat,
            ])),
            in_chain("mine", "pre", json!([dport("tcp", json!("@web")), { "redirect": { "port": 1 } }])),
            in_chain("mine", "pre", json!([{ "dnat": { "addr": { "map": {
                "key": { "payload": { "protocol": "tcp", "field": "dport" } },
                "data": { "set": [[25, "10.0.0.3"], [{ "range": [6000, 6010] }, "10.0.0.4"]] },
            }}}}])),
            in_chain("mine", "pre", json!([dport("th", json!(5000)), { "xt": { "type": "target", "name": "DNAT" } }])),
            // None of these takes a port that arrives here.
            in_chain("mine", "out", json!([dport("tcp", json!(1)), dnat])),
            in_chain("mine", "pre", json!([dport("tcp", json!(2)), { "accept": null }])),
            in_chain("convoy_port_forwards", "prerouting", json!([dport("tcp", json!(3)), dnat])),
        ]});

        let found: Vec<_> = nftables(&ruleset)
            .into_iter()
            .map(|rule| {
                assert_eq!(rule.found_in, "the nftables table ip mine");
                (rule.protocol, rule.ports, rule.address)
            })
            .collect();
        let tcp = Some(Protocol::Tcp);
        assert_eq!(
            found,
            [
                (tcp, vec![(8080, 8080)], None),
                (
                    Some(Protocol::Udp),
                    vec![(53, 53), (1000, 2000)],
                    Some("203.0.113.7".parse().unwrap())
                ),
                (tcp, vec![(80, 80), (443, 443)], None),
                (tcp, vec![(25, 25), (6000, 6010)], None),
                (None, vec![(5000, 5000)], None),
            ]
        );
    }
}
