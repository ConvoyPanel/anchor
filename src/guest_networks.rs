//! What guests on a bridge may reach on the node itself.
//!
//! A guest on an internal bridge uses the node as its router, so it reaches
//! every service the node has on any of its addresses, and every network the
//! node is on, a tailnet included. The Proxmox firewall doesn't filter that
//! unless an admin writes rules for it. The panel sends which bridges have
//! guests and what to block there, and Anchor keeps it in an nftables table
//! of its own, `inet convoy_guest_networks`.
//!
//! It is off until the panel sends it. It comes with a signed heartbeat reply
//! rather than a request, so a panel that shut itself out can still take it
//! back.

mod cluster;
mod exposed;

use std::{
    collections::{HashMap, HashSet},
    fmt::Write as _,
    net::{IpAddr, Ipv4Addr},
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use exposed::{Exposed, ExposedTunnel};

use cluster::Cluster;
use exposed::Exposure;

use crate::{
    Result,
    addresses::{self, Route, Subnet, TableRoute, routes},
    config::{AgentConfig, Config, Mode, write_private},
    nft,
};

/// The nftables table Anchor owns. Nothing outside it is touched.
pub const TABLE: &str = "convoy_guest_networks";
const FAMILY: &str = "inet";

/// Tailscale's resolver. A node that got it from Tailscale used to hand it on
/// to its guests, which can't use it once they are kept off the tailnet.
const TAILSCALE_RESOLVER: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);

/// pveproxy's port, which the panel's address keeps next to Anchor's own.
const PROXMOX_PORT: u16 = 8006;

/// How often the table is looked for and worked out again. The networks, the
/// cluster's nodes and the panel's address can all change under it.
const CHECK_INTERVAL: Duration = Duration::from_secs(60);

/// How many of those checks go by between two looks at the node's NAT rules.
const NAT_CHECKS: u32 = 10;

/// How long an address keeps its access after the panel was last seen there,
/// once it is seen somewhere else.
const FORGET_AFTER: Duration = Duration::from_secs(24 * 60 * 60);

const MAX_NETWORKS: usize = 256;

/// The setting as the panel sends it. All of it, every time.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct Wanted {
    pub revision: String,
    /// Where DNS queries to 100.100.100.100 go instead.
    #[serde(default)]
    pub resolver: Option<Ipv4Addr>,
    /// Track connections separately on the bridges of the Proxmox firewall.
    /// Without it, the source NAT of a guest with the firewall on is lost.
    #[serde(default)]
    pub zone_firewall_bridges: bool,
    #[serde(default)]
    pub networks: Vec<Network>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct Network {
    pub bridge: String,
    /// Keep the guests from the node's own TCP and UDP ports, on any of its
    /// addresses.
    #[serde(default)]
    pub block_node: bool,
    /// Keep the guests from starting connections into the node's tailnet.
    #[serde(default)]
    pub block_tailscale: bool,
    /// The same for the tunnels in [`Exposure::tunnels`].
    #[serde(default)]
    pub block_tunnels: bool,
    /// Keep the guests from reaching each other by way of the node, which
    /// routes what one of them sends for another back into the bridge. Port
    /// isolation in Proxmox only stops what passes the bridge itself.
    #[serde(default)]
    pub isolate_guests: bool,
    /// Guests that keep their access to Anchor and Proxmox. The address the
    /// panel's requests come from keeps it anyway.
    #[serde(default)]
    pub allow: Vec<IpAddr>,
}

/// What the heartbeat reports.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct Status {
    /// The last revision received.
    pub revision: Option<String>,
    /// What was left out, and why. Tried again every minute.
    pub refused: Vec<Refused>,
    /// The addresses Anchor left open for the panel by itself.
    pub allowed: Vec<Allowed>,
    /// Why the revision is not in effect. What was in effect before still is.
    pub error: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Refused {
    pub bridge: String,
    pub reason: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Allowed {
    pub bridge: String,
    pub address: IpAddr,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
struct Saved {
    wanted: Wanted,
    /// Where the panel's requests came from. `None` until there was one.
    #[serde(default)]
    panel: Option<Vec<IpAddr>>,
}

#[derive(Default)]
struct State {
    saved: Option<Saved>,
    /// The script last applied.
    applied: Option<String>,
    /// The cluster when it could last be read: pmxcfs restarting must not cut
    /// off the other nodes.
    cluster: Option<Cluster>,
    status: Status,
}

pub struct GuestNetworks {
    config: Arc<Config>,
    state: tokio::sync::Mutex<State>,
    /// Where the panel's requests came from, and when each address last did.
    panel: Mutex<HashMap<IpAddr, Instant>>,
    /// The bridges whose guests get into the tailnet or a tunnel as the node.
    /// `None` before the first look.
    exposed: Mutex<Option<Exposure>>,
}

impl GuestNetworks {
    /// Take up what the last run saved. `None` where there are no guests, or
    /// the admin switched this off, and then what was in place is removed.
    pub async fn open(config: Arc<Config>) -> Option<Arc<Self>> {
        if config.mode != Mode::Agent {
            return None;
        }
        let path = Path::new(&config.agent.guest_networks_state_path);
        let saved = match tokio::fs::read(path).await {
            Ok(contents) => serde_json::from_slice::<Saved>(&contents)
                .inspect_err(|error| {
                    tracing::warn!(path = %path.display(), %error, "ignoring unreadable guest network settings");
                })
                .ok(),
            Err(_) => None,
        };

        if !config.agent.guest_networks_enabled {
            if saved.is_some() {
                match nft::apply(&config.agent.nft_path, removal()).await {
                    Ok(()) => {
                        let _ = tokio::fs::remove_file(path).await;
                        tracing::info!("guest networks are switched off; removed their rules");
                    }
                    Err(error) => {
                        tracing::warn!(%error, "could not remove the rules for guest networks");
                    }
                }
            }
            return None;
        }

        let now = Instant::now();
        let panel = saved
            .iter()
            .filter_map(|saved| saved.panel.as_ref())
            .flatten()
            .map(|address| (*address, now))
            .collect();
        let status = Status {
            revision: saved.as_ref().map(|saved| saved.wanted.revision.clone()),
            ..Status::default()
        };
        Some(Arc::new(Self {
            config,
            state: tokio::sync::Mutex::new(State {
                saved,
                applied: None,
                cluster: None,
                status,
            }),
            panel: Mutex::new(panel),
            exposed: Mutex::new(None),
        }))
    }

    /// A request with a token only the panel can mint came from `address`.
    pub fn heard_from(&self, address: IpAddr) {
        let address = address.to_canonical();
        // A proxy on this node, which leaves the panel's own address unknown.
        if address.is_loopback() {
            return;
        }

        self.panel
            .lock()
            .expect("panel address lock")
            .insert(address, Instant::now());
    }

    /// `None` until the panel has sent the setting once.
    pub async fn status(&self) -> Option<Status> {
        let state = self.state.lock().await;
        state.saved.as_ref().map(|_| state.status.clone())
    }

    /// Which bridges a NAT rule lets into the tailnet or a tunnel as the node,
    /// whatever the setting is.
    pub fn exposed(&self) -> Option<Exposure> {
        self.exposed.lock().expect("exposed bridges lock").clone()
    }

    pub async fn look_for_exposed(&self) {
        let mut found = exposed::read(&self.config.agent).await;
        let mut known = self.exposed.lock().expect("exposed bridges lock");
        if found.tunnels.is_none() {
            // What is blocked stays blocked.
            found.tunnels = known.as_ref().and_then(|known| known.tunnels.clone());
        }
        if known.as_ref() != Some(&found) {
            for Exposed { bridge, rule } in found.tailnet.iter().flatten() {
                tracing::warn!(
                    bridge,
                    rule,
                    "a NAT rule lets this bridge's guests into the node's tailnet with the node's address, because it doesn't name the interface they leave by"
                );
            }
            for Exposed { bridge, rule } in &found.cut_off {
                tracing::warn!(
                    bridge,
                    rule,
                    "a NAT rule cuts this bridge's guests that have the Proxmox firewall on off from the internet, because it doesn't name the interface they leave by"
                );
            }
            for tunnel in found.tunnels.iter().flatten() {
                tracing::warn!(
                    bridge = tunnel.bridge,
                    interface = tunnel.interface,
                    rule = tunnel.rule,
                    "a NAT rule lets this bridge's guests into a tunnel of the node with the node's address, because it doesn't name the interface they leave by"
                );
            }
        }
        *known = Some(found);
    }

    /// Take up the setting in a heartbeat reply.
    pub async fn offer(&self, value: Value) {
        let mut state = self.state.lock().await;
        let wanted = match serde_json::from_value::<Wanted>(value) {
            Ok(wanted) if wanted.networks.len() <= MAX_NETWORKS => wanted,
            Ok(_) => {
                state.status.error = Some(format!(
                    "a node can have at most {MAX_NETWORKS} guest networks"
                ));
                return;
            }
            Err(error) => {
                tracing::warn!(%error, "could not read the guest networks in the panel's reply");
                state.status.error = Some(format!("the setting is not valid: {error}"));
                return;
            }
        };
        if state
            .saved
            .as_ref()
            .is_some_and(|saved| saved.wanted == wanted)
        {
            return;
        }

        tracing::info!(
            revision = wanted.revision,
            networks = wanted.networks.len(),
            "new guest network settings from the panel"
        );
        let panel = state.saved.take().and_then(|saved| saved.panel);
        state.saved = Some(Saved { wanted, panel });
        self.save(&state).await;
        self.settle(&mut state).await;
    }

    /// Put the rules in place when Anchor starts, and keep them there.
    pub async fn keep_applied(self: Arc<Self>) {
        let mut ticker = tokio::time::interval(CHECK_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        for check in 0u32.. {
            ticker.tick().await;
            // First, because it says which tunnels to block.
            if check % NAT_CHECKS == 0 {
                self.look_for_exposed().await;
            }
            self.settle(&mut *self.state.lock().await).await;
        }
    }

    /// Bring the kernel in line with what the panel sent, as far as this node
    /// can follow it now.
    async fn settle(&self, state: &mut State) {
        let Some(saved) = &mut state.saved else {
            return;
        };
        let known = self.panel_addresses();
        if known.is_some() && known != saved.panel {
            saved.panel = known;
            self.save(state).await;
        }
        let Some(saved) = &state.saved else {
            return;
        };

        let mut host = Host::read(&self.config, &saved.wanted).await;
        if saved
            .wanted
            .networks
            .iter()
            .any(|network| network.block_node)
        {
            let read = Cluster::read(Path::new(&self.config.agent.pve_dir)).await;
            host.cluster = match (read, &state.cluster) {
                (Ok(read), _) => {
                    state.cluster = Some(read.clone());
                    Ok(read)
                }
                (Err(error), Some(known)) => {
                    tracing::debug!(error, "keeping what is known of the cluster's nodes");
                    Ok(known.clone())
                }
                (Err(error), None) => Err(error),
            };
        }
        if saved
            .wanted
            .networks
            .iter()
            .any(|network| network.block_tunnels)
        {
            if self.exposed().is_none() {
                self.look_for_exposed().await;
            }
            host.tunnels = self.exposed().and_then(|exposed| exposed.tunnels);
        }
        let plan = host.plan(&saved.wanted, saved.panel.as_deref());
        let error = self
            .apply(&mut state.applied, plan.script)
            .await
            .err()
            .map(|error| error.to_string());

        let status = Status {
            revision: Some(saved.wanted.revision.clone()),
            refused: plan.refused,
            allowed: plan.allowed,
            error,
        };
        // Once, not every minute.
        if status != state.status {
            for refused in &status.refused {
                tracing::warn!(
                    bridge = refused.bridge,
                    reason = refused.reason,
                    "left out a rule for a guest network"
                );
            }
            if let Some(error) = &status.error {
                tracing::warn!(error, "could not apply the rules for guest networks");
            }
        }
        state.status = status;
    }

    /// Run `script` unless its table is there already.
    async fn apply(&self, applied: &mut Option<String>, script: String) -> Result<()> {
        let nft_path = &self.config.agent.nft_path;
        if applied.as_ref() == Some(&script)
            && (script == removal() || nft::table_present(nft_path, FAMILY, TABLE).await?)
        {
            return Ok(());
        }

        nft::apply(nft_path, script.clone()).await?;
        *applied = Some(script);
        tracing::info!("applied the rules for guest networks");
        Ok(())
    }

    /// Where the panel is, in a fixed order. `None` when it hasn't sent a
    /// request yet.
    fn panel_addresses(&self) -> Option<Vec<IpAddr>> {
        let mut panel = self.panel.lock().expect("panel address lock");
        let latest = panel.values().max().copied()?;
        panel.retain(|_, seen| latest.duration_since(*seen) < FORGET_AFTER);
        let mut addresses: Vec<_> = panel.keys().copied().collect();
        addresses.sort();

        Some(addresses)
    }

    /// Best effort: what can't be saved still applies until a restart, and the
    /// panel sends it again after one.
    async fn save(&self, state: &State) {
        let path = Path::new(&self.config.agent.guest_networks_state_path);
        let contents = serde_json::to_vec(&state.saved).expect("guest networks serialize");
        if let Err(error) = write_private(path, &contents).await {
            tracing::warn!(path = %path.display(), %error, "could not save the guest network settings");
        }
    }
}

/// What the rules depend on besides the setting.
struct Host {
    anchor_port: u16,
    routes: Vec<Route>,
    /// This node's addresses, and the interface each is on.
    own: Vec<(String, Subnet)>,
    /// The cluster's nodes, or why there is no telling where they are. Losing
    /// one of them to a rule would cost the cluster its quorum.
    cluster: Result<Cluster, String>,
    /// For the bridges whose guests are kept apart: the hardware address the
    /// node has there, or why they can't be.
    isolated: HashMap<String, Result<String, String>>,
    /// The tunnels guests get into by accident. `None` when there is no
    /// telling.
    tunnels: Option<Vec<ExposedTunnel>>,
}

struct Plan {
    script: String,
    refused: Vec<Refused>,
    allowed: Vec<Allowed>,
}

impl Host {
    async fn read(config: &Config, wanted: &Wanted) -> Self {
        let proc_net = Path::new(&config.agent.proc_net_dir);
        let routes = routes(proc_net).await;

        Self {
            anchor_port: config.listener().port(),
            own: addresses::by_interface(proc_net, &routes).await,
            routes,
            cluster: Ok(Cluster::default()),
            isolated: isolated(&config.agent, wanted).await,
            tunnels: None,
        }
    }

    fn plan(&self, wanted: &Wanted, panel: Option<&[IpAddr]>) -> Plan {
        let mut refused = Vec::new();
        let mut allowed = Vec::new();
        let mut bridges = Vec::new();
        let mut input = String::new();
        let mut forward = String::new();
        let mut refuse = |bridge: &str, reason: String| {
            refused.push(Refused {
                bridge: bridge.to_owned(),
                reason,
            });
        };

        let mut seen = HashSet::new();
        for network in &wanted.networks {
            let bridge = network.bridge.as_str();
            if !is_interface_name(bridge) {
                refuse(bridge, "it is not the name of a network interface".into());
                continue;
            }
            if !seen.insert(bridge) {
                refuse(bridge, "it is in the list more than once".into());
                continue;
            }
            if network.block_tailscale {
                bridges.push(format!("\"{bridge}\""));
                drop_new(&mut forward, &way(bridge, "tailscale*"));
            }
            if network.block_tunnels {
                if self.tunnels.is_none() {
                    refuse(
                        bridge,
                        "its servers may still get into this node's tunnels: the node's NAT rules or routes could not be read".into(),
                    );
                }
                for tunnel in self.tunnels.iter().flatten() {
                    if tunnel.bridge == bridge && is_interface_name(&tunnel.interface) {
                        drop_new(&mut forward, &way(bridge, &tunnel.interface));
                    }
                }
            }
            if network.isolate_guests {
                match self.isolated.get(bridge) {
                    Some(Ok(hardware_address)) => {
                        isolate(&mut forward, bridge, hardware_address);
                    }
                    Some(Err(reason)) => refuse(
                        bridge,
                        format!(
                            "its servers can still reach each other through this node: {reason}"
                        ),
                    ),
                    None => {}
                }
            }
            if !network.block_node {
                continue;
            }
            if self
                .routes
                .iter()
                .any(|route| route.length == 0 && route.interface == bridge)
            {
                refuse(
                    bridge,
                    "this node's own connection to the internet is on it, so blocking the node's ports there would cut the node off".into(),
                );
                continue;
            }
            let Some(panel) = panel else {
                refuse(
                    bridge,
                    "Anchor doesn't know the panel's address, which has to stay open: the panel hasn't sent this node a request, or its requests come through a proxy on the node".into(),
                );
                continue;
            };
            let cluster = match &self.cluster {
                Ok(cluster) => cluster,
                Err(error) => {
                    refuse(
                        bridge,
                        format!(
                            "Anchor can't tell where the cluster's other nodes connect from, which has to stay open: {error}"
                        ),
                    );
                    continue;
                }
            };
            let own: Vec<_> = self
                .own
                .iter()
                .filter(|(interface, _)| interface == bridge)
                .map(|(_, own)| *own)
                .collect();
            if let Some(reason) = cluster.cut_off(&own) {
                refuse(bridge, reason);
                continue;
            }

            // Wherever the panel is: it can come in on this bridge from behind
            // a router there, and an address nothing arrives from costs
            // nothing.
            allowed.extend(panel.iter().map(|address| Allowed {
                bridge: bridge.to_owned(),
                address: *address,
            }));
            let ports = format!("tcp dport {{ {}, {PROXMOX_PORT} }}", self.anchor_port);
            let _ = writeln!(
                input,
                "        iifname \"{bridge}\" ct state established,related accept"
            );
            for (family, addresses) in by_family(network.allow.iter().chain(panel)) {
                let _ = writeln!(
                    input,
                    "        iifname \"{bridge}\" {family} saddr {{ {addresses} }} {ports} accept"
                );
            }
            for (family, addresses) in by_family(cluster.addresses()) {
                let _ = writeln!(
                    input,
                    "        iifname \"{bridge}\" {family} saddr {{ {addresses} }} accept"
                );
            }
            // DHCP, which the node itself may serve.
            let _ = writeln!(
                input,
                "        iifname \"{bridge}\" udp dport {{ 67, 547 }} accept\n        \
                 iifname \"{bridge}\" meta l4proto {{ tcp, udp }} drop"
            );
        }

        let mut chains = String::new();
        let mut chain = |name: &str, hook: &str, rules: &str| {
            if !rules.is_empty() {
                let _ = writeln!(
                    chains,
                    "    chain {name} {{\n        type {hook}; policy accept;\n{rules}    }}"
                );
            }
        };
        if wanted.zone_firewall_bridges {
            chain(
                "zones",
                "filter hook prerouting priority raw",
                "        iifname \"fwbr*\" ct zone set 1\n",
            );
        }
        if let Some(resolver) = wanted.resolver.filter(|_| !bridges.is_empty()) {
            let from = bridges.join(", ");
            let rules: String = ["udp", "tcp"]
                .map(|protocol| {
                    format!(
                        "        iifname {{ {from} }} ip daddr {TAILSCALE_RESOLVER} {protocol} dport 53 dnat ip to {resolver}\n"
                    )
                })
                .concat();
            chain("dns", "nat hook prerouting priority dstnat", &rules);
        }
        chain("input", "filter hook input priority filter - 10", &input);
        chain(
            "forward",
            "filter hook forward priority filter - 10",
            &forward,
        );

        let mut script = removal();
        if !chains.is_empty() {
            let _ = writeln!(script, "table {FAMILY} {TABLE} {{\n{chains}}}");
        }
        Plan {
            script,
            refused,
            allowed,
        }
    }
}

async fn isolated(agent: &AgentConfig, wanted: &Wanted) -> HashMap<String, Result<String, String>> {
    let bridges: Vec<_> = wanted
        .networks
        .iter()
        .filter(|network| network.isolate_guests && is_interface_name(&network.bridge))
        .map(|network| network.bridge.clone())
        .collect();
    if bridges.is_empty() {
        return HashMap::new();
    }

    let routes = addresses::all_routes(&agent.ip_path).await;
    let mut isolated = HashMap::new();
    for bridge in bridges {
        let address = Path::new(&agent.sys_net_dir).join(&bridge).join("address");
        let hardware_address = match (tokio::fs::read_to_string(address).await, &routes) {
            (Err(_), _) => Err("it has no interface with this name".to_owned()),
            (_, Err(error)) => Err(format!("could not read its routes: {error}")),
            (_, Ok(routes)) if has_default_route(routes, &bridge) => Err(
                "the node's default route is on the same bridge, so a block would also drop connections from the internet to them".to_owned(),
            ),
            (Ok(address), _) if is_hardware_address(address.trim()) => {
                Ok(address.trim().to_owned())
            }
            (Ok(_), _) => Err("the interface has no hardware address".to_owned()),
        };
        isolated.insert(bridge, hardware_address);
    }

    isolated
}

/// Of either family and in any table, or half of one: what comes from a router there and what
/// guests send each other go the same way. An advertised one doesn't count, or
/// a guest could end the separation by calling itself a router.
fn has_default_route(routes: &[TableRoute], bridge: &str) -> bool {
    routes
        .iter()
        .any(|route| route.length <= 1 && route.interface == bridge && !route.advertised)
}

/// Drop what the node would route from `bridge` back into it.
///
/// With the Proxmox firewall on, what guests send each other or the internet
/// across the bridge comes through this hook as well, with the same two
/// interfaces. Only what is sent to the node's own hardware address is routed.
fn isolate(forward: &mut String, bridge: &str, hardware_address: &str) {
    let back = way(bridge, bridge);
    // A port forward is open to everybody.
    let _ = writeln!(forward, "        {back} ct status dnat accept");
    drop_new(forward, &format!("{back} ether daddr {hardware_address}"));
}

/// What comes in on `from` and is about to leave by `to`.
fn way(from: &str, to: &str) -> String {
    format!("iifname \"{from}\" oifname \"{to}\"")
}

/// Drop the connections guests open that match `test`, also those from before
/// the rule. What a guest answers goes the other way and gets through. It
/// comes before any NAT, which is done on the way out.
fn drop_new(forward: &mut String, test: &str) {
    let _ = writeln!(
        forward,
        "        {test} ct state != {{ established, related }} drop\n        \
         {test} ct direction original drop"
    );
}

/// Six pairs of hex digits, as `/sys/class/net/<name>/address` has it.
fn is_hardware_address(text: &str) -> bool {
    text.len() == 17
        && text.split(':').count() == 6
        && text
            .split(':')
            .all(|pair| pair.len() == 2 && pair.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

/// The script that leaves no table. `add` first, so that `delete` has
/// something to delete.
fn removal() -> String {
    format!("add table {FAMILY} {TABLE}\ndelete table {FAMILY} {TABLE}\n")
}

/// Linux allows more than this, but nothing Proxmox names an interface.
fn is_interface_name(name: &str) -> bool {
    (1..=15).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

/// `addresses` as the inside of an nftables set, for each family there is.
fn by_family<'a>(addresses: impl Iterator<Item = &'a IpAddr>) -> Vec<(&'static str, String)> {
    let (mut v4, mut v6): (Vec<_>, Vec<_>) = addresses
        .map(IpAddr::to_canonical)
        .partition(IpAddr::is_ipv4);

    [("ip", &mut v4), ("ip6", &mut v6)]
        .into_iter()
        .filter(|(_, addresses)| !addresses.is_empty())
        .map(|(family, addresses)| {
            addresses.sort();
            addresses.dedup();
            let addresses: Vec<_> = addresses.iter().map(IpAddr::to_string).collect();
            (family, addresses.join(", "))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::{addresses::testing::ROUTES, port_forwards::testing::FakeNft};

    const REMOVAL: &str =
        "add table inet convoy_guest_networks\ndelete table inet convoy_guest_networks\n";

    /// A node with guests on vmbr1 and its uplink on vmbr0.
    fn node(nft: &FakeNft) -> Config {
        let mut config = nft.config();
        std::fs::write(nft.dir.path().join("route"), ROUTES).unwrap();
        config.agent.guest_networks_state_path = nft
            .dir
            .path()
            .join("guest-networks.json")
            .display()
            .to_string();
        config
    }

    fn members(nft: &FakeNft, contents: &str) {
        std::fs::write(nft.dir.path().join(".members"), contents).unwrap();
    }

    async fn open(config: &Config) -> Arc<GuestNetworks> {
        GuestNetworks::open(Arc::new(config.clone())).await.unwrap()
    }

    fn block(bridge: &str) -> Value {
        json!({ "bridge": bridge, "block_node": true, "block_tailscale": true })
    }

    #[tokio::test]
    async fn applies_what_the_panel_sends_and_reports_it() {
        let nft = FakeNft::recording();
        let guests = open(&node(&nft)).await;
        assert_eq!(guests.status().await, None);
        guests.heard_from("198.51.100.4".parse().unwrap());

        guests
            .offer(json!({
                "revision": "g1",
                "resolver": "1.1.1.1",
                "zone_firewall_bridges": true,
                "networks": [{
                    "bridge": "vmbr1",
                    "block_node": true,
                    "block_tailscale": true,
                    "allow": ["10.30.10.5"],
                }],
            }))
            .await;

        assert_eq!(
            nft.scripts(),
            [format!(
                "{REMOVAL}table inet convoy_guest_networks {{
    chain zones {{
        type filter hook prerouting priority raw; policy accept;
        iifname \"fwbr*\" ct zone set 1
    }}
    chain dns {{
        type nat hook prerouting priority dstnat; policy accept;
        iifname {{ \"vmbr1\" }} ip daddr 100.100.100.100 udp dport 53 dnat ip to 1.1.1.1
        iifname {{ \"vmbr1\" }} ip daddr 100.100.100.100 tcp dport 53 dnat ip to 1.1.1.1
    }}
    chain input {{
        type filter hook input priority filter - 10; policy accept;
        iifname \"vmbr1\" ct state established,related accept
        iifname \"vmbr1\" ip saddr {{ 10.30.10.5, 198.51.100.4 }} tcp dport {{ 2115, 8006 }} accept
        iifname \"vmbr1\" udp dport {{ 67, 547 }} accept
        iifname \"vmbr1\" meta l4proto {{ tcp, udp }} drop
    }}
    chain forward {{
        type filter hook forward priority filter - 10; policy accept;
        iifname \"vmbr1\" oifname \"tailscale*\" ct state != {{ established, related }} drop
        iifname \"vmbr1\" oifname \"tailscale*\" ct direction original drop
    }}
}}
"
            )]
        );
        assert_eq!(
            serde_json::to_value(guests.status().await).unwrap(),
            json!({
                "revision": "g1",
                "refused": [],
                "allowed": [{ "bridge": "vmbr1", "address": "198.51.100.4" }],
                "error": null,
            })
        );

        // Off again: nothing but the removal.
        guests.offer(json!({ "revision": "g2" })).await;
        assert_eq!(nft.scripts()[1], REMOVAL);
    }

    /// Each block is a switch of its own.
    #[tokio::test]
    async fn blocks_only_what_is_switched_on() {
        let nft = FakeNft::recording();
        let guests = open(&node(&nft)).await;
        guests.heard_from("198.51.100.4".parse().unwrap());

        guests
            .offer(json!({ "revision": "g1", "networks": [
                { "bridge": "vmbr1", "block_tailscale": true },
            ]}))
            .await;
        guests
            .offer(json!({ "revision": "g2", "networks": [
                { "bridge": "vmbr1", "block_node": true },
            ]}))
            .await;

        let scripts = nft.scripts();
        assert!(scripts[0].contains("tailscale") && !scripts[0].contains("chain input"));
        assert!(!scripts[1].contains("tailscale") && scripts[1].contains("chain input"));
        assert!(!scripts[1].contains("dnat") && !scripts[1].contains("zone"));
    }

    #[tokio::test]
    async fn blocks_the_tunnels_guests_get_into_by_accident() {
        let nft = FakeNft::recording();
        let config = node(&nft);
        let guests = open(&config).await;
        let tunnel = |bridge: &str, interface: &str| ExposedTunnel {
            bridge: bridge.into(),
            interface: interface.into(),
            rule: "-A POSTROUTING -j MASQUERADE".into(),
        };
        *guests.exposed.lock().unwrap() = Some(Exposure {
            tunnels: Some(vec![tunnel("vmbr1", "wg0"), tunnel("vmbr3", "wg0")]),
            ..Exposure::default()
        });

        guests
            .offer(json!({ "revision": "g1", "networks": [
                { "bridge": "vmbr1", "block_tunnels": true },
                { "bridge": "vmbr2", "block_tunnels": true },
                { "bridge": "vmbr3", "block_tailscale": true },
            ]}))
            .await;

        let script = nft.scripts().pop().unwrap();
        let blocked: Vec<_> = script
            .lines()
            .filter(|line| line.contains("wg0"))
            .map(str::trim)
            .collect();
        assert_eq!(
            blocked,
            [
                "iifname \"vmbr1\" oifname \"wg0\" ct state != { established, related } drop",
                "iifname \"vmbr1\" oifname \"wg0\" ct direction original drop",
            ]
        );

        // It stays blocked while there is no telling, and no longer.
        let dir = nft.dir.path();
        std::fs::create_dir(dir.join("wg0")).unwrap();
        std::fs::write(dir.join("wg0/uevent"), "DEVTYPE=wireguard\n").unwrap();
        std::fs::write(dir.join("ip-4"), "not JSON").unwrap();
        guests.look_for_exposed().await;
        assert_eq!(guests.exposed().unwrap().tunnels.unwrap().len(), 2);
        std::fs::remove_file(dir.join("ip-4")).unwrap();
        guests.look_for_exposed().await;
        assert_eq!(guests.exposed().unwrap().tunnels, Some(Vec::new()));
        guests.settle(&mut *guests.state.lock().await).await;
        assert!(!nft.scripts().pop().unwrap().contains("wg0"));
        assert!(guests.status().await.unwrap().refused.is_empty());

        // Nobody has looked yet, and there is no telling either.
        *guests.exposed.lock().unwrap() = None;
        std::fs::write(dir.join("ip_tables_names"), "nat\n").unwrap();
        guests.settle(&mut *guests.state.lock().await).await;
        let refused = guests.status().await.unwrap().refused;
        let bridges: Vec<_> = refused.iter().map(|refused| &refused.bridge).collect();
        assert_eq!(bridges, ["vmbr1", "vmbr2"]);
        assert!(refused[0].reason.contains("could not be read"));
    }

    #[tokio::test]
    async fn keeps_guests_apart_that_the_node_would_route_between() {
        let nft = FakeNft::recording();
        let config = node(&nft);
        let dir = nft.dir.path();
        // vmbr0 has the way out over IPv4, and vmbr3 the one over IPv6.
        std::fs::write(dir.join("vmbr1/address"), "52:54:00:00:00:11\n").unwrap();
        for bridge in ["vmbr0", "vmbr3"] {
            std::fs::create_dir(dir.join(bridge)).unwrap();
            std::fs::write(dir.join(bridge).join("address"), "52:54:00:00:00:10\n").unwrap();
        }
        std::fs::write(
            dir.join("ip-4"),
            r#"[{"dst":"default","gateway":"10.0.0.1","dev":"vmbr0"},{"dst":"10.51.0.0/16","gateway":"10.30.10.2","dev":"vmbr1"}]"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("ip-6"),
            r#"[{"dst":"default","gateway":"fe80::1","dev":"vmbr3"},{"dst":"default","gateway":"fe80::2","dev":"vmbr1","protocol":"ra"}]"#,
        )
        .unwrap();
        let guests = open(&config).await;

        guests
            .offer(
                json!({ "revision": "g1", "resolver": "1.1.1.1", "networks": [
                    { "bridge": "vmbr0", "isolate_guests": true },
                    { "bridge": "vmbr1", "isolate_guests": true },
                    { "bridge": "vmbr2", "isolate_guests": true },
                    { "bridge": "vmbr3", "isolate_guests": true },
                ]}),
            )
            .await;

        assert_eq!(
            nft.scripts(),
            [format!(
                "{REMOVAL}table inet convoy_guest_networks {{
    chain forward {{
        type filter hook forward priority filter - 10; policy accept;
        iifname \"vmbr1\" oifname \"vmbr1\" ct status dnat accept
        iifname \"vmbr1\" oifname \"vmbr1\" ether daddr 52:54:00:00:00:11 ct state != {{ established, related }} drop
        iifname \"vmbr1\" oifname \"vmbr1\" ether daddr 52:54:00:00:00:11 ct direction original drop
    }}
}}
"
            )]
        );
        // Connections from the internet come in on the uplink and go back out
        // on it, to guests the node routes.
        let refused = guests.status().await.unwrap().refused;
        for (refused, (bridge, reason)) in refused.iter().zip([
            ("vmbr0", "the node's default route"),
            ("vmbr2", "no interface with this name"),
            ("vmbr3", "the node's default route"),
        ]) {
            assert_eq!(refused.bridge, bridge);
            assert!(refused.reason.contains(reason), "{}", refused.reason);
        }

        // Without the routes there is no telling which one that is.
        std::fs::write(dir.join("ip-4"), "not JSON").unwrap();
        guests.settle(&mut *guests.state.lock().await).await;
        assert_eq!(nft.scripts().last().unwrap(), REMOVAL);
        assert_eq!(guests.status().await.unwrap().refused.len(), 4);
    }

    /// `ROUTES` has 10.51.0.0/16 behind a router on vmbr1.
    #[tokio::test]
    async fn keeps_the_way_in_of_a_panel_behind_a_router() {
        let nft = FakeNft::recording();
        let guests = open(&node(&nft)).await;
        guests.heard_from("10.51.0.5".parse().unwrap());

        guests
            .offer(json!({ "revision": "g1", "networks": [block("vmbr1")] }))
            .await;

        assert!(
            nft.scripts()[0].contains(
                "iifname \"vmbr1\" ip saddr { 10.51.0.5 } tcp dport { 2115, 8006 } accept"
            )
        );
        assert_eq!(guests.status().await.unwrap().allowed.len(), 1);
    }

    /// The panel can be a VM on the network it is about to block.
    #[tokio::test]
    async fn keeps_the_panels_own_way_in() {
        let nft = FakeNft::recording();
        let config = node(&nft);
        let guests = open(&config).await;
        let setting = json!({ "revision": "g1", "networks": [block("vmbr1")] });

        // Which address that is, only a request can tell.
        guests.offer(setting.clone()).await;
        assert!(!nft.scripts()[0].contains("chain input"));
        assert!(
            guests.status().await.unwrap().refused[0]
                .reason
                .contains("address")
        );
        // Nor one that came through a proxy on the node.
        guests.heard_from("127.0.0.1".parse().unwrap());
        guests.settle(&mut *guests.state.lock().await).await;
        assert!(!nft.scripts().last().unwrap().contains("chain input"));

        guests.heard_from("10.30.10.7".parse().unwrap());
        guests.settle(&mut *guests.state.lock().await).await;
        let accept = "iifname \"vmbr1\" ip saddr { 10.30.10.7 } tcp dport { 2115, 8006 } accept";
        assert!(nft.scripts().last().unwrap().contains(accept));
        let status = guests.status().await.unwrap();
        assert_eq!(status.refused, []);
        assert_eq!(
            status.allowed,
            [Allowed {
                bridge: "vmbr1".into(),
                address: "10.30.10.7".parse().unwrap()
            }]
        );

        // After a reboot the rules come before the panel's first request.
        let again = open(&config).await;
        again.settle(&mut *again.state.lock().await).await;
        assert!(nft.scripts().last().unwrap().contains(accept));
    }

    /// The admin, the panel and the internet come in there.
    #[tokio::test]
    async fn never_blocks_the_nodes_ports_on_its_uplink() {
        let nft = FakeNft::recording();
        let guests = open(&node(&nft)).await;
        guests.heard_from("198.51.100.4".parse().unwrap());

        guests
            .offer(json!({ "revision": "g1", "networks": [
                block("vmbr0"), block("vmbr1"), block("vmbr1"), block("x\" accept; #"),
            ]}))
            .await;

        let script = &nft.scripts()[0];
        assert!(!script.contains("\"vmbr0\" meta l4proto"));
        assert!(script.contains("\"vmbr1\" meta l4proto"));
        assert!(!script.contains('#'));
        let refused: Vec<_> = guests
            .status()
            .await
            .unwrap()
            .refused
            .into_iter()
            .map(|refused| refused.bridge)
            .collect();
        assert_eq!(refused, ["vmbr0", "vmbr1", "x\" accept; #"]);
    }

    #[tokio::test]
    async fn leaves_the_cluster_its_network() {
        let nft = FakeNft::recording();
        let config = node(&nft);
        let dir = nft.dir.path();
        members(
            &nft,
            r#"{"nodename":"a","nodelist":{"a":{"id":1,"online":1,"ip":"10.0.0.10"},"b":{"id":2,"online":1,"ip":"10.0.0.11"}}}"#,
        );
        std::fs::write(
            dir.join("corosync.conf"),
            "nodelist {\n  node {\n    name: b\n    ring0_addr: 10.30.10.9\n  }\n}\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("fib_trie"),
            "|-- 10.0.0.10\n /32 host LOCAL\n|-- 10.30.10.1\n /32 host LOCAL\n",
        )
        .unwrap();
        let guests = open(&config).await;
        guests.heard_from("198.51.100.4".parse().unwrap());

        guests
            .offer(json!({ "revision": "g1", "networks": [block("vmbr1")] }))
            .await;
        let accept = "iifname \"vmbr1\" ip saddr { 10.0.0.11, 10.30.10.9 } accept";
        assert!(nft.scripts()[0].contains(accept));

        // Also while /etc/pve is away.
        std::fs::remove_file(dir.join(".members")).unwrap();
        guests.settle(&mut *guests.state.lock().await).await;
        assert!(guests.status().await.unwrap().refused.is_empty());
        assert!(nft.scripts().last().unwrap().contains(accept));

        // Somebody has to know where they are, though.
        let again = open(&config).await;
        again.settle(&mut *again.state.lock().await).await;
        assert!(!nft.scripts().last().unwrap().contains("chain input"));
        let reason = again.status().await.unwrap().refused.remove(0).reason;
        assert!(reason.contains(".members is missing"), "{reason}");
    }

    /// Of the migration network, Proxmox has only the network.
    #[tokio::test]
    async fn never_blocks_a_network_the_cluster_needs() {
        let nft = FakeNft::recording();
        let config = node(&nft);
        let dir = nft.dir.path();
        members(
            &nft,
            r#"{"nodename":"a","nodelist":{"b":{"id":2,"online":1,"ip":"10.0.0.11"}}}"#,
        );
        std::fs::write(dir.join("fib_trie"), "|-- 10.30.10.1\n /32 host LOCAL\n").unwrap();
        let datacenter = dir.join("datacenter.cfg");
        std::fs::write(&datacenter, "migration: secure,network=10.30.10.0/24\n").unwrap();
        let guests = open(&config).await;
        guests.heard_from("198.51.100.4".parse().unwrap());

        guests
            .offer(json!({ "revision": "g1", "networks": [block("vmbr1")] }))
            .await;
        assert!(!nft.scripts()[0].contains("chain input"));
        assert!(nft.scripts()[0].contains("tailscale*"));
        assert_eq!(
            guests.status().await.unwrap().refused,
            [Refused {
                bridge: "vmbr1".into(),
                reason: "the cluster uses 10.30.10.0/24 on it for migrations, and Anchor doesn't know the address b has there".into(),
            }]
        );

        std::fs::write(&datacenter, "migration: secure,network=10.0.0.0/24\n").unwrap();
        guests.settle(&mut *guests.state.lock().await).await;
        assert!(nft.scripts().last().unwrap().contains("chain input"));
        assert_eq!(guests.status().await.unwrap().refused, []);
    }

    #[tokio::test]
    async fn puts_a_missing_table_back() {
        let nft = FakeNft::recording();
        let guests = open(&node(&nft)).await;
        guests
            .offer(json!({ "revision": "g1", "zone_firewall_bridges": true }))
            .await;
        let table = nft.dir.path().join(format!("table.{TABLE}"));

        std::fs::write(&table, "").unwrap();
        guests.settle(&mut *guests.state.lock().await).await;
        assert_eq!(nft.scripts().len(), 1);

        std::fs::remove_file(&table).unwrap();
        guests.settle(&mut *guests.state.lock().await).await;
        assert_eq!(nft.scripts().len(), 2);
    }

    #[tokio::test]
    async fn reports_a_ruleset_nft_refuses_and_a_setting_it_cannot_read() {
        let nft = FakeNft::failing();
        let guests = open(&node(&nft)).await;
        guests
            .offer(json!({ "revision": "g1", "zone_firewall_bridges": true }))
            .await;
        let status = guests.status().await.unwrap();
        assert_eq!(status.revision.as_deref(), Some("g1"));
        assert!(status.error.unwrap().contains("Could not process rule"));

        guests.offer(json!({ "networks": "all" })).await;
        assert!(
            guests
                .status()
                .await
                .unwrap()
                .error
                .unwrap()
                .contains("not valid")
        );
    }

    /// The admin's way out, on the node itself.
    #[tokio::test]
    async fn switching_it_off_removes_the_rules() {
        let nft = FakeNft::recording();
        let mut config = node(&nft);
        open(&config)
            .await
            .offer(json!({ "revision": "g1", "zone_firewall_bridges": true }))
            .await;

        config.agent.guest_networks_enabled = false;
        assert!(
            GuestNetworks::open(Arc::new(config.clone()))
                .await
                .is_none()
        );

        assert_eq!(nft.scripts()[1], REMOVAL);
        assert!(!Path::new(&config.agent.guest_networks_state_path).exists());
    }

    #[tokio::test]
    async fn forgets_where_the_panel_used_to_be() {
        let nft = FakeNft::recording();
        let guests = open(&node(&nft)).await;
        let (old, new) = ("10.30.10.7".parse().unwrap(), "10.30.10.8".parse().unwrap());
        guests.heard_from(old);
        guests.heard_from(new);
        assert_eq!(guests.panel_addresses(), Some(vec![old, new]));

        let later = Instant::now() + FORGET_AFTER + Duration::from_secs(1);
        guests.panel.lock().unwrap().insert(new, later);
        assert_eq!(guests.panel_addresses(), Some(vec![new]));
    }
}
