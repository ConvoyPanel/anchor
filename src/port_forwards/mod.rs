//! Port forwards: DNAT rules that send a port on one of this node's own
//! addresses to a port on a guest.
//!
//! The panel sends the complete set for the node every time, and Anchor
//! replaces its own nftables table with it in one `nft -f -` transaction. The
//! script names only the table `ip convoy_port_forwards`, so no other table on
//! the node is ever read or changed.
//!
//! nftables rules live in the kernel and are gone after a reboot, so the last
//! set applied is kept on disk and applied again when Anchor starts.

mod host;
mod nat;

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fmt::Write as _,
    io,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use crate::{
    config::{AgentConfig, Config, Mode, write_private},
    error::{Error, Result},
    nft::{self, table_present},
};

use host::Host;
pub use host::Refused;

/// The nftables table Anchor owns. Nothing outside it is touched.
pub const TABLE: &str = "convoy_port_forwards";

/// Tailscale's mark on what comes out of the tailnet, in bits of its own. It
/// gives those packets the node's address on their way out.
const TAILSCALE_MARK: &str = "0x40000";
const TAILSCALE_MASK: &str = "0xff0000";

/// The most forwards one request may carry.
pub const MAX_FORWARDS: usize = 8192;

/// The largest body a request may have. A full list of [`MAX_FORWARDS`]
/// entries is under 1 MiB of compact JSON, so a valid list never reaches this.
pub const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

/// The script last applied, by the state file its set is saved in.
type Scripts = BTreeMap<String, String>;

/// Held while a set is applied and saved, so two requests, or a request and
/// the startup restore, cannot leave the kernel holding one set and the state
/// file another.
static APPLYING: Mutex<Scripts> = Mutex::const_new(Scripts::new());

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Hash, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    fn nft(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// One forward: `port` on this node to `destination:destination_port`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Forward {
    pub protocol: Protocol,
    pub port: u16,
    /// The public address the forward is for. Traffic to the node's other
    /// addresses on this port is left alone. Absent, as from a panel that
    /// doesn't send it, the forward is on every address of the node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<Ipv4Addr>,
    pub destination: Ipv4Addr,
    pub destination_port: u16,
}

/// The forwards already in place: where each protocol and port leads.
type Existing = HashMap<(Protocol, u16), Ipv4Addr>;

/// The request body as it arrives, and the saved set.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Request {
    forwards: Vec<Forward>,
}

/// A complete, validated set of forwards, sorted by protocol and then port.
#[derive(Debug, PartialEq, Eq)]
pub struct PortForwards(Vec<Forward>);

impl PortForwards {
    /// Parse and validate a request body.
    pub fn parse(body: &[u8]) -> Result<Self> {
        let request: Request = serde_json::from_slice(body).map_err(|error| {
            Error::InvalidPortForwards(format!("the port forward list is not valid: {error}"))
        })?;
        let mut forwards = request.forwards;

        if forwards.len() > MAX_FORWARDS {
            return Err(Error::InvalidPortForwards(format!(
                "a node can have at most {MAX_FORWARDS} port forwards, and the list has {}",
                forwards.len()
            )));
        }

        for (index, forward) in forwards.iter().enumerate() {
            if forward.port == 0 {
                return Err(Error::InvalidPortForwards(format!(
                    "forwards[{index}].port must be between 1 and 65535"
                )));
            }
            if forward.destination_port == 0 {
                return Err(Error::InvalidPortForwards(format!(
                    "forwards[{index}].destination_port must be between 1 and 65535"
                )));
            }
        }

        forwards.sort_by_key(|forward| (forward.protocol, forward.port));
        if let Some(pair) = forwards
            .windows(2)
            .find(|pair| (pair[0].protocol, pair[0].port) == (pair[1].protocol, pair[1].port))
        {
            return Err(Error::InvalidPortForwards(format!(
                "{} port {} is forwarded more than once",
                pair[0].protocol.nft(),
                pair[0].port
            )));
        }

        Ok(Self(forwards))
    }

    pub fn count(&self) -> usize {
        self.0.len()
    }

    /// The destination of each forward, by its protocol and port.
    fn destinations(&self) -> Existing {
        self.0
            .iter()
            .map(|forward| ((forward.protocol, forward.port), forward.destination))
            .collect()
    }

    /// Whether any forward is on a port that has none yet.
    fn adds_to(&self, existing: &Existing) -> bool {
        self.0
            .iter()
            .any(|forward| !existing.contains_key(&(forward.protocol, forward.port)))
    }

    /// The set as a request body, which is the form it is saved in.
    fn to_body(&self) -> Vec<u8> {
        serde_json::to_vec(&Request {
            forwards: self.0.clone(),
        })
        .expect("port forwards serialize")
    }

    /// The `nft -f` script that replaces Anchor's table with this set.
    ///
    /// With the Proxmox firewall on, a packet passes the node's NAT rules a
    /// second time on the way to the guest, on a `fwbr*` bridge without an
    /// address, and Tailscale's rule for its mark drops it there. So the
    /// forwards' own packets lose the mark once it has done its work.
    ///
    /// `add table` first so that `delete table` has something to delete on a
    /// node where the table does not exist yet. With no forwards the table is
    /// left deleted.
    pub fn render(&self) -> String {
        let mut script = format!("add table ip {TABLE}\ndelete table ip {TABLE}\n");
        if self.0.is_empty() {
            return script;
        }

        script.push_str(&format!(
            "table ip {TABLE} {{\n    chain prerouting {{\n        type nat hook prerouting \
             priority dstnat; policy accept;\n"
        ));
        for forward in &self.0 {
            let on = match forward.address {
                Some(address) => format!("ip daddr {address}"),
                None => "fib daddr type local".to_owned(),
            };
            let _ = writeln!(
                script,
                "        {on} {} dport {} dnat to {}:{}",
                forward.protocol.nft(),
                forward.port,
                forward.destination,
                forward.destination_port
            );
        }
        script.push_str("    }\n");

        let _ = write!(
            script,
            "    chain postrouting {{\n        type filter hook postrouting priority srcnat + 10; \
             policy accept;\n        meta mark & {TAILSCALE_MASK} == {TAILSCALE_MARK} ct status \
             dnat jump tailnet\n    }}\n    chain tailnet {{\n"
        );
        for forward in &self.0 {
            let _ = writeln!(
                script,
                "        ip daddr {} {} dport {} ct original proto-dst {} meta mark set meta mark & 0xff00ffff",
                forward.destination,
                forward.protocol.nft(),
                forward.destination_port,
                forward.port
            );
        }
        script.push_str("    }\n}\n");

        script
    }
}

/// Refuse a body that is not the one the token was minted for.
pub fn verify(sha256: &str, body: &[u8]) -> Result<()> {
    let digest = hex::encode(Sha256::digest(body));
    if !digest.eq_ignore_ascii_case(sha256) {
        return Err(Error::InvalidPortForwards(
            "the port forward list does not match the sha256 its token was minted for".into(),
        ));
    }

    Ok(())
}

/// What became of a set the panel sent.
#[derive(Debug, Serialize)]
pub struct Applied {
    pub applied: usize,
    /// Left out when empty, which is what a panel that doesn't know of it
    /// expects.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub refused: Vec<Refused>,
}

/// Apply the `forwards` this node allows, then save them so the same set comes
/// back after a restart. Nothing is saved when `nft` refuses the set.
pub async fn replace(config: &Config, forwards: PortForwards, body: &[u8]) -> Result<Applied> {
    let mut scripts = APPLYING.lock().await;
    let agent = &config.agent;

    let existing = match saved(agent).await {
        Ok(Some(saved)) => saved.destinations(),
        // Unreadable is as good as none: this set replaces it.
        Ok(None) | Err(_) => Existing::new(),
    };
    let mut host = Host::read(config).await;
    if forwards.adds_to(&existing) {
        host.read_nat_rules(agent).await;
    }
    let (forwards, refused) = host.check(forwards, &existing);
    log(&refused);
    let body = if refused.is_empty() {
        body.to_vec()
    } else {
        forwards.to_body()
    };

    let applied = forwards.count();
    let script = render_here(agent, &host, forwards).await;
    apply(agent, script, &mut scripts)
        .await
        .inspect_err(|error| {
            tracing::warn!(%error, "could not apply port forwards");
        })?;

    let path = Path::new(&agent.port_forwards_state_path);
    write_private(path, &body).await.inspect_err(|error| {
        tracing::warn!(
            path = %path.display(),
            %error,
            "applied port forwards but could not save them"
        );
    })?;

    Ok(Applied { applied, refused })
}

/// The last set applied, or `None` when nothing has been saved yet.
async fn saved(agent: &AgentConfig) -> Result<Option<PortForwards>> {
    match tokio::fs::read(&agent.port_forwards_state_path).await {
        Ok(body) => PortForwards::parse(&body).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Apply a saved set unless it is in effect already, leaving out what this
/// node refuses: a build before it checked saved whatever it was sent. Returns
/// how many were applied.
async fn apply_saved(
    config: &Config,
    forwards: PortForwards,
    scripts: &mut Scripts,
) -> Result<Option<usize>> {
    let agent = &config.agent;
    let host = Host::read(config).await;
    let existing = forwards.destinations();
    let (forwards, refused) = host.check(forwards, &existing);
    let applied = forwards.count();
    let script = render_here(agent, &host, forwards).await;
    if scripts.get(&agent.port_forwards_state_path) == Some(&script)
        && (applied == 0 || table_present(&agent.nft_path, "ip", TABLE).await?)
    {
        return Ok(None);
    }

    log(&refused);
    apply(agent, script, scripts).await?;

    Ok(Some(applied))
}

/// The script for `forwards` with the addresses this node has, or had: which
/// those are is kept for the next start.
async fn render_here(agent: &AgentConfig, host: &Host, forwards: PortForwards) -> String {
    let path = own_addresses_path(agent);
    let before: BTreeSet<Ipv4Addr> = match tokio::fs::read(&path).await {
        Ok(contents) => serde_json::from_slice(&contents).unwrap_or_default(),
        Err(_) => BTreeSet::new(),
    };
    let own = host.own_addresses(&forwards, &before);
    if own != before {
        let contents = serde_json::to_vec(&own).expect("addresses serialize");
        if let Err(error) = write_private(&path, &contents).await {
            tracing::warn!(path = %path.display(), %error, "could not save which addresses are this node's");
        }
    }

    host.resolve(forwards, &own).render()
}

/// Beside the saved set and not in it, because an Anchor from before this file
/// takes nothing else there.
fn own_addresses_path(agent: &AgentConfig) -> PathBuf {
    Path::new(&agent.port_forwards_state_path).with_extension("addresses.json")
}

fn log(refused: &[Refused]) {
    for refused in refused {
        tracing::warn!(
            protocol = refused.protocol.nft(),
            port = refused.port,
            reason = refused.reason,
            "refused a port forward"
        );
    }
}

/// How many forwards this node has, and what is wrong with them. `None` where
/// there are none to have.
pub async fn status(config: &Config) -> Option<(usize, Option<String>)> {
    if config.mode != Mode::Agent || !config.agent.port_forwards_enabled {
        return None;
    }

    let count = match saved(&config.agent).await {
        Ok(forwards) => forwards.map_or(0, |forwards| forwards.count()),
        Err(error) => {
            return Some((
                0,
                Some(format!(
                    "could not read {}: {error}",
                    config.agent.port_forwards_state_path
                )),
            ));
        }
    };
    if count == 0 {
        return Some((0, None));
    }
    let error = match table_present(&config.agent.nft_path, "ip", TABLE).await {
        Ok(true) => None,
        Ok(false) => Some(format!(
            "{count} saved, but not in effect. `journalctl -u anchor` says why"
        )),
        Err(error) => Some(error.to_string()),
    };

    Some((count, error))
}

/// How often Anchor checks that its rules are still in the kernel, and still
/// the right ones.
const CHECK_INTERVAL: Duration = Duration::from_secs(60);

/// Apply the saved set when Anchor starts, then keep it applied.
///
/// The table lives only in the kernel, and more than a reboot takes it away:
/// `nftables.service` starts by flushing the whole ruleset, and so does
/// anyone running `nft flush ruleset` by hand. The forwards would then stay
/// gone until the panel next changed them. An address a forward is for can
/// come up after Anchor started, too. So every [`CHECK_INTERVAL`] the rules are
/// worked out again, and applied when they differ or the table is missing.
///
/// Where the admin switched port forwards off, the table is removed instead.
pub async fn keep_applied(config: Arc<Config>) {
    if config.mode != Mode::Agent {
        return;
    }
    if !config.agent.port_forwards_enabled {
        match switch_off(&config.agent).await {
            Ok(true) => tracing::info!("port forwards are switched off; removed their rules"),
            Ok(false) => {}
            Err(error) => tracing::warn!(%error, "could not remove the rules of port forwards"),
        }
        return;
    }

    restore(Arc::clone(&config)).await;

    let mut ticker = tokio::time::interval(CHECK_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await;
    let mut failing = false;
    loop {
        ticker.tick().await;
        match reconcile(&config).await {
            Ok(Some(applied)) => {
                tracing::info!(
                    applied,
                    "applied the saved port forwards again: their table was gone, or this node's addresses changed"
                );
                failing = false;
            }
            Ok(None) => failing = false,
            // Once, not every minute, until it works again.
            Err(error) if !failing => {
                tracing::warn!(%error, "could not check the port forwards are still applied");
                failing = true;
            }
            Err(_) => {}
        }
    }
}

/// Remove the table. The saved set stays for when port forwards are switched
/// on again: the panel sends its own only when something in it changes.
async fn switch_off(agent: &AgentConfig) -> Result<bool> {
    let mut scripts = APPLYING.lock().await;

    if !table_present(&agent.nft_path, "ip", TABLE).await? {
        return Ok(false);
    }
    apply(agent, PortForwards(Vec::new()).render(), &mut scripts).await?;

    Ok(true)
}

/// Apply the saved set if it isn't in effect. `Some` with the number of
/// forwards when it was applied, `None` when there was nothing to do.
async fn reconcile(config: &Config) -> Result<Option<usize>> {
    let mut scripts = APPLYING.lock().await;

    let Some(forwards) = saved(&config.agent).await? else {
        return Ok(None);
    };
    // An empty set is no table at all.
    if forwards.count() == 0 {
        return Ok(None);
    }

    apply_saved(config, forwards, &mut scripts).await
}

/// Apply the saved set again, once, when Anchor starts. Failure is logged and
/// otherwise ignored: the listener is already up, and the panel's next change
/// replaces the whole set anyway.
pub async fn restore(config: Arc<Config>) {
    if config.mode != Mode::Agent || !config.agent.port_forwards_enabled {
        return;
    }

    match try_restore(&config).await {
        Ok(Some(applied)) => tracing::info!(applied, "restored port forwards"),
        Ok(None) => {}
        Err(error) => tracing::warn!(
            path = config.agent.port_forwards_state_path,
            %error,
            "could not restore port forwards"
        ),
    }
}

/// `None` when nothing has been saved yet.
async fn try_restore(config: &Config) -> Result<Option<usize>> {
    let mut scripts = APPLYING.lock().await;

    match saved(&config.agent).await? {
        Some(forwards) => apply_saved(config, forwards, &mut scripts).await,
        None => Ok(None),
    }
}

async fn apply(agent: &AgentConfig, script: String, scripts: &mut Scripts) -> Result<()> {
    nft::apply(&agent.nft_path, script.clone()).await?;
    scripts.insert(agent.port_forwards_state_path.clone(), script);

    Ok(())
}

#[cfg(test)]
pub(crate) mod testing {
    use std::{os::unix::fs::PermissionsExt, path::PathBuf};

    use crate::config::{AgentConfig, Config, Mode};

    /// A stand-in `nft` in a scratch directory that keeps every script it is
    /// given, and an agent configured to use it with its state file beside it.
    pub struct FakeNft {
        pub dir: tempfile::TempDir,
    }

    impl FakeNft {
        pub fn recording() -> Self {
            Self::with_body(
                "cat >> '{dir}/scripts'\necho '--- end of script ---' >> '{dir}/scripts'",
            )
        }

        /// One that reads its script and refuses it the way nft refuses a
        /// rule whose NAT module is missing.
        pub fn failing() -> Self {
            Self::with_body(
                "cat > /dev/null\n\
                 echo 'Error: Could not process rule: No such file or directory' >&2\n\
                 exit 1",
            )
        }

        /// `body` runs after the argument check; `{dir}` is the scratch
        /// directory.
        fn with_body(body: &str) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let nft = dir.path().join("nft");
            let body = body.replace("{dir}", &dir.path().display().to_string());
            let dir_path = dir.path().display().to_string();
            std::fs::write(
                &nft,
                format!(
                    "#!/bin/sh\n\
                     if [ \"$1\" = \"list\" ]; then\n  \
                       [ -f '{dir_path}/table' ] || [ -f \"{dir_path}/table.$4\" ]\n  \
                       exit $?\n\
                     fi\n\
                     if [ \"$1\" = \"-j\" ]; then\n  \
                       cat '{dir_path}/ruleset' 2>/dev/null || echo '{{\"nftables\": []}}'\n  \
                       exit 0\n\
                     fi\n\
                     if [ \"$#\" -ne 2 ] || [ \"$1\" != \"-f\" ] || [ \"$2\" != \"-\" ]; then\n  \
                       echo \"unexpected arguments: $*\" >&2\n  \
                       exit 2\n\
                     fi\n\
                     {body}\n"
                ),
            )
            .unwrap();
            std::fs::set_permissions(&nft, std::fs::Permissions::from_mode(0o755)).unwrap();
            // Guests are on 10.98.0.0/24.
            std::fs::write(
                dir.path().join("route"),
                "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n\
                 vmbr1 0000620A 00000000 0001 0 0 0 00FFFFFF 0 0 0\n",
            )
            .unwrap();
            // A node that isn't in a cluster.
            std::fs::write(
                dir.path().join(".members"),
                r#"{"nodename":"a","version":1}"#,
            )
            .unwrap();
            std::fs::create_dir(dir.path().join("vmbr1")).unwrap();
            std::fs::write(dir.path().join("vmbr1/type"), "1\n").unwrap();

            let fake = Self { dir };
            // The routes are in the files `ip-4` and `ip-6`.
            fake.write_tool(
                "ip",
                &format!("cat \"{dir_path}/ip$1\" 2>/dev/null || echo '[]'"),
            );

            fake
        }

        pub fn configure(&self, agent: &mut AgentConfig) {
            agent.nft_path = self.dir.path().join("nft").display().to_string();
            agent.port_forwards_state_path = self.state_path().display().to_string();
            agent.proc_net_dir = self.dir.path().display().to_string();
            agent.sys_net_dir = self.dir.path().display().to_string();
            agent.pve_dir = self.dir.path().display().to_string();
            agent.bridge_filter_path = self.tool("bridge-nf-call-iptables");
            agent.ip_path = self.dir.path().join("ip").display().to_string();
            // Neither is there until a test writes it, like the one above.
            agent.iptables_nft_save_path = self.tool("iptables-nft-save");
            agent.iptables_legacy_save_path = self.tool("iptables-legacy-save");
        }

        fn tool(&self, name: &str) -> String {
            self.dir.path().join(name).display().to_string()
        }

        /// A tool that `configure` names, as a shell script.
        pub fn write_tool(&self, name: &str, body: &str) {
            let path = self.tool(name);
            std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        pub fn config(&self) -> Config {
            let mut config = crate::panel::settings::testing::config(Mode::Agent);
            self.configure(&mut config.agent);
            config
        }

        pub fn state_path(&self) -> PathBuf {
            self.dir.path().join("anchor").join("port-forwards.json")
        }

        /// Every script nft has finished reading, in order.
        pub fn scripts(&self) -> Vec<String> {
            const END: &str = "--- end of script ---\n";

            let recorded =
                std::fs::read_to_string(self.dir.path().join("scripts")).unwrap_or_default();
            recorded
                .split_inclusive(END)
                .filter_map(|script| script.strip_suffix(END))
                .map(str::to_owned)
                .collect()
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use serde_json::json;

    use super::{testing::FakeNft, *};

    fn parse(value: serde_json::Value) -> Result<PortForwards> {
        PortForwards::parse(value.to_string().as_bytes())
    }

    fn forward(
        protocol: &str,
        port: u64,
        destination: &str,
        destination_port: u64,
    ) -> serde_json::Value {
        json!({
            "protocol": protocol,
            "port": port,
            "destination": destination,
            "destination_port": destination_port,
        })
    }

    fn refused(value: serde_json::Value) -> String {
        match parse(value.clone()) {
            Err(Error::InvalidPortForwards(message)) => message,
            other => panic!("{value} should be refused, got {other:?}"),
        }
    }

    #[test]
    fn renders_the_contracts_script() {
        let forwards = parse(json!({
            "forwards": [forward("tcp", 20022, "10.98.0.5", 22)],
        }))
        .unwrap();

        assert_eq!(
            forwards.render(),
            "add table ip convoy_port_forwards\n\
             delete table ip convoy_port_forwards\n\
             table ip convoy_port_forwards {\n    \
                 chain prerouting {\n        \
                     type nat hook prerouting priority dstnat; policy accept;\n        \
                     fib daddr type local tcp dport 20022 dnat to 10.98.0.5:22\n    \
                 }\n    \
                 chain postrouting {\n        \
                     type filter hook postrouting priority srcnat + 10; policy accept;\n        \
                     meta mark & 0xff0000 == 0x40000 ct status dnat jump tailnet\n    \
                 }\n    \
                 chain tailnet {\n        \
                     ip daddr 10.98.0.5 tcp dport 22 ct original proto-dst 20022 meta mark set meta mark & 0xff00ffff\n    \
                 }\n\
             }\n"
        );
    }

    #[test]
    fn sorts_by_protocol_then_port() {
        let forwards = parse(json!({
            "forwards": [
                forward("udp", 30000, "10.98.0.7", 53),
                forward("tcp", 20080, "10.98.0.6", 80),
                forward("udp", 20053, "10.98.0.6", 53),
                forward("tcp", 20022, "10.98.0.5", 22),
                forward("tcp", 30000, "10.98.0.7", 443),
            ],
        }))
        .unwrap();

        let rules: Vec<_> = forwards
            .render()
            .lines()
            .filter(|line| line.contains("dnat to"))
            .map(str::trim)
            .map(str::to_owned)
            .collect();
        assert_eq!(
            rules,
            [
                "fib daddr type local tcp dport 20022 dnat to 10.98.0.5:22",
                "fib daddr type local tcp dport 20080 dnat to 10.98.0.6:80",
                "fib daddr type local tcp dport 30000 dnat to 10.98.0.7:443",
                "fib daddr type local udp dport 20053 dnat to 10.98.0.6:53",
                "fib daddr type local udp dport 30000 dnat to 10.98.0.7:53",
            ]
        );
    }

    #[test]
    fn the_same_set_in_any_order_renders_the_same_script() {
        let one = parse(json!({
            "forwards": [forward("tcp", 1, "10.0.0.1", 1), forward("udp", 2, "10.0.0.2", 2)],
        }))
        .unwrap();
        let other = parse(json!({
            "forwards": [forward("udp", 2, "10.0.0.2", 2), forward("tcp", 1, "10.0.0.1", 1)],
        }))
        .unwrap();

        assert_eq!(one.render(), other.render());
    }

    /// Only the bridge's public address, when the panel says which it is.
    #[test]
    fn a_forward_with_an_address_matches_only_that_address() {
        let mut one = forward("tcp", 20022, "10.98.0.5", 22);
        one["address"] = json!("203.0.113.7");
        let forwards = parse(json!({ "forwards": [one] })).unwrap();

        let script = forwards.render();

        assert!(
            script.contains("        ip daddr 203.0.113.7 tcp dport 20022 dnat to 10.98.0.5:22\n")
        );
        assert!(!script.contains("fib daddr"));

        for address in ["203.0.113.7/32", "node.example.com", "2001:db8::1"] {
            let mut bad = forward("tcp", 20022, "10.98.0.5", 22);
            bad["address"] = json!(address);
            refused(json!({ "forwards": [bad] }));
        }
    }

    #[test]
    fn an_empty_list_only_removes_the_table() {
        let forwards = parse(json!({ "forwards": [] })).unwrap();

        assert_eq!(forwards.count(), 0);
        assert_eq!(
            forwards.render(),
            "add table ip convoy_port_forwards\ndelete table ip convoy_port_forwards\n"
        );
    }

    #[test]
    fn accepts_the_edges_of_the_port_range_and_both_protocols_on_one_port() {
        let forwards = parse(json!({
            "forwards": [
                forward("tcp", 1, "10.98.0.5", 65535),
                forward("tcp", 65535, "10.98.0.5", 1),
                forward("udp", 1, "10.98.0.5", 65535),
            ],
        }))
        .unwrap();

        assert_eq!(forwards.count(), 3);
    }

    #[test]
    fn accepts_the_maximum_number_of_forwards() {
        let forwards: Vec<_> = (1..=MAX_FORWARDS as u64)
            .map(|port| forward("tcp", port, "10.98.0.5", 22))
            .collect();

        assert_eq!(
            parse(json!({ "forwards": forwards })).unwrap().count(),
            MAX_FORWARDS
        );
    }

    #[test]
    fn refuses_one_forward_too_many() {
        let forwards: Vec<_> = (1..=MAX_FORWARDS as u64 + 1)
            .map(|port| {
                forward(
                    if port % 2 == 0 { "tcp" } else { "udp" },
                    port,
                    "10.98.0.5",
                    22,
                )
            })
            .collect();

        assert!(refused(json!({ "forwards": forwards })).contains("8192"));
    }

    #[test]
    fn refuses_ports_outside_1_to_65535() {
        for (port, destination_port) in [(0, 22), (65536, 22), (20022, 0), (20022, 65536)] {
            refused(json!({ "forwards": [forward("tcp", port, "10.98.0.5", destination_port)] }));
        }

        for invalid in [json!(-1), json!(22.5), json!("22"), json!(null)] {
            refused(json!({ "forwards": [{
                "protocol": "tcp",
                "port": invalid,
                "destination": "10.98.0.5",
                "destination_port": 22,
            }] }));
        }

        assert!(
            refused(json!({ "forwards": [forward("tcp", 0, "10.98.0.5", 22)] }))
                .contains("forwards[0].port")
        );
    }

    #[test]
    fn refuses_a_protocol_other_than_tcp_or_udp() {
        for protocol in ["icmp", "sctp", "TCP", "", "tcp "] {
            refused(json!({ "forwards": [forward(protocol, 20022, "10.98.0.5", 22)] }));
        }
    }

    #[test]
    fn refuses_a_destination_that_is_not_an_ipv4_address() {
        for destination in [
            "",
            "10.98.0",
            "10.98.0.256",
            "10.98.0.5/32",
            "10.98.0.5:22",
            " 10.98.0.5",
            "010.98.0.5",
            "fd00::5",
            "::ffff:10.98.0.5",
            "guest.example.com",
        ] {
            refused(json!({ "forwards": [forward("tcp", 20022, destination, 22)] }));
        }
    }

    #[test]
    fn refuses_the_same_protocol_and_port_twice() {
        let message = refused(json!({
            "forwards": [
                forward("tcp", 20022, "10.98.0.5", 22),
                forward("udp", 20022, "10.98.0.5", 22),
                forward("tcp", 20022, "10.98.0.6", 2222),
            ],
        }));

        assert!(message.contains("tcp port 20022"), "{message}");
    }

    #[test]
    fn refuses_a_body_of_the_wrong_shape() {
        for body in [
            json!({}),
            json!({ "forwards": null }),
            json!({ "forwards": {} }),
            json!([]),
            json!({ "forwards": [], "extra": true }),
            json!({ "forwards": [{ "protocol": "tcp", "port": 1, "destination": "10.0.0.1" }] }),
            json!({ "forwards": [{
                "protocol": "tcp",
                "port": 1,
                "destination": "10.0.0.1",
                "destination_port": 1,
                "source": "0.0.0.0/0",
            }] }),
        ] {
            refused(body);
        }

        for body in [
            &b""[..],
            b"not json",
            b"\xff\xfe",
            b"{\"forwards\": [] } trailing",
        ] {
            assert!(matches!(
                PortForwards::parse(body),
                Err(Error::InvalidPortForwards(_))
            ));
        }
    }

    #[test]
    fn checks_the_body_against_its_digest() {
        let body = br#"{"forwards":[]}"#;
        let digest = hex::encode(Sha256::digest(body));

        assert!(verify(&digest, body).is_ok());
        assert!(verify(&digest.to_uppercase(), body).is_ok());
        assert!(matches!(
            verify(&digest, br#"{"forwards": []}"#),
            Err(Error::InvalidPortForwards(_))
        ));
        assert!(matches!(
            verify("", body),
            Err(Error::InvalidPortForwards(_))
        ));
    }

    #[tokio::test]
    async fn pipes_the_script_to_nft_and_saves_the_exact_body() {
        let nft = FakeNft::recording();
        let body = br#"{"forwards":[{"protocol":"tcp","port":20022,"destination":"10.98.0.5","destination_port":22}]}"#;
        let script = PortForwards::parse(body).unwrap().render();

        replace(&nft.config(), PortForwards::parse(body).unwrap(), body)
            .await
            .unwrap();

        assert_eq!(nft.scripts(), [script]);
        assert_eq!(std::fs::read(nft.state_path()).unwrap(), body);
        assert_eq!(
            std::fs::metadata(nft.state_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        let left: Vec<_> = std::fs::read_dir(nft.state_path().parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(left, ["port-forwards.json"]);
    }

    /// Loopback and SSH stand for everything `host` refuses. The rest of the
    /// set is applied, and only that is saved, so a restart brings back no
    /// more.
    #[tokio::test]
    async fn leaves_out_what_the_node_refuses() {
        let nft = FakeNft::recording();
        let body = br#"{"forwards":[{"protocol":"tcp","port":22,"destination":"10.98.0.5","destination_port":22},{"protocol":"tcp","port":39997,"destination":"127.0.0.1","destination_port":2115},{"protocol":"tcp","port":20022,"destination":"10.98.0.5","destination_port":22}]}"#;

        let outcome = replace(&nft.config(), PortForwards::parse(body).unwrap(), body)
            .await
            .unwrap();

        let outcome = serde_json::to_value(outcome).unwrap();
        assert_eq!(outcome["applied"], 1);
        assert_eq!(
            outcome["refused"],
            json!([
                { "protocol": "tcp", "port": 22, "reason": "port 22 is reserved for this node's services" },
                { "protocol": "tcp", "port": 39997, "reason": "127.0.0.1 is not an address a guest can have" },
            ])
        );
        assert_eq!(nft.scripts()[0].matches("dnat to").count(), 1);
        assert_eq!(
            std::fs::read(nft.state_path()).unwrap(),
            br#"{"forwards":[{"protocol":"tcp","port":20022,"destination":"10.98.0.5","destination_port":22}]}"#
        );
    }

    /// Saved by a build that applied whatever it was sent.
    #[tokio::test]
    async fn restoring_leaves_out_what_the_node_refuses() {
        let nft = FakeNft::recording();
        save(
            &nft,
            br#"{"forwards":[{"protocol":"tcp","port":8006,"destination":"10.98.0.5","destination_port":22},{"protocol":"tcp","port":20022,"destination":"10.98.0.5","destination_port":22}]}"#,
        );

        assert_eq!(try_restore(&nft.config()).await.unwrap(), Some(1));
        assert!(!nft.scripts()[0].contains("8006"));
    }

    #[tokio::test]
    async fn a_refused_ruleset_saves_nothing_and_keeps_nfts_stderr() {
        let nft = FakeNft::failing();
        std::fs::create_dir_all(nft.state_path().parent().unwrap()).unwrap();
        std::fs::write(nft.state_path(), br#"{"forwards":[]}"#).unwrap();
        let body = br#"{"forwards":[{"protocol":"udp","port":20053,"destination":"10.98.0.5","destination_port":53}]}"#;

        let error = replace(&nft.config(), PortForwards::parse(body).unwrap(), body)
            .await
            .unwrap_err();

        assert!(
            matches!(&error, Error::Nft(message)
            if message.contains("Could not process rule")),
            "{error}"
        );
        assert_eq!(
            std::fs::read(nft.state_path()).unwrap(),
            br#"{"forwards":[]}"#
        );
    }

    #[tokio::test]
    async fn a_missing_nft_is_an_nft_error() {
        let nft = FakeNft::recording();
        let mut agent = nft.config().agent;
        agent.nft_path = nft.dir.path().join("absent").display().to_string();

        let error = apply(&agent, String::new(), &mut Scripts::new())
            .await
            .unwrap_err();

        assert!(matches!(error, Error::Nft(_)), "{error}");
    }

    #[tokio::test]
    async fn restoring_applies_the_saved_set() {
        let nft = FakeNft::recording();
        let body = br#"{"forwards":[{"protocol":"tcp","port":20080,"destination":"10.98.0.6","destination_port":80}]}"#;
        std::fs::create_dir_all(nft.state_path().parent().unwrap()).unwrap();
        std::fs::write(nft.state_path(), body).unwrap();

        assert_eq!(try_restore(&nft.config()).await.unwrap(), Some(1));
        assert_eq!(nft.scripts(), [PortForwards::parse(body).unwrap().render()]);
        // Restoring does not rewrite what it read.
        assert_eq!(std::fs::read(nft.state_path()).unwrap(), body);
    }

    #[tokio::test]
    async fn restoring_with_nothing_saved_runs_nothing() {
        let nft = FakeNft::recording();

        assert_eq!(try_restore(&nft.config()).await.unwrap(), None);
        assert!(nft.scripts().is_empty());
    }

    #[tokio::test]
    async fn a_saved_set_that_is_not_valid_is_not_applied() {
        let nft = FakeNft::recording();
        std::fs::create_dir_all(nft.state_path().parent().unwrap()).unwrap();
        std::fs::write(nft.state_path(), b"{\"forwards\": [").unwrap();

        assert!(matches!(
            try_restore(&nft.config()).await,
            Err(Error::InvalidPortForwards(_))
        ));
        assert!(nft.scripts().is_empty());
    }

    fn agent_config(nft: &FakeNft, mode: Mode) -> Arc<Config> {
        let mut config = crate::panel::settings::testing::config(mode);
        nft.configure(&mut config.agent);
        Arc::new(config)
    }

    #[tokio::test]
    async fn restore_logs_a_failure_and_returns() {
        let nft = FakeNft::failing();
        std::fs::create_dir_all(nft.state_path().parent().unwrap()).unwrap();
        std::fs::write(nft.state_path(), br#"{"forwards":[]}"#).unwrap();

        restore(agent_config(&nft, Mode::Agent)).await;
    }

    #[tokio::test]
    async fn restore_leaves_a_disabled_node_or_a_relay_alone() {
        let nft = FakeNft::recording();
        std::fs::create_dir_all(nft.state_path().parent().unwrap()).unwrap();
        std::fs::write(nft.state_path(), br#"{"forwards":[]}"#).unwrap();

        let mut disabled = (*agent_config(&nft, Mode::Agent)).clone();
        disabled.agent.port_forwards_enabled = false;
        restore(Arc::new(disabled)).await;
        restore(agent_config(&nft, Mode::Relay)).await;
        assert!(nft.scripts().is_empty());

        restore(agent_config(&nft, Mode::Agent)).await;
        assert_eq!(nft.scripts().len(), 1);
    }

    fn save(nft: &FakeNft, body: &[u8]) {
        std::fs::create_dir_all(nft.state_path().parent().unwrap()).unwrap();
        std::fs::write(nft.state_path(), body).unwrap();
    }

    /// `nftables.service` flushes the whole ruleset when it starts. The saved
    /// set goes back without waiting for the panel.
    #[tokio::test]
    async fn applies_the_saved_set_again_when_the_table_is_gone() {
        let nft = FakeNft::recording();
        save(
            &nft,
            br#"{"forwards":[{"protocol":"tcp","port":20022,"destination":"10.98.0.5","destination_port":22}]}"#,
        );

        assert_eq!(reconcile(&nft.config()).await.unwrap(), Some(1));
        assert_eq!(nft.scripts().len(), 1);

        // Present: nothing to do.
        std::fs::write(nft.dir.path().join("table"), b"").unwrap();
        assert_eq!(reconcile(&nft.config()).await.unwrap(), None);
        assert_eq!(nft.scripts().len(), 1);
    }

    /// A VPN's address comes up after Anchor does, and must not let the port
    /// open on the public one meanwhile.
    #[tokio::test]
    async fn a_forward_waits_for_an_address_the_node_had_before() {
        let nft = FakeNft::recording();
        let config = nft.config();
        let fib_trie = nft.dir.path().join("fib_trie");
        std::fs::write(&fib_trie, "|-- 10.99.0.1\n /32 host LOCAL\n").unwrap();
        let body = br#"{"forwards":[{"protocol":"tcp","port":20022,"address":"10.99.0.1","destination":"10.98.0.5","destination_port":22}]}"#;
        replace(&config, PortForwards::parse(body).unwrap(), body)
            .await
            .unwrap();
        std::fs::remove_file(&fib_trie).unwrap();
        APPLYING
            .lock()
            .await
            .remove(&config.agent.port_forwards_state_path);

        assert_eq!(try_restore(&config).await.unwrap(), Some(1));

        let scripts = nft.scripts();
        assert_eq!(scripts.len(), 2);
        assert!(scripts[1].contains("ip daddr 10.99.0.1 tcp dport 20022"));
        assert_eq!(std::fs::read(nft.state_path()).unwrap(), body);
    }

    /// Behind a 1:1 NAT the address never comes up. Until it does, there is no
    /// telling the two apart.
    #[tokio::test]
    async fn a_forward_keeps_to_its_address_once_that_is_up() {
        let nft = FakeNft::recording();
        let config = nft.config();
        std::fs::write(nft.dir.path().join("table"), b"").unwrap();
        save(
            &nft,
            br#"{"forwards":[{"protocol":"tcp","port":20022,"address":"203.0.113.7","destination":"10.98.0.5","destination_port":22}]}"#,
        );
        assert_eq!(try_restore(&config).await.unwrap(), Some(1));
        assert_eq!(reconcile(&config).await.unwrap(), None);
        assert!(nft.scripts()[0].contains("fib daddr type local tcp dport 20022"));

        let fib_trie = nft.dir.path().join("fib_trie");
        std::fs::write(&fib_trie, "|-- 203.0.113.7\n /32 host LOCAL\n").unwrap();
        assert_eq!(reconcile(&config).await.unwrap(), Some(1));
        assert!(nft.scripts()[1].contains("ip daddr 203.0.113.7 tcp dport 20022"));

        std::fs::remove_file(&fib_trie).unwrap();
        assert_eq!(reconcile(&config).await.unwrap(), None);
    }

    /// The admin's way out, on the node itself.
    #[tokio::test]
    async fn switching_port_forwards_off_removes_the_table() {
        let nft = FakeNft::recording();
        let body = br#"{"forwards":[{"protocol":"tcp","port":20022,"destination":"10.98.0.5","destination_port":22}]}"#;
        save(&nft, body);
        let mut config = nft.config();
        config.agent.port_forwards_enabled = false;
        let config = Arc::new(config);

        keep_applied(Arc::clone(&config)).await;
        assert!(nft.scripts().is_empty());

        std::fs::write(nft.dir.path().join("table"), b"").unwrap();
        keep_applied(config).await;
        assert_eq!(nft.scripts(), [PortForwards(Vec::new()).render()]);
        assert_eq!(std::fs::read(nft.state_path()).unwrap(), body);
    }

    #[tokio::test]
    async fn an_empty_or_missing_set_needs_no_table() {
        let nft = FakeNft::recording();
        assert_eq!(reconcile(&nft.config()).await.unwrap(), None);

        save(&nft, br#"{"forwards":[]}"#);
        assert_eq!(reconcile(&nft.config()).await.unwrap(), None);
        assert!(nft.scripts().is_empty());
    }
}
