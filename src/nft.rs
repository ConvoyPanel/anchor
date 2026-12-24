//! Running `nft`, for the tables Anchor owns, and reading everybody else's
//! NAT rules.

use std::{
    collections::HashMap,
    io::ErrorKind,
    path::Path,
    process::Stdio,
    sync::{LazyLock, Mutex},
    time::Duration,
};

use serde_json::Value;
use tokio::{io::AsyncWriteExt, process::Command};

use crate::{
    config::AgentConfig,
    error::{Error, Result},
};

/// Same budget as `pvesm`. Even the largest script takes well under a second;
/// this only stops a wedged `nft` from holding a request open.
const TIMEOUT: Duration = Duration::from_secs(30);

/// Run `script` as one transaction: all of it takes effect, or none.
pub async fn apply(program: &str, script: String) -> Result<()> {
    let mut child = Command::new(program)
        .args(["-f", "-"])
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| Error::Nft(format!("could not execute {program}: {error}")))?;

    let mut stdin = child.stdin.take().expect("child stdin is piped");
    let write = async move {
        let written = stdin.write_all(script.as_bytes()).await;
        // Closing stdin is what tells nft the script has ended.
        drop(stdin);
        written
    };

    // Dropping the child on timeout kills it.
    let Ok((written, output)) = tokio::time::timeout(TIMEOUT, async {
        tokio::join!(write, child.wait_with_output())
    })
    .await
    else {
        return Err(Error::Nft(format!(
            "{program} -f - did not finish within {} seconds",
            TIMEOUT.as_secs()
        )));
    };
    let output = output?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = stderr.trim();
        return Err(Error::Nft(if detail.is_empty() {
            format!("{program} exited with {}", output.status)
        } else {
            format!("{program} failed: {detail}")
        }));
    }

    written
        .map_err(|error| Error::Nft(format!("could not write the ruleset to {program}: {error}")))
}

/// Whether a table is in the kernel: `nft list table` fails when it is not.
pub async fn table_present(program: &str, family: &str, table: &str) -> Result<bool> {
    let listed = tokio::time::timeout(
        TIMEOUT,
        Command::new(program)
            .args(["list", "table", family, table])
            .kill_on_drop(true)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status(),
    )
    .await
    .map_err(|_| {
        Error::Nft(format!(
            "{program} list table did not finish within {} seconds",
            TIMEOUT.as_secs()
        ))
    })?
    .map_err(|error| Error::Nft(format!("could not execute {program}: {error}")))?;

    Ok(listed.success())
}

/// What `program` prints, or why it printed nothing.
pub async fn read(program: &str, args: &[&str]) -> std::io::Result<Vec<u8>> {
    let output = tokio::time::timeout(
        TIMEOUT,
        Command::new(program)
            .args(args)
            .kill_on_drop(true)
            .stdin(Stdio::null())
            .output(),
    )
    .await
    .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;

    if !output.status.success() {
        let said = String::from_utf8_lossy(&output.stderr);
        // The last lines of some are a hint to read the manual.
        let detail = said.lines().map(str::trim).find(|line| !line.is_empty());
        return Err(std::io::Error::other(match detail {
            Some(detail) => format!("{}: {detail}", output.status),
            None => output.status.to_string(),
        }));
    }
    Ok(output.stdout)
}

/// Whether Anchor made a table with this name.
pub fn is_own_table(name: &str) -> bool {
    name.starts_with("convoy_")
}

/// The NAT rules on this node, whoever made them.
#[derive(Default)]
pub struct NatRules {
    /// The output of `nft -j list ruleset`.
    pub nftables: Value,
    /// The output of each `iptables-save` there is. That of the old kernel
    /// tables has the filter rules too, which nft shows for the new ones.
    pub iptables: Vec<String>,
    /// Whether there may be more, because one of the tools failed.
    pub incomplete: bool,
}

/// Read them.
pub async fn nat_rules(agent: &AgentConfig) -> NatRules {
    let mut rules = NatRules::default();
    let AgentConfig {
        nft_path,
        iptables_nft_save_path: iptables_nft,
        iptables_legacy_save_path: iptables_legacy,
        proc_net_dir,
        ..
    } = agent;

    let ruleset = read(nft_path, &["-j", "list", "ruleset"])
        .await
        .and_then(|ruleset| Ok(serde_json::from_slice(&ruleset)?));
    match noted(nft_path, ruleset) {
        Some(ruleset) => rules.nftables = ruleset,
        None => rules.incomplete = true,
    }

    // Without this one there are no rules made with it, or nft shows them.
    let saved = read(iptables_nft, &["-t", "nat"]).await;
    let missing = matches!(&saved, Err(error) if error.kind() == ErrorKind::NotFound);
    match noted(iptables_nft, saved) {
        Some(saved) => rules.add(&saved),
        None => rules.incomplete |= !missing,
    }

    // The old kernel tables, which nft doesn't show. Without a name it shows
    // those in use, and asking for another would create it.
    let names = Path::new(proc_net_dir).join("ip_tables_names");
    let in_use = match tokio::fs::read_to_string(&names).await {
        Ok(names) => !names.trim().is_empty(),
        // The kernel has none.
        Err(error) if error.kind() == ErrorKind::NotFound => false,
        Err(_) => true,
    };
    if in_use {
        match noted(iptables_legacy, read(iptables_legacy, &[]).await) {
            Some(saved) => rules.add(&saved),
            None => rules.incomplete = true,
        }
    }

    rules
}

impl NatRules {
    fn add(&mut self, saved: &[u8]) {
        self.iptables
            .push(String::from_utf8_lossy(saved).into_owned());
    }
}

/// The tools that fail, and why.
static FAILING: LazyLock<Mutex<HashMap<String, String>>> = LazyLock::new(Mutex::default);

/// What `program` gave, with a failure logged once: the rules are read again
/// every few minutes.
fn noted<T>(program: &str, outcome: std::io::Result<T>) -> Option<T> {
    match outcome {
        Ok(value) => {
            let mut failing = FAILING.lock().expect("failing tools lock");
            failing.remove(program);
            Some(value)
        }
        Err(error) => {
            let reason = error.to_string();
            if first_time(program, &reason) {
                tracing::warn!(program, reason, "could not read this node's NAT rules");
            }
            None
        }
    }
}

fn first_time(program: &str, reason: &str) -> bool {
    let mut failing = FAILING.lock().expect("failing tools lock");

    failing
        .insert(program.to_owned(), reason.to_owned())
        .is_none_or(|before| before != reason)
}

/// `line` split at spaces, with a quoted comment kept as one word.
pub fn words(line: &str) -> Vec<String> {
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
    use super::*;
    use crate::port_forwards::testing::FakeNft;

    /// As on a node whose `iptables` is iptables-legacy.
    #[tokio::test]
    async fn reads_the_old_kernel_tables_only_when_there_are_some() {
        let nft = FakeNft::recording();
        let config = nft.config();
        nft.write_tool("iptables-legacy-save", "echo '-A PREROUTING -j DNAT'");

        let rules = nat_rules(&config.agent).await;
        assert!(rules.iptables.is_empty());
        assert!(!rules.incomplete);

        std::fs::write(nft.dir.path().join("ip_tables_names"), "nat\n").unwrap();
        let rules = nat_rules(&config.agent).await;
        assert_eq!(rules.iptables, ["-A PREROUTING -j DNAT\n"]);
        assert!(!rules.incomplete);
    }

    #[tokio::test]
    async fn says_when_a_tool_could_not_read_its_rules() {
        let nft = FakeNft::recording();
        let config = nft.config();
        std::fs::write(nft.dir.path().join("ip_tables_names"), "nat\n").unwrap();
        let denied = "echo 'Cannot initialize: Permission denied' >&2; echo more >&2; exit 1";

        // Not there, though the kernel has rules made with it.
        assert!(nat_rules(&config.agent).await.incomplete);

        nft.write_tool("iptables-legacy-save", denied);
        assert!(nat_rules(&config.agent).await.incomplete);
        let error = read(&config.agent.iptables_legacy_save_path, &[])
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .ends_with(": Cannot initialize: Permission denied"),
            "{error}"
        );

        nft.write_tool("iptables-legacy-save", "echo");
        assert!(!nat_rules(&config.agent).await.incomplete);
        nft.write_tool("iptables-nft-save", denied);
        assert!(nat_rules(&config.agent).await.incomplete);
    }

    #[test]
    fn logs_a_failure_that_stays_the_same_once() {
        let failure = || Err::<(), _>(std::io::Error::other("no"));
        assert!(first_time("tool", "no"));
        assert!(!first_time("tool", "no"));
        assert!(first_time("tool", "still no"));
        assert!(noted("tool", failure()).is_none());
        assert!(!first_time("tool", "no"));

        assert!(noted("tool", Ok(())).is_some());
        assert!(first_time("tool", "no"));
    }
}
