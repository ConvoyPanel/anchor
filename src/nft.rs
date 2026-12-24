//! Running `nft`, for the tables Anchor owns, and reading everybody else's
//! NAT rules.

use std::{path::Path, process::Stdio, time::Duration};

use serde_json::Value;
use tokio::{io::AsyncWriteExt, process::Command};

use crate::error::{Error, Result};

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
            .stderr(Stdio::null())
            .output(),
    )
    .await
    .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;

    if !output.status.success() {
        return Err(std::io::Error::other(format!(
            "exited with {}",
            output.status
        )));
    }
    Ok(output.stdout)
}

const IPTABLES_NFT: &str = "/usr/sbin/iptables-nft-save";
const IPTABLES_LEGACY: &str = "/usr/sbin/iptables-legacy-save";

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
}

/// Read them. A tool that is missing or fails has none to show.
pub async fn nat_rules(nft_path: &str, proc_net: &Path) -> NatRules {
    let mut rules = NatRules::default();

    match read(nft_path, &["-j", "list", "ruleset"]).await {
        Ok(ruleset) => match serde_json::from_slice(&ruleset) {
            Ok(ruleset) => rules.nftables = ruleset,
            Err(error) => tracing::warn!(%error, "could not read this node's nftables ruleset"),
        },
        Err(error) => tracing::warn!(%error, "could not list this node's nftables ruleset"),
    }

    let mut save = |saved: Vec<u8>| {
        rules
            .iptables
            .push(String::from_utf8_lossy(&saved).into_owned());
    };
    if let Ok(saved) = read(IPTABLES_NFT, &["-t", "nat"]).await {
        save(saved);
    }
    // The old kernel tables, which nft doesn't show. Without a name it shows
    // those in use, and asking for another would create it.
    let legacy = tokio::fs::read_to_string(proc_net.join("ip_tables_names"))
        .await
        .unwrap_or_default();
    if !legacy.trim().is_empty()
        && let Ok(saved) = read(IPTABLES_LEGACY, &[]).await
    {
        save(saved);
    }

    rules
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
