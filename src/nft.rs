//! Running `nft`, for the tables Anchor owns.

use std::{process::Stdio, time::Duration};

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
