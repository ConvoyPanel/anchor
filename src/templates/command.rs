use std::{os::unix::process::ExitStatusExt, process::Stdio, time::Duration};

use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, BufReader, Lines},
    process::{Child, ChildStdout, Command},
};

use super::Cancel;
use crate::{Error, Result};

/// How long a tool has to clean up after SIGTERM before it is killed.
///
/// `vzdump` unlocks its guest and stops the QEMU it started for a stopped
/// one; `qmrestore` frees the volumes it allocated, which on network storage
/// can take a while. Both do it only if they are let finish.
pub const TERMINATE_GRACE: Duration = Duration::from_secs(120);

/// How a run is stopped when it is canceled.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stop {
    /// SIGKILL, and also when the caller stops waiting. For quick,
    /// request-scoped tools (`pvesm`, `pveum`) that hold nothing to clean up.
    Kill,
    /// SIGTERM, then SIGKILL after [`TERMINATE_GRACE`]. Not killed when the
    /// caller stops waiting. For `vzdump`, `qmrestore` and `qm`, which hold a
    /// guest lock and leave it behind if killed outright.
    Terminate,
}

/// Run a Proxmox CLI tool to completion, feeding each stdout line to `on_line`.
///
/// Shared by the install pipeline (`qmrestore`, `qm`) and the export pipeline
/// (`vzdump`): both need the same three things out of a child process —
/// progress read off stdout as it arrives, a cancellation that actually stops
/// the process, and a non-zero exit that carries the tool's own stderr back to
/// the admin instead of a bare status code.
pub async fn run(
    program: &str,
    mut command: Command,
    cancel: &Cancel,
    stop: Stop,
    mut on_line: impl FnMut(&str),
) -> Result<()> {
    // A job canceled between phases never starts its next tool.
    cancel.check()?;

    command
        .kill_on_drop(stop == Stop::Kill)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let oom_kills_before = oom_kills().await;
    let mut child = command
        .spawn()
        .map_err(|error| Error::Template(format!("could not execute {program}: {error}")))?;

    let stdout = child.stdout.take().expect("child stdout is piped");
    let mut stderr = child.stderr.take().expect("child stderr is piped");

    // Drain stderr concurrently: a child that fills the pipe buffer would block
    // on its next write and wedge the job, and this keeps its diagnostics
    // available for the failure message.
    let stderr_task = tokio::spawn(async move {
        let mut message = String::new();
        let _ = stderr.read_to_string(&mut message).await;
        message
    });

    let mut lines = BufReader::new(stdout).lines();
    let mut interrupted = false;

    loop {
        let line = tokio::select! {
            biased;
            () = cancel.canceled() => {
                interrupted = true;
                break;
            }
            line = lines.next_line() => line?,
        };

        let Some(line) = line else { break };
        on_line(&line);
    }

    if interrupted {
        // Do not wait on its stderr. Any grandchild it spawned inherited that
        // pipe, so `read_to_string` sees no EOF until the last of them exits,
        // and a `vzdump` readily leaves one behind. Waiting would hold the job
        // in its running phase long after the cancel was acknowledged. A
        // canceled job's stderr is not wanted.
        stderr_task.abort();
        halt(program, &mut child, &mut lines, stop).await;
        return Err(Error::TemplateCanceled);
    }

    let status = child.wait().await?;
    let stderr_output = stderr_task.await.unwrap_or_default();

    if !status.success() {
        let detail = stderr_output.trim();
        let mut message = if detail.is_empty() {
            format!("{program} exited with {status}")
        } else {
            format!("{program} failed: {detail}")
        };
        if oom_kills().await > oom_kills_before {
            message.push_str(
                ". While it ran, the kernel killed one of Anchor's processes because memory ran out",
            );
        } else if status.signal() == Some(libc::SIGKILL) {
            message.push_str(
                ". Something killed it. If the node ran out of memory, `journalctl -k` says so",
            );
        }
        return Err(Error::Template(message));
    }

    Ok(())
}

/// How many processes of Anchor's service the kernel has killed for lack of
/// memory, the tools it runs included. `None` where the cgroup doesn't say.
async fn oom_kills() -> Option<u64> {
    let cgroup = tokio::fs::read_to_string("/proc/self/cgroup").await.ok()?;
    let path = cgroup.lines().find_map(|line| line.strip_prefix("0::"))?;
    let events = tokio::fs::read_to_string(format!("/sys/fs/cgroup{path}/memory.events"))
        .await
        .ok()?;

    parse_oom_kills(&events)
}

fn parse_oom_kills(events: &str) -> Option<u64> {
    events
        .lines()
        .find_map(|line| line.strip_prefix("oom_kill "))?
        .trim()
        .parse()
        .ok()
}

/// Stop a canceled child and reap it.
async fn halt(
    program: &str,
    child: &mut Child,
    lines: &mut Lines<BufReader<ChildStdout>>,
    stop: Stop,
) {
    if stop == Stop::Terminate && terminate(child) {
        let deadline = tokio::time::sleep(TERMINATE_GRACE);
        tokio::pin!(deadline);
        // Keep reading its output while it cleans up: it still logs, and a
        // full pipe would stall it before it got as far as unlocking.
        let mut open = true;
        loop {
            tokio::select! {
                _ = child.wait() => return,
                line = lines.next_line(), if open => {
                    open = matches!(line, Ok(Some(_)));
                }
                () = &mut deadline => {
                    tracing::warn!(
                        program,
                        grace = TERMINATE_GRACE.as_secs(),
                        "a canceled tool did not exit after SIGTERM; killing it"
                    );
                    break;
                }
            }
        }
    }

    let _ = child.start_kill();
    let _ = child.wait().await;
}

/// Send SIGTERM. False when there is no process left to send it to.
fn terminate(child: &Child) -> bool {
    let Some(pid) = child.id().and_then(|pid| libc::pid_t::try_from(pid).ok()) else {
        return false;
    };

    // SAFETY: kill(2) has no memory-safety preconditions. The pid is this
    // child's and it has not been reaped, so the number cannot have been
    // handed to another process.
    unsafe { libc::kill(pid, libc::SIGTERM) == 0 }
}

#[cfg(all(test, unix))]
mod tests {
    use std::time::Duration;

    use super::*;

    async fn script(dir: &std::path::Path, body: &str) -> String {
        use std::os::unix::fs::PermissionsExt;

        let path = dir.join("tool");
        tokio::fs::write(&path, format!("#!/bin/sh\n{body}\n"))
            .await
            .unwrap();
        tokio::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .await
            .unwrap();

        path.display().to_string()
    }

    #[tokio::test]
    async fn reads_stdout_and_reports_success() {
        let dir = tempfile::tempdir().unwrap();
        let program = script(dir.path(), "echo one\necho two\nexit 0").await;
        let mut lines = Vec::new();

        run(
            &program,
            Command::new(&program),
            &Cancel::never(),
            Stop::Kill,
            |line| lines.push(line.to_owned()),
        )
        .await
        .unwrap();

        assert_eq!(lines, ["one", "two"]);
    }

    #[tokio::test]
    async fn carries_a_failing_tools_stderr_back() {
        let dir = tempfile::tempdir().unwrap();
        let program = script(dir.path(), "echo 'it went wrong' >&2\nexit 3").await;

        let error = run(
            &program,
            Command::new(&program),
            &Cancel::never(),
            Stop::Kill,
            |_| {},
        )
        .await
        .unwrap_err();

        assert!(error.to_string().contains("it went wrong"), "{error}");
    }

    /// systemd's `OOMPolicy=continue` leaves Anchor running when the kernel
    /// kills a tool, so the job's own message has to say what happened.
    #[tokio::test]
    async fn a_killed_tool_points_to_the_kernel_log() {
        let dir = tempfile::tempdir().unwrap();
        let program = script(dir.path(), "kill -9 $$").await;

        let error = run(
            &program,
            Command::new(&program),
            &Cancel::never(),
            Stop::Terminate,
            |_| {},
        )
        .await
        .unwrap_err();

        assert!(error.to_string().contains("ran out of memory"), "{error}");
    }

    #[test]
    fn reads_how_often_the_kernel_killed_for_memory() {
        assert_eq!(
            parse_oom_kills("low 0\nhigh 0\nmax 12\noom 3\noom_kill 2\noom_group_kill 0\n"),
            Some(2)
        );
        assert_eq!(parse_oom_kills("low 0\nhigh 0\n"), None);
    }

    /// The regression this guards: a canceled tool whose *grandchild* still
    /// holds the stderr pipe must not keep the job running until that
    /// grandchild exits.
    #[tokio::test]
    async fn canceling_returns_even_when_a_grandchild_holds_the_pipe() {
        let dir = tempfile::tempdir().unwrap();
        let program = script(dir.path(), "echo started\nsleep 120\nexit 0").await;
        let cancel = Cancel::new();

        let task = tokio::spawn({
            let program = program.clone();
            let cancel = cancel.clone();
            async move {
                run(
                    &program,
                    Command::new(&program),
                    &cancel,
                    Stop::Terminate,
                    |_| {},
                )
                .await
            }
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        cancel.cancel();

        let outcome = tokio::time::timeout(Duration::from_secs(20), task)
            .await
            .expect("canceling must not wait for the grandchild")
            .unwrap();

        assert!(matches!(outcome, Err(Error::TemplateCanceled)));
    }

    /// A tool is asked to stop with SIGTERM and given the chance to clean up,
    /// the way `vzdump` unlocks its guest. SIGKILL would skip the trap.
    #[tokio::test]
    async fn a_canceled_tool_gets_sigterm_and_time_to_clean_up() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("cleaned-up");
        let program = script(
            dir.path(),
            &format!(
                "trap 'sleep 1; echo done > {}; exit 1' TERM\n\
                 echo started\n\
                 while true; do sleep 0.1; done",
                marker.display()
            ),
        )
        .await;
        let cancel = Cancel::new();

        let task = tokio::spawn({
            let program = program.clone();
            let cancel = cancel.clone();
            async move {
                run(
                    &program,
                    Command::new(&program),
                    &cancel,
                    Stop::Terminate,
                    |_| {},
                )
                .await
            }
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        cancel.cancel();

        let outcome = tokio::time::timeout(Duration::from_secs(20), task)
            .await
            .unwrap()
            .unwrap();

        assert!(matches!(outcome, Err(Error::TemplateCanceled)));
        assert!(marker.exists(), "the tool was killed before its trap ran");
    }

    /// A cancel made before the tool would start means it never starts.
    #[tokio::test]
    async fn an_already_canceled_job_starts_no_tool() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("ran");
        let program = script(dir.path(), &format!("touch {}", marker.display())).await;
        let cancel = Cancel::new();
        cancel.cancel();

        let outcome = run(
            &program,
            Command::new(&program),
            &cancel,
            Stop::Terminate,
            |_| {},
        )
        .await;

        assert!(matches!(outcome, Err(Error::TemplateCanceled)));
        assert!(!marker.exists());
    }
}
