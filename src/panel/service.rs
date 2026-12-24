//! `anchor.service`, as `anchor enroll` drives it.
//!
//! Enrolling writes a new configuration, with a new secret, that only a fresh
//! start of the service picks up. So enrollment starts the service itself
//! rather than leaving an admin to remember `systemctl start`, or to run
//! `start` on a service that is already running and keeps the old secret.

use std::{path::Path, time::Duration};

use tokio::process::Command;

use crate::status;

pub const UNIT: &str = "anchor.service";

/// A start runs the unit's `ExecStartPre` commands, which take a second or
/// two. Anything past this is a hung systemd job, not a slow start.
const SYSTEMCTL_TIMEOUT: Duration = Duration::from_secs(90);

/// The same where the service may have to stop first. It cancels its exports
/// and restores and waits for them, for as long as the unit's
/// `TimeoutStopSec` lets it.
const STOP_TIMEOUT: Duration = Duration::from_secs(180 + 90);

/// How long a stop goes on before the admin is told what it waits for.
const QUICK_STOP: Duration = Duration::from_secs(5);

/// How long the service has to stay up after a restart to count as running.
/// `anchor serve` fails within this when it cannot bind or load its
/// certificate, and `systemctl restart` returns before that: the unit is
/// `Type=simple`.
const SETTLE: Duration = Duration::from_secs(2);

/// What the unit is doing, as far as enrollment needs to know.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Running. It holds port 2115 and answers the panel's check itself.
    Active,
    /// Starting, or waiting to restart after a failure. Enrollment stops it
    /// so that it does not take port 2115 halfway through.
    Activating,
    /// Stopped, failed or never started.
    Inactive,
}

/// The service manager. A trait so enrollment can be tested without systemd.
pub trait Service {
    /// The unit's state, or `None` when this host has no systemd running or
    /// no `anchor.service` installed, as in a container.
    async fn state(&self) -> Option<State>;
    async fn stop(&self) -> Result<(), String>;
    async fn start(&self) -> Result<(), String>;
    /// Enable the unit at boot and start it again with the configuration
    /// enrollment just wrote. Fails unless it is still running a moment later.
    async fn enable_and_restart(&self) -> Result<(), String>;
    /// Wait until the Anchor that was just started with the configuration at
    /// `path` has had an answer from the panel. Fails with why there was none.
    async fn panel_answers(&self, path: &Path, within: Duration) -> Result<(), String>;
}

/// The real systemd on this host.
pub struct Systemd;

impl Systemd {
    /// `verb` on the unit, which can wait for a running Anchor to stop.
    async fn change(verb: &str) -> Result<(), String> {
        let args = [verb, UNIT];
        let change = Self::systemctl(&args, STOP_TIMEOUT);
        tokio::pin!(change);

        tokio::select! {
            done = &mut change => done,
            () = tokio::time::sleep(QUICK_STOP) => {
                eprintln!(
                    "Waiting for {UNIT}. It ends the exports and restores it is running before it stops, which can take up to 3 minutes."
                );
                change.await
            }
        }
        .map(drop)
    }

    async fn systemctl(args: &[&str], limit: Duration) -> Result<String, String> {
        let output = tokio::time::timeout(
            limit,
            Command::new("systemctl")
                .args(args)
                // Ctrl-C is for enrollment, which finishes what it started.
                .process_group(0)
                .output(),
        )
        .await
        .map_err(|_| {
            format!(
                "systemctl {} did not finish within {} seconds",
                args.join(" "),
                limit.as_secs()
            )
        })?
        .map_err(|error| format!("could not run systemctl: {error}"))?;

        if output.status.success() {
            return Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned());
        }

        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        Err(if stderr.is_empty() {
            format!("systemctl {} exited with {}", args.join(" "), output.status)
        } else {
            stderr
        })
    }
}

impl Service for Systemd {
    async fn state(&self) -> Option<State> {
        // Present only while systemd is PID 1.
        if !Path::new("/run/systemd/system").exists() {
            return None;
        }

        let show = async |property| {
            let args = ["show", "--property", property, "--value", UNIT];
            Self::systemctl(&args, SYSTEMCTL_TIMEOUT).await.ok()
        };
        let load = show("LoadState").await?;
        if load != "loaded" {
            return None;
        }

        let active = show("ActiveState").await?;

        Some(match active.as_str() {
            "active" | "reloading" => State::Active,
            "activating" => State::Activating,
            _ => State::Inactive,
        })
    }

    async fn stop(&self) -> Result<(), String> {
        Self::change("stop").await
    }

    async fn start(&self) -> Result<(), String> {
        Self::change("start").await
    }

    async fn enable_and_restart(&self) -> Result<(), String> {
        // Enrollment may have just written a drop-in for the unit.
        Self::systemctl(&["daemon-reload"], SYSTEMCTL_TIMEOUT).await?;
        Self::systemctl(&["enable", "--quiet", UNIT], SYSTEMCTL_TIMEOUT).await?;
        Self::change("restart").await?;

        tokio::time::sleep(SETTLE).await;
        match self.state().await {
            Some(State::Active) => Ok(()),
            _ => Err(format!("{UNIT} stopped right after it started")),
        }
    }

    async fn panel_answers(&self, path: &Path, within: Duration) -> Result<(), String> {
        status::wait_for_panel(path, within).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waits_for_as_long_as_the_unit_may_take_to_stop() {
        let unit = include_str!("../../packaging/systemd/anchor.service");
        let stop = unit
            .lines()
            .find_map(|line| line.strip_prefix("TimeoutStopSec="))
            .and_then(|seconds| seconds.parse().ok())
            .map(Duration::from_secs)
            .unwrap();

        assert!(STOP_TIMEOUT >= stop + SYSTEMCTL_TIMEOUT);
    }
}

#[cfg(test)]
pub(crate) mod fake {
    use std::sync::Mutex;

    use super::*;

    /// A unit in `state` that records what it was asked to do, and fails a
    /// restart with `restart_error` when one is set.
    pub struct FakeService {
        pub state: Option<State>,
        pub restart_error: Option<String>,
        /// Why the panel doesn't answer the Anchor it started.
        pub panel_error: Option<String>,
        calls: Mutex<Vec<&'static str>>,
    }

    impl FakeService {
        pub fn new(state: Option<State>) -> Self {
            Self {
                state,
                restart_error: None,
                panel_error: None,
                calls: Mutex::new(Vec::new()),
            }
        }

        pub fn calls(&self) -> Vec<&'static str> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl Service for FakeService {
        async fn state(&self) -> Option<State> {
            self.state
        }

        async fn stop(&self) -> Result<(), String> {
            self.calls.lock().unwrap().push("stop");
            Ok(())
        }

        async fn start(&self) -> Result<(), String> {
            self.calls.lock().unwrap().push("start");
            Ok(())
        }

        async fn enable_and_restart(&self) -> Result<(), String> {
            self.calls.lock().unwrap().push("restart");
            self.restart_error.clone().map_or(Ok(()), Err)
        }

        async fn panel_answers(&self, _: &Path, _: Duration) -> Result<(), String> {
            self.panel_error.clone().map_or(Ok(()), Err)
        }
    }
}
