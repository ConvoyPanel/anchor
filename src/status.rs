//! `anchor status`: what the Anchor running on this host says about itself.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    time::Duration,
};

use reqwest::{ClientBuilder, StatusCode};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    config::{Config, Mode, Tls},
    error::{Error, Result, chain},
    guest_networks,
    panel::service::{Service, State},
    protocol, tls,
};

/// The most the running Anchor may take. It has five seconds for Proxmox.
const TIMEOUT: Duration = Duration::from_secs(10);

/// The reply of `GET /api/v1/status`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Status {
    pub version: String,
    pub listening: SocketAddr,
    pub https: bool,
    pub panel: Panel,
    /// `None` on a relay, like the rest.
    pub proxmox: Option<Proxmox>,
    pub port_forwards: Option<PortForwards>,
    pub guest_networks: Option<guest_networks::Status>,
    /// The bridges whose guests a NAT rule keeps from the internet.
    #[serde(default)]
    pub cut_off: Vec<guest_networks::Exposed>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Panel {
    /// How long ago the panel last took a heartbeat. `None` when it hasn't
    /// since Anchor started.
    pub answered_seconds_ago: Option<u64>,
    /// Why the last heartbeat failed, if it did.
    pub error: Option<String>,
    pub key_pinned: bool,
    /// Why the settings the panel last sent aren't in effect.
    pub settings_error: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Proxmox {
    pub error: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct PortForwards {
    pub count: usize,
    pub error: Option<String>,
}

/// Where this host's Anchor answers, and a client that trusts it there.
pub fn local(config: &Config) -> Result<(Url, ClientBuilder)> {
    let mut listener = config.listener();
    if listener.ip().is_unspecified() {
        listener.set_ip(match listener.ip() {
            IpAddr::V4(_) => Ipv4Addr::LOCALHOST.into(),
            IpAddr::V6(_) => Ipv6Addr::LOCALHOST.into(),
        });
    }

    // A proxy in the environment has nothing to do with this host.
    let client = reqwest::Client::builder().no_proxy();
    let (scheme, client) = match config.tls {
        Tls::Off => ("http", client),
        // It serves this node's certificate, which is in no name the listener
        // has and from no CA this node trusts, so it is compared with the file.
        Tls::Proxmox => (
            "https",
            client.use_preconfigured_tls(tls::local_proxmox_client_config(Path::new(
                &config.agent.pve_local_dir,
            ))?),
        ),
    };
    let url = Url::parse(&format!("{scheme}://{listener}/")).expect("a socket address makes a URL");

    Ok((url, client))
}

/// Why the running Anchor gave no status.
#[derive(Debug, PartialEq, Eq)]
pub enum Silence {
    /// Nothing answered, with the reason.
    Nothing(String),
    /// It answered without one, with what that means.
    Other(String),
}

/// Ask the Anchor running with `config` how it is.
pub async fn ask(config: &Config) -> Result<Status, Silence> {
    let other = |error: String| Silence::Other(error);
    let restart = match config.mode {
        Mode::Agent => "Restart it with `systemctl restart anchor`",
        Mode::Relay => "Restart it",
    };
    let (url, client) = local(config).map_err(|error| other(error.to_string()))?;
    let response = client
        .timeout(TIMEOUT)
        .build()
        .map_err(|error| other(chain(&error)))?
        .get(url.join("api/v1/status").expect("a relative path joins"))
        .bearer_auth(protocol::status_token(config))
        .send()
        .await
        .map_err(|error| Silence::Nothing(chain(&error.without_url())))?;

    match response.status() {
        StatusCode::OK => response.json().await.map_err(|error| other(chain(&error))),
        // It has the secret it started with.
        StatusCode::UNAUTHORIZED => Err(other(format!(
            "the running Anchor doesn't use the credentials in anchor.toml. {restart}"
        ))),
        StatusCode::NOT_FOUND => Err(other(format!(
            "the running Anchor is older than this command. {restart}"
        ))),
        status => Err(other(format!("it answered HTTP {}", status.as_u16()))),
    }
}

/// `anchor status`, line by line, and whether everything in it is well.
pub struct Summary {
    pub lines: Vec<String>,
    pub healthy: bool,
}

/// Look at the Anchor `config` is for. `name` is this node's.
pub async fn summary(config: &Config, name: Option<&str>, service: &impl Service) -> Summary {
    let place = match (config.mode, name) {
        (Mode::Agent, Some(name)) => name.to_owned(),
        (Mode::Agent, None) => "This node".to_owned(),
        (Mode::Relay, _) => "Relay".to_owned(),
    };
    let heading = format!(
        "{place}, enrolled at {}",
        config.panel_url.origin().ascii_serialization()
    );

    let (mut lines, healthy) = match ask(config).await {
        Ok(status) => status.describe(),
        Err(Silence::Other(reason)) => (vec![format!("Anchor: {reason}")], false),
        Err(Silence::Nothing(reason)) => {
            let line = match service.state().await {
                Some(State::Active) => {
                    format!("Anchor is running, but doesn't answer: {reason}")
                }
                Some(State::Activating) => {
                    "Anchor doesn't stay up. `journalctl -u anchor` says why".to_owned()
                }
                Some(State::Inactive) => {
                    "Anchor isn't running. Start it with `systemctl start anchor`".to_owned()
                }
                None => format!("Anchor doesn't answer: {reason}"),
            };
            (vec![line], false)
        }
    };
    lines.insert(0, heading);

    Summary { lines, healthy }
}

impl Status {
    fn describe(&self) -> (Vec<String>, bool) {
        let mut healthy = self.panel.error.is_none()
            && self.panel.answered_seconds_ago.is_some()
            && self.panel.settings_error.is_none();
        let mut lines = vec![format!("Panel: {}", self.panel.describe())];
        if let Some(error) = &self.panel.settings_error {
            lines.push(format!(
                "Settings: the panel's last change isn't applied: {error}"
            ));
        }

        lines.push(format!(
            "Listening: {}, {}",
            self.listening,
            if self.https { "HTTPS" } else { "plain HTTP" }
        ));
        if let Some(proxmox) = &self.proxmox {
            healthy &= proxmox.error.is_none();
            lines.push(match &proxmox.error {
                None => "Proxmox API: working".into(),
                Some(error) => format!("Proxmox API: {error}"),
            });
        }
        if let Some(forwards) = &self.port_forwards {
            healthy &= forwards.error.is_none();
            lines.push(match (&forwards.error, forwards.count) {
                (Some(error), _) => format!("Port forwards: {error}"),
                (None, 0) => "Port forwards: none".into(),
                (None, count) => format!("Port forwards: {count} applied"),
            });
        }
        if let Some(guests) = &self.guest_networks {
            if let Some(error) = &guests.error {
                healthy = false;
                lines.push(format!("Guest networks: {error}"));
            }
            for refused in &guests.refused {
                lines.push(format!(
                    "Guest networks: {}: {}",
                    refused.bridge, refused.reason
                ));
            }
        }

        // The admin's own rule, and nothing Anchor does fails for it.
        for guest_networks::Exposed { bridge, rule } in &self.cut_off {
            lines.push(format!(
                "NAT rules: servers on {bridge} with the Proxmox firewall on can't reach the internet, because `{rule}` doesn't name the interface they leave by. Add it, such as `-o vmbr0`"
            ));
        }

        let installed = env!("CARGO_PKG_VERSION");
        lines.push(if self.version == installed {
            format!("Anchor {installed}")
        } else {
            format!(
                "Anchor {} is running and {installed} is installed. `systemctl restart anchor` starts it",
                self.version
            )
        });

        (lines, healthy)
    }
}

impl Panel {
    fn describe(&self) -> String {
        let answered = self.answered_seconds_ago.map(ago);
        match (&self.error, answered) {
            (Some(error), Some(ago)) => format!("no answer, the last one was {ago}: {error}"),
            (Some(error), None) => format!("no answer since Anchor started: {error}"),
            (None, None) => "no answer yet, Anchor just started".into(),
            (None, Some(ago)) if self.key_pinned => {
                format!("answered {ago}, checked with its key")
            }
            (None, Some(ago)) => format!(
                "answered {ago}. Its key isn't pinned: run `anchor pin-panel-key` with the fingerprint `convoy panel-key` prints on the panel"
            ),
        }
    }
}

/// `24 seconds ago`, in the largest unit there is one of.
fn ago(seconds: u64) -> String {
    let (count, unit) = match seconds {
        0..60 => (seconds, "second"),
        60..3_600 => (seconds / 60, "minute"),
        3_600..86_400 => (seconds / 3_600, "hour"),
        _ => (seconds / 86_400, "day"),
    };

    format!("{count} {unit}{} ago", if count == 1 { "" } else { "s" })
}

/// Wait until the Anchor that was just started with the configuration at `path`
/// has had an answer from the panel, for at most `within`.
pub async fn wait_for_panel(path: &Path, within: Duration) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + within;
    loop {
        // Read each time: the first answer can bring settings that move Anchor
        // to another address.
        let config = Config::load(path)
            .await
            .map_err(|error| error.to_string())?;
        let missing = match ask(&config).await {
            Ok(status) if status.panel.answered_seconds_ago.is_some() => return Ok(()),
            Ok(Status {
                panel: Panel {
                    error: Some(error), ..
                },
                ..
            }) => return Err(error),
            Ok(_) => "the panel didn't answer in time".to_owned(),
            Err(Silence::Nothing(reason) | Silence::Other(reason)) => {
                format!("Anchor doesn't answer on this node: {reason}")
            }
        };
        if tokio::time::Instant::now() >= deadline {
            return Err(missing);
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// For `anchor health`: whether this host's Anchor is up at all.
pub async fn health(client: ClientBuilder, url: &Url) -> Result<()> {
    let response = client
        .timeout(TIMEOUT)
        .build()?
        .get(url.clone())
        .send()
        .await
        .map_err(|error| {
            Error::Unhealthy(format!("Anchor doesn't answer at {url}: {}", chain(&error)))
        })?;
    if !response.status().is_success() {
        return Err(Error::Health(response.status()));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::panel::{service::fake::FakeService, settings::testing::config};

    fn well() -> Status {
        Status {
            version: env!("CARGO_PKG_VERSION").into(),
            listening: "100.64.10.99:2115".parse().unwrap(),
            https: true,
            panel: Panel {
                answered_seconds_ago: Some(24),
                error: None,
                key_pinned: true,
                settings_error: None,
            },
            proxmox: Some(Proxmox { error: None }),
            port_forwards: Some(PortForwards {
                count: 3,
                error: None,
            }),
            guest_networks: None,
            cut_off: Vec::new(),
        }
    }

    #[test]
    fn says_that_all_is_well() {
        let (lines, healthy) = well().describe();

        assert!(healthy);
        assert_eq!(
            lines,
            [
                "Panel: answered 24 seconds ago, checked with its key",
                "Listening: 100.64.10.99:2115, HTTPS",
                "Proxmox API: working",
                "Port forwards: 3 applied",
                concat!("Anchor ", env!("CARGO_PKG_VERSION")),
            ]
        );
    }

    #[test]
    fn names_the_nat_rule_that_cuts_servers_off() {
        let mut status = well();
        status.cut_off = vec![guest_networks::Exposed {
            bridge: "vmbr1".into(),
            rule: "-A POSTROUTING -s 10.0.0.0/24 -j MASQUERADE".into(),
        }];

        let (lines, healthy) = status.describe();

        assert!(healthy);
        assert_eq!(
            lines[4],
            "NAT rules: servers on vmbr1 with the Proxmox firewall on can't reach the internet, because `-A POSTROUTING -s 10.0.0.0/24 -j MASQUERADE` doesn't name the interface they leave by. Add it, such as `-o vmbr0`"
        );
    }

    /// Each of these has the command exit with an error.
    #[test]
    fn says_what_is_wrong() {
        type Break = fn(&mut Status);
        let cases: [(Break, &str); 6] = [
            (
                |status| {
                    status.panel.answered_seconds_ago = Some(7_300);
                    status.panel.error = Some("connection refused".into());
                },
                "Panel: no answer, the last one was 2 hours ago: connection refused",
            ),
            (
                |status| {
                    status.panel.answered_seconds_ago = None;
                    status.panel.error = Some("connection refused".into());
                },
                "Panel: no answer since Anchor started: connection refused",
            ),
            (
                |status| status.panel.answered_seconds_ago = None,
                "Panel: no answer yet, Anchor just started",
            ),
            (
                |status| status.panel.settings_error = Some("the port is in use".into()),
                "Settings: the panel's last change isn't applied: the port is in use",
            ),
            (
                |status| status.proxmox.as_mut().unwrap().error = Some("HTTP 401".into()),
                "Proxmox API: HTTP 401",
            ),
            (
                |status| status.port_forwards.as_mut().unwrap().error = Some("not loaded".into()),
                "Port forwards: not loaded",
            ),
        ];

        for (break_it, expected) in cases {
            let mut status = well();
            break_it(&mut status);
            let (lines, healthy) = status.describe();
            assert!(!healthy, "{expected}");
            assert!(lines.iter().any(|line| line == expected), "{lines:?}");
        }
    }

    #[test]
    fn says_how_long_ago() {
        for (seconds, text) in [
            (0, "0 seconds ago"),
            (1, "1 second ago"),
            (59, "59 seconds ago"),
            (119, "1 minute ago"),
            (7_200, "2 hours ago"),
            (200_000, "2 days ago"),
        ] {
            assert_eq!(ago(seconds), text);
        }
    }

    /// Its first heartbeat can be under way when enrollment asks, and what the
    /// panel answers can move it to another address.
    #[tokio::test]
    async fn waits_for_the_first_answer_wherever_anchor_is() {
        async fn serve(panel: Panel) -> SocketAddr {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let router = axum::Router::new().route(
                "/api/v1/status",
                axum::routing::get(move || async move { axum::Json(Status { panel, ..well() }) }),
            );
            tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
            address
        }
        let silent = Panel {
            answered_seconds_ago: None,
            ..well().panel
        };
        let refused = Panel {
            error: Some("connection refused".into()),
            ..silent.clone()
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anchor.toml");
        let mut config = config(Mode::Agent);
        config.listen_addr = serve(silent).await;
        config.save(&path).await.unwrap();

        let within = Duration::from_secs(10);
        let waiting = tokio::spawn({
            let path = path.clone();
            async move { wait_for_panel(&path, within).await }
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!waiting.is_finished());
        config.listen_addr = serve(well().panel).await;
        config.save(&path).await.unwrap();
        assert_eq!(waiting.await.unwrap(), Ok(()));

        // A heartbeat that failed is the answer: the next is a minute away.
        config.listen_addr = serve(refused).await;
        config.save(&path).await.unwrap();
        assert_eq!(
            wait_for_panel(&path, within).await,
            Err("connection refused".into())
        );
    }

    #[tokio::test]
    async fn says_when_anchor_is_not_running() {
        let mut stopped = config(Mode::Agent);
        stopped.listen_addr = "127.0.0.1:9".parse().unwrap();

        for (state, expected) in [
            (Some(State::Inactive), "Anchor isn't running."),
            (Some(State::Activating), "Anchor doesn't stay up."),
            (Some(State::Active), "Anchor is running, but doesn't answer"),
            (None, "Anchor doesn't answer"),
        ] {
            let summary = summary(&stopped, Some("pve1"), &FakeService::new(state)).await;
            assert!(!summary.healthy);
            assert_eq!(
                summary.lines[0],
                "pve1, enrolled at https://panel.example.com"
            );
            assert!(
                summary.lines[1].starts_with(expected),
                "{:?}",
                summary.lines
            );
        }
    }
}
