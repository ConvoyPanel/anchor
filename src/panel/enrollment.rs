use std::{
    fmt::Write as _,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};

use reqwest::{StatusCode, header::ACCEPT};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    addresses,
    config::{Config, Mode, Tls, default_pve_dir, default_pve_local_dir},
    error::{Error, Result},
    panel::{
        answer::Answering,
        identity::{self, Answer, Expected, Identity, PanelKey, Pin},
        report::{self, Report},
        service::{Service, State, Systemd},
        settings, storage_paths,
    },
    pve::token::{self as pve_token, ApiToken, Pveum, SystemPveum},
    tls::{self, PanelTrust},
};

/// Where an agent serves the panel once it is enrolled, and so where the
/// panel checks for it while it handles the enrollment.
const AGENT_ADDRESS: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 2115);

/// The panel checks each address the node might have before it answers, a few
/// seconds at most for each, so this is well past the slowest reply it can
/// give.
const ENROLL_TIMEOUT: Duration = Duration::from_secs(90);

#[derive(Debug, Serialize)]
struct EnrollmentRequest {
    token: String,
    /// Ignored by the panel on the targeted path, where the mode is already
    /// recorded against the row being re-keyed. Load-bearing when the token is
    /// an enrollment key: there is no row yet to disagree with.
    mode: Mode,
    report: Report,
}

#[derive(Debug, Deserialize)]
struct EnrollmentResponse {
    config: Config,
    /// The panel's key and the certificates it vouches for, signed with the
    /// rest of the reply. Absent from an older panel.
    #[serde(default)]
    panel_identity: Option<serde_json::Value>,
    /// The node's or relay's name in the panel. Absent from an older panel.
    #[serde(default)]
    name: Option<String>,
    /// Absent when the panel did not check, as for a relay or an agent behind
    /// an address an admin set.
    #[serde(default)]
    reachability: Option<Reachability>,
}

/// Which address the panel reached this node at, from its check during
/// enrollment.
#[derive(Debug, Default, Deserialize, PartialEq, Eq)]
pub struct Reachability {
    /// The address the panel kept, or none when no address answered.
    #[serde(default)]
    pub address: Option<String>,
    /// Every address tried, in order.
    #[serde(default)]
    pub attempts: Vec<Attempt>,
    /// The next step when no address answered, in the panel's words.
    #[serde(default)]
    pub hint: Option<String>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub struct Attempt {
    pub address: String,
    /// Why this address failed, written to follow it: "didn't resolve". None
    /// when it answered.
    #[serde(default)]
    pub error: Option<String>,
}

/// What `anchor enroll` did, for the admin who ran it.
#[derive(Debug, PartialEq, Eq)]
pub struct Enrolled {
    pub mode: Mode,
    pub name: Option<String>,
    pub reachability: Option<Reachability>,
    pub service: Started,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Started {
    /// `anchor.service` is running with the new configuration.
    Running,
    /// It did not start, with systemd's reason.
    Failed(String),
    /// No systemd unit to start, as in a container.
    Manually,
}

/// What enrollment runs against: the real node, or a test's stand-ins.
pub struct Host<'a, P, S> {
    pub pveum: &'a P,
    pub service: &'a S,
    /// Where an agent answers the panel's check while it waits for the reply.
    pub answer_on: SocketAddr,
    /// `--bind-address`: the one address the agent listens on, here and once
    /// it runs. None keeps what the existing configuration says.
    pub bind_address: Option<IpAddr>,
    pub pve_local_dir: PathBuf,
    /// This node's Proxmox name, which goes in the API token's name.
    pub node: Option<String>,
    /// `--panel-key`: the fingerprint of the panel's identity key, or
    /// `first-use`. None for a panel from before panels had a key.
    pub panel_key: Option<String>,
    /// False for `--insecure-skip-tls-verify`.
    pub tls_verify: bool,
    /// `--panel-tls-sha256`, which `--panel-key` replaced: the SHA-256 of a
    /// panel certificate no public CA issued.
    pub panel_tls_sha256: Option<String>,
    /// Where `anchor.service`'s drop-ins go, or none to write none (tests).
    pub unit_dropin_dir: Option<PathBuf>,
}

/// What `anchor enroll` was asked to trust.
pub struct PanelTrustOptions {
    pub panel_key: Option<String>,
    pub tls_verify: bool,
    pub panel_tls_sha256: Option<String>,
}

pub async fn enroll(
    panel_url: Url,
    token: String,
    mode: Mode,
    path: PathBuf,
    trust: PanelTrustOptions,
    bind_address: Option<IpAddr>,
) -> Result<()> {
    let pve_local_dir = PathBuf::from(default_pve_local_dir());
    let host = Host {
        pveum: &SystemPveum::default(),
        service: &Systemd,
        answer_on: AGENT_ADDRESS,
        bind_address,
        node: report::node_name(&pve_local_dir).await,
        pve_local_dir,
        panel_key: trust.panel_key,
        tls_verify: trust.tls_verify,
        panel_tls_sha256: trust.panel_tls_sha256,
        unit_dropin_dir: Some(PathBuf::from("/etc/systemd/system/anchor.service.d")),
    };
    let enrolled = enroll_with(&host, panel_url, token, mode, path).await?;

    print!("{}", enrolled.summary());
    match enrolled.service {
        Started::Failed(reason) => Err(Error::Service(format!(
            "Anchor didn't start: {reason}. Check `journalctl -u anchor`"
        ))),
        Started::Running | Started::Manually => Ok(()),
    }
}

async fn enroll_with(
    host: &Host<'_, impl Pveum, impl Service>,
    panel_url: Url,
    token: String,
    mode: Mode,
    path: PathBuf,
) -> Result<Enrolled> {
    if mode == Mode::Relay && host.bind_address.is_some() {
        return Err(Error::Configuration(
            "--bind-address is only for an agent. A relay listens on listen_addr".into(),
        ));
    }

    // What this host was enrolled with before, if anything. Its `[agent]`
    // section is the admin's and is kept, and its token is the one this
    // enrollment replaces.
    let existing = read_existing(&path).await;

    // An agent kept off the public interface stays off it while it enrolls.
    let bind_address = host.bind_address.or_else(|| {
        existing
            .as_ref()
            .and_then(|existing| existing.agent.bind_address)
    });
    if let Some(address) = bind_address {
        check_bind_address(address).await?;
    }

    // Both checked before anything is created, so a mistyped fingerprint
    // leaves nothing behind. The certificate one is written as Anchor
    // compares it: lowercase hex, no colons.
    let legacy = match &host.panel_tls_sha256 {
        Some(value) => Some(tls::parse_sha256(value).ok_or_else(|| {
            Error::Configuration(
                "--panel-tls-sha256 must be the SHA-256 fingerprint the panel shows: 64 hex digits"
                    .into(),
            )
        })?),
        None => None,
    };
    let pin = host
        .panel_key
        .as_deref()
        .map(str::parse::<Pin>)
        .transpose()
        .map_err(|error| Error::Configuration(format!("--panel-key: {error}")))?;

    // The panel's key, checked against the pin, and the certificates it
    // vouches for. A wrong key, or a machine between this node and the panel,
    // stops enrollment here, before the token is sent.
    let fetched = match &pin {
        Some(pin) => Some(identity::fetch(&panel_url, Expected::Pin(pin)).await?),
        None => None,
    };
    let panel_url = if panel_url.scheme() == "http" {
        let landed = match &fetched {
            Some(fetched) => Some(fetched.url.clone()),
            None => identity::landing(&panel_url).await,
        };
        instead_of_plain_http(panel_url, landed).await?
    } else {
        panel_url
    };
    let endpoint = panel_url
        .join("api/anchor/enroll")
        .map_err(|error| Error::Configuration(error.to_string()))?;
    let identity = fetched.map(|fetched| (fetched.settled_key(), fetched.identity.certificates()));
    let trust = PanelTrust::new(
        identity
            .iter()
            .flat_map(|(_, certificates)| certificates)
            .filter_map(|certificate| tls::parse_sha256(&certificate.sha256))
            .chain(legacy),
    );
    let client = tls::panel_client(&trust, host.tls_verify)?
        .timeout(ENROLL_TIMEOUT)
        .build()?;
    let key = identity.as_ref().map(|(key, _)| *key);

    let answer_on = match bind_address {
        Some(address) => SocketAddr::new(address, host.answer_on.port()),
        None => host.answer_on,
    };

    // A relay is not on a Proxmox node, so it has no token to create. An agent
    // cannot do without one: the panel reaches this node's API only through it.
    let minted = match mode {
        Mode::Agent => Some(pve_token::mint(host.pveum, host.node.as_deref()).await.map_err(|error| {
            Error::Pveum(format!(
                "could not create the Proxmox API token Anchor calls this node's API with: {error}"
            ))
        })?),
        Mode::Relay => None,
    };

    let state = host.service.state().await;
    // A running service holds port 2115 and answers the panel's check itself.
    // One that is starting, or waiting to restart after a failure, would take
    // the port while enrollment holds it, so it waits until enrollment is done.
    let stopped = state == Some(State::Activating) && host.service.stop().await.is_ok();
    let answering = match mode {
        Mode::Agent if state != Some(State::Active) => {
            match Answering::start(answer_on, &host.pve_local_dir).await {
                Ok(answering) => Some(answering),
                Err(error) => {
                    eprintln!("warning: could not answer Convoy's check on {answer_on}: {error}");
                    None
                }
            }
        }
        _ => None,
    };

    // The token never leaves this host, so until it is in the configuration
    // nobody else holds it, and every failure on the way there removes it.
    let registered = register(&client, &trust, endpoint, token, mode, key.as_ref()).await;
    if let Some(answering) = answering {
        answering.close().await;
    }
    let saved = match registered {
        Ok(mut response) => {
            // The panel sends no `[agent]` settings it means to impose, and an
            // admin who turned exports or port forwards off here must not find
            // them back on after enrolling again.
            response.config.agent = existing
                .as_ref()
                .map(|existing| existing.agent.clone())
                .unwrap_or_default();
            response.config.agent.bind_address = bind_address;
            response.config.agent.proxmox_token = minted.as_ref().map(ApiToken::credential);
            // Every later request to the panel, the heartbeat above all, has
            // to trust what this one did. The list in the reply is the newer,
            // and was signed with it.
            let signed = key
                .and(response.panel_identity.clone())
                .and_then(|identity| {
                    serde_json::from_value::<Identity>(identity)
                        .ok()
                        .map(|identity| identity.certificates())
                });
            response.config.panel_key = key.map(PanelKey::to_base64);
            response.config.panel_certificates = signed
                .or_else(|| {
                    identity
                        .as_ref()
                        .map(|(_, certificates)| certificates.clone())
                })
                .unwrap_or_default();
            response.config.tls_verify = host.tls_verify;
            response.config.panel_tls_sha256 = legacy.map(hex::encode);
            save(&response.config, &path).await.map(|()| response)
        }
        Err(error) => Err(error),
    };
    let response = match saved {
        Ok(response) => response,
        Err(error) => {
            discard(host.pveum, minted.as_ref()).await;
            // Put back what was there: a service that was starting, or
            // retrying, goes on doing so with the configuration it had.
            if stopped {
                let _ = host.service.start().await;
            }
            return Err(error);
        }
    };
    let config = &response.config;

    // Both belong to whatever was enrolled here before. A refusal it recorded
    // names a revision of that installation's settings, and must not stop this
    // one's being applied.
    for stale in [
        settings::previous_path(&path),
        settings::rejected_path(&path),
    ] {
        if let Err(error) = tokio::fs::remove_file(&stale).await
            && error.kind() != std::io::ErrorKind::NotFound
        {
            eprintln!("warning: could not remove {}: {error}", stale.display());
        }
    }

    // Not fatal: the panel has already registered this node. But the first
    // start would fail, and this is the moment someone is watching.
    if config.tls == Tls::Proxmox
        && let Err(error) =
            tls::load_proxmox_certificate(Path::new(&config.agent.pve_local_dir)).await
    {
        eprintln!(
            "warning: the panel asked for HTTPS with this node's Proxmox certificate, \
             which could not be loaded, so Anchor will not start: {error}"
        );
    }

    // Only once this host is configured with the new token can the ones from
    // earlier enrollments of this host go.
    if let Some(minted) = &minted {
        let earlier = existing
            .as_ref()
            .and_then(|existing| existing.agent.proxmox_token.as_ref())
            .map(|token| token.id.as_str());
        for failure in
            pve_token::retire_previous(host.pveum, minted, host.node.as_deref(), earlier).await
        {
            eprintln!("warning: {failure}");
        }
    }

    // Before the restart, so the unit starts with the storages it needs.
    if mode == Mode::Agent
        && state.is_some()
        && let Some(dir) = &host.unit_dropin_dir
        && let Err(error) = storage_paths::sync(dir, Path::new(&default_pve_dir())).await
    {
        eprintln!(
            "warning: could not write {}: {error}. Exports from and restores onto a \
             directory storage outside /var/lib/vz will fail until it exists",
            dir.join(storage_paths::DROPIN).display()
        );
    }

    // A running service still holds the old secret, and a stopped one has
    // never run with this file. Either way it starts now.
    let service = match state {
        None => Started::Manually,
        Some(_) => match host.service.enable_and_restart().await {
            Ok(()) => Started::Running,
            Err(reason) => Started::Failed(reason),
        },
    };

    Ok(Enrolled {
        mode,
        name: response.name,
        reachability: response.reachability,
        service,
    })
}

impl Enrolled {
    /// What `anchor enroll` prints on success, one sentence to a line.
    pub fn summary(&self) -> String {
        let mut out = String::new();
        let enrolled = match (&self.mode, &self.name) {
            (Mode::Relay, Some(name)) => format!("Enrolled as relay {name}"),
            (Mode::Agent, Some(name)) => format!("Enrolled as {name}"),
            (_, None) => "Enrolled".to_owned(),
        };

        match &self.reachability {
            Some(Reachability {
                address: Some(address),
                attempts,
                ..
            }) => {
                let _ = writeln!(out, "{enrolled}.");
                let failed: Vec<String> = attempts
                    .iter()
                    .filter_map(|attempt| {
                        attempt
                            .error
                            .as_ref()
                            .map(|error| format!("{} {error}", attempt.address))
                    })
                    .collect();
                if failed.is_empty() {
                    let _ = writeln!(out, "Convoy reaches this node at {address}.");
                } else {
                    let _ = writeln!(
                        out,
                        "Convoy reaches this node at {address} ({}).",
                        failed.join("; ")
                    );
                }
            }
            Some(Reachability {
                address: None,
                attempts,
                hint,
            }) => {
                let _ = writeln!(out, "{enrolled}, but Convoy can't reach this node:");
                for attempt in attempts {
                    let error = attempt.error.as_deref().unwrap_or("didn't answer");
                    let _ = writeln!(out, "  {} {error}", attempt.address);
                }
                if let Some(hint) = hint {
                    let _ = writeln!(out, "{hint}");
                }
            }
            None => {
                let _ = writeln!(out, "{enrolled}.");
            }
        }

        match self.service {
            Started::Running => out.push_str("Anchor is running.\n"),
            Started::Manually => out.push_str("Start Anchor to connect it to Convoy.\n"),
            // The error that follows says why.
            Started::Failed(_) => {}
        }

        out
    }
}

/// Fail while nothing has been done yet, rather than when the service that is
/// left with this address doesn't start.
async fn check_bind_address(address: IpAddr) -> Result<()> {
    let Err(error) = tokio::net::TcpListener::bind((address, 0)).await else {
        return Ok(());
    };
    if error.kind() != std::io::ErrorKind::AddrNotAvailable {
        return Err(Error::Enrollment(format!(
            "can't listen on {address}: {error}"
        )));
    }

    let own: Vec<_> = addresses::own()
        .await
        .into_iter()
        .filter(|address| match address {
            IpAddr::V4(address) => !address.is_loopback(),
            IpAddr::V6(address) => !address.is_loopback() && !address.is_unicast_link_local(),
        })
        .map(|address| address.to_string())
        .collect();
    Err(Error::Enrollment(format!(
        "this node doesn't have the address {address}. Give --bind-address one of its own: {}",
        own.join(", ")
    )))
}

/// The address to use for a panel given as `http://`, where a request without
/// secrets ended up at `landed`.
///
/// The token, and the installation secret in the reply, are readable to anyone
/// between the two hosts over plain HTTP. That is fine inside the panel's
/// Docker network or over a VPN, and not across the internet.
async fn instead_of_plain_http(panel_url: Url, landed: Option<Url>) -> Result<Url> {
    if let Some(landed) = landed.filter(|landed| landed.scheme() == "https") {
        let secure = identity::site(&landed);
        // Whoever can answer for http:// can send anybody anywhere.
        if landed.host() != panel_url.host() {
            return Err(Error::Enrollment(format!(
                "{} redirects to {secure}. If that is your panel, run the command again with --panel-url {secure}",
                identity::site(&panel_url)
            )));
        }
        println!("{} uses HTTPS. Using {secure}.", identity::site(&panel_url));
        return Url::parse(&secure).map_err(|error| Error::Configuration(error.to_string()));
    }

    let host = panel_url.host_str().unwrap_or_default();
    let port = panel_url.port_or_known_default().unwrap_or(80);
    // Without the brackets of an IPv6 address. A name that isn't found fails
    // at the request, which says so.
    let public = tokio::net::lookup_host((host.trim_matches(['[', ']']), port))
        .await
        .into_iter()
        .flatten()
        .map(|address| address.ip())
        .find(|address| !addresses::is_private(*address));
    match public {
        Some(address) => Err(Error::Enrollment(format!(
            "Anchor doesn't send the token to {} over plain HTTP, because {address} is a public address. Set the panel up with HTTPS, then run the command again with https://",
            identity::site(&panel_url)
        ))),
        None => Ok(panel_url),
    }
}

/// Ask the panel to enroll this host, and hand back its answer: only if
/// `key` signed it, when there is a key.
async fn register(
    client: &reqwest::Client,
    trust: &PanelTrust,
    endpoint: Url,
    token: String,
    mode: Mode,
    key: Option<&PanelKey>,
) -> Result<EnrollmentResponse> {
    let address = endpoint.clone();
    let request = client
        .post(endpoint)
        // Or a refusal comes back as a page, or as a redirect to one.
        .header(ACCEPT, "application/json")
        .json(&EnrollmentRequest {
            token,
            mode,
            report: Report::gather(mode).await,
        });
    trust.take_refusal();
    let answer = identity::exchange(request, key.map(PanelKey::id).as_deref())
        .await
        .map_err(|error| match trust.take_refusal() {
            Some(refused) => Error::PanelIdentity(format!(
                "{refused}. Behind a proxy with its own certificate, add that certificate's SHA-256 to ANCHOR_VOUCHED_CERTIFICATES on the panel. Nothing was written"
            )),
            None => Error::Http(error),
        })?;

    if let Some(key) = key {
        answer.verify(key).map_err(|refusal| {
            Error::PanelIdentity(format!(
                "refused the panel's reply to enrollment: {refusal}. It has to be signed with the pinned key {}. Nothing was written",
                key.fingerprint()
            ))
        })?;
    }

    if answer.status != StatusCode::OK {
        return Err(Error::Enrollment(refusal(&answer, &address)));
    }

    read_reply(&answer.body, &address)
}

/// Why the panel didn't enroll this host, and what to do about it.
fn refusal(answer: &Answer, address: &Url) -> String {
    let message = answer.message().filter(|message| !message.is_empty());
    match (answer.status, message) {
        (StatusCode::TOO_MANY_REQUESTS, _) => {
            "the panel has had too many enrollment attempts from this address. Wait a minute, then run the command again".into()
        }
        (StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED, _) => {
            identity::no_panel(address, answer.status)
        }
        // The panel's own words where it has any: "this key does not admit an
        // agent" is the whole answer.
        (_, Some(message)) if message.contains("expired") => format!(
            "the panel refused: {}. A token works once. Get a new command in Convoy: on the node's Settings page, on Relays, or under Add node",
            message.trim_end_matches('.')
        ),
        (status, Some(message)) if !status.is_server_error() => {
            format!("the panel refused: {message}")
        }
        (status, _) => format!(
            "the panel could not enroll this host (HTTP {}). Its log says why",
            status.as_u16()
        ),
    }
}

/// The panel's answer to an enrollment it accepted. serde's own error says
/// only "invalid type: null, expected a string at line 1 column 123", which
/// names neither the panel nor the field, so this says which.
fn read_reply(body: &[u8], address: &Url) -> Result<EnrollmentResponse> {
    let mut reply = serde_json::Deserializer::from_slice(body);
    serde_path_to_error::deserialize(&mut reply).map_err(|error| {
        let path = error.path().to_string();
        let inner = error.into_inner();
        Error::PanelReply(if inner.is_data() && path != "." {
            format!(
                "the panel accepted the enrollment, but its reply has a {path} this Anchor ({}) can't read: {inner}. If the panel and Anchor are on matching releases, report this to the Convoy team with this message. Nothing was written",
                env!("CARGO_PKG_VERSION")
            )
        } else {
            format!(
                "the panel accepted the enrollment, but its reply from {address} isn't the JSON Anchor expects: {inner}. Check that --panel-url is the panel's address. Nothing was written"
            )
        })
    })
}

/// The configuration already at `path`, read without validating it: an
/// enrollment is often how a broken one gets replaced, and all this needs from
/// it is the `[agent]` section and the token.
async fn read_existing(path: &Path) -> Option<Config> {
    let contents = tokio::fs::read_to_string(path).await.ok()?;
    toml::from_str(&contents).ok()
}

async fn save(config: &Config, path: &Path) -> Result<()> {
    config.validate()?;
    if path.parent().is_none() {
        return Err(Error::Configuration(
            "configuration path has no parent".into(),
        ));
    }

    config.save(path).await
}

/// Removes a token no configuration holds, so a failed enrollment does not
/// leave a root token behind on the node.
async fn discard(pveum: &impl Pveum, minted: Option<&ApiToken>) {
    let Some(minted) = minted else {
        return;
    };

    if let Err(error) = pve_token::revoke(pveum, minted).await {
        eprintln!(
            "warning: could not remove the API token {} this enrollment created: {error}. \
             Remove it with `pveum user token remove root@pam {}`",
            minted.id,
            minted.name()
        );
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::{Json, Router, http::StatusCode, routing::post};
    use serde_json::{Value, json};

    use super::*;
    use crate::{
        config::ProxmoxToken,
        panel::{
            answer::testing::fetch,
            identity::testing::{FakePanel, Seen, SigningKey},
            service::fake::FakeService,
        },
        pve::token::fake::{FakePveum, added},
        tls::testing::{Ca, self_signed},
    };

    /// A host with no Proxmox certificate, so an agent's check listener does
    /// not start and the tests that are not about it need no port.
    fn host<'a, P: Pveum>(pveum: &'a P, service: &'a FakeService) -> Host<'a, P, FakeService> {
        Host {
            pveum,
            service,
            answer_on: "127.0.0.1:0".parse().unwrap(),
            bind_address: None,
            pve_local_dir: PathBuf::from("/nonexistent/pve/local"),
            node: Some("pve1".into()),
            panel_key: None,
            tls_verify: true,
            panel_tls_sha256: None,
            unit_dropin_dir: None,
        }
    }

    const SECRET: &str = "0b5fd8ae-6a3c-4f0e-9b1d-2c7e8f4a5d6b";

    /// A panel that answers every enrollment with `status` and `body`, and
    /// keeps the request it was sent.
    async fn panel(status: StatusCode, body: Value) -> (Url, Arc<Mutex<Option<Value>>>) {
        let seen = Arc::new(Mutex::new(None));
        let router = Router::new().route(
            "/api/anchor/enroll",
            post({
                let seen = Arc::clone(&seen);
                move |Json(request): Json<Value>| async move {
                    *seen.lock().unwrap() = Some(request);
                    (status, Json(body))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        (Url::parse(&format!("http://{address}/")).unwrap(), seen)
    }

    fn accepted(mode: Mode) -> Value {
        json!({
            "config": {
                "mode": mode,
                "installation_id": "anchor_1",
                "secret": "12345678901234567890123456789012",
                "panel_url": "https://panel.example.com",
            }
        })
    }

    /// A node with one token from an earlier enrollment and one an admin made.
    fn node(args: &[&str]) -> Result<String> {
        match args[2] {
            "add" => Ok(added(args, SECRET)),
            "list" => Ok(
                r#"[{"expire":0,"privsep":0,"tokenid":"convoy-anchor-0badf00d"},{"comment":"Convoy panel","expire":0,"privsep":0,"tokenid":"convoy"}]"#
                    .to_owned(),
            ),
            _ => Ok(String::new()),
        }
    }

    fn minted_name(pveum: &FakePveum<impl Fn(&[&str]) -> Result<String>>) -> String {
        pveum.calls()[0].split(' ').nth(4).unwrap().to_owned()
    }

    #[tokio::test]
    async fn keeps_the_panel_certificate_pin_for_later_requests() {
        let (url, _) = panel(StatusCode::OK, accepted(Mode::Agent)).await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anchor.toml");
        let pveum = FakePveum::new(node);
        let service = FakeService::new(None);
        let mut host = host(&pveum, &service);
        // As `openssl x509 -fingerprint -sha256` writes it.
        host.panel_tls_sha256 = Some("AB:".repeat(31) + "AB");

        enroll_with(&host, url, "key".into(), Mode::Agent, path.clone())
            .await
            .unwrap();

        assert_eq!(
            Config::load(&path).await.unwrap().panel_tls_sha256,
            Some("ab".repeat(32))
        );
    }

    #[tokio::test]
    async fn refuses_a_mistyped_pin_before_it_makes_a_token() {
        let (url, seen) = panel(StatusCode::OK, accepted(Mode::Agent)).await;
        let dir = tempfile::tempdir().unwrap();
        let pveum = FakePveum::new(node);
        let service = FakeService::new(None);
        let mut host = host(&pveum, &service);
        host.panel_tls_sha256 = Some("abcd".into());

        let error = enroll_with(
            &host,
            url,
            "key".into(),
            Mode::Agent,
            dir.path().join("anchor.toml"),
        )
        .await
        .unwrap_err();

        assert!(error.to_string().contains("--panel-tls-sha256"));
        assert!(pveum.calls().is_empty());
        assert!(seen.lock().unwrap().is_none());
    }

    /// A panel with the old test key that vouches for `certificates` and
    /// accepts the enrollment.
    fn keyed_panel(mode: Mode, certificates: Vec<String>) -> FakePanel {
        let panel = FakePanel::signed_by(Some(SigningKey::old()));
        panel.set(|panel| {
            panel.enroll = accepted(mode);
            panel.certificates = certificates;
        });
        panel
    }

    fn header(seen: &Seen, name: &str) -> Option<String> {
        seen.headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    }

    #[tokio::test]
    async fn pins_the_panel_key_it_was_given() {
        let fake = keyed_panel(Mode::Agent, vec!["ab".repeat(32)]);
        let url = fake.serve_http().await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anchor.toml");
        let pveum = FakePveum::new(node);
        let service = FakeService::new(None);
        let mut host = host(&pveum, &service);
        let old = SigningKey::old().public();
        host.panel_key = Some(old.fingerprint());

        enroll_with(&host, url, "key".into(), Mode::Agent, path.clone())
            .await
            .unwrap();

        let config = Config::load(&path).await.unwrap();
        assert_eq!(config.pinned_key(), Some(old));
        assert_eq!(config.panel_certificates[0].sha256, "ab".repeat(32));
        assert!(config.tls_verify);
        assert_eq!(config.panel_tls_sha256, None);

        let requests = fake.requests();
        assert_eq!(requests.len(), 2);
        // The identity first, with nothing in it but the nonce and key id.
        assert_eq!(requests[0].method, axum::http::Method::GET);
        assert_eq!(requests[0].path, "/api/anchor/identity");
        assert_eq!(header(&requests[0], "convoy-panel-key"), Some(old.id()));
        assert!(header(&requests[0], "convoy-nonce").is_some());
        assert!(header(&requests[0], "authorization").is_none());
        assert_eq!(requests[0].body, Value::Null);
        // Then the enrollment, naming the key.
        assert_eq!(requests[1].path, "/api/anchor/enroll");
        assert_eq!(header(&requests[1], "convoy-panel-key"), Some(old.id()));
        assert_eq!(requests[1].body["token"], "key");
        assert!(
            requests[1].body["report"]["capabilities"]
                .as_array()
                .unwrap()
                .contains(&json!("panel.identity"))
        );
    }

    #[tokio::test]
    async fn refuses_a_panel_with_another_key_before_it_makes_a_token() {
        let fake = FakePanel::signed_by(Some(SigningKey::next()));
        fake.set(|panel| panel.enroll = accepted(Mode::Agent));
        let url = fake.serve_http().await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anchor.toml");
        let pveum = FakePveum::new(node);
        let service = FakeService::new(None);
        let mut host = host(&pveum, &service);
        host.panel_key = Some(SigningKey::old().public().fingerprint());

        let error = enroll_with(&host, url, "key".into(), Mode::Agent, path.clone())
            .await
            .unwrap_err();

        assert!(
            error
                .to_string()
                .contains(&SigningKey::next().public().fingerprint()),
            "{error}"
        );
        assert!(pveum.calls().is_empty());
        assert!(fake.requests_to("/api/anchor/enroll").is_empty());
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn refuses_an_enrollment_reply_the_key_did_not_sign() {
        for signer in [None, Some(SigningKey::next())] {
            let fake = keyed_panel(Mode::Agent, Vec::new());
            fake.set(|panel| panel.signers = vec![("/api/anchor/enroll", signer)]);
            let url = fake.serve_http().await;
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("anchor.toml");
            let pveum = FakePveum::new(node);
            let service = FakeService::new(None);
            let mut host = host(&pveum, &service);
            host.panel_key = Some(SigningKey::old().public().fingerprint());

            let error = enroll_with(&host, url, "key".into(), Mode::Agent, path.clone())
                .await
                .unwrap_err();

            assert!(error.to_string().contains("Nothing was written"), "{error}");
            assert!(!path.exists());
            let name = minted_name(&pveum);
            assert_eq!(
                pveum.calls()[1..],
                [format!("user token remove root@pam {name}")]
            );
        }
    }

    /// The bundled relay's link to the panel never leaves the host, so it
    /// pins whatever key the panel presents.
    #[tokio::test]
    async fn first_use_pins_the_key_the_panel_presents() {
        let fake = keyed_panel(Mode::Relay, Vec::new());
        let url = fake.serve_http().await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anchor.toml");
        let pveum = FakePveum::new(node);
        let service = FakeService::new(None);
        let mut host = host(&pveum, &service);
        host.panel_key = Some("first-use".into());

        enroll_with(&host, url, "key".into(), Mode::Relay, path.clone())
            .await
            .unwrap();

        assert_eq!(
            Config::load(&path).await.unwrap().pinned_key(),
            Some(SigningKey::old().public())
        );
        assert!(header(&fake.requests()[0], "convoy-panel-key").is_none());
    }

    #[tokio::test]
    async fn trusts_a_certificate_the_panels_key_vouches_for() {
        tls::install_default_provider();
        let leaf = self_signed(&["127.0.0.1"]);
        let fake = keyed_panel(Mode::Agent, vec![leaf.sha256()]);
        let url = fake.serve_https(&leaf, "127.0.0.1").await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anchor.toml");
        let pveum = FakePveum::new(node);
        let service = FakeService::new(None);
        let mut host = host(&pveum, &service);
        host.panel_key = Some(SigningKey::old().public().fingerprint());

        enroll_with(&host, url, "key".into(), Mode::Agent, path.clone())
            .await
            .unwrap();

        assert_eq!(
            Config::load(&path).await.unwrap().panel_certificates[0].sha256,
            leaf.sha256()
        );
    }

    /// The token is only sent over a connection the panel's key vouched for.
    #[tokio::test]
    async fn refuses_a_certificate_the_panels_key_does_not_vouch_for() {
        tls::install_default_provider();
        let leaf = self_signed(&["127.0.0.1"]);
        let fake = keyed_panel(Mode::Agent, vec!["ab".repeat(32)]);
        let url = fake.serve_https(&leaf, "127.0.0.1").await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anchor.toml");
        let pveum = FakePveum::new(node);
        let service = FakeService::new(None);
        let mut host = host(&pveum, &service);
        host.panel_key = Some(SigningKey::old().public().fingerprint());

        let error = enroll_with(&host, url, "key".into(), Mode::Agent, path.clone())
            .await
            .unwrap_err();

        assert!(
            error.to_string().contains("ANCHOR_VOUCHED_CERTIFICATES"),
            "{error}"
        );
        assert!(error.to_string().contains(&leaf.sha256()), "{error}");
        assert!(fake.requests_to("/api/anchor/enroll").is_empty());
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn insecure_skip_tls_verify_takes_any_certificate_and_writes_it_down() {
        tls::install_default_provider();
        let leaf = self_signed(&["127.0.0.1"]);
        let fake = keyed_panel(Mode::Agent, Vec::new());
        let url = fake.serve_https(&leaf, "127.0.0.1").await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anchor.toml");
        let pveum = FakePveum::new(node);
        let service = FakeService::new(None);
        let mut host = host(&pveum, &service);
        host.panel_key = Some(SigningKey::old().public().fingerprint());
        host.tls_verify = false;

        enroll_with(&host, url, "key".into(), Mode::Agent, path.clone())
            .await
            .unwrap();

        let config = Config::load(&path).await.unwrap();
        assert!(!config.tls_verify);
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .contains("tls_verify = false")
        );
        assert_eq!(config.pinned_key(), Some(SigningKey::old().public()));
    }

    #[tokio::test]
    async fn refuses_a_mistyped_panel_key_before_it_makes_a_token() {
        let fake = keyed_panel(Mode::Agent, Vec::new());
        let url = fake.serve_http().await;
        let dir = tempfile::tempdir().unwrap();
        let pveum = FakePveum::new(node);
        let service = FakeService::new(None);
        let mut host = host(&pveum, &service);
        // The fingerprint without its `sha256:`, as a certificate pin was.
        host.panel_key = Some(hex::encode(SigningKey::old().public().digest()));

        let error = enroll_with(
            &host,
            url,
            "key".into(),
            Mode::Agent,
            dir.path().join("anchor.toml"),
        )
        .await
        .unwrap_err();

        assert!(error.to_string().contains("--panel-key"), "{error}");
        assert!(pveum.calls().is_empty());
        assert!(fake.requests().is_empty());
    }

    #[tokio::test]
    async fn keeps_a_new_token_and_leaves_tokens_it_did_not_hold() {
        let (url, seen) = panel(StatusCode::OK, accepted(Mode::Agent)).await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anchor.toml");
        let pveum = FakePveum::new(node);

        enroll_with(
            &host(&pveum, &FakeService::new(None)),
            url,
            "key".into(),
            Mode::Agent,
            path.clone(),
        )
        .await
        .unwrap();

        let name = minted_name(&pveum);
        let token = Config::load(&path).await.unwrap().agent.proxmox_token;
        assert_eq!(
            token,
            Some(ProxmoxToken {
                id: format!("root@pam!{name}"),
                secret: SECRET.into(),
            })
        );
        // The panel is told the agent can carry its API calls, and never
        // sees the secret.
        let request = seen.lock().unwrap().take().unwrap();
        assert!(!request.to_string().contains(SECRET));
        assert!(
            request["report"]["capabilities"]
                .as_array()
                .unwrap()
                .contains(&json!("pve.proxy"))
        );
        // The admin's own `convoy` token is never touched, and nor is
        // `convoy-anchor-0badf00d`: this host's configuration never held it,
        // so it may be another node's.
        assert_eq!(
            pveum.calls()[1..],
            ["user token list root@pam --output-format json"]
        );
    }

    /// Enrolling again replaces the token the configuration held, and keeps
    /// the admin's `[agent]` settings.
    #[tokio::test]
    async fn enrolling_again_retires_the_held_token_and_keeps_agent_settings() {
        let (url, _) = panel(StatusCode::OK, accepted(Mode::Agent)).await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anchor.toml");
        tokio::fs::write(
            &path,
            "mode = \"agent\"\n\
             installation_id = \"anchor_0\"\n\
             secret = \"00000000000000000000000000000000\"\n\
             panel_url = \"https://old.example.com\"\n\
             [agent]\n\
             exports_enabled = false\n\
             port_forwards_enabled = false\n\
             [agent.proxmox_token]\n\
             id = \"root@pam!convoy-anchor-0badf00d\"\n\
             secret = \"old\"\n",
        )
        .await
        .unwrap();
        let pveum = FakePveum::new(node);

        enroll_with(
            &host(&pveum, &FakeService::new(None)),
            url,
            "key".into(),
            Mode::Agent,
            path.clone(),
        )
        .await
        .unwrap();

        let config = Config::load(&path).await.unwrap();
        assert_eq!(config.installation_id, "anchor_1");
        assert!(!config.agent.exports_enabled);
        assert!(!config.agent.port_forwards_enabled);
        assert_eq!(
            config.agent.proxmox_token.unwrap().id,
            format!("root@pam!{}", minted_name(&pveum))
        );
        assert_eq!(
            pveum.calls()[1..],
            [
                "user token list root@pam --output-format json",
                "user token remove root@pam convoy-anchor-0badf00d",
            ]
        );
    }

    #[tokio::test]
    async fn removes_the_new_token_when_the_panel_refuses() {
        let (url, _) = panel(
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({ "message": "this key has expired" }),
        )
        .await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anchor.toml");
        let pveum = FakePveum::new(node);

        let error = enroll_with(
            &host(&pveum, &FakeService::new(None)),
            url,
            "key".into(),
            Mode::Agent,
            path.clone(),
        )
        .await
        .unwrap_err();

        assert!(
            error.to_string().contains("this key has expired"),
            "{error}"
        );
        assert!(error.to_string().contains("Get a new command"), "{error}");
        assert!(!error.to_string().contains(SECRET));
        assert!(!path.exists());
        let name = minted_name(&pveum);
        assert_eq!(
            pveum.calls()[1..],
            [format!("user token remove root@pam {name}")]
        );
    }

    /// Each is a page in the panel's words, or a server's that isn't one.
    #[tokio::test]
    async fn says_what_to_do_about_a_refusal() {
        for (status, body, expected) in [
            (
                StatusCode::TOO_MANY_REQUESTS,
                json!({ "message": "Too Many Attempts." }),
                "Wait a minute",
            ),
            (
                StatusCode::NOT_FOUND,
                json!({ "message": "The route could not be found." }),
                "no Convoy panel at http://127.0.0.1",
            ),
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({ "message": "This key doesn't admit an agent." }),
                "the panel refused: This key doesn't admit an agent.",
            ),
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "message": "Server Error" }),
                "HTTP 500",
            ),
        ] {
            let (url, _) = panel(status, body).await;
            let dir = tempfile::tempdir().unwrap();

            let error = enroll_with(
                &host(&FakePveum::new(node), &FakeService::new(None)),
                url,
                "key".into(),
                Mode::Agent,
                dir.path().join("anchor.toml"),
            )
            .await
            .unwrap_err()
            .to_string();

            assert!(error.contains(expected), "{error}");
            assert!(!error.contains("configuration error"), "{error}");
        }
    }

    #[tokio::test]
    async fn asks_the_panel_for_json() {
        let fake = keyed_panel(Mode::Agent, Vec::new());
        let url = fake.serve_http().await;
        let dir = tempfile::tempdir().unwrap();
        let pveum = FakePveum::new(node);
        let service = FakeService::new(None);
        let mut host = host(&pveum, &service);
        host.panel_key = Some(SigningKey::old().public().fingerprint());

        enroll_with(
            &host,
            url,
            "key".into(),
            Mode::Agent,
            dir.path().join("anchor.toml"),
        )
        .await
        .unwrap();

        let enroll = &fake.requests_to("/api/anchor/enroll")[0];
        assert_eq!(
            header(enroll, "accept").as_deref(),
            Some("application/json")
        );
    }

    /// Typed without a certificate, or with http:// out of habit.
    #[tokio::test]
    async fn the_token_does_not_cross_the_internet_in_clear() {
        let url = |url: &str| Url::parse(url).unwrap();

        // The panel redirects to HTTPS on its own name.
        assert_eq!(
            instead_of_plain_http(
                url("http://panel.example.com"),
                Some(url("https://panel.example.com/api/anchor/identity")),
            )
            .await
            .unwrap(),
            url("https://panel.example.com/")
        );
        // To another name, only the admin can say whether that's the panel.
        let error = instead_of_plain_http(
            url("http://panel.example.com"),
            Some(url("https://evil.example.net/api/anchor/identity")),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("https://evil.example.net"));

        for public in ["http://203.0.113.7", "http://[2001:db8::7]:8080"] {
            for landed in [None, Some(url(public))] {
                let error = instead_of_plain_http(url(public), landed)
                    .await
                    .unwrap_err();
                assert!(error.to_string().contains("plain HTTP"), "{error}");
            }
        }
        for private in [
            "http://10.0.0.2:8081",
            "http://100.64.0.7",
            "http://localhost",
        ] {
            assert_eq!(
                instead_of_plain_http(url(private), Some(url(private)))
                    .await
                    .unwrap(),
                url(private)
            );
        }
    }

    #[tokio::test]
    async fn refuses_an_address_the_node_does_not_have_before_anything_else() {
        let fake = keyed_panel(Mode::Agent, Vec::new());
        let url = fake.serve_http().await;
        let dir = tempfile::tempdir().unwrap();
        let pveum = FakePveum::new(node);
        let service = FakeService::new(None);
        let mut host = host(&pveum, &service);
        host.bind_address = Some("203.0.113.99".parse().unwrap());

        let error = enroll_with(
            &host,
            url,
            "key".into(),
            Mode::Agent,
            dir.path().join("anchor.toml"),
        )
        .await
        .unwrap_err();

        assert!(error.to_string().contains("203.0.113.99"), "{error}");
        assert!(fake.requests().is_empty());
        assert!(pveum.calls().is_empty());
    }

    #[tokio::test]
    async fn names_the_field_it_cannot_read_in_the_panels_reply() {
        let mut reply = accepted(Mode::Agent);
        reply["config"]["installation_id"] = Value::Null;
        let (url, _) = panel(StatusCode::OK, reply).await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anchor.toml");
        let pveum = FakePveum::new(node);

        let error = enroll_with(
            &host(&pveum, &FakeService::new(None)),
            url,
            "key".into(),
            Mode::Agent,
            path.clone(),
        )
        .await
        .unwrap_err()
        .to_string();

        assert!(error.contains("config.installation_id"), "{error}");
        assert!(error.contains("invalid type: null"), "{error}");
        assert!(error.contains(env!("CARGO_PKG_VERSION")), "{error}");
        assert!(error.ends_with("Nothing was written"), "{error}");
        assert!(!path.exists());
        let name = minted_name(&pveum);
        assert_eq!(
            pveum.calls()[1..],
            [format!("user token remove root@pam {name}")]
        );
    }

    #[test]
    fn says_a_reply_that_is_not_json_may_be_the_wrong_address() {
        let address = Url::parse("https://panel.example.com/api/anchor/enroll").unwrap();

        let error = read_reply(b"<!doctype html><title>Welcome</title>", &address)
            .unwrap_err()
            .to_string();

        assert!(
            error.contains("https://panel.example.com/api/anchor/enroll"),
            "{error}"
        );
        assert!(error.contains("--panel-url"), "{error}");
        assert!(!error.contains("matching releases"), "{error}");
    }

    #[tokio::test]
    async fn removes_the_new_token_when_the_panel_cannot_be_reached() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        drop(listener);
        let dir = tempfile::tempdir().unwrap();
        let pveum = FakePveum::new(node);

        enroll_with(
            &host(&pveum, &FakeService::new(None)),
            url,
            "key".into(),
            Mode::Agent,
            dir.path().join("anchor.toml"),
        )
        .await
        .unwrap_err();

        let name = minted_name(&pveum);
        assert_eq!(
            pveum.calls()[1..],
            [format!("user token remove root@pam {name}")]
        );
    }

    /// Without a token the panel could not manage the node at all, so the
    /// agent does not ask to be enrolled.
    #[tokio::test]
    async fn an_agent_does_not_enroll_without_a_token() {
        let (url, seen) = panel(StatusCode::OK, accepted(Mode::Agent)).await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anchor.toml");
        let pveum = FakePveum::new(|_: &[&str]| {
            Err(Error::Pveum("could not execute /usr/sbin/pveum".into()))
        });

        let error = enroll_with(
            &host(&pveum, &FakeService::new(None)),
            url,
            "key".into(),
            Mode::Agent,
            path.clone(),
        )
        .await
        .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("could not execute /usr/sbin/pveum"),
            "{error}"
        );
        assert!(seen.lock().unwrap().is_none());
        assert!(!path.exists());
        assert_eq!(pveum.calls().len(), 1);
    }

    /// The panel accepted, but the file could not be written, so nothing holds
    /// the new token and it goes.
    #[tokio::test]
    async fn removes_the_new_token_when_the_configuration_is_refused() {
        let (url, _) = panel(
            StatusCode::OK,
            json!({ "config": { "mode": "agent", "installation_id": "anchor_1", "secret": "short", "panel_url": "https://panel.example.com" } }),
        )
        .await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anchor.toml");
        let pveum = FakePveum::new(node);

        enroll_with(
            &host(&pveum, &FakeService::new(None)),
            url,
            "key".into(),
            Mode::Agent,
            path.clone(),
        )
        .await
        .unwrap_err();

        assert!(!path.exists());
        let name = minted_name(&pveum);
        assert_eq!(
            pveum.calls()[1..],
            [format!("user token remove root@pam {name}")]
        );
    }

    /// A current panel hands a new agent the HTTPS listener and the revision
    /// of the settings it holds. Both have to survive the trip into the file
    /// and back out of it.
    #[tokio::test]
    async fn writes_the_listener_and_revision_the_panel_chose() {
        let (url, seen) = panel(
            StatusCode::OK,
            json!({
                "config": {
                    "mode": "agent",
                    "listen_addr": "0.0.0.0:2115",
                    "installation_id": "anchor_1",
                    "secret": "12345678901234567890123456789012",
                    "panel_url": "https://panel.example.com/",
                    "tls": "proxmox",
                    "revision": "7f3c2a",
                }
            }),
        )
        .await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anchor.toml");
        // Left behind by an earlier installation on this host.
        std::fs::write(settings::previous_path(&path), "stale").unwrap();
        std::fs::write(
            settings::rejected_path(&path),
            r#"{"revision":"7f3c2a","message":"stale"}"#,
        )
        .unwrap();

        enroll_with(
            &host(&FakePveum::new(node), &FakeService::new(None)),
            url,
            "key".into(),
            Mode::Agent,
            path.clone(),
        )
        .await
        .unwrap();

        let written = Config::load(&path).await.unwrap();
        assert_eq!(written.tls, Tls::Proxmox);
        assert_eq!(written.revision.as_deref(), Some("7f3c2a"));
        assert_eq!(written.listen_addr, "0.0.0.0:2115".parse().unwrap());
        assert!(!settings::previous_path(&path).exists());
        assert!(!settings::rejected_path(&path).exists());
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        let request = seen.lock().unwrap().take().unwrap();
        assert!(
            request["report"]["capabilities"]
                .as_array()
                .unwrap()
                .contains(&json!("config.remote"))
        );
    }

    /// A file from a panel that knows nothing of either still loads, as the
    /// plain listener it always was.
    #[tokio::test]
    async fn an_older_panels_configuration_is_plain_http() {
        let (url, _) = panel(StatusCode::OK, accepted(Mode::Agent)).await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anchor.toml");

        enroll_with(
            &host(&FakePveum::new(node), &FakeService::new(None)),
            url,
            "key".into(),
            Mode::Agent,
            path.clone(),
        )
        .await
        .unwrap();

        let contents = std::fs::read_to_string(&path).unwrap();
        assert!(!contents.contains("revision"), "{contents}");
        let written = Config::load(&path).await.unwrap();
        assert_eq!(written.tls, Tls::Off);
        assert_eq!(written.revision, None);
    }

    #[tokio::test]
    async fn a_relay_never_creates_a_token() {
        let (url, seen) = panel(StatusCode::OK, accepted(Mode::Relay)).await;
        let dir = tempfile::tempdir().unwrap();
        let pveum = FakePveum::new(node);

        enroll_with(
            &host(&pveum, &FakeService::new(None)),
            url,
            "key".into(),
            Mode::Relay,
            dir.path().join("anchor.toml"),
        )
        .await
        .unwrap();

        let request = seen.lock().unwrap().take().unwrap();
        assert!(
            !request["report"]["capabilities"]
                .as_array()
                .unwrap()
                .contains(&json!("pve.proxy"))
        );
        assert!(pveum.calls().is_empty());
    }

    /// A port nothing is listening on, for a check listener a test has to
    /// know the address of.
    fn free_port() -> SocketAddr {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
    }

    /// A panel that checks `/health` on `probe` before it answers with
    /// `body`, and keeps what the check got back.
    async fn checking_panel(
        probe: SocketAddr,
        ca: String,
        body: Value,
    ) -> (Url, Arc<Mutex<Option<String>>>) {
        let checked = Arc::new(Mutex::new(None));
        let router = Router::new().route(
            "/api/anchor/enroll",
            post({
                let checked = Arc::clone(&checked);
                move |Json(_): Json<Value>| async move {
                    let response = fetch(probe, &ca, "GET /health HTTP/1.1\r\nhost: pve1\r\n\r\n")
                        .await
                        .unwrap_or_else(|error| format!("failed: {error}"));
                    *checked.lock().unwrap() = Some(response);
                    (StatusCode::OK, Json(body))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        (Url::parse(&format!("http://{address}/")).unwrap(), checked)
    }

    fn reached(mode: Mode) -> Value {
        let mut body = accepted(mode);
        body["name"] = json!("pve1");
        body["reachability"] = json!({
            "address": "203.0.113.7",
            "attempts": [
                { "address": "pve1", "error": "didn't resolve" },
                { "address": "203.0.113.7", "error": null },
            ],
        });
        body
    }

    #[tokio::test]
    async fn answers_the_panels_check_while_it_enrolls() {
        tls::install_default_provider();
        let pve = tempfile::tempdir().unwrap();
        let ca = Ca::new("PVE Cluster Manager CA");
        ca.issue(&["pve1"]).install(pve.path(), "pve-ssl");
        let probe = free_port();
        let (url, checked) = checking_panel(probe, ca.pem.clone(), reached(Mode::Agent)).await;
        let dir = tempfile::tempdir().unwrap();
        let service = FakeService::new(Some(State::Inactive));
        let pveum = FakePveum::new(node);

        let enrolled = enroll_with(
            &Host {
                pveum: &pveum,
                service: &service,
                answer_on: probe,
                bind_address: None,
                pve_local_dir: pve.path().to_path_buf(),
                node: Some("pve1".into()),
                panel_key: None,
                tls_verify: true,
                panel_tls_sha256: None,
                unit_dropin_dir: None,
            },
            url,
            "key".into(),
            Mode::Agent,
            dir.path().join("anchor.toml"),
        )
        .await
        .unwrap();

        let checked = checked.lock().unwrap().take().unwrap();
        assert!(checked.starts_with("HTTP/1.1 200 OK"), "{checked}");
        // Closed again, for the service to bind.
        std::net::TcpListener::bind(probe).unwrap();
        assert_eq!(service.calls(), ["restart"]);
        assert_eq!(enrolled.service, Started::Running);
        assert_eq!(
            enrolled.reachability.unwrap().address.as_deref(),
            Some("203.0.113.7")
        );
    }

    /// With `--bind-address` nothing listens anywhere else, not even while
    /// the panel checks, and enrolling again without the flag keeps it.
    #[tokio::test]
    async fn an_agent_kept_to_one_address_stays_on_it() {
        tls::install_default_provider();
        let pve = tempfile::tempdir().unwrap();
        let ca = Ca::new("PVE Cluster Manager CA");
        ca.issue(&["pve1"]).install(pve.path(), "pve-ssl");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anchor.toml");
        let address: IpAddr = "127.0.0.2".parse().unwrap();

        for flag in [Some(address), None] {
            let elsewhere = free_port();
            let probe = SocketAddr::new(address, elsewhere.port());
            let (url, checked) = checking_panel(probe, ca.pem.clone(), reached(Mode::Agent)).await;
            let service = FakeService::new(Some(State::Inactive));
            let pveum = FakePveum::new(node);
            let mut host = host(&pveum, &service);
            host.answer_on = elsewhere;
            host.bind_address = flag;
            host.pve_local_dir = pve.path().to_path_buf();

            enroll_with(&host, url, "key".into(), Mode::Agent, path.clone())
                .await
                .unwrap();

            let checked = checked.lock().unwrap().take().unwrap();
            assert!(checked.starts_with("HTTP/1.1 200 OK"), "{checked}");
            let written = Config::load(&path).await.unwrap();
            assert_eq!(written.agent.bind_address, Some(address));
            assert_eq!(written.listener().ip(), address);
        }
    }

    #[tokio::test]
    async fn a_relay_takes_no_bind_address() {
        let service = FakeService::new(None);
        let pveum = FakePveum::new(node);
        let mut host = host(&pveum, &service);
        host.bind_address = Some("127.0.0.2".parse().unwrap());
        let dir = tempfile::tempdir().unwrap();

        let error = enroll_with(
            &host,
            Url::parse("http://127.0.0.1:9/").unwrap(),
            "key".into(),
            Mode::Relay,
            dir.path().join("anchor.toml"),
        )
        .await
        .unwrap_err();

        assert!(error.to_string().contains("--bind-address"), "{error}");
    }

    /// The running service holds the port and answers for itself, and is
    /// restarted so that it stops using the old secret.
    #[tokio::test]
    async fn a_running_service_answers_and_is_restarted() {
        tls::install_default_provider();
        let pve = tempfile::tempdir().unwrap();
        let ca = Ca::new("PVE Cluster Manager CA");
        ca.issue(&["pve1"]).install(pve.path(), "pve-ssl");
        let probe = free_port();
        let (url, checked) = checking_panel(probe, ca.pem.clone(), reached(Mode::Agent)).await;
        let dir = tempfile::tempdir().unwrap();
        let service = FakeService::new(Some(State::Active));
        let pveum = FakePveum::new(node);

        enroll_with(
            &Host {
                pveum: &pveum,
                service: &service,
                answer_on: probe,
                bind_address: None,
                pve_local_dir: pve.path().to_path_buf(),
                node: Some("pve1".into()),
                panel_key: None,
                tls_verify: true,
                panel_tls_sha256: None,
                unit_dropin_dir: None,
            },
            url,
            "key".into(),
            Mode::Agent,
            dir.path().join("anchor.toml"),
        )
        .await
        .unwrap();

        // Nothing of enrollment's listened: the service would have.
        let checked = checked.lock().unwrap().take().unwrap();
        assert!(checked.starts_with("failed"), "{checked}");
        assert_eq!(service.calls(), ["restart"]);
    }

    #[tokio::test]
    async fn a_retrying_service_waits_and_goes_on_when_the_panel_refuses() {
        let (url, _) = panel(
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({ "message": "this key has expired" }),
        )
        .await;
        let dir = tempfile::tempdir().unwrap();
        let service = FakeService::new(Some(State::Activating));

        enroll_with(
            &host(&FakePveum::new(node), &service),
            url,
            "key".into(),
            Mode::Agent,
            dir.path().join("anchor.toml"),
        )
        .await
        .unwrap_err();

        assert_eq!(service.calls(), ["stop", "start"]);
    }

    #[tokio::test]
    async fn a_service_that_does_not_start_is_reported() {
        let (url, _) = panel(StatusCode::OK, accepted(Mode::Agent)).await;
        let dir = tempfile::tempdir().unwrap();
        let mut service = FakeService::new(Some(State::Inactive));
        service.restart_error = Some("Job for anchor.service failed".into());

        let enrolled = enroll_with(
            &host(&FakePveum::new(node), &service),
            url,
            "key".into(),
            Mode::Agent,
            dir.path().join("anchor.toml"),
        )
        .await
        .unwrap();

        assert_eq!(
            enrolled.service,
            Started::Failed("Job for anchor.service failed".into())
        );
        // The configuration stays: the panel has already enrolled the node.
        assert!(dir.path().join("anchor.toml").exists());
    }

    fn enrolled(reachability: Option<Reachability>, service: Started) -> Enrolled {
        Enrolled {
            mode: Mode::Agent,
            name: Some("pm".into()),
            reachability,
            service,
        }
    }

    #[test]
    fn says_which_address_reached_the_node_and_why_the_others_did_not() {
        let summary = enrolled(
            Some(Reachability {
                address: Some("203.0.113.7".into()),
                attempts: vec![
                    Attempt {
                        address: "pm".into(),
                        error: Some("didn't resolve".into()),
                    },
                    Attempt {
                        address: "203.0.113.7".into(),
                        error: None,
                    },
                ],
                hint: None,
            }),
            Started::Running,
        )
        .summary();

        assert_eq!(
            summary,
            "Enrolled as pm.\nConvoy reaches this node at 203.0.113.7 (pm didn't resolve).\nAnchor is running.\n"
        );
    }

    #[test]
    fn lists_every_address_when_none_reached_the_node() {
        let summary = enrolled(
            Some(Reachability {
                address: None,
                attempts: vec![
                    Attempt {
                        address: "pm".into(),
                        error: Some("didn't resolve".into()),
                    },
                    Attempt {
                        address: "203.0.113.7".into(),
                        error: Some("didn't answer on port 2115".into()),
                    },
                ],
                hint: Some("Allow port 2115 from Convoy.".into()),
            }),
            Started::Running,
        )
        .summary();

        assert_eq!(
            summary,
            "Enrolled as pm, but Convoy can't reach this node:\n  pm didn't resolve\n  203.0.113.7 didn't answer on port 2115\nAllow port 2115 from Convoy.\nAnchor is running.\n"
        );
    }

    #[test]
    fn says_nothing_of_an_address_the_panel_did_not_check() {
        let mut relay = enrolled(None, Started::Manually);
        relay.mode = Mode::Relay;
        relay.name = Some("edge".into());

        assert_eq!(
            relay.summary(),
            "Enrolled as relay edge.\nStart Anchor to connect it to Convoy.\n"
        );
    }
}
