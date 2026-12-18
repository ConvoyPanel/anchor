use std::{
    path::Path,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use jsonwebtoken::{EncodingKey, Header, encode};
use reqwest::{Client, Response, StatusCode, header::CONTENT_TYPE};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::time::MissedTickBehavior;
use url::Url;

use super::{
    report,
    settings::{Outcome, Reply, Settings, Status},
};
use crate::{
    api::capabilities,
    config::{Config, Mode},
    protocol::{PROTOCOL_MAX, PROTOCOL_MIN},
    templates::Jobs,
};

/// The most one heartbeat may take, reply included. Without it a panel, or a
/// proxy in front of one, that took the request and never answered would
/// stop the heartbeat for good: no more reports, and no more settings.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Who a heartbeat token is for. The panel accepts no other audience on its
/// heartbeat endpoint, so the token cannot be used anywhere else.
pub const HEARTBEAT_AUDIENCE: &str = "anchor.heartbeat";

/// How long a heartbeat token is good for. One minute is the interval, so
/// this only has to cover a slow request and a little clock skew.
const TOKEN_LIFETIME: Duration = Duration::from_secs(120);

/// How long to keep sending the secret itself to a panel that turned a token
/// down, before trying a token again: the panel may have been upgraded since.
const TOKEN_RETRY: Duration = Duration::from_secs(60 * 60);

#[derive(Debug, Serialize)]
struct Heartbeat<'a> {
    version: &'a str,
    mode: Mode,
    protocol: ProtocolRange,
    capabilities: Vec<&'static str>,
    /// Which revision of the panel's settings is in effect here, and the last
    /// one refused. A refusal reaches the panel no other way.
    config: Status<'a>,
    /// The cluster CA's SHA-256 fingerprint, so the panel notices when the
    /// cluster's certificates are replaced. Agent only.
    #[serde(skip_serializing_if = "Option::is_none")]
    proxmox_ca_fingerprint: Option<String>,
    /// The cluster CA itself, only when the panel's last reply asked for it:
    /// the fingerprint changed and the panel has no copy of the new one.
    #[serde(skip_serializing_if = "Option::is_none")]
    proxmox_ca: Option<&'a str>,
}

#[derive(Debug, Serialize)]
struct ProtocolRange {
    min: u16,
    max: u16,
}

/// What one heartbeat hands the next.
#[derive(Debug, Default)]
pub struct Beat {
    /// Send the cluster CA: the panel's last reply asked for it.
    send_ca: bool,
    auth: Auth,
}

/// How heartbeats prove which installation sent them.
///
/// A token signed with the installation secret, so the secret itself never
/// crosses the wire: whoever terminates the panel's TLS, a CDN or a proxy
/// with an access log, would otherwise see the one credential that lets
/// anyone sign requests to this node. A panel from before tokens answers one
/// with 401, and is then sent the secret as before. Once a panel has taken a
/// token it is never sent the secret again by this process.
#[derive(Debug)]
enum Auth {
    Token { confirmed: bool },
    Secret { until: Instant },
}

impl Default for Auth {
    fn default() -> Self {
        Self::Token { confirmed: false }
    }
}

impl Auth {
    fn use_token(&mut self) -> bool {
        match self {
            Self::Token { .. } => true,
            Self::Secret { until } if Instant::now() >= *until => {
                *self = Self::Token { confirmed: false };
                true
            }
            Self::Secret { .. } => false,
        }
    }

    fn confirmed(&self) -> bool {
        matches!(self, Self::Token { confirmed: true })
    }
}

/// The claims of a heartbeat token. `sha256` pins the body, so a captured
/// token cannot carry a different report.
#[derive(Debug, Serialize)]
struct HeartbeatClaims<'a> {
    iss: &'a str,
    sub: &'a str,
    aud: &'static str,
    iat: u64,
    nbf: u64,
    exp: u64,
    jti: String,
    sha256: String,
}

/// Report to the panel every minute and apply whatever settings it answers
/// with. Returns only when those settings need a restart, which the caller
/// carries out by exiting.
pub async fn run(mut settings: Settings, jobs: Jobs) {
    let client = client(settings.config().panel_tls_sha256.as_deref());
    let mut interval = tokio::time::interval(Duration::from_secs(60));
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut state = Beat::default();

    loop {
        interval.tick().await;
        let busy = jobs.restart_blocker();
        if beat(&client, &mut settings, busy, &mut state).await == Outcome::Restart {
            return;
        }
    }
}

/// Trusts the panel certificate enrollment pinned, if any, besides the system
/// CAs. The pin was checked when the configuration loaded.
fn client(pin: Option<&str>) -> Client {
    crate::tls::panel_client(pin)
        .expect("the configuration's panel_tls_sha256 was validated when it loaded")
        .timeout(REQUEST_TIMEOUT)
        .connect_timeout(CONNECT_TIMEOUT)
        .build()
        .expect("the heartbeat client builds")
}

/// One heartbeat: report, then act on the reply. `busy` is passed through to
/// [`Settings::offer`].
async fn beat(
    client: &Client,
    settings: &mut Settings,
    busy: Option<String>,
    state: &mut Beat,
) -> Outcome {
    // Read on every beat: the point is to notice when the file changes.
    let ca = match settings.config().mode {
        Mode::Agent => report::cluster_ca(Path::new(&settings.config().agent.pve_dir)).await,
        Mode::Relay => None,
    };

    let endpoint = settings.endpoint().clone();
    let reply = match send(client, settings, &endpoint, ca.as_deref(), state).await {
        Ok(reply) => reply,
        Err(error) => {
            if settings.trialing() {
                return settings.trial_failed(&error.to_string()).await;
            }
            tracing::warn!(%error, "could not report heartbeat to the panel");
            return Outcome::Unchanged;
        }
    };
    state.send_ca = reply.send_proxmox_ca;

    // The panel answered at the address it is moving to. What it sent with
    // this reply is read on the next beat, once that address is in effect.
    if settings.trialing() {
        return settings.trial_succeeded(busy).await;
    }

    match reply.config {
        Some(offer) => settings.offer(offer, busy, &endpoint).await,
        None => Outcome::Unchanged,
    }
}

async fn send(
    client: &Client,
    settings: &Settings,
    endpoint: &Url,
    ca: Option<&str>,
    state: &mut Beat,
) -> reqwest::Result<Reply> {
    let config = settings.config();
    let url = endpoint
        .join("api/anchor/heartbeat")
        .expect("validated panel URL accepts a relative endpoint");
    // Serialised here, not by reqwest, because the token signs these bytes.
    let body = serde_json::to_vec(&heartbeat(settings, ca, state.send_ca))
        .expect("a heartbeat serialises");

    let token = state.auth.use_token();
    let mut response = post(client, &url, config, &body, token).await?;
    if token && refuses_tokens(response.status()) && !state.auth.confirmed() {
        tracing::info!(
            "the panel does not accept signed heartbeats; sending the installation secret until it is upgraded"
        );
        state.auth = Auth::Secret {
            until: Instant::now() + TOKEN_RETRY,
        };
        response = post(client, &url, config, &body, false).await?;
    } else if token && response.status().is_success() {
        state.auth = Auth::Token { confirmed: true };
    }
    let response = response.error_for_status()?;

    // A panel that predates delivered settings answers 204 with no body.
    if response.status() == StatusCode::NO_CONTENT {
        return Ok(Reply::default());
    }
    let body = response.bytes().await?;
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(Reply::default());
    }

    // The heartbeat itself was delivered, so a reply this build cannot read is
    // a reply it ignores, not a failed heartbeat.
    Ok(serde_json::from_slice(&body).unwrap_or_else(|error| {
        tracing::warn!(%error, "could not read the panel's heartbeat reply");
        Reply::default()
    }))
}

/// How a panel from before signed heartbeats answers one. It reads the bearer
/// as `<uuid>.<secret>`, so the token's header lands in a uuid column: a 401
/// on MySQL, and a 500 on PostgreSQL, which refuses it as a uuid.
fn refuses_tokens(status: StatusCode) -> bool {
    status == StatusCode::UNAUTHORIZED || status == StatusCode::INTERNAL_SERVER_ERROR
}

async fn post(
    client: &Client,
    url: &Url,
    config: &Config,
    body: &[u8],
    token: bool,
) -> reqwest::Result<Response> {
    let bearer = if token {
        heartbeat_token(config, body)
    } else {
        format!("{}.{}", config.installation_id, config.secret)
    };

    client
        .post(url.clone())
        .bearer_auth(bearer)
        .header(CONTENT_TYPE, "application/json")
        .body(body.to_vec())
        .send()
        .await
}

/// A token for one heartbeat, signed with the installation secret.
fn heartbeat_token(config: &Config, body: &[u8]) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    let claims = HeartbeatClaims {
        iss: &config.installation_id,
        sub: &config.installation_id,
        aud: HEARTBEAT_AUDIENCE,
        iat: now,
        nbf: now,
        exp: now + TOKEN_LIFETIME.as_secs(),
        jti: uuid::Uuid::new_v4().simple().to_string(),
        sha256: hex::encode(Sha256::digest(body)),
    };

    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(config.secret.as_bytes()),
    )
    .expect("HS256 signing does not fail")
}

/// The same capabilities `/api/v1/info` reports, not just the console ones.
///
/// The panel overwrites what it knows about an agent with each heartbeat, so a
/// heartbeat that listed only the consoles took back, the moment the agent
/// started, every capability the configuration had granted -- and with them
/// the panel's permission to send this node templates or migrations.
fn heartbeat<'a>(settings: &'a Settings, ca: Option<&'a str>, send_ca: bool) -> Heartbeat<'a> {
    let config = settings.config();
    let fingerprint = ca.and_then(report::fingerprint);
    Heartbeat {
        version: env!("CARGO_PKG_VERSION"),
        mode: config.mode,
        protocol: ProtocolRange {
            min: PROTOCOL_MIN,
            max: PROTOCOL_MAX,
        },
        capabilities: capabilities(config),
        config: settings.status(),
        // Never a CA without a fingerprint: the panel checks one against the
        // other.
        proxmox_ca: ca.filter(|_| send_ca && fingerprint.is_some()),
        proxmox_ca_fingerprint: fingerprint,
    }
}

#[cfg(test)]
mod tests {
    use std::{
        path::PathBuf,
        sync::{Arc, Mutex},
    };

    use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::post};
    use serde_json::{Value, json};
    use url::Url;

    use super::*;
    use crate::{
        api::{
            CONFIG_REMOTE_CAPABILITY, EXPORT_CAPABILITY, PORT_FORWARDS_CAPABILITY,
            RELAY_CAPABILITIES, SNIPPETS_CAPABILITY, TEMPLATE_CAPABILITY,
        },
        config::{Config, Tls},
        panel::{
            report::tests::{REAL_CA, REAL_CA_FINGERPRINT},
            settings::{
                previous_path,
                testing::{config, on_disk, written},
            },
        },
    };

    async fn settings_for(config: Config) -> Settings {
        on_disk(config).await.2
    }

    #[tokio::test]
    async fn reports_what_the_configuration_grants() {
        let capabilities =
            heartbeat(&settings_for(config(Mode::Agent)).await, None, false).capabilities;

        assert!(capabilities.contains(&TEMPLATE_CAPABILITY));
        assert!(capabilities.contains(&EXPORT_CAPABILITY));
        assert!(capabilities.contains(&SNIPPETS_CAPABILITY));
        assert!(capabilities.contains(&PORT_FORWARDS_CAPABILITY));
        assert!(capabilities.contains(&CONFIG_REMOTE_CAPABILITY));
    }

    #[tokio::test]
    async fn withdraws_what_the_configuration_switches_off() {
        let mut config = config(Mode::Agent);
        config.agent.exports_enabled = false;
        config.agent.snippets_enabled = false;
        config.agent.port_forwards_enabled = false;

        let capabilities = heartbeat(&settings_for(config).await, None, false).capabilities;

        assert!(!capabilities.contains(&EXPORT_CAPABILITY));
        assert!(!capabilities.contains(&SNIPPETS_CAPABILITY));
        assert!(!capabilities.contains(&PORT_FORWARDS_CAPABILITY));
        assert!(capabilities.contains(&TEMPLATE_CAPABILITY));
    }

    #[tokio::test]
    async fn a_relay_reports_only_relay_capabilities() {
        let capabilities =
            heartbeat(&settings_for(config(Mode::Relay)).await, None, false).capabilities;

        for relay in RELAY_CAPABILITIES {
            assert!(capabilities.contains(relay));
        }
        assert!(!capabilities.contains(&TEMPLATE_CAPABILITY));
        assert!(!capabilities.contains(&PORT_FORWARDS_CAPABILITY));
    }

    /// A panel that answers every heartbeat with `status` and `body` (`None`
    /// for no body at all), and keeps each request it was sent.
    async fn panel(status: StatusCode, body: Option<Value>) -> (Url, Arc<Mutex<Vec<Value>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let router = Router::new().route(
            "/api/anchor/heartbeat",
            post({
                let seen = Arc::clone(&seen);
                move |Json(request): Json<Value>| async move {
                    seen.lock().unwrap().push(request);
                    match body {
                        Some(body) => (status, Json(body)).into_response(),
                        None => status.into_response(),
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        (Url::parse(&format!("http://{address}/")).unwrap(), seen)
    }

    async fn agent_at(panel_url: &Url) -> (tempfile::TempDir, PathBuf, Settings) {
        let mut config = config(Mode::Agent);
        config.panel_url = panel_url.clone();
        on_disk(config).await
    }

    #[tokio::test]
    async fn reports_its_settings_revision() {
        let (url, seen) = panel(StatusCode::NO_CONTENT, None).await;
        let (_dir, _path, mut settings) = agent_at(&url).await;

        beat(&Client::new(), &mut settings, None, &mut Beat::default()).await;

        let request = seen.lock().unwrap()[0].clone();
        assert_eq!(
            request["config"],
            json!({ "revision": "r1", "error": null })
        );
        // Everything the heartbeat always carried is still there.
        assert_eq!(request["mode"], "agent");
        assert!(request["version"].is_string());
        assert!(request["protocol"]["min"].is_number());
        assert!(request["capabilities"].is_array());
    }

    #[tokio::test]
    async fn reports_a_missing_revision_as_null() {
        let (url, seen) = panel(StatusCode::NO_CONTENT, None).await;
        let mut config = config(Mode::Agent);
        config.panel_url = url.clone();
        config.revision = None;
        let (_dir, _path, mut settings) = on_disk(config).await;

        beat(&Client::new(), &mut settings, None, &mut Beat::default()).await;

        assert_eq!(
            seen.lock().unwrap()[0]["config"],
            json!({ "revision": null, "error": null })
        );
    }

    #[tokio::test]
    async fn an_older_panels_empty_reply_changes_nothing() {
        let (url, _) = panel(StatusCode::NO_CONTENT, None).await;
        let (_dir, path, mut settings) = agent_at(&url).await;
        let before = tokio::fs::read(&path).await.unwrap();

        assert_eq!(
            beat(&Client::new(), &mut settings, None, &mut Beat::default()).await,
            Outcome::Unchanged
        );
        assert_eq!(tokio::fs::read(&path).await.unwrap(), before);
    }

    #[tokio::test]
    async fn a_reply_without_settings_changes_nothing() {
        let (url, _) = panel(StatusCode::OK, Some(json!({}))).await;
        let (_dir, path, mut settings) = agent_at(&url).await;
        let before = tokio::fs::read(&path).await.unwrap();

        assert_eq!(
            beat(&Client::new(), &mut settings, None, &mut Beat::default()).await,
            Outcome::Unchanged
        );
        assert_eq!(tokio::fs::read(&path).await.unwrap(), before);
    }

    #[tokio::test]
    async fn the_revision_already_in_effect_changes_nothing() {
        let (url, _) = panel(
            StatusCode::OK,
            Some(json!({ "config": {
                "revision": "r1",
                "panel_url": "https://elsewhere.example.com/",
                "listen_addr": "0.0.0.0:2115",
                "tls": "proxmox",
            }})),
        )
        .await;
        let (_dir, path, mut settings) = agent_at(&url).await;
        let before = tokio::fs::read(&path).await.unwrap();

        assert_eq!(
            beat(&Client::new(), &mut settings, None, &mut Beat::default()).await,
            Outcome::Unchanged
        );
        assert_eq!(tokio::fs::read(&path).await.unwrap(), before);
    }

    /// The panel moves: the file is rewritten, and the very next heartbeat
    /// goes to the new address without Anchor restarting.
    #[tokio::test]
    async fn follows_the_panel_to_its_new_address() {
        let (new_url, new_seen) = panel(StatusCode::NO_CONTENT, None).await;
        let (old_url, old_seen) = panel(
            StatusCode::OK,
            Some(json!({ "config": {
                "revision": "r2",
                "panel_url": new_url.as_str(),
                "listen_addr": "127.0.0.1:2115",
                "tls": "off",
            }})),
        )
        .await;
        let (_dir, path, mut settings) = agent_at(&old_url).await;
        let client = Client::new();
        let mut state = Beat::default();

        // Nothing moves until the new address has answered.
        assert_eq!(
            beat(&client, &mut settings, None, &mut state).await,
            Outcome::Trying
        );
        assert_eq!(written(&path).await.panel_url, old_url);

        assert_eq!(
            beat(&client, &mut settings, None, &mut state).await,
            Outcome::Applied
        );
        assert_eq!(written(&path).await.panel_url, new_url);
        assert_eq!(written(&path).await.revision.as_deref(), Some("r2"));
        assert!(!previous_path(&path).exists());

        beat(&client, &mut settings, None, &mut state).await;
        assert_eq!(old_seen.lock().unwrap().len(), 1);
        let requests = new_seen.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[1]["config"]["revision"], "r2");
    }

    #[tokio::test]
    async fn stays_with_the_panel_when_its_new_address_never_answers() {
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let nowhere = Url::parse(&format!("http://{}/", closed.local_addr().unwrap())).unwrap();
        drop(closed);
        let (old_url, old_seen) = panel(
            StatusCode::OK,
            Some(json!({ "config": { "revision": "r2", "panel_url": nowhere.as_str() } })),
        )
        .await;
        let (_dir, path, mut settings) = agent_at(&old_url).await;
        let client = Client::new();
        let mut state = Beat::default();

        assert_eq!(
            beat(&client, &mut settings, None, &mut state).await,
            Outcome::Trying
        );
        for _ in 1..crate::panel::settings::TRIAL_ATTEMPTS {
            assert_eq!(
                beat(&client, &mut settings, None, &mut state).await,
                Outcome::Trying
            );
        }
        assert_eq!(
            beat(&client, &mut settings, None, &mut state).await,
            Outcome::Rejected
        );
        assert_eq!(written(&path).await.panel_url, old_url);

        // The old address hears why, and the same revision is not tried again.
        assert_eq!(
            beat(&client, &mut settings, None, &mut state).await,
            Outcome::Unchanged
        );
        let requests = old_seen.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[1]["config"]["error"]["revision"], "r2");
    }

    #[tokio::test]
    async fn a_new_listener_asks_for_a_restart() {
        let (url, _) = panel(
            StatusCode::OK,
            Some(json!({ "config": { "revision": "r2", "listen_addr": "0.0.0.0:2115" } })),
        )
        .await;
        let (_dir, path, mut settings) = agent_at(&url).await;

        assert_eq!(
            beat(&Client::new(), &mut settings, None, &mut Beat::default()).await,
            Outcome::Restart
        );
        assert!(previous_path(&path).exists());
        assert_eq!(
            written(&path).await.listen_addr,
            "0.0.0.0:2115".parse().unwrap()
        );
    }

    /// Refused once and reported, then left alone: the same revision arriving
    /// again is not tried again.
    #[tokio::test]
    async fn reports_a_refused_revision_and_does_not_retry_it() {
        let (url, seen) = panel(
            StatusCode::OK,
            Some(json!({ "config": { "revision": "r2", "tls": "proxmox" } })),
        )
        .await;
        let mut config = config(Mode::Agent);
        config.panel_url = url.clone();
        let pve = tempfile::tempdir().unwrap();
        config.agent.pve_local_dir = pve.path().display().to_string();
        let (_dir, path, mut settings) = on_disk(config).await;
        let client = Client::new();
        let mut state = Beat::default();

        assert_eq!(
            beat(&client, &mut settings, None, &mut state).await,
            Outcome::Rejected
        );
        assert_eq!(
            beat(&client, &mut settings, None, &mut state).await,
            Outcome::Unchanged
        );

        let request = seen.lock().unwrap()[1].clone();
        assert_eq!(request["config"]["revision"], "r1");
        assert_eq!(request["config"]["error"]["revision"], "r2");
        assert!(
            request["config"]["error"]["message"]
                .as_str()
                .unwrap()
                .contains("pve-ssl.pem")
        );
        assert_eq!(written(&path).await.tls, Tls::Off);
        assert!(!previous_path(&path).exists());
    }

    /// An agent whose pmxcfs mount holds `ca`.
    async fn agent_with_ca(panel_url: &Url, ca: &str) -> (tempfile::TempDir, Settings) {
        let pve = tempfile::tempdir().unwrap();
        std::fs::write(pve.path().join("pve-root-ca.pem"), ca).unwrap();
        let mut config = config(Mode::Agent);
        config.panel_url = panel_url.clone();
        config.agent.pve_dir = pve.path().display().to_string();

        (pve, on_disk(config).await.2)
    }

    #[tokio::test]
    async fn reports_the_cluster_ca_fingerprint_but_not_the_ca() {
        let (url, seen) = panel(StatusCode::NO_CONTENT, None).await;
        let (_pve, mut settings) = agent_with_ca(&url, REAL_CA).await;

        beat(&Client::new(), &mut settings, None, &mut Beat::default()).await;

        let request = seen.lock().unwrap()[0].clone();
        assert_eq!(request["proxmox_ca_fingerprint"], REAL_CA_FINGERPRINT);
        assert!(request.get("proxmox_ca").is_none());
    }

    /// Asked once, sent once: the reply to the heartbeat that carried it
    /// doesn't ask again.
    #[tokio::test]
    async fn sends_the_cluster_ca_on_the_beat_after_the_panel_asks() {
        let (url, seen) = panel(StatusCode::OK, Some(json!({ "send_proxmox_ca": true }))).await;
        let (_pve, mut settings) = agent_with_ca(&url, REAL_CA).await;
        let client = Client::new();
        let mut state = Beat::default();

        beat(&client, &mut settings, None, &mut state).await;
        assert!(state.send_ca);
        beat(&client, &mut settings, None, &mut state).await;

        let seen = seen.lock().unwrap();
        assert!(seen[0].get("proxmox_ca").is_none());
        assert_eq!(seen[1]["proxmox_ca"], REAL_CA);
        assert_eq!(seen[1]["proxmox_ca_fingerprint"], REAL_CA_FINGERPRINT);
    }

    #[tokio::test]
    async fn an_older_panel_never_asks_for_the_cluster_ca() {
        let (url, _) = panel(StatusCode::NO_CONTENT, None).await;
        let (_pve, mut settings) = agent_with_ca(&url, REAL_CA).await;
        let mut state = Beat {
            send_ca: true,
            ..Beat::default()
        };

        beat(&Client::new(), &mut settings, None, &mut state).await;

        assert!(!state.send_ca);
    }

    #[tokio::test]
    async fn reports_no_fingerprint_without_a_readable_ca() {
        let (url, seen) = panel(StatusCode::NO_CONTENT, None).await;
        let (_pve, mut settings) = agent_with_ca(&url, "not a certificate").await;

        beat(
            &Client::new(),
            &mut settings,
            None,
            &mut Beat {
                send_ca: true,
                ..Beat::default()
            },
        )
        .await;

        let request = seen.lock().unwrap()[0].clone();
        assert!(request.get("proxmox_ca_fingerprint").is_none());
        assert!(request.get("proxmox_ca").is_none());
    }

    #[tokio::test]
    async fn a_relay_reports_no_cluster_ca() {
        let (url, seen) = panel(StatusCode::NO_CONTENT, None).await;
        let mut config = config(Mode::Relay);
        config.panel_url = url.clone();
        let (_dir, _path, mut settings) = on_disk(config).await;

        beat(
            &Client::new(),
            &mut settings,
            None,
            &mut Beat {
                send_ca: true,
                ..Beat::default()
            },
        )
        .await;

        let request = seen.lock().unwrap()[0].clone();
        assert!(request.get("proxmox_ca_fingerprint").is_none());
        assert!(request.get("proxmox_ca").is_none());
    }

    #[tokio::test]
    async fn an_unreadable_reply_is_ignored() {
        let (url, _) = panel(StatusCode::OK, Some(json!({ "config": "nonsense" }))).await;
        let (_dir, path, mut settings) = agent_at(&url).await;
        let before = tokio::fs::read(&path).await.unwrap();

        assert_eq!(
            beat(&Client::new(), &mut settings, None, &mut Beat::default()).await,
            Outcome::Unchanged
        );
        assert_eq!(tokio::fs::read(&path).await.unwrap(), before);
    }

    /// A panel that answers 401 unless the bearer is one it `accepts`, and
    /// keeps every bearer it was shown.
    async fn guarded_panel(accepts: fn(&str) -> bool) -> (Url, Arc<Mutex<Vec<String>>>) {
        refusing_panel(accepts, StatusCode::UNAUTHORIZED).await
    }

    /// The same, answering `refusal` to a bearer it does not accept.
    async fn refusing_panel(
        accepts: fn(&str) -> bool,
        refusal: StatusCode,
    ) -> (Url, Arc<Mutex<Vec<String>>>) {
        let bearers = Arc::new(Mutex::new(Vec::new()));
        let router = Router::new().route(
            "/api/anchor/heartbeat",
            post({
                let bearers = Arc::clone(&bearers);
                move |headers: axum::http::HeaderMap| async move {
                    let bearer = headers
                        .get("authorization")
                        .and_then(|value| value.to_str().ok())
                        .and_then(|value| value.strip_prefix("Bearer "))
                        .unwrap_or_default()
                        .to_owned();
                    let accepted = accepts(&bearer);
                    bearers.lock().unwrap().push(bearer);
                    if accepted {
                        StatusCode::NO_CONTENT
                    } else {
                        refusal
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        (Url::parse(&format!("http://{address}/")).unwrap(), bearers)
    }

    fn is_token(bearer: &str) -> bool {
        bearer.matches('.').count() == 2
    }

    /// The secret never crosses the wire to a panel that takes tokens.
    #[tokio::test]
    async fn signs_the_heartbeat_instead_of_sending_the_secret() {
        use jsonwebtoken::{DecodingKey, Validation, decode};

        let (url, bearers) = guarded_panel(is_token).await;
        let (_dir, _path, mut settings) = agent_at(&url).await;
        let mut state = Beat::default();

        assert_eq!(
            beat(&Client::new(), &mut settings, None, &mut state).await,
            Outcome::Unchanged
        );

        let bearers = bearers.lock().unwrap();
        assert_eq!(bearers.len(), 1);
        let secret = &settings.config().secret;
        assert!(!bearers[0].contains(secret.as_str()));

        let mut validation = Validation::new(jsonwebtoken::Algorithm::HS256);
        validation.set_audience(&[HEARTBEAT_AUDIENCE]);
        let claims = decode::<serde_json::Value>(
            &bearers[0],
            &DecodingKey::from_secret(secret.as_bytes()),
            &validation,
        )
        .unwrap()
        .claims;
        assert_eq!(claims["sub"], "anchor_1");
        assert_eq!(claims["sha256"].as_str().unwrap().len(), 64);
        assert!(state.auth.confirmed());
    }

    /// A panel from before tokens still gets its heartbeat. On PostgreSQL it
    /// answers the token with a 500, on MySQL with a 401.
    #[tokio::test]
    async fn falls_back_to_the_secret_for_an_older_panel() {
        for refusal in [StatusCode::UNAUTHORIZED, StatusCode::INTERNAL_SERVER_ERROR] {
            older_panel_gets_the_secret(refusal).await;
        }
    }

    async fn older_panel_gets_the_secret(refusal: StatusCode) {
        let (url, bearers) = refusing_panel(|bearer| !is_token(bearer), refusal).await;
        let (_dir, _path, mut settings) = agent_at(&url).await;
        let client = Client::new();
        let mut state = Beat::default();

        beat(&client, &mut settings, None, &mut state).await;
        beat(&client, &mut settings, None, &mut state).await;

        let bearers = bearers.lock().unwrap();
        assert!(is_token(&bearers[0]));
        assert_eq!(bearers[1], "anchor_1.12345678901234567890123456789012");
        // Not a token every minute: the secret until the retry is due.
        assert_eq!(bearers.len(), 3);
        assert!(!is_token(&bearers[2]));
    }

    /// Once a panel has taken a token, a 401 is a real refusal, and the
    /// secret is not offered in its place.
    #[tokio::test]
    async fn never_falls_back_once_a_token_was_accepted() {
        let (url, bearers) = guarded_panel(|_| false).await;
        let (_dir, _path, mut settings) = agent_at(&url).await;
        let mut state = Beat {
            auth: Auth::Token { confirmed: true },
            ..Beat::default()
        };

        beat(&Client::new(), &mut settings, None, &mut state).await;

        let bearers = bearers.lock().unwrap();
        assert_eq!(bearers.len(), 1);
        assert!(is_token(&bearers[0]));
    }
}
