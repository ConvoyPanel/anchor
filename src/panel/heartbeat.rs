use std::{
    fmt,
    path::Path,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use jsonwebtoken::{EncodingKey, Header, encode};
use reqwest::{
    Client, RequestBuilder, StatusCode,
    header::{ACCEPT, CONTENT_TYPE},
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::{sync::mpsc, time::MissedTickBehavior};
use url::Url;

use super::{
    check_in,
    contact::{Contact, News},
    identity::{self, Answer, Expected, Identity, PanelKey},
    report,
    settings::{Outcome, Reply, Settings, Status},
};
use crate::{
    Error,
    api::capabilities,
    config::{Config, Mode},
    error::chain,
    guest_networks::{self, GuestNetworks},
    protocol::{PROTOCOL_MAX, PROTOCOL_MIN},
    templates::Jobs,
    tls::{self, Certificates, PanelTls, PanelTlsMode, PanelTrust, Presented},
};

/// The most one heartbeat may take, reply included. Without it a panel, or a
/// proxy in front of one, that took the request and never answered would
/// stop the heartbeat for good: no more reports, and no more settings.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// The most a heartbeat the panel asked for may take. The panel is waiting for
/// the answer, and gives up on a node after 30 seconds.
const CHECK_IN_TIMEOUT: Duration = Duration::from_secs(20);

/// The most reading the cluster CA may take. /etc/pve is a FUSE mount, and a
/// read from it hangs for as long as pmxcfs does.
const CA_TIMEOUT: Duration = Duration::from_secs(5);

/// Who a heartbeat token is for. The panel accepts no other audience on its
/// heartbeat endpoint, so the token cannot be used anywhere else.
pub const HEARTBEAT_AUDIENCE: &str = "anchor.heartbeat";

/// How long a heartbeat token is good for. One minute is the interval, so
/// this only has to cover a slow request and a little clock skew.
const TOKEN_LIFETIME: Duration = Duration::from_secs(120);

/// How long to keep sending the secret itself to a panel that turned a token
/// down, before trying a token again: the panel may have been upgraded since.
const TOKEN_RETRY: Duration = Duration::from_secs(60 * 60);

/// How often a refused certificate may send Anchor for the identity
/// document. A certificate the panel doesn't vouch for stays refused, and the
/// document has to be fetched over a connection that accepts anything.
const IDENTITY_REFETCH: Duration = Duration::from_secs(5 * 60);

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
    /// The id of the panel key this installation has pinned, or null. The
    /// panel lists the installations still on an old key, or on none.
    panel_key: Option<String>,
    /// How the last connection that answered was verified. Left out only
    /// when that can't be told yet.
    #[serde(skip_serializing_if = "Option::is_none")]
    panel_tls: Option<PanelTls>,
    /// The certificates this agent presents, so the panel can tell when one
    /// changed and which name goes with which. Only while it serves HTTPS.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    api_certificates: Vec<Presented>,
    /// What became of the guest network settings, once the panel has sent
    /// some.
    #[serde(skip_serializing_if = "Option::is_none")]
    guest_networks: Option<guest_networks::Status>,
    /// The bridges whose guests get into the node's tailnet with the node's
    /// address, through a NAT rule somebody made. Empty when there are none.
    #[serde(skip_serializing_if = "Option::is_none")]
    tailnet_exposed: Option<Vec<guest_networks::Exposed>>,
    /// The same for the node's other tunnels, without those guests may be
    /// meant to use.
    #[serde(skip_serializing_if = "Option::is_none")]
    tunnels_exposed: Option<Vec<guest_networks::ExposedTunnel>>,
}

#[derive(Debug, Serialize)]
struct ProtocolRange {
    min: u16,
    max: u16,
}

/// The connection to the panel: the client, and what its certificate
/// verifier trusts.
pub struct Panel {
    client: Client,
    trust: PanelTrust,
}

impl Panel {
    pub fn new(config: &Config) -> Self {
        let trust = PanelTrust::for_config(config);
        let builder = tls::panel_client(&trust, config.tls_verify)
            .expect("the panel client's TLS configuration builds");
        Self::build(builder, trust, REQUEST_TIMEOUT)
    }

    fn build(builder: reqwest::ClientBuilder, trust: PanelTrust, timeout: Duration) -> Self {
        Self {
            client: builder
                .timeout(timeout)
                .connect_timeout(CONNECT_TIMEOUT)
                .build()
                .expect("the heartbeat client builds"),
            trust,
        }
    }
}

/// What one heartbeat hands the next.
#[derive(Default)]
struct Beat {
    /// Send the cluster CA: the panel's last reply asked for it.
    send_ca: bool,
    auth: Auth,
    /// The address the last accepted reply came from, and how its connection
    /// was verified.
    connection: Option<(Url, PanelTls)>,
    /// The vouched certificate last warned about, so the log says so once
    /// for each certificate rather than every minute.
    warned: Option<String>,
    /// The rotation last ignored, for the same reason.
    ignored_rotation: Option<String>,
    /// When the identity document was last fetched for a refused certificate.
    identity_fetched: Option<Instant>,
    /// What the listener presents, while it serves HTTPS.
    certificates: Option<Arc<Certificates>>,
    /// Applies the guest network settings, unless they are switched off.
    guest_networks: Option<Arc<GuestNetworks>>,
    /// This node's name, for the journal.
    name: Option<String>,
    /// How the heartbeats go, for `anchor status`.
    contact: Arc<Contact>,
}

impl Beat {
    fn new(node: Node) -> Self {
        Self {
            name: node.name,
            contact: node.contact,
            certificates: node.certificates,
            guest_networks: node.guest_networks,
            ..Self::default()
        }
    }

    /// The panel took a heartbeat at `endpoint`.
    fn answered(&self, endpoint: &Url) {
        let panel = identity::site(endpoint);
        match (self.contact.answered(), &self.name) {
            (News::First, Some(name)) => {
                tracing::info!("the panel at {panel} answered. This node is {name}");
            }
            (News::First, None) => tracing::info!("the panel at {panel} answered"),
            (News::Again, _) => tracing::info!("the panel at {panel} answers again"),
            (News::None, _) => {}
        }
    }

    /// `panel_tls` for a heartbeat to `endpoint`.
    fn tls_for(&self, endpoint: &Url) -> Option<PanelTls> {
        if endpoint.scheme() == "http" {
            return Some(PanelTls {
                mode: PanelTlsMode::Plain,
                certificate_sha256: None,
            });
        }
        self.connection
            .as_ref()
            .filter(|(url, _)| url == endpoint)
            .map(|(_, tls)| tls.clone())
    }
}

/// The parts of the running agent that heartbeats report on.
#[derive(Default)]
pub struct Node {
    /// What Proxmox calls it. `None` on a relay.
    pub name: Option<String>,
    pub contact: Arc<Contact>,
    pub certificates: Option<Arc<Certificates>>,
    pub guest_networks: Option<Arc<GuestNetworks>>,
}

/// How heartbeats prove which installation sent them.
///
/// A token signed with the installation secret, so the secret itself never
/// crosses the wire: whoever terminates the panel's TLS, a CDN or a proxy
/// with an access log, would otherwise see the one credential that lets
/// anyone sign requests to this node. A panel from before tokens answers one
/// with 401, and is then sent the secret as before. Once a panel has taken a
/// token it is never sent the secret again by this process, and an
/// installation with a panel key pinned never sends it at all: every panel
/// that has a key takes tokens.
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

/// Why a heartbeat got no answer Anchor could use. Either way the panel is
/// treated as unreachable for this beat.
#[derive(Debug)]
enum Failure {
    Http(reqwest::Error),
    Refused(String),
}

impl fmt::Display for Failure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http(error) => formatter.write_str(&chain(error)),
            Self::Refused(message) => formatter.write_str(message),
        }
    }
}

impl From<reqwest::Error> for Failure {
    fn from(error: reqwest::Error) -> Self {
        Self::Http(error)
    }
}

/// Report to the panel every minute, and whenever it asks, and apply whatever
/// settings it answers with. Returns only when those settings need a restart,
/// which the caller carries out by exiting.
pub async fn run(
    mut settings: Settings,
    jobs: Jobs,
    node: Node,
    mut check_ins: mpsc::Receiver<check_in::Request>,
) {
    let panel = Panel::new(settings.config());
    let mut interval = tokio::time::interval(Duration::from_secs(60));
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut state = Beat::new(node);

    loop {
        let request = tokio::select! {
            _ = interval.tick() => None,
            Some(request) = check_ins.recv() => Some(request),
        };
        let busy = jobs.restart_blocker();
        let trialing = settings.trialing();
        let outcome = match request {
            Some(request) => {
                answer_check_in(&panel, &mut settings, busy, &mut state, request).await
            }
            None => beat(&panel, &mut settings, busy, &mut state).await,
        };

        match outcome {
            Outcome::Restart => return,
            // Try a new address at once, and tell the old one at once when it
            // didn't work: an admin is waiting for either.
            Outcome::Trying if !trialing => interval.reset_immediately(),
            Outcome::Rejected if trialing => interval.reset_immediately(),
            _ => {}
        }
    }
}

/// One heartbeat: report, then act on the reply. `busy` is passed through to
/// [`Settings::offer`].
async fn beat(
    panel: &Panel,
    settings: &mut Settings,
    busy: Option<String>,
    state: &mut Beat,
) -> Outcome {
    let endpoint = settings.endpoint().clone();
    match report_to(panel, settings, &endpoint, state).await {
        Ok(reply) => act_on(reply, settings, busy, state, &endpoint).await,
        Err(error) if settings.trialing() => settings.trial_failed(&error.to_string()).await,
        Err(error) => {
            if state.contact.failed(error.to_string()) {
                tracing::warn!(%error, "could not report heartbeat to the panel");
            }
            Outcome::Unchanged
        }
    }
}

/// A heartbeat the panel asked for, at the address it named or the one in
/// effect. Unlike the others, what comes of it is told to the panel.
async fn answer_check_in(
    panel: &Panel,
    settings: &mut Settings,
    busy: Option<String>,
    state: &mut Beat,
    request: check_in::Request,
) -> Outcome {
    let endpoint = request
        .panel_url
        .unwrap_or_else(|| settings.endpoint().clone());
    if endpoint != settings.config().panel_url
        && let Err(message) = may_check_in_at(&endpoint, settings.config())
    {
        let _ = request.answer.send(Err(Error::InvalidCheckIn(message)));
        return Outcome::Unchanged;
    }

    let reply = tokio::time::timeout(
        CHECK_IN_TIMEOUT,
        report_to(panel, settings, &endpoint, state),
    )
    .await
    .unwrap_or_else(|_| {
        Err(Failure::Refused(format!(
            "no answer within {} seconds",
            CHECK_IN_TIMEOUT.as_secs()
        )))
    });
    let (outcome, answer) = match reply {
        Ok(reply) => {
            settings.retry_now();
            let outcome = act_on(reply, settings, busy, state, &endpoint).await;
            let status = settings.status();
            let settled = check_in::Settled {
                revision: status.revision.map(str::to_owned),
                error: status.error.cloned(),
                restarting: outcome == Outcome::Restart,
            };
            (outcome, Ok(settled))
        }
        Err(error) => {
            tracing::warn!(panel_url = %endpoint, %error, "the panel asked for a heartbeat and did not take it");
            if endpoint == settings.config().panel_url {
                state.contact.failed(error.to_string());
            }
            let message = format!("Anchor could not reach the panel at {endpoint}: {error}");
            (Outcome::Unchanged, Err(Error::CheckIn(message)))
        }
    };
    let _ = request.answer.send(answer);

    outcome
}

/// Whether a heartbeat may go to `url`, which is not the panel's address here.
///
/// The request for it was signed with the installation secret. What the
/// address answers is then taken as the panel's, so it has to be signed with
/// the panel's key, and an https address is never traded for a plain one.
fn may_check_in_at(url: &Url, config: &Config) -> Result<(), String> {
    if config.pinned_key().is_none() {
        return Err(format!(
            "Anchor has no panel key pinned, so it can't tell whether the panel is what answers at {url}. Run `anchor pin-panel-key` on this host"
        ));
    }
    if !matches!(url.scheme(), "http" | "https") {
        return Err(format!("{url} is not an http or https address"));
    }
    if config.panel_url.scheme() == "https" && url.scheme() == "http" {
        return Err(format!(
            "{url} is plain HTTP. Only an admin can set that, in anchor.toml on this host"
        ));
    }

    Ok(())
}

/// Send one heartbeat to `endpoint`.
async fn report_to(
    panel: &Panel,
    settings: &mut Settings,
    endpoint: &Url,
    state: &mut Beat,
) -> Result<Reply, Failure> {
    if settings.reload_identity().await {
        panel.trust.vouch_for(settings.config());
    }

    // Read on every beat: the point is to notice when the file changes.
    let ca = match settings.config().mode {
        Mode::Agent => tokio::time::timeout(
            CA_TIMEOUT,
            report::cluster_ca(Path::new(&settings.config().agent.pve_dir)),
        )
        .await
        .unwrap_or_default(),
        Mode::Relay => None,
    };

    let reply = send(panel, settings, endpoint, ca.as_deref(), state).await?;
    state.send_ca = reply.send_proxmox_ca;
    state.answered(endpoint);

    Ok(reply)
}

/// Apply the settings in a reply from `endpoint`.
async fn act_on(
    reply: Reply,
    settings: &mut Settings,
    busy: Option<String>,
    state: &Beat,
    endpoint: &Url,
) -> Outcome {
    // The panel answered at the address it is moving to, signed with the
    // pinned key if there is one. What it sent with this reply is read on the
    // next beat, once that address is in effect.
    let outcome = if settings.trialing() && settings.endpoint() == endpoint {
        settings.trial_succeeded(busy).await
    } else {
        if let (Some(offer), Some(guests)) = (reply.guest_networks, &state.guest_networks) {
            guests.offer(offer).await;
        }

        match reply.config {
            Some(offer) => settings.offer(offer, busy, endpoint).await,
            None => Outcome::Unchanged,
        }
    };
    state.contact.settings(
        settings.status().error.map(|error| error.message.clone()),
        settings.config().pinned_key().is_some(),
    );

    outcome
}

async fn send(
    panel: &Panel,
    settings: &mut Settings,
    endpoint: &Url,
    ca: Option<&str>,
    state: &mut Beat,
) -> Result<Reply, Failure> {
    if state.tls_for(endpoint).is_none() {
        probe(panel, settings, endpoint, state).await;
    }

    let url = endpoint
        .join("api/anchor/heartbeat")
        .expect("validated panel URL accepts a relative endpoint");
    let pinned = settings.config().pinned_key();
    // Serialized here, not by reqwest, because the token signs these bytes.
    let mut report = heartbeat(settings, ca, state.send_ca, state.tls_for(endpoint));
    if let Some(certificates) = &state.certificates {
        report.api_certificates = certificates.presented();
    }
    if let Some(guests) = &state.guest_networks {
        report.guest_networks = guests.status().await;
        if let Some(exposed) = guests.exposed() {
            report.tailnet_exposed = Some(exposed.tailnet);
            report.tunnels_exposed = exposed.tunnels;
        }
    }
    let body = serde_json::to_vec(&report).expect("a heartbeat serializes");

    let token = pinned.is_some() || state.auth.use_token();
    let request = post(&panel.client, &url, settings.config(), &body, token);
    let mut answer = exchange(panel, settings, endpoint, state, request).await?;
    if pinned.is_none() && token && refuses_tokens(answer.status) && !state.auth.confirmed() {
        tracing::info!(
            "the panel does not accept signed heartbeats; sending the installation secret until it is upgraded"
        );
        state.auth = Auth::Secret {
            until: Instant::now() + TOKEN_RETRY,
        };
        let request = post(&panel.client, &url, settings.config(), &body, false);
        answer = exchange(panel, settings, endpoint, state, request).await?;
    } else if token && answer.status.is_success() {
        state.auth = Auth::Token { confirmed: true };
    }

    if !answer.status.is_success() {
        if answer.status == StatusCode::UNAUTHORIZED {
            return Err(Failure::Refused(cut_off(settings.config().mode)));
        }
        return Err(Failure::Refused(match answer.message() {
            Some(message) => format!("the panel answered HTTP {}: {message}", answer.status),
            None => format!("the panel answered HTTP {}", answer.status),
        }));
    }
    // A panel that predates delivered settings answers 204 with no body.
    if answer.status == StatusCode::NO_CONTENT || answer.is_empty() {
        return Ok(Reply::default());
    }

    // The heartbeat itself was delivered, so a reply this build cannot read is
    // a reply it ignores, not a failed heartbeat.
    let reply: Reply = serde_json::from_slice(&answer.body).unwrap_or_else(|error| {
        tracing::warn!(%error, "could not read the panel's heartbeat reply");
        Reply::default()
    });
    if let Some(identity) = reply.identity() {
        match pinned {
            Some(key) => adopt(panel, settings, state, &key, &identity).await,
            None => auto_pin(panel, settings, state, &answer, &identity).await,
        }
    }

    Ok(reply)
}

/// Learn how the connection to `endpoint` is verified before the first
/// heartbeat there reports it. The identity document is the one request that
/// needs no credential, and with a key pinned it also brings the certificate
/// list and any rotation.
async fn probe(panel: &Panel, settings: &mut Settings, endpoint: &Url, state: &mut Beat) {
    let Ok(url) = endpoint.join("api/anchor/identity") else {
        return;
    };
    let request = panel.client.get(url);
    match exchange(panel, settings, endpoint, state, request).await {
        Ok(answer) => {
            if let Some(key) = settings.config().pinned_key()
                && answer.status == StatusCode::OK
                && let Ok(identity) = serde_json::from_slice::<Identity>(&answer.body)
            {
                adopt(panel, settings, state, &key, &identity).await;
            }
        }
        Err(error) => {
            tracing::debug!(%error, "could not fetch the panel's identity before the heartbeat");
        }
    }
}

/// Send `request` and take its reply only if the panel's pinned key signed
/// it, when one is pinned.
///
/// A certificate the verifier refuses sends Anchor for the panel's identity
/// document, at most every [`IDENTITY_REFETCH`]: the panel may have a new
/// certificate its key vouches for, as after it moved from its IP address to
/// a domain. The request is then sent once more.
async fn exchange(
    panel: &Panel,
    settings: &mut Settings,
    endpoint: &Url,
    state: &mut Beat,
    request: RequestBuilder,
) -> Result<Answer, Failure> {
    let retry = request.try_clone();
    panel.trust.take_refusal();
    let key_id = settings.config().pinned_key().map(|key| key.id());

    let answer = match identity::exchange(request, key_id.as_deref()).await {
        Ok(answer) => answer,
        Err(error) => {
            let Some(refused) = panel.trust.take_refusal() else {
                return Err(error.into());
            };
            let Some(key) = settings.config().pinned_key() else {
                return Err(Failure::Refused(format!(
                    "{refused}. No panel key is pinned to vouch for it. Run `anchor \
                     pin-panel-key` with the fingerprint `convoy panel-key` prints on the panel"
                )));
            };
            if state
                .identity_fetched
                .is_some_and(|fetched| fetched.elapsed() < IDENTITY_REFETCH)
            {
                return Err(Failure::Refused(refused.to_string()));
            }
            state.identity_fetched = Some(Instant::now());
            tracing::warn!(
                host = refused.host,
                certificate_sha256 = refused.sha256,
                reason = refused.reason,
                "the panel's certificate is not valid under the system's CAs or in the panel's signed list; fetching the panel's identity for a new list"
            );

            let fetched = identity::fetch(endpoint, Expected::Pinned(&key))
                .await
                .map_err(|error| Failure::Refused(format!("{refused}, and {error}")))?;
            adopt(panel, settings, state, &key, &fetched.identity).await;

            let Some(retry) = retry else {
                return Err(error.into());
            };
            let key_id = settings.config().pinned_key().map(|key| key.id());
            identity::exchange(retry, key_id.as_deref())
                .await
                .map_err(|error| match panel.trust.take_refusal() {
                    Some(refused) => Failure::Refused(refused.to_string()),
                    None => error.into(),
                })?
        }
    };

    if let Some(key) = settings.config().pinned_key() {
        answer.verify(&key).map_err(|refusal| {
            Failure::Refused(format!(
                "refused the reply from {}: {refusal}. Anchor reads nothing from a reply the \
                 pinned panel key {} did not sign",
                answer.url,
                key.fingerprint()
            ))
        })?;
    }

    if let Some(tls) = panel
        .trust
        .describe(&answer.url, answer.peer_certificate.as_deref())
    {
        if tls.mode == PanelTlsMode::Pinned && state.warned != tls.certificate_sha256 {
            tracing::warn!(
                panel_url = %endpoint,
                certificate_sha256 = tls.certificate_sha256,
                "the panel's certificate is not valid under the system's CAs for this address; it is accepted because the panel's key vouches for it, and the panel shows the node as not CA-verified"
            );
            state.warned.clone_from(&tls.certificate_sha256);
        }
        state.connection = Some((endpoint.clone(), tls));
    }

    Ok(answer)
}

/// Take up what a reply signed with `key`, the pinned key, carries: the
/// certificate list, and a rotation to a new key once both keys are seen to
/// have signed it.
async fn adopt(
    panel: &Panel,
    settings: &mut Settings,
    state: &mut Beat,
    key: &PanelKey,
    identity: &Identity,
) {
    let certificates = identity.certificates();
    let rotated = identity
        .rotation
        .as_ref()
        .and_then(|rotation| match rotation.verify(key) {
            Ok(new) => Some(new),
            Err(why) => {
                if state.ignored_rotation.as_deref() != Some(rotation.id.as_str()) {
                    tracing::warn!(
                        rotation = rotation.id,
                        why,
                        "ignored a panel key rotation that does not check out; Anchor keeps the pinned key"
                    );
                    state.ignored_rotation = Some(rotation.id.clone());
                }
                None
            }
        });
    let pin = rotated.unwrap_or(*key);
    if settings.config().pinned_key() == Some(pin)
        && settings.config().panel_certificates == certificates
    {
        return;
    }

    match settings.save_identity(Some(&pin), certificates).await {
        Ok(()) => {
            panel.trust.vouch_for(settings.config());
            if rotated.is_some() {
                tracing::info!(
                    old = key.fingerprint(),
                    new = pin.fingerprint(),
                    "pinned the panel's new key, which the old key and the new one both signed"
                );
            }
        }
        Err(error) => {
            tracing::warn!(%error, "could not write the panel's key and certificates to the configuration file");
        }
    }
}

/// Pin the key in a reply's `panel_identity`, for an installation enrolled
/// before panels had a key, so it needs no new enrollment.
///
/// Only over a connection that was already authenticated, by a system CA or
/// the certificate `--panel-tls-sha256` pinned, and only once the reply is
/// seen to be signed with that key for this request. Never over `off` or
/// `plain`, where whoever answers could offer a key of their own; never from
/// an address being tried, which the panel has not yet answered at.
async fn auto_pin(
    panel: &Panel,
    settings: &mut Settings,
    state: &mut Beat,
    answer: &Answer,
    identity: &Identity,
) {
    if settings.trialing() {
        return;
    }
    let mode = panel
        .trust
        .describe(&answer.url, answer.peer_certificate.as_deref())
        .map(|tls| tls.mode);
    let Some(mode @ (PanelTlsMode::Ca | PanelTlsMode::Pinned)) = mode else {
        tracing::debug!(
            ?mode,
            "not pinning the panel's key from a heartbeat reply: the connection was not verified"
        );
        return;
    };
    let key = match identity.key.verified() {
        Ok(key) => key,
        Err(why) => {
            tracing::warn!(why, "not pinning the key in the panel's heartbeat reply");
            return;
        }
    };
    if let Err(refusal) = answer.verify(&key) {
        tracing::warn!(%refusal, "not pinning the key in the panel's heartbeat reply");
        return;
    }

    adopt(panel, settings, state, &key, identity).await;
    if let Some(pinned) = settings.config().pinned_key() {
        tracing::info!(
            panel_key = pinned.fingerprint(),
            %mode,
            "pinned the panel's key from a signed heartbeat reply"
        );
    }
}

/// For a panel that knows this installation by another secret, or not at all.
fn cut_off(mode: Mode) -> String {
    let place = match mode {
        Mode::Agent => "the node's Settings page",
        Mode::Relay => "the Relays page",
    };

    format!(
        "the panel doesn't accept this host's credentials (HTTP 401). If the clock here is right, enroll it again with a new command from {place} in Convoy"
    )
}

/// Whether the panel still takes heartbeats from an installation that ran with
/// `config`, or `Err` when it can't be asked.
///
/// Enrolling again gives the installation a new secret. A panel may keep the
/// old one until the first heartbeat with the new one, and an older panel ends
/// it at once. This tells which, by sending one with the old.
pub async fn still_accepted(config: &Config, path: &Path) -> Result<bool, String> {
    let panel = Panel::new(config);
    let settings = Settings::open(path.to_path_buf(), config.clone()).await;
    let url = config
        .panel_url
        .join("api/anchor/heartbeat")
        .map_err(|error| error.to_string())?;
    let body = serde_json::to_vec(&heartbeat(&settings, None, false, None))
        .expect("a heartbeat serializes");
    let key = config.pinned_key();
    let answer = identity::exchange(
        post(&panel.client, &url, config, &body, true),
        key.map(|key| key.id()).as_deref(),
    )
    .await
    .map_err(|error| chain(&error))?;
    if let Some(key) = key {
        answer.verify(&key).map_err(|refusal| refusal.to_string())?;
    }

    match answer.status {
        status if status.is_success() => Ok(true),
        StatusCode::UNAUTHORIZED => Ok(false),
        status => Err(format!("the panel answered HTTP {}", status.as_u16())),
    }
}

/// How a panel from before signed heartbeats answers one. It reads the bearer
/// as `<uuid>.<secret>`, so the token's header lands in a uuid column: a 401
/// on MySQL, and a 500 on PostgreSQL, which refuses it as a uuid.
fn refuses_tokens(status: StatusCode) -> bool {
    status == StatusCode::UNAUTHORIZED || status == StatusCode::INTERNAL_SERVER_ERROR
}

fn post(client: &Client, url: &Url, config: &Config, body: &[u8], token: bool) -> RequestBuilder {
    let bearer = if token {
        heartbeat_token(config, body)
    } else {
        format!("{}.{}", config.installation_id, config.secret)
    };

    client
        .post(url.clone())
        .bearer_auth(bearer)
        .header(CONTENT_TYPE, "application/json")
        .header(ACCEPT, "application/json")
        .body(body.to_vec())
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
fn heartbeat<'a>(
    settings: &'a Settings,
    ca: Option<&'a str>,
    send_ca: bool,
    panel_tls: Option<PanelTls>,
) -> Heartbeat<'a> {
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
        panel_key: config.pinned_key().map(|key| key.id()),
        panel_tls,
        api_certificates: Vec::new(),
        guest_networks: None,
        tailnet_exposed: None,
        tunnels_exposed: None,
    }
}

#[cfg(test)]
mod tests {
    use std::{path::PathBuf, sync::Mutex};

    use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::post};
    use serde_json::{Value, json};
    use url::Url;

    use super::*;
    use crate::{
        api::{
            CONFIG_REMOTE_CAPABILITY, EXPORT_CAPABILITY, PORT_FORWARDS_CAPABILITY,
            RELAY_CAPABILITIES, SNIPPETS_CAPABILITY, TEMPLATE_CAPABILITY,
        },
        config::{Config, PanelCertificate, Tls},
        panel::{
            identity::testing::{Behavior, FakePanel, Seen, SigningKey},
            report::tests::{REAL_CA, REAL_CA_FINGERPRINT},
            settings::{
                previous_path,
                testing::{config, on_disk, written},
            },
        },
        tls::testing::{Ca, self_signed},
    };

    async fn settings_for(config: Config) -> Settings {
        on_disk(config).await.2
    }

    /// A connection for a panel on plain HTTP, which is how most of these
    /// tests reach their fake panel.
    fn plain() -> Panel {
        Panel::new(&config(Mode::Agent))
    }

    #[tokio::test]
    async fn reports_what_the_configuration_grants() {
        let capabilities =
            heartbeat(&settings_for(config(Mode::Agent)).await, None, false, None).capabilities;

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

        let capabilities = heartbeat(&settings_for(config).await, None, false, None).capabilities;

        assert!(!capabilities.contains(&EXPORT_CAPABILITY));
        assert!(!capabilities.contains(&SNIPPETS_CAPABILITY));
        assert!(!capabilities.contains(&PORT_FORWARDS_CAPABILITY));
        assert!(capabilities.contains(&TEMPLATE_CAPABILITY));
    }

    #[tokio::test]
    async fn a_relay_reports_only_relay_capabilities() {
        let capabilities =
            heartbeat(&settings_for(config(Mode::Relay)).await, None, false, None).capabilities;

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

        beat(&plain(), &mut settings, None, &mut Beat::default()).await;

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
    async fn reports_the_certificates_it_presents() {
        let (url, seen) = panel(StatusCode::NO_CONTENT, None).await;
        let (_dir, _path, mut settings) = agent_at(&url).await;
        let pve = tempfile::tempdir().unwrap();
        let leaf = Ca::new("PVE Cluster Manager CA").issue(&["pve1"]);
        leaf.install(pve.path(), "pve-ssl");
        let certificates = Certificates::load(pve.path()).await.unwrap();

        let mut state = Beat {
            certificates: Some(certificates),
            ..Beat::default()
        };
        beat(&plain(), &mut settings, None, &mut state).await;
        beat(&plain(), &mut settings, None, &mut Beat::default()).await;

        let requests = seen.lock().unwrap();
        assert_eq!(
            requests[0]["api_certificates"],
            json!([{ "kind": "cluster", "sha256": leaf.sha256() }])
        );
        // On plain HTTP there is none to report.
        assert_eq!(requests[1].get("api_certificates"), None);
    }

    #[tokio::test]
    async fn applies_the_guest_networks_in_a_reply_and_reports_them_next() {
        let (url, seen) = panel(
            StatusCode::OK,
            Some(json!({ "guest_networks": {
                "revision": "g1",
                "zone_firewall_bridges": true,
            }})),
        )
        .await;
        let nft = crate::port_forwards::testing::FakeNft::recording();
        let mut config = nft.config();
        config.panel_url = url;
        config.agent.guest_networks_state_path =
            nft.dir.path().join("guests.json").display().to_string();
        let guests = GuestNetworks::open(Arc::new(config.clone())).await;
        let (_dir, _path, mut settings) = on_disk(config).await;
        let mut state = Beat {
            guest_networks: guests,
            ..Beat::default()
        };

        beat(&plain(), &mut settings, None, &mut state).await;
        // Known once somebody looked, and reported without being asked for.
        let guests = state.guest_networks.clone().unwrap();
        guests.look_for_exposed().await;
        beat(&plain(), &mut settings, None, &mut state).await;

        assert_eq!(nft.scripts().len(), 1);
        let requests = seen.lock().unwrap();
        assert_eq!(requests[0].get("tailnet_exposed"), None);
        assert_eq!(requests[1]["tailnet_exposed"], json!([]));
        assert_eq!(requests[1]["tunnels_exposed"], json!([]));
        assert_eq!(requests[0].get("guest_networks"), None);
        assert_eq!(requests[1]["guest_networks"]["revision"], "g1");
        assert_eq!(requests[1]["guest_networks"]["error"], json!(null));
    }

    #[tokio::test]
    async fn reports_a_missing_revision_as_null() {
        let (url, seen) = panel(StatusCode::NO_CONTENT, None).await;
        let mut config = config(Mode::Agent);
        config.panel_url = url.clone();
        config.revision = None;
        let (_dir, _path, mut settings) = on_disk(config).await;

        beat(&plain(), &mut settings, None, &mut Beat::default()).await;

        assert_eq!(
            seen.lock().unwrap()[0]["config"],
            json!({ "revision": null, "error": null })
        );
    }

    /// A panel, or a proxy in front of one, that takes the request and never
    /// answers costs one heartbeat. The next one goes out and is read.
    #[tokio::test]
    async fn a_panel_that_never_answers_does_not_stop_the_next_heartbeat() {
        let hung = Arc::new(Mutex::new(false));
        let router = Router::new().route(
            "/api/anchor/heartbeat",
            post(move || async move {
                let first = !std::mem::replace(&mut *hung.lock().unwrap(), true);
                if first {
                    std::future::pending::<()>().await;
                }
                Json(json!({ "config": { "revision": "r2" } }))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let (_dir, _path, mut settings) = agent_at(&url).await;
        let trust = PanelTrust::for_config(settings.config());
        let panel = Panel::build(
            tls::panel_client(&trust, true).unwrap(),
            trust,
            Duration::from_millis(500),
        );
        let mut state = Beat::default();

        let first = tokio::time::timeout(
            Duration::from_secs(10),
            beat(&panel, &mut settings, None, &mut state),
        )
        .await
        .expect("the heartbeat gives up on a panel that never answers");
        assert_eq!(first, Outcome::Unchanged);
        assert_eq!(settings.status().revision, Some("r1"));

        assert_eq!(
            beat(&panel, &mut settings, None, &mut state).await,
            Outcome::Applied
        );
        assert_eq!(settings.status().revision, Some("r2"));
    }

    #[tokio::test]
    async fn an_older_panels_empty_reply_changes_nothing() {
        let (url, _) = panel(StatusCode::NO_CONTENT, None).await;
        let (_dir, path, mut settings) = agent_at(&url).await;
        let before = tokio::fs::read(&path).await.unwrap();

        assert_eq!(
            beat(&plain(), &mut settings, None, &mut Beat::default()).await,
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
            beat(&plain(), &mut settings, None, &mut Beat::default()).await,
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
            beat(&plain(), &mut settings, None, &mut Beat::default()).await,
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
        let client = plain();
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
        let client = plain();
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
            Some(json!({ "config": { "revision": "r2", "listen_addr": "127.0.0.1:2116" } })),
        )
        .await;
        let (_dir, path, mut settings) = agent_at(&url).await;

        assert_eq!(
            beat(&plain(), &mut settings, None, &mut Beat::default()).await,
            Outcome::Restart
        );
        assert!(previous_path(&path).exists());
        assert_eq!(
            written(&path).await.listen_addr,
            "127.0.0.1:2116".parse().unwrap()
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
        let client = plain();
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

        beat(&plain(), &mut settings, None, &mut Beat::default()).await;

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
        let client = plain();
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

        beat(&plain(), &mut settings, None, &mut state).await;

        assert!(!state.send_ca);
    }

    #[tokio::test]
    async fn reports_no_fingerprint_without_a_readable_ca() {
        let (url, seen) = panel(StatusCode::NO_CONTENT, None).await;
        let (_pve, mut settings) = agent_with_ca(&url, "not a certificate").await;

        beat(
            &plain(),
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
            &plain(),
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
            beat(&plain(), &mut settings, None, &mut Beat::default()).await,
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
            beat(&plain(), &mut settings, None, &mut state).await,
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
        let client = plain();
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

        beat(&plain(), &mut settings, None, &mut state).await;

        let bearers = bearers.lock().unwrap();
        assert_eq!(bearers.len(), 1);
        assert!(is_token(&bearers[0]));
    }
    /// Built with `roots` in place of the system's CAs, so a test CA can be
    /// one a "system CA" vouches for.
    fn with_roots(config: &Config, roots: rustls::RootCertStore) -> Panel {
        let trust = PanelTrust::for_config(config);
        let builder = reqwest::Client::builder()
            .use_preconfigured_tls(tls::panel_client_config(&trust, roots).unwrap())
            .tls_info(true);
        Panel::build(builder, trust, REQUEST_TIMEOUT)
    }

    const IDENTITY: &str = "/api/anchor/identity";
    const HEARTBEAT: &str = "/api/anchor/heartbeat";

    /// A panel that signs with the old test key and answers each heartbeat
    /// with `reply`.
    fn signed_panel(reply: Value) -> FakePanel {
        let panel = FakePanel::signed_by(Some(SigningKey::old()));
        panel.set(|panel| {
            panel.heartbeat = Some(reply);
            panel.heartbeat_status = StatusCode::OK;
        });
        panel
    }

    /// An agent at `panel_url` with the old test key pinned.
    async fn pinned(
        panel_url: &Url,
        configure: impl FnOnce(&mut Config),
    ) -> (tempfile::TempDir, PathBuf, Settings) {
        let mut config = config(Mode::Agent);
        config.panel_url = panel_url.clone();
        config.panel_key = Some(SigningKey::old().public().to_base64());
        configure(&mut config);
        on_disk(config).await
    }

    fn header(seen: &Seen, name: &str) -> Option<String> {
        seen.headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    }

    fn bearer(seen: &Seen) -> String {
        header(seen, "authorization")
            .and_then(|value| value.strip_prefix("Bearer ").map(str::to_owned))
            .unwrap_or_default()
    }

    /// A reply that would move the panel and ask for the cluster CA, if
    /// Anchor read it.
    fn moving() -> Value {
        json!({
            "config": { "revision": "r2", "panel_url": "https://elsewhere.example.com/" },
            "send_proxmox_ca": true,
        })
    }

    #[tokio::test]
    async fn names_its_key_and_takes_a_signed_reply() {
        let fake = signed_panel(json!({}));
        fake.set(|panel| panel.certificates = vec!["AB:".repeat(31) + "AB"]);
        let url = fake.serve_http().await;
        let (_dir, path, mut settings) = pinned(&url, |_| {}).await;
        let key = SigningKey::old().public();

        assert_eq!(
            beat(&plain(), &mut settings, None, &mut Beat::default()).await,
            Outcome::Unchanged
        );

        let seen = &fake.requests_to(HEARTBEAT)[0];
        assert_eq!(header(seen, "convoy-panel-key"), Some(key.id()));
        assert_eq!(header(seen, "convoy-nonce").unwrap().len(), 32);
        assert_eq!(seen.body["panel_key"], key.id());
        assert_eq!(
            seen.body["panel_tls"],
            json!({ "mode": "plain", "certificate_sha256": null })
        );
        assert!(
            seen.body["capabilities"]
                .as_array()
                .unwrap()
                .contains(&json!("panel.identity"))
        );
        // The signed list is kept for the next connection, written the way
        // Anchor compares it.
        assert_eq!(
            written(&path).await.panel_certificates[0].sha256,
            "ab".repeat(32)
        );
    }

    /// Signed with another key, unsigned, stale or for another request: the
    /// panel is treated as unreachable, and nothing in the reply is read.
    #[tokio::test]
    async fn reads_nothing_from_a_reply_the_pinned_key_did_not_sign() {
        type Change = fn(&mut Behavior);
        let cases: [(&str, Change); 5] = [
            ("another key", |panel| panel.key = Some(SigningKey::next())),
            ("no signature", |panel| panel.key = None),
            ("a stale timestamp", |panel| panel.skew = -301),
            ("a timestamp from the future", |panel| panel.skew = 301),
            ("another request's nonce", |panel| {
                panel.nonce = Some("00112233445566778899aabbccddeeff".into());
            }),
        ];

        for (what, change) in cases {
            let fake = signed_panel(moving());
            fake.set(|panel| panel.certificates = vec!["ab".repeat(32)]);
            fake.set(change);
            let url = fake.serve_http().await;
            let (_dir, path, mut settings) = pinned(&url, |_| {}).await;
            let before = tokio::fs::read(&path).await.unwrap();
            let mut state = Beat::default();

            assert_eq!(
                beat(&plain(), &mut settings, None, &mut state).await,
                Outcome::Unchanged,
                "{what}"
            );
            assert!(!settings.trialing(), "{what}");
            assert!(!state.send_ca, "{what}");
            assert_eq!(tokio::fs::read(&path).await.unwrap(), before, "{what}");
            assert_eq!(fake.requests_to(HEARTBEAT).len(), 1, "{what}");
        }
    }

    /// Every panel that has a key takes tokens, so a 401 or a 500 is a real
    /// refusal and the secret is never offered in a token's place.
    #[tokio::test]
    async fn never_sends_the_secret_with_a_key_pinned() {
        for refusal in [StatusCode::UNAUTHORIZED, StatusCode::INTERNAL_SERVER_ERROR] {
            let fake = signed_panel(json!({ "message": "Unauthenticated." }));
            fake.set(|panel| panel.heartbeat_status = refusal);
            let url = fake.serve_http().await;
            let (_dir, _path, mut settings) = pinned(&url, |_| {}).await;
            let client = plain();
            let mut state = Beat::default();

            beat(&client, &mut settings, None, &mut state).await;
            beat(&client, &mut settings, None, &mut state).await;

            let seen = fake.requests_to(HEARTBEAT);
            assert_eq!(seen.len(), 2, "{refusal}");
            for seen in &seen {
                assert!(is_token(&bearer(seen)), "{refusal}");
                assert!(!bearer(seen).contains(&settings.config().secret));
            }
        }
    }

    /// A panel on an IP address serves a certificate it made itself. Its key
    /// vouches for it, so Anchor takes it, and says so.
    #[tokio::test]
    async fn takes_a_self_signed_certificate_the_key_vouches_for() {
        tls::install_default_provider();
        let leaf = self_signed(&["127.0.0.1"]);
        let fake = signed_panel(json!({}));
        fake.set(|panel| panel.certificates = vec![leaf.sha256()]);
        let url = fake.serve_https(&leaf, "127.0.0.1").await;
        let (_dir, _path, mut settings) = pinned(&url, |config| {
            config.panel_certificates = vec![PanelCertificate {
                sha256: leaf.sha256(),
                names: vec!["127.0.0.1".into()],
                not_after: None,
            }];
        })
        .await;
        let panel = Panel::new(settings.config());

        assert_eq!(
            beat(&panel, &mut settings, None, &mut Beat::default()).await,
            Outcome::Unchanged
        );

        // The first heartbeat already says how the connection was verified:
        // the identity document went first, with no credential.
        let probe = &fake.requests_to(IDENTITY)[0];
        assert!(header(probe, "authorization").is_none());
        assert_eq!(
            fake.requests_to(HEARTBEAT)[0].body["panel_tls"],
            json!({ "mode": "pinned", "certificate_sha256": leaf.sha256() })
        );
    }

    /// The panel's certificate changed to one Anchor's list doesn't have. The
    /// panel's signed identity vouches for it, and the heartbeat goes through.
    #[tokio::test]
    async fn fetches_a_new_list_when_it_refuses_a_certificate() {
        tls::install_default_provider();
        let leaf = self_signed(&["127.0.0.1"]);
        let fake = signed_panel(json!({}));
        fake.set(|panel| panel.certificates = vec![leaf.sha256()]);
        let url = fake.serve_https(&leaf, "127.0.0.1").await;
        let (_dir, path, mut settings) = pinned(&url, |_| {}).await;
        let panel = Panel::new(settings.config());

        assert_eq!(
            beat(&panel, &mut settings, None, &mut Beat::default()).await,
            Outcome::Unchanged
        );

        // Once over a connection that takes any certificate, then over the
        // verified one.
        assert_eq!(fake.requests_to(IDENTITY).len(), 2);
        assert_eq!(
            fake.requests_to(HEARTBEAT)[0].body["panel_tls"]["mode"],
            "pinned"
        );
        assert_eq!(
            written(&path).await.panel_certificates[0].sha256,
            leaf.sha256()
        );
    }

    /// A certificate the panel doesn't vouch for stays refused, and the
    /// identity document is fetched once in five minutes, not every beat.
    #[tokio::test]
    async fn refuses_a_certificate_the_panel_does_not_vouch_for() {
        tls::install_default_provider();
        let leaf = self_signed(&["127.0.0.1"]);
        let fake = signed_panel(moving());
        let url = fake.serve_https(&leaf, "127.0.0.1").await;
        let (_dir, path, mut settings) = pinned(&url, |_| {}).await;
        let before = tokio::fs::read(&path).await.unwrap();
        let panel = Panel::new(settings.config());
        let mut state = Beat::default();

        for _ in 0..3 {
            assert_eq!(
                beat(&panel, &mut settings, None, &mut state).await,
                Outcome::Unchanged
            );
        }

        assert!(fake.requests_to(HEARTBEAT).is_empty());
        assert_eq!(fake.requests_to(IDENTITY).len(), 1);
        assert_eq!(tokio::fs::read(&path).await.unwrap(), before);
    }

    #[tokio::test]
    async fn reports_a_certificate_a_ca_vouches_for() {
        tls::install_default_provider();
        let ca = Ca::new("Test Root CA");
        let leaf = ca.issue(&["127.0.0.1"]);
        let fake = signed_panel(json!({}));
        let url = fake.serve_https(&leaf, "127.0.0.1").await;
        let (_dir, _path, mut settings) = pinned(&url, |_| {}).await;
        let panel = with_roots(settings.config(), ca.roots());

        beat(&panel, &mut settings, None, &mut Beat::default()).await;

        assert_eq!(
            fake.requests_to(HEARTBEAT)[0].body["panel_tls"],
            json!({ "mode": "ca", "certificate_sha256": leaf.sha256() })
        );
    }

    /// `tls_verify = false` takes any certificate and reports `off`. The
    /// reply still has to be signed.
    #[tokio::test]
    async fn without_tls_verify_takes_any_certificate_and_says_so() {
        tls::install_default_provider();
        let leaf = self_signed(&["127.0.0.1"]);
        let fake = signed_panel(json!({}));
        let url = fake.serve_https(&leaf, "127.0.0.1").await;
        let (_dir, _path, mut settings) = pinned(&url, |config| config.tls_verify = false).await;
        let panel = Panel::new(settings.config());
        let mut state = Beat::default();

        beat(&panel, &mut settings, None, &mut state).await;
        assert_eq!(
            fake.requests_to(HEARTBEAT)[0].body["panel_tls"],
            json!({ "mode": "off", "certificate_sha256": leaf.sha256() })
        );

        fake.set(|panel| {
            panel.key = Some(SigningKey::next());
            panel.heartbeat = Some(moving());
        });
        beat(&panel, &mut settings, None, &mut state).await;
        assert!(!settings.trialing());
    }

    /// An installation enrolled before panels had a key pins the one a
    /// signed reply carries, over a connection a CA vouched for.
    #[tokio::test]
    async fn pins_the_key_in_a_signed_reply_over_a_verified_connection() {
        tls::install_default_provider();
        let ca = Ca::new("Test Root CA");
        let leaf = ca.issue(&["127.0.0.1"]);
        let fake = signed_panel(json!({}));
        fake.set(|panel| panel.certificates = vec![leaf.sha256()]);
        let url = fake.serve_https(&leaf, "127.0.0.1").await;
        let (_dir, path, mut settings) = agent_at(&url).await;
        let panel = with_roots(settings.config(), ca.roots());
        let mut state = Beat::default();
        let old = SigningKey::old().public();

        beat(&panel, &mut settings, None, &mut state).await;
        let first = &fake.requests_to(HEARTBEAT)[0];
        assert!(header(first, "convoy-panel-key").is_none());
        assert_eq!(first.body["panel_key"], Value::Null);
        let written = written(&path).await;
        assert_eq!(written.pinned_key(), Some(old));
        assert_eq!(written.panel_certificates[0].sha256, leaf.sha256());

        // From then on it names the key, and the reply has to be signed.
        beat(&panel, &mut settings, None, &mut state).await;
        let second = &fake.requests_to(HEARTBEAT)[1];
        assert_eq!(header(second, "convoy-panel-key"), Some(old.id()));
        assert_eq!(second.body["panel_key"], old.id());
    }

    /// The certificate `--panel-tls-sha256` pinned authenticates the
    /// connection as well as a CA does.
    #[tokio::test]
    async fn pins_the_key_over_the_certificate_panel_tls_sha256_pinned() {
        tls::install_default_provider();
        let leaf = self_signed(&["127.0.0.1"]);
        let fake = signed_panel(json!({}));
        let url = fake.serve_https(&leaf, "127.0.0.1").await;
        let mut config = config(Mode::Agent);
        config.panel_url = url.clone();
        config.panel_tls_sha256 = Some(leaf.sha256());
        let (_dir, path, mut settings) = on_disk(config).await;
        let panel = Panel::new(settings.config());

        beat(&panel, &mut settings, None, &mut Beat::default()).await;

        assert_eq!(
            fake.requests_to(HEARTBEAT)[0].body["panel_tls"]["mode"],
            "pinned"
        );
        let written = written(&path).await;
        assert_eq!(written.pinned_key(), Some(SigningKey::old().public()));
        assert_eq!(written.panel_tls_sha256, Some(leaf.sha256()));
    }

    /// Over `off` or `plain`, whoever answers could offer a key of their own.
    #[tokio::test]
    async fn never_pins_a_key_over_an_unverified_connection() {
        tls::install_default_provider();
        let leaf = self_signed(&["127.0.0.1"]);
        let https = signed_panel(json!({}));
        let https_url = https.serve_https(&leaf, "127.0.0.1").await;
        let mut off = config(Mode::Agent);
        off.panel_url = https_url;
        off.tls_verify = false;
        let (_off_dir, off_path, mut off_settings) = on_disk(off).await;
        let off_panel = Panel::new(off_settings.config());

        let http = signed_panel(json!({}));
        let http_url = http.serve_http().await;
        let (_plain_dir, plain_path, mut plain_settings) = agent_at(&http_url).await;

        beat(&off_panel, &mut off_settings, None, &mut Beat::default()).await;
        beat(&plain(), &mut plain_settings, None, &mut Beat::default()).await;

        assert_eq!(https.requests_to(HEARTBEAT).len(), 1);
        assert_eq!(http.requests_to(HEARTBEAT).len(), 1);
        assert_eq!(written(&off_path).await.panel_key, None);
        assert_eq!(written(&plain_path).await.panel_key, None);
    }

    #[tokio::test]
    async fn moves_to_a_new_key_both_keys_signed() {
        let fake = signed_panel(json!({}));
        fake.set(|panel| {
            panel.rotation =
                Some(SigningKey::old().rotation_to(&SigningKey::next(), 1_766_059_200));
        });
        let url = fake.serve_http().await;
        let (_dir, path, mut settings) = pinned(&url, |_| {}).await;
        let mut state = Beat::default();
        let next = SigningKey::next().public();

        beat(&plain(), &mut settings, None, &mut state).await;
        assert_eq!(written(&path).await.pinned_key(), Some(next));

        // The panel signs with whichever key a request names.
        fake.set(|panel| {
            panel.key = Some(SigningKey::next());
            panel.rotation = None;
            panel.heartbeat = Some(moving());
        });
        assert_eq!(
            beat(&plain(), &mut settings, None, &mut state).await,
            Outcome::Trying
        );
        let second = &fake.requests_to(HEARTBEAT)[1];
        assert_eq!(header(second, "convoy-panel-key"), Some(next.id()));
        assert_eq!(second.body["panel_key"], next.id());
    }

    #[tokio::test]
    async fn ignores_a_rotation_that_does_not_check_out() {
        let mut rotation = SigningKey::old().rotation_to(&SigningKey::next(), 1_766_059_200);
        rotation["new_signature"] = rotation["old_signature"].clone();
        let fake = signed_panel(json!({}));
        fake.set(|panel| panel.rotation = Some(rotation));
        let url = fake.serve_http().await;
        let (_dir, path, mut settings) = pinned(&url, |_| {}).await;
        let before = tokio::fs::read(&path).await.unwrap();
        let mut state = Beat::default();

        beat(&plain(), &mut settings, None, &mut state).await;
        beat(&plain(), &mut settings, None, &mut state).await;

        assert_eq!(tokio::fs::read(&path).await.unwrap(), before);
        let second = &fake.requests_to(HEARTBEAT)[1];
        assert_eq!(
            header(second, "convoy-panel-key"),
            Some(SigningKey::old().public().id())
        );
    }

    /// A new panel address has to answer signed with the pinned key: any
    /// other answer is no answer, and after three the revision is refused.
    #[tokio::test]
    async fn a_new_address_has_to_answer_signed_with_the_pinned_key() {
        let impostor = FakePanel::signed_by(None);
        impostor.set(|panel| {
            panel.heartbeat = Some(json!({}));
            panel.heartbeat_status = StatusCode::OK;
        });
        let impostor_url = impostor.serve_http().await;
        let fake = signed_panel(json!({
            "config": { "revision": "r2", "panel_url": impostor_url.as_str() },
        }));
        let url = fake.serve_http().await;
        let (_dir, path, mut settings) = pinned(&url, |_| {}).await;
        let client = plain();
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

        assert_eq!(written(&path).await.panel_url, url);
        let error = settings.status().error.unwrap();
        assert_eq!(error.revision, "r2");
        assert!(
            error.message.contains("Convoy-Signature"),
            "{}",
            error.message
        );
        assert_eq!(
            impostor.requests_to(HEARTBEAT).len(),
            crate::panel::settings::TRIAL_ATTEMPTS as usize
        );
    }

    /// The plan's IP-to-domain move, with no new enrollment. At the IP
    /// address the domain's certificate is not CA-valid, but the panel's key
    /// vouches for it. At the domain it is CA-valid, and the trial passes.
    #[tokio::test]
    async fn moves_from_the_ip_address_to_the_domain_without_enrolling_again() {
        tls::install_default_provider();
        let ca = Ca::new("Test Root CA");
        let leaf = ca.issue(&["localhost"]);
        let fake = signed_panel(json!({}));
        fake.set(|panel| panel.certificates = vec![leaf.sha256()]);
        let ip_url = fake.serve_https(&leaf, "127.0.0.1").await;
        let domain_url =
            Url::parse(&format!("https://localhost:{}/", ip_url.port().unwrap())).unwrap();
        fake.set(|panel| {
            panel.heartbeat = Some(json!({
                "config": { "revision": "r2", "panel_url": domain_url.as_str() },
            }));
        });
        let (_dir, path, mut settings) = pinned(&ip_url, |_| {}).await;
        let panel = with_roots(settings.config(), ca.roots());
        let mut state = Beat::default();

        assert_eq!(
            beat(&panel, &mut settings, None, &mut state).await,
            Outcome::Trying
        );
        assert_eq!(
            fake.requests_to(HEARTBEAT)[0].body["panel_tls"],
            json!({ "mode": "pinned", "certificate_sha256": leaf.sha256() })
        );

        assert_eq!(
            beat(&panel, &mut settings, None, &mut state).await,
            Outcome::Applied
        );
        assert_eq!(written(&path).await.panel_url, domain_url);

        beat(&panel, &mut settings, None, &mut state).await;
        let heartbeats = fake.requests_to(HEARTBEAT);
        assert_eq!(heartbeats.len(), 3);
        assert_eq!(
            heartbeats[2].body["panel_tls"],
            json!({ "mode": "ca", "certificate_sha256": leaf.sha256() })
        );
    }

    /// The panel asks for a heartbeat at `panel_url`, and hears what came of
    /// it.
    async fn check_in_at(
        settings: &mut Settings,
        panel_url: Option<&Url>,
    ) -> (Outcome, crate::Result<check_in::Settled>) {
        let (answer, mut answered) = tokio::sync::oneshot::channel();
        let request = check_in::Request {
            panel_url: panel_url.cloned(),
            answer,
        };
        let panel = Panel::new(settings.config());
        let outcome = answer_check_in(&panel, settings, None, &mut Beat::default(), request).await;

        (outcome, answered.try_recv().unwrap())
    }

    /// The old address is gone, so the panel comes to the node instead.
    #[tokio::test]
    async fn follows_the_panel_to_an_address_a_check_in_names() {
        let fake = signed_panel(json!({}));
        let new_url = fake.serve_http().await;
        fake.set(|panel| {
            panel.heartbeat = Some(json!({
                "config": { "revision": "r2", "panel_url": new_url.as_str() },
            }));
        });
        let gone = Url::parse("http://127.0.0.1:9/").unwrap();
        let (_dir, path, mut settings) = pinned(&gone, |_| {}).await;

        let (outcome, answer) = check_in_at(&mut settings, Some(&new_url)).await;

        assert_eq!(outcome, Outcome::Applied);
        let settled = answer.unwrap();
        assert_eq!(settled.revision.as_deref(), Some("r2"));
        assert_eq!(settled.error, None);
        assert!(!settled.restarting);
        assert_eq!(written(&path).await.panel_url, new_url);
    }

    /// The panel can ask before it moves. Nothing changes here.
    #[tokio::test]
    async fn a_check_in_at_an_address_not_in_the_settings_changes_nothing() {
        let fake = signed_panel(json!({ "config": { "revision": "r1" } }));
        let url = fake.serve_http().await;
        let other = fake.serve_http().await;
        let (_dir, path, mut settings) = pinned(&url, |_| {}).await;

        let (outcome, answer) = check_in_at(&mut settings, Some(&other)).await;

        assert_eq!(outcome, Outcome::Unchanged);
        assert_eq!(answer.unwrap().revision.as_deref(), Some("r1"));
        assert_eq!(written(&path).await.panel_url, url);
        assert_eq!(settings.endpoint(), &url);
    }

    #[tokio::test]
    async fn a_check_in_says_why_the_panel_was_not_reached() {
        let fake = signed_panel(json!({}));
        let url = fake.serve_http().await;
        let impostor = FakePanel::signed_by(None);
        impostor.set(|panel| panel.heartbeat = Some(moving()));
        let nowhere = Url::parse("http://127.0.0.1:9/").unwrap();
        for (at, why) in [
            (&nowhere, "http://127.0.0.1:9/"),
            (&impostor.serve_http().await, "Convoy-Signature"),
        ] {
            let (_dir, path, mut settings) = pinned(&url, |_| {}).await;

            let (outcome, answer) = check_in_at(&mut settings, Some(at)).await;

            assert_eq!(outcome, Outcome::Unchanged);
            let error = answer.unwrap_err();
            assert!(matches!(error, Error::CheckIn(_)));
            assert!(error.to_string().contains(why), "{error}");
            assert_eq!(written(&path).await.panel_url, url);
            assert!(!settings.trialing());
        }
    }

    /// Without the key there is no telling who answers, and the secret must
    /// not go out in clear.
    #[tokio::test]
    async fn refuses_to_check_in_where_it_could_be_fooled() {
        let fake = signed_panel(json!({}));
        let other = fake.serve_http().await;
        let secure = Url::parse("https://panel.example.com/").unwrap();

        let (_dir, _path, mut unpinned) = agent_at(&secure).await;
        let (_dir2, _path2, mut downgraded) = pinned(&secure, |_| {}).await;
        for settings in [&mut unpinned, &mut downgraded] {
            let (_, answer) = check_in_at(settings, Some(&other)).await;
            assert!(matches!(answer, Err(Error::InvalidCheckIn(_))));
        }

        assert!(fake.requests().is_empty());
    }

    /// The admin fixed what kept the panel's new address from answering and
    /// asks for another try, without waiting for the next one.
    #[tokio::test]
    async fn a_check_in_tries_a_failed_revision_again() {
        let moved = signed_panel(json!({}));
        let moved_url = moved.serve_http().await;
        let fake = signed_panel(json!({
            "config": { "revision": "r2", "panel_url": moved_url.as_str() },
        }));
        let url = fake.serve_http().await;
        let (_dir, path, mut settings) = pinned(&url, |_| {}).await;
        let client = plain();
        let mut state = Beat::default();
        beat(&client, &mut settings, None, &mut state).await;
        for _ in 0..crate::panel::settings::TRIAL_ATTEMPTS {
            settings.trial_failed("connection refused").await;
        }
        assert_eq!(
            beat(&client, &mut settings, None, &mut state).await,
            Outcome::Unchanged
        );
        assert_eq!(
            fake.requests_to(HEARTBEAT)[1].body["config"]["error"]["retrying"],
            json!(true)
        );

        let (outcome, _) = check_in_at(&mut settings, None).await;
        assert_eq!(outcome, Outcome::Trying);
        assert_eq!(
            beat(&client, &mut settings, None, &mut state).await,
            Outcome::Applied
        );
        assert_eq!(written(&path).await.panel_url, moved_url);
    }

    /// `anchor pin-panel-key` writes the file while Anchor runs.
    #[tokio::test]
    async fn takes_up_a_key_pinned_while_it_runs() {
        let fake = signed_panel(json!({}));
        let url = fake.serve_http().await;
        let (_dir, path, mut settings) = agent_at(&url).await;
        let old = SigningKey::old().public();

        crate::panel::identity::pin_panel_key(&path, &old.fingerprint())
            .await
            .unwrap();
        beat(&plain(), &mut settings, None, &mut Beat::default()).await;

        let seen = &fake.requests_to(HEARTBEAT)[0];
        assert_eq!(header(seen, "convoy-panel-key"), Some(old.id()));
    }
}
