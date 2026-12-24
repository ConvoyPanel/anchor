mod artifacts;
mod check_in;
mod consoles;
mod port_forwards;
mod pve;
mod snippets;
mod status;

use std::sync::Arc;

use axum::{
    Extension, Json, Router,
    body::Body,
    extract::{Path, State, WebSocketUpgrade, ws::WebSocket},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{any, get, post, put},
};
use futures_util::StreamExt;
use serde::Serialize;
use tower_http::{request_id::MakeRequestUuid, trace::TraceLayer};

use crate::{
    config::{Config, Mode, Tls},
    console::{self, OpenSession, Sessions},
    error::{Detail, Error, Result},
    guest_networks::GuestNetworks,
    panel::{check_in::CheckIns, contact::Contact},
    protocol::{
        PROTOCOL_MAX, PROTOCOL_MIN, ReplayGuard, SESSION_PROTOCOL_PREFIX, SchemaRequest,
        TemplateAction, WEBSOCKET_PROTOCOL, decode_schema, decode_session, decode_template,
    },
    pve::{
        proxy::{PveProxy, REASON_HEADER},
        schema::{self, QemuCreateSchema},
    },
    server::Peer,
    templates::{
        Job, Jobs,
        space::{self, Spaces},
    },
};

#[derive(Clone)]
pub(crate) struct AppState {
    config: Arc<Config>,
    jobs: Jobs,
    /// `None` on a relay, and on an agent without a Proxmox API token.
    pve: Option<Arc<PveProxy>>,
    /// The ids of the tokens the routes that change something have taken.
    replay: Arc<ReplayGuard>,
    /// The consoles open on this agent.
    sessions: Sessions,
    /// Asks the heartbeat task for one now.
    check_ins: CheckIns,
    /// Has to know where the panel is.
    guest_networks: Option<Arc<GuestNetworks>>,
    /// How the heartbeats go, for `anchor status`.
    contact: Arc<Contact>,
}

impl AppState {
    /// A request with a token only the panel can mint came from `peer`. Not
    /// said of a console's or a download's: somebody else sends those.
    fn heard_from_panel(&self, peer: Option<Extension<Peer>>) {
        if let (Some(guest_networks), Some(Extension(Peer(address)))) = (&self.guest_networks, peer)
        {
            guest_networks.heard_from(address);
        }
    }
}

#[derive(Debug, Serialize)]
struct HealthResponse {
    status: &'static str,
}

#[derive(Debug, Serialize)]
struct InfoResponse<'a> {
    version: &'a str,
    mode: Mode,
    protocol: ProtocolRange,
    capabilities: Vec<&'static str>,
}

#[derive(Debug, Serialize)]
struct ProtocolRange {
    min: u16,
    max: u16,
}

pub const AGENT_CAPABILITIES: &[&str] = &["console.qemu.vnc", "console.qemu.terminal"];
/// This agent closes consoles when the panel asks it to.
pub const CONSOLE_CLOSE_CAPABILITY: &str = "console.close";
pub const TEMPLATE_CAPABILITY: &str = "templates.install";
/// Reading the API schema needs no configuration beyond the docs package, so an
/// agent advertises it unconditionally and the panel falls back to its own
/// bundled copy only when a node cannot answer.
pub const SCHEMA_CAPABILITY: &str = "pve.schema";
/// This node can be the *source* of a migration.
pub const EXPORT_CAPABILITY: &str = "migration.export";
/// This node can be the *destination* of a migration.
///
/// It restores a URL, which is all `templates.install` ever did, so this looked
/// at first like it needed no capability of its own. It does: a migration sends
/// `finalize_as_template: false`, and an agent old enough to lack that field
/// silently defaults it to true and converts the tenant's guest into a template
/// that cannot be started. The panel must be able to tell those agents apart
/// before it moves anyone's machine, and a missing capability is how.
pub const MIGRATION_INSTALL_CAPABILITY: &str = "migration.install";
/// This node can write the cloud-init snippets that carry a server's
/// provisioner scripts. The panel will not build a server with provisioners on
/// a node that does not say so, because Proxmox would have nowhere to read
/// them from.
pub const SNIPPETS_CAPABILITY: &str = "provisioning.snippets";
/// This agent forwards the panel's Proxmox API calls to its own node, which is
/// the only way the panel reaches that API. Reported only when the agent holds
/// a token to make those calls with.
pub const PVE_PROXY_CAPABILITY: &str = "pve.proxy";

/// This node applies the port forwards the panel sends, as DNAT rules in an
/// nftables table of Anchor's own.
pub const PORT_FORWARDS_CAPABILITY: &str = "networking.port_forwards";
/// A forward may name the one address of the node it is for. The panel may send
/// `address` only to an agent that reports this: an older one refuses the
/// whole list over a field it doesn't know.
pub const PORT_FORWARD_ADDRESS_CAPABILITY: &str = "networking.port_forwards.address";
/// This node applies the `guest_networks` of a heartbeat reply: what guests on
/// a bridge may reach on the node and its tailnet.
pub const GUEST_NETWORKS_CAPABILITY: &str = "networking.guest_networks";
/// It takes `isolate_guests` for a network.
pub const ISOLATE_GUESTS_CAPABILITY: &str = "networking.guest_networks.isolate";
/// It takes `block_tunnels` for a network, and its heartbeat has
/// `tunnels_exposed`.
pub const BLOCK_TUNNELS_CAPABILITY: &str = "networking.guest_networks.tunnels";
pub const RELAY_CAPABILITIES: &[&str] = &["console.relay"];
/// This build applies the settings the panel sends in its heartbeat reply, so
/// the panel is free to send them. Reported by agents and relays alike, and in
/// the enrollment report too: the panel decides there whether to give a new
/// agent the HTTPS listener or the old loopback one.
pub const CONFIG_REMOTE_CAPABILITY: &str = "config.remote";
/// This build sends a heartbeat when the panel asks for one, at an address the
/// panel names, and tries again by itself when a new address didn't answer.
/// Reported by agents and relays.
pub const CHECK_IN_CAPABILITY: &str = "config.check_in";
/// `anchor enroll` answers the panel's reachability check on port 2115 while
/// it waits for the panel's reply, so the panel can tell it which address
/// reaches the node. Reported in the enrollment report only, by agents: the
/// panel refuses an agent that does not say so.
pub const ENROLL_REACHABILITY_CAPABILITY: &str = "enroll.reachability";
/// This agent is serving HTTPS itself, with the node's Proxmox certificate.
/// Reported for the setting in effect, not the one in the file, which can be
/// a restart ahead.
pub const API_TLS_CAPABILITY: &str = "api.tls";
/// This build checks the panel's signature on every reply and pins the
/// panel's identity key. Reported by agents and relays, in the enrollment
/// report and every heartbeat: the panel refuses to enroll a build without it.
pub const PANEL_IDENTITY_CAPABILITY: &str = "panel.identity";
/// This relay can verify an agent against the cluster CA a session names.
pub const RELAY_CA_CAPABILITY: &str = "console.relay.ca";
/// This agent can verify the source of a migration against the cluster CA the
/// install names. Without it, a destination cannot download from a source
/// that serves its Proxmox certificate.
pub const MIGRATION_INSTALL_CA_CAPABILITY: &str = "migration.install.ca";

/// This relay also accepts an agent with a certificate from a public CA, for
/// exactly the name in the session's URL, next to one from the cluster CA. The
/// panel can then use a console to a node that has a Let's Encrypt certificate.
pub const RELAY_PUBLIC_CERTIFICATE_CAPABILITY: &str = "console.relay.public_certificate";
/// The same for the source of a migration this agent installs from.
pub const MIGRATION_INSTALL_PUBLIC_CERTIFICATE_CAPABILITY: &str =
    "migration.install.public_certificate";
/// This agent says how much room its export and download folders have, so the
/// panel can check before it stops a guest to move it.
pub const MIGRATION_SPACE_CAPABILITY: &str = "migration.space";

/// What this installation can actually do.
///
/// Templates are advertised only when the agent is configured to install them,
/// so the panel can leave a node out of an import rather than queueing work
/// that is going to be refused. Snippets likewise, and independently: writing
/// a small file is a different grant from restoring a guest image.
///
/// `/api/v1/info` and the heartbeat both answer from here, because the panel
/// records whichever it heard from last.
pub(crate) fn capabilities(config: &Config) -> Vec<&'static str> {
    match config.mode {
        Mode::Relay => {
            let mut capabilities = RELAY_CAPABILITIES.to_vec();
            capabilities.push(RELAY_CA_CAPABILITY);
            capabilities.push(RELAY_PUBLIC_CERTIFICATE_CAPABILITY);
            capabilities.push(CONFIG_REMOTE_CAPABILITY);
            capabilities.push(CHECK_IN_CAPABILITY);
            capabilities.push(PANEL_IDENTITY_CAPABILITY);
            capabilities
        }
        Mode::Agent => {
            let mut capabilities = AGENT_CAPABILITIES.to_vec();
            capabilities.push(CONSOLE_CLOSE_CAPABILITY);
            capabilities.push(SCHEMA_CAPABILITY);
            if config.agent.templates_enabled {
                capabilities.push(TEMPLATE_CAPABILITY);
                // Same pipeline, but only an agent that honors
                // `finalize_as_template` may receive a migration.
                capabilities.push(MIGRATION_INSTALL_CAPABILITY);
                capabilities.push(MIGRATION_INSTALL_CA_CAPABILITY);
                capabilities.push(MIGRATION_INSTALL_PUBLIC_CERTIFICATE_CAPABILITY);
                capabilities.push(MIGRATION_SPACE_CAPABILITY);
                if config.agent.exports_enabled {
                    capabilities.push(EXPORT_CAPABILITY);
                }
            }
            if config.agent.snippets_enabled {
                capabilities.push(SNIPPETS_CAPABILITY);
            }
            // Only a token a header can carry: the proxy is not built with
            // any other, and the panel must not be told it can manage a node
            // whose every call would be refused.
            if config
                .agent
                .proxmox_token
                .as_ref()
                .is_some_and(|token| token.usable())
            {
                capabilities.push(PVE_PROXY_CAPABILITY);
            }
            if config.agent.port_forwards_enabled {
                capabilities.push(PORT_FORWARDS_CAPABILITY);
                capabilities.push(PORT_FORWARD_ADDRESS_CAPABILITY);
            }
            if config.agent.guest_networks_enabled {
                capabilities.push(GUEST_NETWORKS_CAPABILITY);
                capabilities.push(ISOLATE_GUESTS_CAPABILITY);
                capabilities.push(BLOCK_TUNNELS_CAPABILITY);
            }
            capabilities.push(CONFIG_REMOTE_CAPABILITY);
            capabilities.push(CHECK_IN_CAPABILITY);
            capabilities.push(PANEL_IDENTITY_CAPABILITY);
            if config.tls == Tls::Proxmox {
                capabilities.push(API_TLS_CAPABILITY);
            }
            capabilities
        }
    }
}

/// Build a router without holding on to the job registry — enough for tests
/// that only drive HTTP; `serve` uses [`build`].
#[cfg(test)]
pub fn router(config: Config) -> Router {
    router_and_jobs(config).0
}

/// As [`router`], but keeping the registry, so a test can put an artifact on
/// disk and then ask for it over HTTP.
#[cfg(test)]
pub fn router_and_jobs(config: Config) -> (Router, Jobs) {
    build(
        Arc::new(config),
        ReplayGuard::default(),
        CheckIns::channel().0,
        None,
        Arc::default(),
    )
}

/// Build the router alongside the job registry it shares.
///
/// `serve` needs the registry itself — to clear scratch space left by a
/// previous run before anything can queue new work — so the two are handed back
/// together rather than the registry being buried in router state.
pub fn build(
    config: Arc<Config>,
    replay: ReplayGuard,
    check_ins: CheckIns,
    guest_networks: Option<Arc<GuestNetworks>>,
    contact: Arc<Contact>,
) -> (Router, Jobs) {
    let jobs = Jobs::new(Arc::clone(&config));
    let pve = match config.mode {
        Mode::Agent => PveProxy::new(&config.agent).unwrap_or_else(|error| {
            tracing::error!(%error, "cannot forward the panel's Proxmox API calls");
            None
        }),
        Mode::Relay => None,
    }
    .map(Arc::new);

    let router = Router::new()
        .route("/health", get(health))
        .route("/api/v1/info", get(info))
        .route("/api/v1/console", get(console_session))
        .route("/api/v1/console/close", post(consoles::close))
        .route("/api/v1/pve/schema", get(pve_schema))
        .route("/api/v1/templates/installs", post(start_install))
        .route(
            "/api/v1/templates/installs/{id}",
            get(job_status).delete(cancel_job),
        )
        .route("/api/v1/templates/exports", post(start_export))
        .route("/api/v1/templates/space", get(free_space))
        // `Status` and `Cancel` are one pair of commands over both kinds of
        // job, so they get one pair of routes. The install path above stays
        // exactly where it was, because the panel is already polling it.
        .route(
            "/api/v1/templates/jobs/{id}",
            get(job_status).delete(cancel_job),
        )
        // The contract's path, unprefixed: it is the URL handed to another
        // node's installer, not part of the panel-facing v1 surface.
        .route(
            "/artifacts/{artifact}",
            get(artifacts::download).delete(artifacts::discard),
        )
        .route(
            "/api/v1/snippets/{name}",
            put(snippets::write).delete(snippets::delete),
        )
        .route(&format!("{}/{{*path}}", pve::PREFIX), any(pve::forward))
        .route("/api/v1/port-forwards", put(port_forwards::replace))
        .route("/api/v1/panel/check-in", post(check_in::check_in))
        .route("/api/v1/status", get(status::status))
        .with_state(AppState {
            config,
            jobs: jobs.clone(),
            pve,
            replay: Arc::new(replay),
            sessions: Sessions::default(),
            check_ins,
            guest_networks,
            contact,
        })
        .layer(axum::middleware::from_fn(log_failure))
        .layer(tower_http::request_id::SetRequestIdLayer::new(
            axum::http::HeaderName::from_static("x-request-id"),
            MakeRequestUuid,
        ))
        // `log_failure` says what this would, and which request it was.
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(request_span)
                .on_failure(()),
        );

    (router, jobs)
}

/// Say in the journal which request failed and why.
async fn log_failure(request: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let response = next.run(request).await;
    let status = response.status();
    if !status.is_server_error() {
        return response;
    }

    let status = status.as_u16();
    if let Some(Detail(error)) = response.extensions().get() {
        tracing::warn!(%method, path, status, error, "could not answer a request");
    } else if let Some(reason) = response.headers().get(REASON_HEADER) {
        // Proxmox's own answer, which the panel gets and deals with.
        let reason = String::from_utf8_lossy(reason.as_bytes());
        if reason.contains("guest agent is not running") {
            // Any guest without the agent, at every look.
            tracing::debug!(%method, path, status, %reason, "Proxmox refused a call");
        } else {
            tracing::info!(%method, path, status, %reason, "Proxmox refused a call");
        }
    } else {
        tracing::warn!(%method, path, status, "could not answer a request");
    }

    response
}

/// The span a request is traced in: its method and path, never its query
/// string. An artifact download carries its token there, and the token reads
/// a guest's whole disk for hours, so it must not reach the journal even with
/// debug logging on.
fn request_span(request: &axum::http::Request<Body>) -> tracing::Span {
    tracing::debug_span!(
        "request",
        method = %request.method(),
        path = %request.uri().path(),
        version = ?request.version(),
    )
}

async fn health() -> Json<HealthResponse> {
    Json(HealthResponse { status: "ok" })
}

async fn info(State(state): State<AppState>) -> Json<InfoResponse<'static>> {
    Json(InfoResponse {
        version: env!("CARGO_PKG_VERSION"),
        mode: state.config.mode,
        protocol: ProtocolRange {
            min: PROTOCOL_MIN,
            max: PROTOCOL_MAX,
        },
        capabilities: capabilities(&state.config),
    })
}

/// Hand back Proxmox's own parameter schema for creating a guest.
///
/// Read on demand rather than cached: it changes only when the node is upgraded,
/// the panel caches the answer anyway, and a stale schema is worse than a slow
/// one -- it would validate a profile against rules this node stopped enforcing.
async fn pve_schema(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<QemuCreateSchema>> {
    let claims = decode_schema(bearer(&headers)?, &state.config)?;
    ensure_agent(&state)?;

    let SchemaRequest::QemuCreate = claims.schema;

    Ok(Json(schema::load(&state.config.agent.apidoc_path)?))
}

/// Queue a template install described entirely by the bearer token.
async fn start_install(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<Job>)> {
    let claims = decode_template(bearer(&headers)?, &state.config)?;
    ensure_agent(&state)?;

    state.replay.admit(&claims)?;
    let TemplateAction::Install(spec) = claims.template else {
        return Err(Error::InvalidSession);
    };

    let job = state.jobs.start(*spec)?;

    Ok((StatusCode::ACCEPTED, Json(job)))
}

/// Queue an export described entirely by the bearer token.
async fn start_export(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<Job>)> {
    let claims = decode_template(bearer(&headers)?, &state.config)?;
    ensure_agent(&state)?;

    state.replay.admit(&claims)?;
    let TemplateAction::Export(spec) = claims.template else {
        return Err(Error::InvalidSession);
    };

    let job = state.jobs.start_export(*spec)?;

    Ok((StatusCode::ACCEPTED, Json(job)))
}

/// How much room this node has for an archive, on either side of a migration.
async fn free_space(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<Spaces>> {
    let claims = decode_template(bearer(&headers)?, &state.config)?;
    ensure_agent(&state)?;

    let TemplateAction::Space = claims.template else {
        return Err(Error::InvalidSession);
    };

    Ok(Json(space::spaces(&state.config.agent).await?))
}

async fn job_status(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Job>> {
    authorize_job(&state, &headers, &id, JobAction::Status)?;

    Ok(Json(state.jobs.get(&id)?))
}

async fn cancel_job(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Job>> {
    authorize_job(&state, &headers, &id, JobAction::Cancel)?;

    Ok(Json(state.jobs.cancel(&id)?))
}

enum JobAction {
    Status,
    Cancel,
}

/// A job token names the job it may touch, so one minted to poll install A
/// cannot be replayed to cancel install B.
fn authorize_job(state: &AppState, headers: &HeaderMap, id: &str, action: JobAction) -> Result<()> {
    let claims = decode_template(bearer(headers)?, &state.config)?;
    ensure_agent(state)?;

    // A status poll changes nothing, so only a cancel is taken once.
    let canceling = matches!(action, JobAction::Cancel);
    let job = match (&claims.template, action) {
        (TemplateAction::Status { job }, JobAction::Status) => job,
        (TemplateAction::Cancel { job }, JobAction::Cancel) => job,
        _ => return Err(Error::InvalidSession),
    };

    if job != id {
        return Err(Error::InvalidSession);
    }
    if canceling {
        state.replay.admit(&claims)?;
    }

    Ok(())
}

pub(crate) fn ensure_agent(state: &AppState) -> Result<()> {
    if state.config.mode != Mode::Agent {
        return Err(Error::InvalidMode("relay".into()));
    }

    Ok(())
}

pub(crate) fn bearer(headers: &HeaderMap) -> Result<&str> {
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .ok_or(Error::InvalidSession)
}

/// Read a request body into memory, refusing it the moment it passes `limit`
/// bytes with the error `too_large` makes.
///
/// A declared `Content-Length` over the limit is refused without reading a
/// byte; a body that declares nothing, or lies, is cut off as soon as it
/// crosses the line rather than after it has all arrived.
pub(crate) async fn read_body(
    headers: &HeaderMap,
    body: Body,
    limit: usize,
    too_large: impl Fn() -> Error,
) -> Result<Vec<u8>> {
    let declared = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());

    if declared.is_some_and(|length| length > limit as u64) {
        return Err(too_large());
    }

    let mut contents = Vec::with_capacity(declared.unwrap_or_default() as usize);
    let mut stream = body.into_data_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if contents.len() + chunk.len() > limit {
            return Err(too_large());
        }
        contents.extend_from_slice(&chunk);
    }

    Ok(contents)
}

async fn console_session(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response> {
    let token = session_token(&headers)?;
    let claims = decode_session(token, &state.config)?;

    match state.config.mode {
        Mode::Agent if claims.relay.is_some() => return Err(Error::InvalidMode("agent".into())),
        Mode::Relay if claims.relay.is_none() => return Err(Error::InvalidMode("relay".into())),
        _ => {}
    }
    // The panel mints a token for each connection it opens.
    state.replay.admit(&claims)?;
    // A relay's session ends when the agent closes its end of it.
    let open = match state.config.mode {
        Mode::Agent => Some(state.sessions.open(&claims)?),
        Mode::Relay => None,
    };

    Ok(ws
        .protocols([WEBSOCKET_PROTOCOL])
        .on_upgrade(move |socket| handle_socket(socket, state, claims, open))
        .into_response())
}

fn session_token(headers: &HeaderMap) -> Result<&str> {
    let protocols = headers
        .get(axum::http::header::SEC_WEBSOCKET_PROTOCOL)
        .and_then(|value| value.to_str().ok())
        .ok_or(Error::InvalidSession)?;
    tracing::debug!(
        protocol_count = protocols.split(',').count(),
        "received console WebSocket protocols"
    );

    protocols
        .split(',')
        .map(str::trim)
        .find_map(|protocol| protocol.strip_prefix(SESSION_PROTOCOL_PREFIX))
        .filter(|token| !token.is_empty())
        .ok_or(Error::InvalidSession)
}

async fn handle_socket(
    socket: WebSocket,
    state: AppState,
    claims: crate::protocol::SessionClaims,
    open: Option<OpenSession>,
) {
    let result = match &open {
        Some(open) => console::serve_agent(socket, &state.config, claims.console, open).await,
        None => {
            console::serve_relay(socket, claims.relay.expect("relay target was validated")).await
        }
    };

    if let Err(error) = result {
        tracing::warn!(%error, "console session ended with an error");
    }
}

impl IntoResponse for InfoResponse<'_> {
    fn into_response(self) -> Response {
        (StatusCode::OK, Json(self)).into_response()
    }
}

#[cfg(test)]
mod tests {
    use axum::{body::Body, http::Request};
    use jsonwebtoken::{EncodingKey, Header, encode};
    use serde_json::json;
    use tower::ServiceExt;
    use url::Url;

    use super::*;
    use sha2::{Digest, Sha256};

    use crate::{
        config::AgentConfig, port_forwards::testing::FakeNft, protocol::now, templates::Artifacts,
    };

    const SECRET: &str = "12345678901234567890123456789012";

    fn config(mode: Mode) -> Config {
        Config {
            mode,
            listen_addr: "127.0.0.1:2115".parse().unwrap(),
            installation_id: "anchor_1".into(),
            secret: SECRET.into(),
            panel_url: Url::parse("https://panel.example.com").unwrap(),
            public_url: None,
            tls: Default::default(),
            revision: None,
            panel_key: None,
            tls_verify: true,
            panel_tls_sha256: None,
            panel_certificates: Vec::new(),
            agent: AgentConfig::default(),
        }
    }

    /// Mint a template token the way the panel does, so the tests exercise the
    /// real signature and audience checks rather than a bypass.
    fn token(template: serde_json::Value, audience: &str) -> String {
        let claims = json!({
            "iss": "https://panel.example.com",
            "sub": "panel",
            "aud": audience,
            "exp": now() + 60,
            "iat": now(),
            "jti": uuid::Uuid::new_v4().to_string(),
            "protocol": PROTOCOL_MAX,
            "template": template,
        });

        encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(SECRET.as_bytes()),
        )
        .unwrap()
    }

    fn install_claim() -> serde_json::Value {
        json!({
            "action": "install",
            "name": "debian-12-amd64",
            "url": "https://cdn.example.com/debian-12.vma.zst",
            "sha256": "a".repeat(64),
            "size": 1024,
            "vmid": 4001,
            "storage": "local",
            "overwrite": false,
        })
    }

    async fn status_of(router: Router, request: Request<Body>) -> StatusCode {
        router.oneshot(request).await.unwrap().status()
    }

    #[tokio::test]
    async fn reports_mode_protocol_and_capabilities() {
        let response = router(config(Mode::Agent))
            .oneshot(Request::get("/api/v1/info").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["mode"], "agent");
        assert_eq!(body["protocol"]["max"], PROTOCOL_MAX);
        assert_eq!(body["capabilities"][0], "console.qemu.vnc");
        assert!(
            body["capabilities"]
                .as_array()
                .unwrap()
                .contains(&json!(TEMPLATE_CAPABILITY))
        );
    }

    fn get_space(action: serde_json::Value) -> Request<Body> {
        Request::get("/api/v1/templates/space")
            .header(
                "authorization",
                format!("Bearer {}", token(action, "anchor_1")),
            )
            .body(Body::empty())
            .unwrap()
    }

    #[tokio::test]
    async fn says_how_much_room_a_migration_has() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = config(Mode::Agent);
        config.agent.export_dir = dir.path().join("exports").display().to_string();
        config.agent.template_temp_dir = dir.path().join("downloads").display().to_string();
        assert!(
            capabilities_of(config.clone())
                .await
                .contains(&json!(MIGRATION_SPACE_CAPABILITY))
        );

        let response = router(config.clone())
            .oneshot(get_space(json!({ "action": "space" })))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_of(response).await;
        for (field, path) in [
            ("exports", &config.agent.export_dir),
            ("downloads", &config.agent.template_temp_dir),
        ] {
            assert_eq!(body[field]["path"], json!(path));
            assert!(body[field]["free"].is_u64(), "{body}");
            assert!(body[field]["total"].as_u64() > Some(0), "{body}");
        }

        // A token for anything else doesn't read it, and a node that doesn't
        // export has no room for one.
        assert_eq!(
            status_of(router(config.clone()), get_space(install_claim())).await,
            StatusCode::UNAUTHORIZED
        );
        config.agent.exports_enabled = false;
        let response = router(config)
            .oneshot(get_space(json!({ "action": "space" })))
            .await
            .unwrap();
        assert_eq!(json_of(response).await["exports"], json!(null));
    }

    #[tokio::test]
    async fn hides_the_template_capability_when_it_is_switched_off() {
        let mut config = config(Mode::Agent);
        config.agent.templates_enabled = false;

        let response = router(config)
            .oneshot(Request::get("/api/v1/info").body(Body::empty()).unwrap())
            .await
            .unwrap();

        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(
            !body["capabilities"]
                .as_array()
                .unwrap()
                .contains(&json!(TEMPLATE_CAPABILITY))
        );
    }

    #[tokio::test]
    async fn exposes_health_check() {
        let response = router(config(Mode::Relay))
            .oneshot(Request::get("/health").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn installs_require_a_bearer_token() {
        let status = status_of(
            router(config(Mode::Agent)),
            Request::post("/api/v1/templates/installs")
                .body(Body::empty())
                .unwrap(),
        )
        .await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn installs_reject_a_token_minted_for_another_anchor() {
        let status = status_of(
            router(config(Mode::Agent)),
            Request::post("/api/v1/templates/installs")
                .header(
                    "authorization",
                    format!("Bearer {}", token(install_claim(), "anchor_2")),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_status_token_cannot_start_an_install() {
        let status = status_of(
            router(config(Mode::Agent)),
            Request::post("/api/v1/templates/installs")
                .header(
                    "authorization",
                    format!(
                        "Bearer {}",
                        token(json!({ "action": "status", "job": "job_1" }), "anchor_1")
                    ),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_status_token_cannot_cancel_a_different_job() {
        let status = status_of(
            router(config(Mode::Agent)),
            Request::delete("/api/v1/templates/installs/job_2")
                .header(
                    "authorization",
                    format!(
                        "Bearer {}",
                        token(json!({ "action": "cancel", "job": "job_1" }), "anchor_1")
                    ),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn polling_an_unknown_job_is_a_404() {
        let status = status_of(
            router(config(Mode::Agent)),
            Request::get("/api/v1/templates/installs/job_1")
                .header(
                    "authorization",
                    format!(
                        "Bearer {}",
                        token(json!({ "action": "status", "job": "job_1" }), "anchor_1")
                    ),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await;

        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn a_relay_refuses_template_work() {
        let status = status_of(
            router(config(Mode::Relay)),
            Request::post("/api/v1/templates/installs")
                .header(
                    "authorization",
                    format!("Bearer {}", token(install_claim(), "anchor_1")),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn installs_are_refused_when_templates_are_disabled() {
        let mut config = config(Mode::Agent);
        config.agent.templates_enabled = false;

        let status = status_of(
            router(config),
            Request::post("/api/v1/templates/installs")
                .header(
                    "authorization",
                    format!("Bearer {}", token(install_claim(), "anchor_1")),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await;

        assert_eq!(status, StatusCode::CONFLICT);
    }

    fn export_claim() -> serde_json::Value {
        json!({
            "action": "export",
            "vmid": 100,
            "mode": "stop",
            "compress": "zstd",
        })
    }

    /// A router with one artifact already on disk and in the registry, which is
    /// the state a finished export leaves behind.
    async fn node_with_artifact(body: &[u8]) -> (Router, tempfile::TempDir, String, String) {
        let dir = tempfile::tempdir().unwrap();
        let mut config = config(Mode::Agent);
        config.agent.export_dir = dir.path().display().to_string();

        let (router, jobs) = router_and_jobs(config);
        let id = Artifacts::allocate_id();
        let artifact_dir = jobs.artifacts().directory_for(&id);
        tokio::fs::create_dir_all(&artifact_dir).await.unwrap();
        let path = artifact_dir.join("vzdump-qemu-100-2026_09_20-12_00_00.vma.zst");
        tokio::fs::write(&path, body).await.unwrap();

        let sha256 = hex::encode(Sha256::digest(body));
        jobs.artifacts().register(
            path,
            sha256.clone(),
            body.len() as u64,
            id.clone(),
            Some(artifact_dir),
        );

        (router, dir, id, sha256)
    }

    /// A download request carrying a token minted for `token_id`.
    fn fetch(id: &str, token_id: &str, range: Option<&str>) -> Request<Body> {
        let mut request = Request::get(format!("/artifacts/{id}")).header(
            "authorization",
            format!(
                "Bearer {}",
                token(
                    json!({ "action": "fetch", "artifact": token_id }),
                    "anchor_1"
                )
            ),
        );
        if let Some(range) = range {
            request = request.header("range", range);
        }

        request.body(Body::empty()).unwrap()
    }

    async fn body_of(response: Response) -> Vec<u8> {
        axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec()
    }

    fn header_of(response: &Response, name: &str) -> String {
        response
            .headers()
            .get(name)
            .map(|value| value.to_str().unwrap().to_owned())
            .unwrap_or_default()
    }

    #[tokio::test]
    async fn advertises_the_export_capability() {
        let response = router(config(Mode::Agent))
            .oneshot(Request::get("/api/v1/info").body(Body::empty()).unwrap())
            .await
            .unwrap();

        let body: serde_json::Value = serde_json::from_slice(&body_of(response).await).unwrap();
        assert!(
            body["capabilities"]
                .as_array()
                .unwrap()
                .contains(&json!(EXPORT_CAPABILITY))
        );
    }

    /// The destination half is a capability rather than an assumption because an
    /// agent that predates `finalize_as_template` silently defaults it to true
    /// and turns the tenant's guest into an unstartable template. The panel has
    /// to be able to refuse such an agent before it moves anyone's machine.
    #[tokio::test]
    async fn advertises_the_migration_install_capability() {
        let response = router(config(Mode::Agent))
            .oneshot(Request::get("/api/v1/info").body(Body::empty()).unwrap())
            .await
            .unwrap();

        let body: serde_json::Value = serde_json::from_slice(&body_of(response).await).unwrap();
        assert!(
            body["capabilities"]
                .as_array()
                .unwrap()
                .contains(&json!(MIGRATION_INSTALL_CAPABILITY))
        );
    }

    #[tokio::test]
    async fn hides_the_migration_install_capability_without_the_install_pipeline() {
        let mut config = config(Mode::Agent);
        config.agent.templates_enabled = false;

        let response = router(config)
            .oneshot(Request::get("/api/v1/info").body(Body::empty()).unwrap())
            .await
            .unwrap();

        let body: serde_json::Value = serde_json::from_slice(&body_of(response).await).unwrap();
        let capabilities = body["capabilities"].as_array().unwrap();
        assert!(!capabilities.contains(&json!(MIGRATION_INSTALL_CAPABILITY)));
    }

    #[tokio::test]
    async fn hides_the_export_capability_when_it_is_switched_off() {
        let mut config = config(Mode::Agent);
        config.agent.exports_enabled = false;

        let response = router(config)
            .oneshot(Request::get("/api/v1/info").body(Body::empty()).unwrap())
            .await
            .unwrap();

        let body: serde_json::Value = serde_json::from_slice(&body_of(response).await).unwrap();
        let capabilities = body["capabilities"].as_array().unwrap();
        assert!(!capabilities.contains(&json!(EXPORT_CAPABILITY)));
        // The install half is unaffected.
        assert!(capabilities.contains(&json!(TEMPLATE_CAPABILITY)));
    }

    #[tokio::test]
    async fn exports_require_a_bearer_token() {
        let status = status_of(
            router(config(Mode::Agent)),
            Request::post("/api/v1/templates/exports")
                .body(Body::empty())
                .unwrap(),
        )
        .await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn an_install_token_cannot_start_an_export() {
        let status = status_of(
            router(config(Mode::Agent)),
            Request::post("/api/v1/templates/exports")
                .header(
                    "authorization",
                    format!("Bearer {}", token(install_claim(), "anchor_1")),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn an_export_token_cannot_start_an_install() {
        let status = status_of(
            router(config(Mode::Agent)),
            Request::post("/api/v1/templates/installs")
                .header(
                    "authorization",
                    format!("Bearer {}", token(export_claim(), "anchor_1")),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_relay_refuses_export_work() {
        let status = status_of(
            router(config(Mode::Relay)),
            Request::post("/api/v1/templates/exports")
                .header(
                    "authorization",
                    format!("Bearer {}", token(export_claim(), "anchor_1")),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn exports_are_refused_when_they_are_disabled() {
        let mut config = config(Mode::Agent);
        config.agent.exports_enabled = false;

        let status = status_of(
            router(config),
            Request::post("/api/v1/templates/exports")
                .header(
                    "authorization",
                    format!("Bearer {}", token(export_claim(), "anchor_1")),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await;

        assert_eq!(status, StatusCode::CONFLICT);
    }

    /// `Status` and `Cancel` are one pair of commands over both kinds of job,
    /// so the shared route answers for either.
    #[tokio::test]
    async fn the_shared_job_route_authorizes_the_same_way() {
        let router = router(config(Mode::Agent));

        let status = status_of(
            router.clone(),
            Request::get("/api/v1/templates/jobs/job_1")
                .header(
                    "authorization",
                    format!(
                        "Bearer {}",
                        token(json!({ "action": "status", "job": "job_1" }), "anchor_1")
                    ),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let status = status_of(
            router,
            Request::get("/api/v1/templates/jobs/job_2")
                .header(
                    "authorization",
                    format!(
                        "Bearer {}",
                        token(json!({ "action": "status", "job": "job_1" }), "anchor_1")
                    ),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    /// The destination downloads through the install pipeline, which fetches
    /// `spec.url` with a bare GET and sets no headers -- it was built to pull
    /// public CDN images. The URL is therefore the only channel the token has,
    /// and a header-only check fails the real migration with a 401 while every
    /// header-based test passes.
    #[tokio::test]
    async fn a_token_in_the_query_string_downloads() {
        let (router, _dir, id, _) = node_with_artifact(b"payload").await;

        let minted = token(json!({ "action": "fetch", "artifact": id }), "anchor_1");
        let response = router
            .oneshot(
                Request::get(format!("/artifacts/{id}?token={minted}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body_of(response).await, b"payload");
    }

    /// The query string is a second door, not a weaker one.
    #[tokio::test]
    async fn a_query_token_for_another_artifact_is_still_refused() {
        let (router, _dir, id, _) = node_with_artifact(b"payload").await;
        let other = Artifacts::allocate_id();

        let minted = token(json!({ "action": "fetch", "artifact": other }), "anchor_1");
        let status = status_of(
            router,
            Request::get(format!("/artifacts/{id}?token={minted}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn downloading_requires_a_bearer_token() {
        let (router, _dir, id, _) = node_with_artifact(b"payload").await;

        let status = status_of(
            router,
            Request::get(format!("/artifacts/{id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    /// A token authorizes one artifact, not the dump directory.
    #[tokio::test]
    async fn a_token_for_one_artifact_cannot_fetch_another() {
        let (router, _dir, id, _) = node_with_artifact(b"payload").await;
        let other = Artifacts::allocate_id();

        let status = status_of(router, fetch(&id, &other, None)).await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_discard_token_cannot_download() {
        let (router, _dir, id, _) = node_with_artifact(b"payload").await;

        let status = status_of(
            router,
            Request::get(format!("/artifacts/{id}"))
                .header(
                    "authorization",
                    format!(
                        "Bearer {}",
                        token(json!({ "action": "discard", "artifact": id }), "anchor_1")
                    ),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_fetch_token_cannot_discard() {
        let (router, _dir, id, _) = node_with_artifact(b"payload").await;

        let status = status_of(
            router,
            Request::delete(format!("/artifacts/{id}"))
                .header(
                    "authorization",
                    format!(
                        "Bearer {}",
                        token(json!({ "action": "fetch", "artifact": id }), "anchor_1")
                    ),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_token_for_another_anchor_cannot_fetch() {
        let (router, _dir, id, _) = node_with_artifact(b"payload").await;

        let status = status_of(
            router,
            Request::get(format!("/artifacts/{id}"))
                .header(
                    "authorization",
                    format!(
                        "Bearer {}",
                        token(json!({ "action": "fetch", "artifact": id }), "anchor_2")
                    ),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn an_unknown_artifact_is_a_404() {
        let (router, _dir, _id, _) = node_with_artifact(b"payload").await;
        let absent = Artifacts::allocate_id();

        let status = status_of(router, fetch(&absent, &absent, None)).await;

        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    /// Even a validly signed token naming a traversal never reaches a path:
    /// the id is a registry key, and one that is not an id is not a key.
    #[tokio::test]
    async fn a_traversing_artifact_id_reaches_nothing() {
        for hostile in [
            "..%2F..%2F..%2Fetc%2Fshadow",
            "%2Fetc%2Fshadow",
            "..",
            "%2E%2E",
            "vzdump-qemu-100.vma.zst",
        ] {
            let (router, _dir, _id, _) = node_with_artifact(b"payload").await;
            let decoded = percent_decode(hostile);

            let response = router
                .oneshot(
                    Request::get(format!("/artifacts/{hostile}"))
                        .header(
                            "authorization",
                            format!(
                                "Bearer {}",
                                token(
                                    json!({ "action": "fetch", "artifact": decoded }),
                                    "anchor_1"
                                )
                            ),
                        )
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();

            assert!(
                matches!(
                    response.status(),
                    StatusCode::NOT_FOUND | StatusCode::UNAUTHORIZED | StatusCode::BAD_REQUEST
                ),
                "{hostile} returned {}",
                response.status()
            );
            assert!(
                !body_of(response).await.starts_with(b"root:"),
                "{hostile} served a file"
            );
        }
    }

    fn percent_decode(raw: &str) -> String {
        let bytes = raw.as_bytes();
        let mut out = Vec::new();
        let mut index = 0;
        while index < bytes.len() {
            if bytes[index] == b'%' && index + 2 < bytes.len() {
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).unwrap();
                out.push(u8::from_str_radix(hex, 16).unwrap());
                index += 3;
            } else {
                out.push(bytes[index]);
                index += 1;
            }
        }

        String::from_utf8(out).unwrap()
    }

    #[tokio::test]
    async fn serves_the_whole_artifact() {
        let payload = b"a-migration-artifact";
        let (router, _dir, id, sha256) = node_with_artifact(payload).await;

        let response = router.oneshot(fetch(&id, &id, None)).await.unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(header_of(&response, "accept-ranges"), "bytes");
        assert_eq!(header_of(&response, "content-length"), "20");
        assert_eq!(header_of(&response, "etag"), format!("\"{sha256}\""));
        assert_eq!(
            header_of(&response, "content-type"),
            "application/octet-stream"
        );
        assert!(
            header_of(&response, "content-disposition").contains("vzdump-qemu-100"),
            "the archive name is what qmrestore sniffs the format from"
        );
        assert_eq!(body_of(response).await, payload);
    }

    #[tokio::test]
    async fn serves_an_open_ended_range() {
        let payload = b"a-migration-artifact";
        let (router, _dir, id, _) = node_with_artifact(payload).await;

        let response = router
            .oneshot(fetch(&id, &id, Some("bytes=12-")))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(header_of(&response, "content-range"), "bytes 12-19/20");
        assert_eq!(header_of(&response, "content-length"), "8");
        assert_eq!(body_of(response).await, b"artifact");
    }

    #[tokio::test]
    async fn serves_a_closed_range() {
        let payload = b"a-migration-artifact";
        let (router, _dir, id, _) = node_with_artifact(payload).await;

        let response = router
            .oneshot(fetch(&id, &id, Some("bytes=2-10")))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(header_of(&response, "content-range"), "bytes 2-10/20");
        assert_eq!(body_of(response).await, b"migration");
    }

    #[tokio::test]
    async fn serves_a_suffix_range() {
        let payload = b"a-migration-artifact";
        let (router, _dir, id, _) = node_with_artifact(payload).await;

        let response = router
            .oneshot(fetch(&id, &id, Some("bytes=-8")))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(header_of(&response, "content-range"), "bytes 12-19/20");
        assert_eq!(body_of(response).await, b"artifact");
    }

    #[tokio::test]
    async fn refuses_an_unsatisfiable_range() {
        let (router, _dir, id, _) = node_with_artifact(b"a-migration-artifact").await;

        let response = router
            .oneshot(fetch(&id, &id, Some("bytes=9000-")))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(header_of(&response, "content-range"), "bytes */20");
        assert!(body_of(response).await.is_empty());
    }

    #[tokio::test]
    async fn ignores_a_range_header_it_cannot_honor_and_serves_everything() {
        let payload = b"a-migration-artifact";
        let (router, _dir, id, _) = node_with_artifact(payload).await;

        let response = router
            .oneshot(fetch(&id, &id, Some("furlongs=0-3")))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body_of(response).await, payload);
    }

    /// The case the whole feature turns on: a download that drops part-way
    /// resumes where it stopped and reassembles to the digest the destination
    /// is going to verify.
    #[tokio::test]
    async fn a_resumed_download_reassembles_to_the_right_digest() {
        // Bigger than one read chunk, so resumption crosses chunk boundaries.
        let payload: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let (router, _dir, id, sha256) = node_with_artifact(&payload).await;

        let first = router
            .clone()
            .oneshot(fetch(&id, &id, Some("bytes=0-99999")))
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::PARTIAL_CONTENT);
        let mut assembled = body_of(first).await;
        assert_eq!(assembled.len(), 100_000, "the transfer dropped here");

        let resumed = router
            .oneshot(fetch(
                &id,
                &id,
                Some(&format!("bytes={}-", assembled.len())),
            ))
            .await
            .unwrap();
        assert_eq!(resumed.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            header_of(&resumed, "content-range"),
            "bytes 100000-199999/200000"
        );
        assembled.extend_from_slice(&body_of(resumed).await);

        assert_eq!(assembled, payload);
        assert_eq!(hex::encode(Sha256::digest(&assembled)), sha256);
    }

    #[tokio::test]
    async fn discarding_removes_the_artifact_and_then_it_is_gone() {
        let (router, _dir, id, _) = node_with_artifact(b"payload").await;

        let response = router
            .clone()
            .oneshot(
                Request::delete(format!("/artifacts/{id}"))
                    .header(
                        "authorization",
                        format!(
                            "Bearer {}",
                            token(json!({ "action": "discard", "artifact": id }), "anchor_1")
                        ),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let status = status_of(router, fetch(&id, &id, None)).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    const SNIPPET: &str = "convoy-provisioner-0b7e5b52-7f2c-4b8f-9b1e-3f6f0d6e2a11.yaml";
    const CLOUD_CONFIG: &[u8] = b"#cloud-config\nruncmd:\n  - [/bin/true]\n";

    /// A node with a stand-in `pvesm` and its storages laid out under a scratch
    /// directory, the way Proxmox lays them out under `/var/lib/vz` and
    /// `/mnt/pve`:
    ///
    /// - `local`: active, its snippets directory not yet created
    /// - `nfs-share`: listed but inactive, as an unmounted share is
    /// - `retired`: listed but disabled
    /// - `ghost`: active, but its root is not there
    /// - `elsewhere`, `renamed`, `climber`: active, but resolving a snippet
    ///   outside a snippets directory, to another file, or through `..`
    ///
    /// `local-lvm` and anything else are absent, which is how `pvesm` reports a
    /// storage without the `snippets` content type.
    struct SnippetNode {
        _dir: tempfile::TempDir,
        storage: std::path::PathBuf,
        router: Router,
    }

    impl SnippetNode {
        fn new() -> Self {
            Self::with(|_| {})
        }

        fn with(adjust: impl FnOnce(&mut Config)) -> Self {
            use std::os::unix::fs::PermissionsExt;

            let dir = tempfile::tempdir().unwrap();
            let storage = dir.path().join("storage");
            for root in ["local", "elsewhere", "renamed/snippets", "climber"] {
                std::fs::create_dir_all(storage.join(root)).unwrap();
            }

            let pvesm = dir.path().join("pvesm");
            std::fs::write(
                &pvesm,
                format!(
                    r#"#!/bin/sh
root='{root}'
case "$1" in
status)
  if [ "$2" != "--content" ] || [ "$3" != "snippets" ]; then
    echo "unexpected arguments: $*" >&2
    exit 2
  fi
  echo 'Name             Type     Status           Total            Used       Available        %'
  echo 'climber           dir     active        98497780        12345678        81234567   12.53%'
  echo 'elsewhere         dir     active        98497780        12345678        81234567   12.53%'
  echo 'ghost             dir     active        98497780        12345678        81234567   12.53%'
  echo 'local             dir     active        98497780        12345678        81234567   12.53%'
  echo 'nfs-share         nfs   inactive               0               0               0    0.00%'
  echo 'renamed           dir     active        98497780        12345678        81234567   12.53%'
  echo 'retired           dir   disabled               0               0               0      N/A'
  ;;
path)
  storage="${{2%%:*}}"
  name="${{2#*:snippets/}}"
  case "$storage" in
  elsewhere) echo "$root/elsewhere/$name" ;;
  renamed) echo "$root/renamed/snippets/convoy-someone-else.yaml" ;;
  climber) echo "$root/climber/snippets/../../local/snippets/$name" ;;
  *) echo "$root/$storage/snippets/$name" ;;
  esac
  ;;
*)
  echo "unexpected command: $1" >&2
  exit 2
  ;;
esac
"#,
                    root = storage.display(),
                ),
            )
            .unwrap();
            std::fs::set_permissions(&pvesm, std::fs::Permissions::from_mode(0o755)).unwrap();

            let mut config = config(Mode::Agent);
            config.agent.pvesm_path = pvesm.display().to_string();
            adjust(&mut config);

            Self {
                router: router(config),
                storage,
                _dir: dir,
            }
        }

        fn local_snippet(&self) -> std::path::PathBuf {
            self.storage.join("local/snippets").join(SNIPPET)
        }

        /// Every file under the storages, so a refusal can be shown to have
        /// written nothing anywhere.
        fn files(&self) -> Vec<std::path::PathBuf> {
            fn walk(dir: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
                for entry in std::fs::read_dir(dir).unwrap() {
                    let path = entry.unwrap().path();
                    if path.is_dir() {
                        walk(&path, found);
                    } else {
                        found.push(path);
                    }
                }
            }

            let mut found = Vec::new();
            walk(&self.storage, &mut found);
            found
        }

        async fn send(&self, request: Request<Body>) -> Response {
            self.router.clone().oneshot(request).await.unwrap()
        }

        async fn status(&self, request: Request<Body>) -> StatusCode {
            self.send(request).await.status()
        }
    }

    /// Mint a snippet token the way the panel does.
    fn snippet_token(snippet: serde_json::Value, audience: &str) -> String {
        let claims = json!({
            "iss": "https://panel.example.com",
            "sub": "panel",
            "aud": audience,
            "exp": now() + 60,
            "iat": now(),
            "jti": uuid::Uuid::new_v4().to_string(),
            "protocol": PROTOCOL_MAX,
            "snippet": snippet,
        });

        encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(SECRET.as_bytes()),
        )
        .unwrap()
    }

    fn write_claim(storage: &str, name: &str, body: &[u8]) -> serde_json::Value {
        json!({
            "action": "write",
            "storage": storage,
            "name": name,
            "sha256": hex::encode(Sha256::digest(body)),
        })
    }

    fn delete_claim(storage: &str, name: &str) -> serde_json::Value {
        json!({ "action": "delete", "storage": storage, "name": name })
    }

    /// `name` is the path segment as sent, so it may be percent-encoded.
    fn put_snippet(name: &str, token: Option<String>, body: Vec<u8>) -> Request<Body> {
        let mut request = Request::put(format!("/api/v1/snippets/{name}"));
        if let Some(token) = token {
            request = request.header("authorization", format!("Bearer {token}"));
        }

        request.body(Body::from(body)).unwrap()
    }

    fn delete_snippet(name: &str, token: Option<String>) -> Request<Body> {
        let mut request = Request::delete(format!("/api/v1/snippets/{name}"));
        if let Some(token) = token {
            request = request.header("authorization", format!("Bearer {token}"));
        }

        request.body(Body::empty()).unwrap()
    }

    /// The ordinary write: the right token for the right name and body.
    fn local_write() -> Request<Body> {
        put_snippet(
            SNIPPET,
            Some(snippet_token(
                write_claim("local", SNIPPET, CLOUD_CONFIG),
                "anchor_1",
            )),
            CLOUD_CONFIG.to_vec(),
        )
    }

    fn local_delete() -> Request<Body> {
        delete_snippet(
            SNIPPET,
            Some(snippet_token(delete_claim("local", SNIPPET), "anchor_1")),
        )
    }

    async fn json_of(response: Response) -> serde_json::Value {
        serde_json::from_slice(&body_of(response).await).unwrap()
    }

    async fn capabilities_of(config: Config) -> Vec<serde_json::Value> {
        let response = router(config)
            .oneshot(Request::get("/api/v1/info").body(Body::empty()).unwrap())
            .await
            .unwrap();

        json_of(response).await["capabilities"]
            .as_array()
            .unwrap()
            .clone()
    }

    #[tokio::test]
    async fn both_modes_take_their_settings_from_the_panel() {
        for mode in [Mode::Agent, Mode::Relay] {
            let capabilities = capabilities_of(config(mode)).await;

            assert!(capabilities.contains(&json!(CONFIG_REMOTE_CAPABILITY)));
        }
    }

    /// Logs written while `run` runs, at every level.
    async fn logs_of<F: std::future::Future>(run: F) -> String {
        use std::{
            io,
            sync::{Arc, Mutex},
        };

        #[derive(Clone)]
        struct Captured(Arc<Mutex<Vec<u8>>>);

        impl io::Write for Captured {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let captured = Captured(Arc::default());
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let _default = tracing::subscriber::set_default(subscriber);
        run.await;

        String::from_utf8(captured.0.lock().unwrap().clone()).unwrap()
    }

    /// A destination fetches an artifact with its token in the query string.
    #[tokio::test]
    async fn the_request_log_leaves_out_the_query_string() {
        let logs = logs_of(async {
            router(config(Mode::Agent))
                .oneshot(
                    Request::get("/artifacts/abc?token=secret-token")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
        })
        .await;

        assert!(logs.contains("path=/artifacts/abc"), "{logs}");
        assert!(!logs.contains("secret-token"), "{logs}");
    }

    #[tokio::test]
    async fn both_modes_check_the_panels_signature() {
        for mode in [Mode::Agent, Mode::Relay] {
            let capabilities = capabilities_of(config(mode)).await;

            assert!(capabilities.contains(&json!(PANEL_IDENTITY_CAPABILITY)));
        }
    }

    #[tokio::test]
    async fn advertises_tls_only_while_serving_it() {
        let capabilities = capabilities_of(config(Mode::Agent)).await;
        assert!(!capabilities.contains(&json!(API_TLS_CAPABILITY)));

        let mut config = config(Mode::Agent);
        config.tls = Tls::Proxmox;
        let capabilities = capabilities_of(config).await;
        assert!(capabilities.contains(&json!(API_TLS_CAPABILITY)));
    }

    #[tokio::test]
    async fn a_relay_verifies_agents_with_their_cluster_ca() {
        let capabilities = capabilities_of(config(Mode::Relay)).await;

        assert!(capabilities.contains(&json!("console.relay")));
        assert!(capabilities.contains(&json!(RELAY_CA_CAPABILITY)));
        assert!(capabilities.contains(&json!(RELAY_PUBLIC_CERTIFICATE_CAPABILITY)));
        assert!(!capabilities.contains(&json!(MIGRATION_INSTALL_CA_CAPABILITY)));
        assert!(!capabilities.contains(&json!(API_TLS_CAPABILITY)));
    }

    #[tokio::test]
    async fn a_migration_destination_can_verify_its_source() {
        let capabilities = capabilities_of(config(Mode::Agent)).await;
        assert!(capabilities.contains(&json!(MIGRATION_INSTALL_CA_CAPABILITY)));
        assert!(capabilities.contains(&json!(MIGRATION_INSTALL_PUBLIC_CERTIFICATE_CAPABILITY)));
        assert!(!capabilities.contains(&json!(RELAY_CA_CAPABILITY)));

        let mut config = config(Mode::Agent);
        config.agent.templates_enabled = false;
        let capabilities = capabilities_of(config).await;
        assert!(!capabilities.contains(&json!(MIGRATION_INSTALL_CA_CAPABILITY)));
    }

    #[tokio::test]
    async fn advertises_the_snippets_capability() {
        let capabilities = capabilities_of(config(Mode::Agent)).await;

        assert!(capabilities.contains(&json!(SNIPPETS_CAPABILITY)));
    }

    #[tokio::test]
    async fn hides_the_snippets_capability_when_it_is_switched_off() {
        let mut config = config(Mode::Agent);
        config.agent.snippets_enabled = false;

        let capabilities = capabilities_of(config).await;

        assert!(!capabilities.contains(&json!(SNIPPETS_CAPABILITY)));
        // Nothing else rides on it.
        assert!(capabilities.contains(&json!(TEMPLATE_CAPABILITY)));
    }

    /// Writing a small file is a different grant from restoring an image, so
    /// switching templates off leaves snippets alone.
    #[tokio::test]
    async fn the_snippets_capability_does_not_ride_on_templates() {
        let mut config = config(Mode::Agent);
        config.agent.templates_enabled = false;

        let capabilities = capabilities_of(config).await;

        assert!(capabilities.contains(&json!(SNIPPETS_CAPABILITY)));
    }

    #[tokio::test]
    async fn a_relay_does_not_advertise_snippets() {
        let capabilities = capabilities_of(config(Mode::Relay)).await;

        assert!(!capabilities.contains(&json!(SNIPPETS_CAPABILITY)));
    }

    #[tokio::test]
    async fn snippet_writes_require_a_bearer_token() {
        let node = SnippetNode::new();

        let status = node
            .status(put_snippet(SNIPPET, None, CLOUD_CONFIG.to_vec()))
            .await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(node.files().is_empty());
    }

    #[tokio::test]
    async fn snippet_deletes_require_a_bearer_token() {
        let node = SnippetNode::new();

        let status = node.status(delete_snippet(SNIPPET, None)).await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_snippet_token_for_another_anchor_is_refused() {
        let node = SnippetNode::new();

        let status = node
            .status(put_snippet(
                SNIPPET,
                Some(snippet_token(
                    write_claim("local", SNIPPET, CLOUD_CONFIG),
                    "anchor_2",
                )),
                CLOUD_CONFIG.to_vec(),
            ))
            .await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(node.files().is_empty());
    }

    /// Same secret, same audience, wrong claim set.
    #[tokio::test]
    async fn a_template_token_cannot_write_a_snippet() {
        let node = SnippetNode::new();

        let status = node
            .status(put_snippet(
                SNIPPET,
                Some(token(install_claim(), "anchor_1")),
                CLOUD_CONFIG.to_vec(),
            ))
            .await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(node.files().is_empty());
    }

    #[tokio::test]
    async fn a_delete_token_cannot_write() {
        let node = SnippetNode::new();

        let status = node
            .status(put_snippet(
                SNIPPET,
                Some(snippet_token(delete_claim("local", SNIPPET), "anchor_1")),
                CLOUD_CONFIG.to_vec(),
            ))
            .await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(node.files().is_empty());
    }

    #[tokio::test]
    async fn a_write_token_cannot_delete() {
        let node = SnippetNode::new();
        assert_eq!(node.status(local_write()).await, StatusCode::OK);

        let status = node
            .status(delete_snippet(
                SNIPPET,
                Some(snippet_token(
                    write_claim("local", SNIPPET, CLOUD_CONFIG),
                    "anchor_1",
                )),
            ))
            .await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(node.local_snippet().exists());
    }

    /// A token for one server's snippet cannot be replayed at another's.
    #[tokio::test]
    async fn a_token_for_one_snippet_cannot_write_another() {
        let node = SnippetNode::new();
        let other = "convoy-provisioner-someone-else.yaml";

        let status = node
            .status(put_snippet(
                other,
                Some(snippet_token(
                    write_claim("local", SNIPPET, CLOUD_CONFIG),
                    "anchor_1",
                )),
                CLOUD_CONFIG.to_vec(),
            ))
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let status = node
            .status(delete_snippet(
                other,
                Some(snippet_token(delete_claim("local", SNIPPET), "anchor_1")),
            ))
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        assert!(node.files().is_empty());
    }

    /// Validly signed, matching the path, and still refused: Anchor only ever
    /// touches files the panel named `convoy-*.yaml`.
    #[tokio::test]
    async fn refuses_a_name_outside_anchors_namespace() {
        let node = SnippetNode::new();

        for encoded in [
            "foo.yaml",
            "convoy-x.yml",
            "convoy-X.yaml",
            "convoy-.yaml",
            "convoy-x.yaml.bak",
            ".convoy-x.yaml",
            "..%2Fx.yaml",
            "..%2F..%2Fetc%2Fsnippets%2Fconvoy-x.yaml",
            "convoy-..%2F..%2Fx.yaml",
            "%2Fetc%2Fshadow",
        ] {
            let name = percent_decode(encoded);
            for request in [
                put_snippet(
                    encoded,
                    Some(snippet_token(
                        write_claim("local", &name, CLOUD_CONFIG),
                        "anchor_1",
                    )),
                    CLOUD_CONFIG.to_vec(),
                ),
                delete_snippet(
                    encoded,
                    Some(snippet_token(delete_claim("local", &name), "anchor_1")),
                ),
            ] {
                let response = node.send(request).await;
                let status = response.status();
                assert_eq!(
                    status,
                    StatusCode::BAD_REQUEST,
                    "{encoded} returned {status}"
                );
                assert!(json_of(response).await["error"].is_string());
            }
        }

        assert!(node.files().is_empty());
    }

    /// A traversal that is not encoded never reaches the handler at all.
    #[tokio::test]
    async fn an_unencoded_traversal_reaches_nothing() {
        let node = SnippetNode::new();

        let status = node
            .status(put_snippet(
                "../x.yaml",
                Some(snippet_token(
                    write_claim("local", "../x.yaml", CLOUD_CONFIG),
                    "anchor_1",
                )),
                CLOUD_CONFIG.to_vec(),
            ))
            .await;

        assert!(!status.is_success(), "returned {status}");
        assert!(node.files().is_empty());
    }

    #[tokio::test]
    async fn refuses_a_body_that_is_not_the_one_the_token_was_minted_for() {
        let node = SnippetNode::new();

        let response = node
            .send(put_snippet(
                SNIPPET,
                Some(snippet_token(
                    write_claim("local", SNIPPET, CLOUD_CONFIG),
                    "anchor_1",
                )),
                b"#cloud-config\nruncmd:\n  - [curl, evil.example]\n".to_vec(),
            ))
            .await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(
            json_of(response).await["error"]
                .as_str()
                .unwrap()
                .contains("sha256")
        );
        assert!(node.files().is_empty());
    }

    #[tokio::test]
    async fn refuses_a_body_over_the_limit() {
        let node = SnippetNode::new();
        let body = vec![b'#'; crate::snippets::MAX_SNIPPET_BYTES + 1];

        let status = node
            .status(put_snippet(
                SNIPPET,
                Some(snippet_token(
                    write_claim("local", SNIPPET, &body),
                    "anchor_1",
                )),
                body,
            ))
            .await;

        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert!(node.files().is_empty());
    }

    /// Refused on the header alone, before any of the body is read.
    #[tokio::test]
    async fn refuses_a_declared_length_over_the_limit() {
        let node = SnippetNode::new();
        let token = snippet_token(write_claim("local", SNIPPET, CLOUD_CONFIG), "anchor_1");

        let status = node
            .status(
                Request::put(format!("/api/v1/snippets/{SNIPPET}"))
                    .header("authorization", format!("Bearer {token}"))
                    .header(
                        "content-length",
                        (crate::snippets::MAX_SNIPPET_BYTES + 1).to_string(),
                    )
                    .body(Body::from(CLOUD_CONFIG))
                    .unwrap(),
            )
            .await;

        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    }

    /// "At most 1 MiB" includes 1 MiB.
    #[tokio::test]
    async fn accepts_a_body_exactly_at_the_limit() {
        let node = SnippetNode::new();
        let body = vec![b'#'; crate::snippets::MAX_SNIPPET_BYTES];

        let response = node
            .send(put_snippet(
                SNIPPET,
                Some(snippet_token(
                    write_claim("local", SNIPPET, &body),
                    "anchor_1",
                )),
                body,
            ))
            .await;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            json_of(response).await["size"],
            crate::snippets::MAX_SNIPPET_BYTES
        );
    }

    #[tokio::test]
    async fn snippets_are_refused_when_they_are_disabled() {
        let node = SnippetNode::with(|config| config.agent.snippets_enabled = false);

        assert_eq!(node.status(local_write()).await, StatusCode::CONFLICT);
        assert_eq!(node.status(local_delete()).await, StatusCode::CONFLICT);
        assert!(node.files().is_empty());
    }

    #[tokio::test]
    async fn a_relay_refuses_snippet_work() {
        let status = status_of(router(config(Mode::Relay)), local_write()).await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    /// Every way a storage can fail to be somewhere a snippet belongs is a
    /// conflict the panel can show an admin, and none of them writes anything.
    #[tokio::test]
    async fn a_storage_that_cannot_hold_snippets_is_a_conflict() {
        let node = SnippetNode::new();

        for storage in [
            // Not a storage id at all.
            "-rf",
            "local:x",
            "local/..",
            // Not listed: no `snippets` content type, or no such storage.
            "local-lvm",
            // Listed, but not somewhere Proxmox is reading from.
            "nfs-share",
            "retired",
            // Active, but its root has gone.
            "ghost",
            // Active, but resolving the file somewhere it does not belong.
            "elsewhere",
            "renamed",
            "climber",
        ] {
            for request in [
                put_snippet(
                    SNIPPET,
                    Some(snippet_token(
                        write_claim(storage, SNIPPET, CLOUD_CONFIG),
                        "anchor_1",
                    )),
                    CLOUD_CONFIG.to_vec(),
                ),
                delete_snippet(
                    SNIPPET,
                    Some(snippet_token(delete_claim(storage, SNIPPET), "anchor_1")),
                ),
            ] {
                let response = node.send(request).await;
                let status = response.status();
                assert_eq!(status, StatusCode::CONFLICT, "{storage} returned {status}");
                assert!(json_of(response).await["error"].is_string());
            }
        }

        assert!(node.files().is_empty());
        assert!(!node.storage.join("ghost").exists());
    }

    /// The whole lifecycle the panel drives: write, then delete, then delete
    /// again as a retried cleanup would.
    #[tokio::test]
    async fn writes_a_snippet_then_deletes_it() {
        use std::os::unix::fs::PermissionsExt;

        let node = SnippetNode::new();

        let response = node.send(local_write()).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            json_of(response).await,
            json!({
                "volume": format!("local:snippets/{SNIPPET}"),
                "sha256": hex::encode(Sha256::digest(CLOUD_CONFIG)),
                "size": CLOUD_CONFIG.len(),
            })
        );

        let path = node.local_snippet();
        assert_eq!(std::fs::read(&path).unwrap(), CLOUD_CONFIG);
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // The temporary it was written through is gone.
        assert_eq!(node.files(), std::slice::from_ref(&path));

        let response = node.send(local_delete()).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(json_of(response).await, json!({ "deleted": true }));
        assert!(!path.exists());

        let response = node.send(local_delete()).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(json_of(response).await, json!({ "deleted": false }));
    }

    #[tokio::test]
    async fn deleting_a_snippet_that_was_never_written_succeeds() {
        let node = SnippetNode::new();

        let response = node.send(local_delete()).await;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(json_of(response).await, json!({ "deleted": false }));
    }

    #[tokio::test]
    async fn a_second_write_replaces_the_first() {
        let node = SnippetNode::new();
        assert_eq!(node.status(local_write()).await, StatusCode::OK);

        let replacement = b"#cloud-config\npackage_upgrade: true\n";
        let status = node
            .status(put_snippet(
                SNIPPET,
                Some(snippet_token(
                    write_claim("local", SNIPPET, replacement),
                    "anchor_1",
                )),
                replacement.to_vec(),
            ))
            .await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(std::fs::read(node.local_snippet()).unwrap(), replacement);
        assert_eq!(node.files().len(), 1);
    }

    /// A node whose `pvesm` cannot run is broken, not the request: a 500, with
    /// the detail left in Anchor's log rather than handed to the caller.
    #[tokio::test]
    async fn a_missing_pvesm_is_the_nodes_fault() {
        let node = SnippetNode::with(|config| {
            config.agent.pvesm_path = "/nonexistent/pvesm".into();
        });

        let response = node.send(local_write()).await;

        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            json_of(response).await["error"],
            "Anchor could not complete this request"
        );
        assert!(node.files().is_empty());
    }

    /// A stand-in for pveproxy: answers every call with `status`, `reason` and
    /// `body`, and keeps what it was sent.
    async fn pve_upstream(
        status: StatusCode,
        reason: Option<&'static str>,
        body: &'static str,
    ) -> (Url, Arc<std::sync::Mutex<Vec<serde_json::Value>>>) {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let router = Router::new().fallback({
            let seen = Arc::clone(&seen);
            move |method: axum::http::Method,
                  uri: axum::http::Uri,
                  headers: HeaderMap,
                  sent: axum::body::Bytes| async move {
                let header = |name: &str| {
                    headers
                        .get(name)
                        .map(|value| value.to_str().unwrap().to_owned())
                };
                seen.lock().unwrap().push(json!({
                    "method": method.as_str(),
                    "uri": uri.to_string(),
                    "authorization": header("authorization"),
                    "content_type": header("content-type"),
                    "body": String::from_utf8(sent.to_vec()).unwrap(),
                }));

                let mut response = (
                    status,
                    [(
                        axum::http::header::CONTENT_TYPE,
                        "application/json;charset=UTF-8",
                    )],
                    body,
                )
                    .into_response();
                if let Some(reason) = reason {
                    response
                        .extensions_mut()
                        .insert(hyper::ext::ReasonPhrase::from_static(reason.as_bytes()));
                }
                response
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        (Url::parse(&format!("http://{address}")).unwrap(), seen)
    }

    const PVE_TOKEN_SECRET: &str = "5c3f8a1e-0d2b-4c6a-9e7f-1b2d3c4e5f60";

    fn pve_config(upstream: &Url) -> Config {
        let mut config = config(Mode::Agent);
        config.agent.pve_api_url = upstream.clone();
        config.agent.proxmox_token = Some(crate::config::ProxmoxToken {
            id: "root@pam!convoy-anchor-0a1b2c3d".into(),
            secret: PVE_TOKEN_SECRET.into(),
        });
        config
    }

    /// Mint a Proxmox call token the way the panel does.
    fn pve_token(method: &str, path: &str, body: &[u8]) -> String {
        let claims = json!({
            "iss": "https://panel.example.com",
            "sub": "anchor_1",
            "aud": "anchor_1",
            "exp": now() + 60,
            "iat": now(),
            "jti": uuid::Uuid::new_v4().to_string(),
            "protocol": PROTOCOL_MAX,
            "pve": {
                "method": method,
                "path": path,
                "sha256": hex::encode(Sha256::digest(body)),
            },
        });

        encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(SECRET.as_bytes()),
        )
        .unwrap()
    }

    fn pve_call(method: &str, path: &str, token: &str, body: &'static [u8]) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(format!("/api/v1/pve{path}"))
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap()
    }

    #[tokio::test]
    async fn forwards_a_call_to_proxmox_with_the_agents_own_token() {
        let (upstream, seen) =
            pve_upstream(StatusCode::OK, None, r#"{"data":"UPID:pve1:1"}"#).await;
        let path = "/api2/json/nodes/pve1/qemu/101/status/start?timeout=5";
        let body = br#"{"skiplock":1}"#;

        let response = router(pve_config(&upstream))
            .oneshot(pve_call("POST", path, &pve_token("POST", path, body), body))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(header_of(&response, "proxmox-reason"), "OK");
        assert_eq!(
            header_of(&response, "content-type"),
            "application/json;charset=UTF-8"
        );
        assert_eq!(body_of(response).await, br#"{"data":"UPID:pve1:1"}"#);
        assert_eq!(
            seen.lock().unwrap().as_slice(),
            [json!({
                "method": "POST",
                "uri": path,
                "authorization": format!("PVEAPIToken=root@pam!convoy-anchor-0a1b2c3d={PVE_TOKEN_SECRET}"),
                "content_type": "application/json",
                "body": r#"{"skiplock":1}"#,
            })]
        );
    }

    /// Proxmox puts its error messages in the reason phrase, which is all the
    /// panel has to show an admin.
    #[tokio::test]
    async fn carries_the_reason_proxmox_gave() {
        let (upstream, _) = pve_upstream(
            StatusCode::INTERNAL_SERVER_ERROR,
            Some("VM 101 not running"),
            r#"{"data":null}"#,
        )
        .await;
        let path = "/api2/json/nodes/pve1/qemu/101/status/current";

        let response = router(pve_config(&upstream))
            .oneshot(pve_call("GET", path, &pve_token("GET", path, b""), b""))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(header_of(&response, "proxmox-reason"), "VM 101 not running");
        assert_eq!(
            response
                .extensions()
                .get::<hyper::ext::ReasonPhrase>()
                .map(|reason| reason.as_bytes().to_vec()),
            Some(b"VM 101 not running".to_vec())
        );
    }

    #[tokio::test]
    async fn a_proxmox_token_is_good_for_one_call_only() {
        let (upstream, seen) = pve_upstream(StatusCode::OK, None, "{}").await;
        let router = router(pve_config(&upstream));
        let status = "/api2/json/nodes/pve1/status";
        let token = pve_token("GET", status, b"");

        for request in [
            pve_call("GET", "/api2/json/nodes/pve2/status", &token, b""),
            pve_call("GET", &format!("{status}?full=1"), &token, b""),
            pve_call("DELETE", status, &token, b""),
        ] {
            assert_eq!(
                status_of(router.clone(), request).await,
                StatusCode::UNAUTHORIZED
            );
        }
        assert!(seen.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_proxmox_token_pins_the_body() {
        let (upstream, seen) = pve_upstream(StatusCode::OK, None, "{}").await;
        let path = "/api2/json/nodes/pve1/qemu/101/config";
        let token = pve_token("PUT", path, br#"{"memory":2048}"#);

        let response = router(pve_config(&upstream))
            .oneshot(pve_call("PUT", path, &token, br#"{"memory":65536}"#))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(response.headers().get("proxmox-reason").is_none());
        assert!(seen.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn forwards_nothing_outside_the_json_api() {
        let (upstream, seen) = pve_upstream(StatusCode::OK, None, "{}").await;
        let router = router(pve_config(&upstream));

        for path in [
            "/pve2/js/pvemanagerlib.js",
            "/api2/extjs/nodes",
            "/api2/json/../extjs/nodes",
        ] {
            let status = status_of(
                router.clone(),
                pve_call("GET", path, &pve_token("GET", path, b""), b""),
            )
            .await;

            assert_eq!(status, StatusCode::BAD_REQUEST, "{path}");
        }
        assert!(seen.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_agent_without_a_proxmox_token_forwards_nothing() {
        let (upstream, seen) = pve_upstream(StatusCode::OK, None, "{}").await;
        let mut config = pve_config(&upstream);
        config.agent.proxmox_token = None;
        let path = "/api2/json/version";

        assert!(
            !capabilities_of(config.clone())
                .await
                .contains(&json!(PVE_PROXY_CAPABILITY))
        );
        let response = router(config)
            .oneshot(pve_call("GET", path, &pve_token("GET", path, b""), b""))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert!(
            json_of(response).await["error"]
                .as_str()
                .unwrap()
                .contains("Run the enrollment command")
        );
        assert!(seen.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn advertises_the_proxy_with_a_proxmox_token() {
        let (upstream, _) = pve_upstream(StatusCode::OK, None, "{}").await;

        assert!(
            capabilities_of(pve_config(&upstream))
                .await
                .contains(&json!(PVE_PROXY_CAPABILITY))
        );
    }

    /// The panel has to be able to tell "Proxmox said no" from "Anchor could
    /// not ask", so Anchor's own failure carries no Proxmox reason.
    #[tokio::test]
    async fn says_so_when_proxmox_does_not_answer() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        drop(listener);
        let path = "/api2/json/version";

        let response = router(pve_config(&upstream))
            .oneshot(pve_call("GET", path, &pve_token("GET", path, b""), b""))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert!(response.headers().get("proxmox-reason").is_none());
        let error = json_of(response).await["error"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(
            error.starts_with("Anchor could not reach the Proxmox API on this node:"),
            "{error}"
        );
        assert!(error.contains("Connection refused"), "{error}");
    }

    #[tokio::test]
    async fn a_relay_forwards_nothing() {
        let path = "/api2/json/version";

        let status = status_of(
            router(config(Mode::Relay)),
            pve_call("GET", path, &pve_token("GET", path, b""), b""),
        )
        .await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    /// A node with a stand-in `nft` that keeps every script it is given, and
    /// its state file in the same scratch directory.
    struct ForwardNode {
        nft: FakeNft,
        router: Router,
    }

    impl ForwardNode {
        fn new() -> Self {
            Self::with(FakeNft::recording(), |_| {})
        }

        fn with(nft: FakeNft, adjust: impl FnOnce(&mut Config)) -> Self {
            let mut config = config(Mode::Agent);
            nft.configure(&mut config.agent);
            adjust(&mut config);

            Self {
                router: router(config),
                nft,
            }
        }

        async fn send(&self, request: Request<Body>) -> Response {
            self.router.clone().oneshot(request).await.unwrap()
        }

        /// Neither nft nor the state file was touched.
        fn untouched(&self) -> bool {
            self.nft.scripts().is_empty() && !self.nft.state_path().exists()
        }
    }

    const FORWARDS: &[u8] = br#"{"forwards":[{"protocol":"udp","port":20053,"destination":"10.98.0.6","destination_port":53},{"protocol":"tcp","port":20022,"destination":"10.98.0.5","destination_port":22}]}"#;

    /// Mint a port-forward token the way the panel does.
    fn port_forward_token(grant: serde_json::Value, audience: &str) -> String {
        let claims = json!({
            "iss": "https://panel.example.com",
            "sub": "panel",
            "aud": audience,
            "exp": now() + 60,
            "iat": now(),
            "jti": uuid::Uuid::new_v4().to_string(),
            "protocol": PROTOCOL_MAX,
            "port_forwards": grant,
        });

        encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(SECRET.as_bytes()),
        )
        .unwrap()
    }

    fn digest_of(body: &[u8]) -> serde_json::Value {
        json!({ "sha256": hex::encode(Sha256::digest(body)) })
    }

    fn put_forwards(token: Option<String>, body: &[u8]) -> Request<Body> {
        let mut request = Request::put("/api/v1/port-forwards");
        if let Some(token) = token {
            request = request.header("authorization", format!("Bearer {token}"));
        }

        request.body(Body::from(body.to_vec())).unwrap()
    }

    /// The ordinary request: a token minted for exactly this body.
    fn signed_forwards(body: &[u8]) -> Request<Body> {
        put_forwards(Some(port_forward_token(digest_of(body), "anchor_1")), body)
    }

    #[tokio::test]
    async fn advertises_the_port_forwards_capability() {
        let capabilities = capabilities_of(config(Mode::Agent)).await;
        assert!(capabilities.contains(&json!(PORT_FORWARDS_CAPABILITY)));

        let mut disabled = config(Mode::Agent);
        disabled.agent.port_forwards_enabled = false;
        let capabilities = capabilities_of(disabled).await;
        assert!(!capabilities.contains(&json!(PORT_FORWARDS_CAPABILITY)));
        // Nothing else rides on it.
        assert!(capabilities.contains(&json!(SNIPPETS_CAPABILITY)));

        let capabilities = capabilities_of(config(Mode::Relay)).await;
        assert!(!capabilities.contains(&json!(PORT_FORWARDS_CAPABILITY)));
    }

    #[tokio::test]
    async fn port_forwards_require_a_bearer_token() {
        let node = ForwardNode::new();

        let status = node.send(put_forwards(None, FORWARDS)).await.status();

        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(node.untouched());
    }

    #[tokio::test]
    async fn a_port_forward_token_for_another_anchor_is_refused() {
        let node = ForwardNode::new();

        let status = node
            .send(put_forwards(
                Some(port_forward_token(digest_of(FORWARDS), "anchor_2")),
                FORWARDS,
            ))
            .await
            .status();

        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(node.untouched());
    }

    /// Same secret, same audience, but not a `port_forwards` claim.
    #[tokio::test]
    async fn another_claim_set_cannot_replace_port_forwards() {
        let node = ForwardNode::new();

        for token in [
            token(install_claim(), "anchor_1"),
            snippet_token(write_claim("local", SNIPPET, FORWARDS), "anchor_1"),
            port_forward_token(json!({}), "anchor_1"),
            port_forward_token(json!(hex::encode(Sha256::digest(FORWARDS))), "anchor_1"),
        ] {
            let status = node
                .send(put_forwards(Some(token), FORWARDS))
                .await
                .status();
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }

        assert!(node.untouched());
    }

    #[tokio::test]
    async fn refuses_a_list_that_is_not_the_one_the_token_was_minted_for() {
        let node = ForwardNode::new();
        let other = br#"{"forwards":[{"protocol":"tcp","port":20022,"destination":"10.98.0.9","destination_port":22}]}"#;

        let response = node
            .send(put_forwards(
                Some(port_forward_token(digest_of(FORWARDS), "anchor_1")),
                other,
            ))
            .await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(
            json_of(response).await["error"]
                .as_str()
                .unwrap()
                .contains("sha256")
        );
        assert!(node.untouched());
    }

    /// Docker publishes 20022 on this node. The other forward is applied.
    #[tokio::test]
    async fn names_a_forward_on_a_port_another_nat_rule_takes() {
        let node = ForwardNode::new();
        std::fs::write(
            node.nft.dir.path().join("ruleset"),
            json!({ "nftables": [{ "rule": {
                "family": "ip", "table": "docker", "chain": "DOCKER",
                "expr": [
                    { "match": {
                        "op": "==",
                        "left": { "payload": { "protocol": "tcp", "field": "dport" } },
                        "right": 20022,
                    }},
                    { "dnat": { "addr": "172.17.0.2", "port": 22 } },
                ],
            }}]})
            .to_string(),
        )
        .unwrap();

        let response = node.send(signed_forwards(FORWARDS)).await;

        assert_eq!(response.status(), StatusCode::OK);
        let body = json_of(response).await;
        assert_eq!(body["applied"], 1);
        assert_eq!(body["refused"][0]["port"], 20022);
        assert!(
            body["refused"][0]["reason"]
                .as_str()
                .unwrap()
                .contains("ip docker")
        );
    }

    #[tokio::test]
    async fn refuses_a_list_that_is_not_valid() {
        let node = ForwardNode::new();
        let too_many = json!({
            "forwards": (1..=8193)
                .map(|port| json!({
                    "protocol": "tcp",
                    "port": port,
                    "destination": "10.98.0.5",
                    "destination_port": 22,
                }))
                .collect::<Vec<_>>(),
        })
        .to_string();

        for body in [
            r#"{"forwards":[{"protocol":"tcp","port":0,"destination":"10.98.0.5","destination_port":22}]}"#,
            r#"{"forwards":[{"protocol":"tcp","port":65536,"destination":"10.98.0.5","destination_port":22}]}"#,
            r#"{"forwards":[{"protocol":"tcp","port":20022,"destination":"10.98.0.5","destination_port":0}]}"#,
            r#"{"forwards":[{"protocol":"icmp","port":20022,"destination":"10.98.0.5","destination_port":22}]}"#,
            r#"{"forwards":[{"protocol":"tcp","port":20022,"destination":"fd00::5","destination_port":22}]}"#,
            r#"{"forwards":[{"protocol":"tcp","port":20022,"destination":"10.98.0","destination_port":22}]}"#,
            r#"{"forwards":[{"protocol":"tcp","port":20022,"destination":"10.98.0.5","destination_port":22},{"protocol":"tcp","port":20022,"destination":"10.98.0.6","destination_port":22}]}"#,
            r#"{"forwards":[{"protocol":"tcp","port":20022,"destination":"10.98.0.5"}]}"#,
            r#"{"forwards":[],"replace":true}"#,
            r#"{"forwards":null}"#,
            r#"{}"#,
            "",
            "not json",
            &too_many,
        ] {
            let response = node.send(signed_forwards(body.as_bytes())).await;
            let status = response.status();
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "{body:.200} returned {status}"
            );
            assert!(json_of(response).await["error"].is_string());
        }

        assert!(node.untouched());
    }

    #[tokio::test]
    async fn refuses_a_body_over_the_port_forward_limit() {
        let node = ForwardNode::new();
        let body = vec![b' '; crate::port_forwards::MAX_BODY_BYTES + 1];

        let status = node.send(signed_forwards(&body)).await.status();

        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert!(node.untouched());
    }

    #[tokio::test]
    async fn port_forwards_are_refused_when_they_are_disabled() {
        let node = ForwardNode::with(FakeNft::recording(), |config| {
            config.agent.port_forwards_enabled = false;
        });

        let status = node.send(signed_forwards(FORWARDS)).await.status();

        assert_eq!(status, StatusCode::CONFLICT);
        assert!(node.untouched());
    }

    #[tokio::test]
    async fn a_relay_refuses_port_forwards() {
        let node = ForwardNode::with(FakeNft::recording(), |config| config.mode = Mode::Relay);

        let status = node.send(signed_forwards(FORWARDS)).await.status();

        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(node.untouched());
    }

    #[tokio::test]
    async fn applies_the_list_and_saves_the_exact_body() {
        let node = ForwardNode::new();

        let response = node.send(signed_forwards(FORWARDS)).await;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(json_of(response).await, json!({ "applied": 2 }));
        assert_eq!(
            node.nft.scripts(),
            ["add table ip convoy_port_forwards\n\
              delete table ip convoy_port_forwards\n\
              table ip convoy_port_forwards {\n    \
                  chain prerouting {\n        \
                      type nat hook prerouting priority dstnat; policy accept;\n        \
                      fib daddr type local tcp dport 20022 dnat to 10.98.0.5:22\n        \
                      fib daddr type local udp dport 20053 dnat to 10.98.0.6:53\n    \
                  }\n    \
                  chain postrouting {\n        \
                      type filter hook postrouting priority srcnat + 10; policy accept;\n        \
                      meta mark & 0xff0000 == 0x40000 ct status dnat jump tailnet\n    \
                  }\n    \
                  chain tailnet {\n        \
                      ip daddr 10.98.0.5 tcp dport 22 ct original proto-dst 20022 meta mark set meta mark & 0xff00ffff\n        \
                      ip daddr 10.98.0.6 udp dport 53 ct original proto-dst 20053 meta mark set meta mark & 0xff00ffff\n    \
                  }\n\
              }\n"]
        );
        assert_eq!(std::fs::read(node.nft.state_path()).unwrap(), FORWARDS);
    }

    #[tokio::test]
    async fn an_empty_list_removes_every_forward() {
        let node = ForwardNode::new();
        let body = br#"{"forwards":[]}"#;

        let response = node.send(signed_forwards(body)).await;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(json_of(response).await, json!({ "applied": 0 }));
        assert_eq!(
            node.nft.scripts(),
            ["add table ip convoy_port_forwards\ndelete table ip convoy_port_forwards\n"]
        );
        assert_eq!(std::fs::read(node.nft.state_path()).unwrap(), body);
    }

    /// Each request is the whole set, so the second replaces the first and
    /// sending the same one again changes nothing.
    #[tokio::test]
    async fn a_second_list_replaces_the_first() {
        let node = ForwardNode::new();
        let second = br#"{"forwards":[{"protocol":"tcp","port":20443,"destination":"10.98.0.7","destination_port":443}]}"#;

        for body in [FORWARDS, second, second] {
            let response = node.send(signed_forwards(body)).await;
            assert_eq!(response.status(), StatusCode::OK);
        }

        let scripts = node.nft.scripts();
        assert_eq!(scripts.len(), 3);
        assert!(scripts[1].contains("tcp dport 20443 dnat to 10.98.0.7:443"));
        assert!(!scripts[1].contains("20022"));
        assert_eq!(scripts[1], scripts[2]);
        assert_eq!(std::fs::read(node.nft.state_path()).unwrap(), second);
    }

    /// A ruleset nft refuses is the node's problem: a 500 with the detail in
    /// the log, and the saved set left as it was.
    #[tokio::test]
    async fn a_refused_ruleset_is_the_nodes_fault_and_saves_nothing() {
        let node = ForwardNode::with(FakeNft::failing(), |_| {});

        let response = node.send(signed_forwards(FORWARDS)).await;

        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            json_of(response).await["error"],
            "Anchor could not complete this request"
        );
        assert!(!node.nft.state_path().exists());
    }

    #[tokio::test]
    async fn the_journal_names_the_request_that_failed() {
        let node = ForwardNode::with(FakeNft::failing(), |_| {});

        let logs = logs_of(node.send(signed_forwards(FORWARDS))).await;

        let line = logs
            .lines()
            .find(|line| line.contains("could not answer a request"))
            .unwrap();
        for part in [
            "method=PUT",
            "path=\"/api/v1/port-forwards\"",
            "status=500",
            "Could not process rule",
        ] {
            assert!(line.contains(part), "{line}");
        }
    }

    /// What `anchor status` asks for, with the token it mints.
    #[tokio::test]
    async fn says_how_it_is_doing_to_whoever_has_the_secret() {
        let nft = FakeNft::recording();
        let config = nft.config();
        let status = |token: String| {
            Request::get("/api/v1/status")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap()
        };
        let contact = Arc::new(Contact::default());
        contact.failed("connection refused".into());
        contact.settings(Some("the port is in use".into()), true);
        let (router, _) = build(
            Arc::new(config.clone()),
            ReplayGuard::default(),
            CheckIns::channel().0,
            None,
            contact,
        );

        let mut stranger = config.clone();
        stranger.secret = "another secret of the same length".into();
        let refused = router
            .clone()
            .oneshot(status(crate::protocol::status_token(&stranger)))
            .await
            .unwrap();
        assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);

        let answer = router
            .oneshot(status(crate::protocol::status_token(&config)))
            .await
            .unwrap();
        assert_eq!(answer.status(), StatusCode::OK);
        let answer = json_of(answer).await;
        assert_eq!(
            answer["panel"],
            json!({
                "answered_seconds_ago": null,
                "error": "connection refused",
                "key_pinned": true,
                "settings_error": "the port is in use",
            })
        );
        assert!(
            answer["proxmox"]["error"]
                .as_str()
                .unwrap()
                .contains("no API token")
        );
        assert_eq!(
            answer["port_forwards"],
            json!({ "count": 0, "error": null })
        );
    }

    /// A token is for one request. Sent again, the same change is refused.
    #[tokio::test]
    async fn refuses_a_token_that_was_already_used() {
        let node = ForwardNode::new();
        let token = port_forward_token(digest_of(FORWARDS), "anchor_1");

        let first = node.send(put_forwards(Some(token.clone()), FORWARDS)).await;
        assert_eq!(first.status(), StatusCode::OK);

        let again = node.send(put_forwards(Some(token), FORWARDS)).await;
        assert_eq!(again.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(node.nft.scripts().len(), 1);
    }

    /// Only what the panel itself signed and sent says where the panel is.
    #[tokio::test]
    async fn remembers_where_the_panels_requests_come_from() {
        let nft = FakeNft::recording();
        let mut config = nft.config();
        config.installation_id = "anchor_1".into();
        config.secret = SECRET.into();
        config.agent.guest_networks_state_path =
            nft.dir.path().join("guests.json").display().to_string();
        let config = Arc::new(config);
        let guests = GuestNetworks::open(Arc::clone(&config)).await.unwrap();
        let (router, _) = build(
            config,
            ReplayGuard::default(),
            CheckIns::channel().0,
            Some(Arc::clone(&guests)),
            Arc::default(),
        );
        let from = |address: &str, mut request: Request<Body>| {
            request
                .extensions_mut()
                .insert(Peer(address.parse().unwrap()));
            request
        };

        let forged = put_forwards(
            Some(port_forward_token(digest_of(FORWARDS), "anchor_2")),
            FORWARDS,
        );
        assert_eq!(
            status_of(router.clone(), from("10.98.0.9", forged)).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            status_of(router, from("::ffff:10.98.0.7", signed_forwards(FORWARDS))).await,
            StatusCode::OK
        );
        guests
            .offer(json!({ "revision": "g1", "networks": [
                { "bridge": "vmbr1", "block_node": true },
            ]}))
            .await;

        let script = nft.scripts().pop().unwrap();
        assert!(
            script.contains("ip saddr { 10.98.0.7 } tcp dport"),
            "{script}"
        );
    }

    fn check_in_request(claim: serde_json::Value, audience: &str) -> Request<Body> {
        let claims = json!({
            "iss": "https://panel.example.com",
            "sub": "panel",
            "aud": audience,
            "exp": now() + 60,
            "iat": now(),
            "jti": uuid::Uuid::new_v4().to_string(),
            "protocol": PROTOCOL_MAX,
            "check_in": claim,
        });
        let token = encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(SECRET.as_bytes()),
        )
        .unwrap();

        Request::post("/api/v1/panel/check-in")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap()
    }

    /// Agents and relays both get their settings by heartbeat, so both can be
    /// asked for one.
    #[tokio::test]
    async fn passes_a_check_in_to_the_heartbeat_and_its_outcome_back() {
        for mode in [Mode::Agent, Mode::Relay] {
            let (check_ins, mut requested) = CheckIns::channel();
            let (router, _) = build(
                Arc::new(config(mode)),
                ReplayGuard::default(),
                check_ins,
                None,
                Arc::default(),
            );
            let seen = tokio::spawn(async move {
                let first = requested.recv().await.unwrap();
                let named = first.panel_url;
                let _ = first.answer.send(Ok(crate::panel::check_in::Settled {
                    revision: Some("r2".into()),
                    error: None,
                    restarting: false,
                }));
                let second = requested.recv().await.unwrap();
                let _ = second.answer.send(Err(Error::CheckIn(
                    "Anchor could not reach the panel at https://new.example.com/: refused".into(),
                )));
                (named, second.panel_url)
            });

            let response = router
                .clone()
                .oneshot(check_in_request(
                    json!({ "panel_url": "https://new.example.com" }),
                    "anchor_1",
                ))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                json_of(response).await,
                json!({
                    "config": { "revision": "r2", "error": null },
                    "restarting": false,
                })
            );

            let response = router
                .oneshot(check_in_request(json!({}), "anchor_1"))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
            assert!(
                json_of(response).await["error"]
                    .as_str()
                    .unwrap()
                    .contains("new.example.com")
            );
            assert_eq!(
                seen.await.unwrap(),
                (Some(Url::parse("https://new.example.com/").unwrap()), None)
            );
            assert!(
                capabilities_of(config(mode))
                    .await
                    .contains(&json!(CHECK_IN_CAPABILITY))
            );
        }
    }

    #[tokio::test]
    async fn a_check_in_needs_a_token_for_this_anchor_and_a_url() {
        let router = router(config(Mode::Agent));

        assert_eq!(
            status_of(router.clone(), check_in_request(json!({}), "anchor_2")).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            status_of(
                router,
                check_in_request(json!({ "panel_url": "not a url" }), "anchor_1")
            )
            .await,
            StatusCode::BAD_REQUEST
        );
    }
}
