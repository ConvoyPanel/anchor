use axum::{Json, http::StatusCode, response::IntoResponse};
use serde_json::json;
use thiserror::Error as ThisError;

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// `error` and each of its causes, for a log line or a message an admin
/// reads. A reqwest error's own text is only "error sending request", and the
/// reason, such as a refused certificate, is in its causes.
pub(crate) fn chain(error: &dyn std::error::Error) -> String {
    let mut message = error.to_string();
    let mut source = error.source();

    while let Some(cause) = source {
        let text = cause.to_string();
        if !message.contains(&text) {
            message.push_str(": ");
            message.push_str(&text);
        }
        source = cause.source();
    }

    message
}

#[derive(Debug, ThisError)]
pub enum Error {
    #[error("configuration error: {0}")]
    Configuration(String),
    /// `anchor enroll` could not go on. Written for the admin who ran it: what
    /// is wrong, and what to do.
    #[error("{0}")]
    Enrollment(String),
    #[error("invalid or expired session token")]
    InvalidSession,
    #[error("session is not valid for this Anchor installation")]
    InvalidAudience,
    #[error("this token has already been used")]
    TokenReused,
    #[error("unsupported protocol version {0}")]
    UnsupportedProtocol(u16),
    #[error("this session cannot be handled in {0} mode")]
    InvalidMode(String),
    #[error("a console close has to name a subject, a session or a vm_id")]
    InvalidConsoleClose,
    #[error("console process failed: {0}")]
    Console(String),
    #[error("template installs are disabled on this Anchor")]
    TemplatesDisabled,
    #[error("guest exports are disabled on this Anchor")]
    ExportsDisabled,
    #[error("no such template job")]
    UnknownJob,
    #[error("no such artifact")]
    UnknownArtifact,
    #[error("the template install was canceled")]
    TemplateCanceled,
    /// Anchor is stopping and takes no new jobs. The panel can try again once
    /// it is back.
    #[error("Anchor is shutting down and is not starting new jobs")]
    ShuttingDown,
    /// Carries the operational failures of both pipelines: a taken VMID, a
    /// `qmrestore` that exited non-zero, a `vzdump` that did the same. The
    /// message is written for an admin to read verbatim.
    #[error("{0}")]
    Template(String),
    /// A download that can't work, however often it is tried: it comes from an
    /// address nothing may be fetched from, or is not the size it should be.
    #[error("{0}")]
    Download(String),
    #[error("could not read the Proxmox API schema: {0}")]
    Schema(String),
    #[error("provisioner snippets are disabled on this Anchor")]
    SnippetsDisabled,
    /// A snippet request refused for what it asked for: a name outside the
    /// `convoy-*.yaml` namespace, or a body that is not the one the token was
    /// minted for.
    #[error("{0}")]
    InvalidSnippet(String),
    /// The storage a snippet token names cannot hold one on this node: not a
    /// storage id, not active here, without the `snippets` content type, or
    /// resolving the file somewhere it has no business being.
    #[error("{0}")]
    SnippetStorage(String),
    #[error("the snippet is larger than the {0}-byte limit")]
    SnippetTooLarge(usize),
    /// The agent holds no Proxmox API token, so it cannot forward the panel's
    /// calls. Its configuration predates the proxy, or was written by hand.
    #[error(
        "this Anchor has no Proxmox API token. Run the enrollment command from the panel again"
    )]
    ProxmoxTokenMissing,
    /// A forwarding request refused for what it asked for: a path outside
    /// `/api2/json/`, or a body that is not the one the token was minted for.
    #[error("{0}")]
    InvalidProxmoxRequest(String),
    #[error("the request body is larger than the {0}-byte limit")]
    ProxmoxBodyTooLarge(usize),
    /// This node's own Proxmox API did not answer. Not a bug in Anchor, and
    /// the panel shows it to an admin, so the detail is kept.
    #[error("Anchor could not reach the Proxmox API on this node: {0}")]
    ProxmoxUnreachable(String),
    /// `pvesm` could not be run or failed outright. Not the storage's fault but
    /// the node's, so it is a 500 and its detail goes to the log.
    #[error("{0}")]
    Pvesm(String),
    #[error("port forwards are disabled on this Anchor")]
    PortForwardsDisabled,
    /// A port forward request refused for what it asked for: a body that is
    /// not the one the token was minted for, or a forward that is not valid.
    #[error("{0}")]
    InvalidPortForwards(String),
    #[error("the port forward list is larger than the {0}-byte limit")]
    PortForwardsTooLarge(usize),
    /// `nft` could not be run or refused the ruleset. The node's fault rather
    /// than the request's, so it is a 500 and its stderr goes to the log.
    #[error("{0}")]
    Nft(String),
    /// A check-in refused for the address it names, which Anchor never tried.
    #[error("{0}")]
    InvalidCheckIn(String),
    /// The panel asked for a heartbeat and didn't take it. The reason is what
    /// an admin needs to fix the address, so it is passed on.
    #[error("{0}")]
    CheckIn(String),
    /// `pveum` could not create, list or remove an API token during
    /// enrollment. Only ever printed as a warning: enrollment carries on.
    #[error("{0}")]
    Pveum(String),
    /// A certificate, key or CA that could not be read or used. The message
    /// names the file or the field, because it is what an admin sees when the
    /// panel's settings are refused.
    #[error("{0}")]
    Tls(String),
    /// Not a failure: the settings changed in a way only a fresh start can
    /// apply, and exiting non-zero is how the supervisor is asked for one.
    #[error("{0}")]
    Restart(String),
    /// `anchor health` got no answer.
    #[error("{0}")]
    Unhealthy(String),
    #[error("health check failed with HTTP {0}")]
    Health(reqwest::StatusCode),
    /// `anchor.service` could not be enabled or started once enrollment had
    /// written its configuration. The message is systemd's, followed by where
    /// to look next.
    #[error("{0}")]
    Service(String),
    /// The panel's identity key could not be fetched or checked, or a reply
    /// was not signed with it. The message says which, for the admin who ran
    /// the command.
    #[error("{0}")]
    PanelIdentity(String),
    /// The panel accepted, but its reply isn't one this build can read. The
    /// message names the field, or says the reply wasn't JSON at all.
    #[error("{0}")]
    PanelReply(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Jwt(#[from] jsonwebtoken::errors::Error),
    #[error(transparent)]
    Http(#[from] reqwest::Error),
    #[error(transparent)]
    HttpBuild(#[from] axum::http::Error),
    #[error(transparent)]
    Axum(#[from] axum::Error),
    #[error(transparent)]
    TomlDeserialize(#[from] toml::de::Error),
    #[error(transparent)]
    TomlSerialize(#[from] toml::ser::Error),
    #[error(transparent)]
    WebSocket(#[from] tokio_tungstenite::tungstenite::Error),
}

impl IntoResponse for Error {
    fn into_response(self) -> axum::response::Response {
        let status = match &self {
            Self::InvalidSession | Self::InvalidAudience | Self::TokenReused => {
                StatusCode::UNAUTHORIZED
            }
            Self::UnsupportedProtocol(_)
            | Self::InvalidMode(_)
            | Self::InvalidConsoleClose
            | Self::Template(_)
            | Self::Download(_)
            | Self::InvalidSnippet(_)
            | Self::InvalidProxmoxRequest(_)
            | Self::InvalidPortForwards(_)
            | Self::InvalidCheckIn(_) => StatusCode::BAD_REQUEST,
            // The panel can act on this one: it names a file this node does not
            // have, which is a packaging problem an admin can fix.
            Self::Schema(_) => StatusCode::NOT_IMPLEMENTED,
            Self::UnknownJob | Self::UnknownArtifact => StatusCode::NOT_FOUND,
            Self::TemplatesDisabled
            | Self::ExportsDisabled
            | Self::SnippetsDisabled
            | Self::SnippetStorage(_)
            | Self::ProxmoxTokenMissing
            | Self::PortForwardsDisabled => StatusCode::CONFLICT,
            Self::SnippetTooLarge(_)
            | Self::ProxmoxBodyTooLarge(_)
            | Self::PortForwardsTooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
            Self::ProxmoxUnreachable(_) | Self::CheckIn(_) => StatusCode::BAD_GATEWAY,
            Self::ShuttingDown => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };

        // A 500 is a bug or a broken node, and its detail is for Anchor's log,
        // not the caller. Everything else is a verdict the panel needs to be
        // able to show an admin verbatim — "VMID 4001 is already in use" is
        // only actionable if it survives the trip.
        let message = if status == StatusCode::INTERNAL_SERVER_ERROR {
            "Anchor could not complete this request".to_owned()
        } else {
            self.to_string()
        };

        let mut response = (status, Json(json!({ "error": message }))).into_response();
        response.extensions_mut().insert(Detail(chain(&self)));
        response
    }
}

/// The whole error behind a response, for the journal.
#[derive(Clone, Debug)]
pub struct Detail(pub String);
