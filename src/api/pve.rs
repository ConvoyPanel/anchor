//! `/api/v1/pve/*`: the panel's Proxmox API calls, forwarded to this node.

use axum::{
    Extension,
    body::Body,
    extract::State,
    http::{HeaderMap, Method, Uri},
    response::Response,
};
use sha2::{Digest, Sha256};

use super::{AppState, bearer, ensure_agent};
use crate::{
    error::{Error, Result},
    protocol::decode_pve,
    server::Peer,
};

/// Everything after this in the request's path is the Proxmox path.
pub const PREFIX: &str = "/api/v1/pve";

/// Proxmox API calls are parameters, not uploads. This is generous for those
/// and keeps a body that is not one from being held in memory.
pub const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Only the JSON API. pveproxy also serves its web UI and console pages on the
/// same port, and the panel has no business with them.
const API_ROOT: &str = "/api2/json/";

/// Forward one call, if the token in its `Authorization` header was minted for
/// exactly this method, path and body.
pub async fn forward(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    peer: Option<Extension<Peer>>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response> {
    let claims = decode_pve(bearer(&headers)?, &state.config)?;
    ensure_agent(&state)?;

    let requested = uri
        .path_and_query()
        .map_or_else(|| uri.path(), |path| path.as_str());
    let path = requested
        .strip_prefix(PREFIX)
        .ok_or(Error::InvalidSession)?;

    if claims.pve.method != method.as_str() || claims.pve.path != path {
        return Err(Error::InvalidSession);
    }

    check_path(path)?;

    let proxy = state.pve.as_deref().ok_or(Error::ProxmoxTokenMissing)?;
    state.replay.admit(&claims)?;
    state.heard_from_panel(peer);

    // Read only once the token has checked out, so a caller without one cannot
    // make this node buffer anything.
    let body = axum::body::to_bytes(body, MAX_BODY_BYTES)
        .await
        .map_err(|_| Error::ProxmoxBodyTooLarge(MAX_BODY_BYTES))?;
    if hex::encode(Sha256::digest(&body)) != claims.pve.sha256.to_ascii_lowercase() {
        return Err(Error::InvalidProxmoxRequest(
            "the request body is not the one the token was minted for".into(),
        ));
    }

    proxy.forward(method, path, &headers, body.to_vec()).await
}

/// Keep the call inside the JSON API. The panel signs the exact path, so this
/// guards against a panel bug rather than an attacker, but a `..` would
/// otherwise walk out of `/api2/json/` once the URL is normalized. `%2e` counts
/// as a dot there, so it does here. A `\` counts as a `/` there, and no
/// Proxmox path has one, so any is refused.
fn check_path(path: &str) -> Result<()> {
    let route = path.split_once('?').map_or(path, |(route, _)| route);
    let escapes = route.split('/').any(|segment| {
        let segment = segment.to_ascii_lowercase().replace("%2e", ".");
        segment == "." || segment == ".."
    });

    if !route.starts_with(API_ROOT) || escapes || route.contains('\\') {
        return Err(Error::InvalidProxmoxRequest(format!(
            "only paths under {API_ROOT} are forwarded to Proxmox"
        )));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::check_path;

    #[test]
    fn forwards_only_the_json_api() {
        assert!(check_path("/api2/json/nodes/pve1/status").is_ok());
        assert!(check_path("/api2/json/cluster/resources?type=vm").is_ok());
        assert!(
            check_path("/api2/json/nodes/pve1/storage/local/content/local%3Aiso%2Fa.iso").is_ok()
        );

        assert!(check_path("/").is_err());
        assert!(check_path("/api2/extjs/nodes").is_err());
        assert!(check_path("/api2/json").is_err());
        assert!(check_path("/api2/json/../extjs/nodes").is_err());
        assert!(check_path("/api2/json/%2E%2E/extjs/nodes").is_err());
        assert!(check_path("/api2/json/./nodes").is_err());
        // The URL parser reads these as `/api2/extjs/version` and `/`.
        assert!(check_path(r"/api2/json/x\..\..\extjs\version").is_err());
        assert!(check_path(r"/api2/json/x\%2e%2e\..\..\").is_err());
        assert!(check_path(r"/api2/json/nodes\pve1").is_err());
    }

    /// A query is not part of the route, so a `..` in it is just a value.
    #[test]
    fn a_dot_dot_in_the_query_is_a_value() {
        assert!(check_path("/api2/json/nodes/pve1/tasks?path=../x").is_ok());
        assert!(check_path(r"/api2/json/nodes/pve1/tasks?path=..\x").is_ok());
    }
}
