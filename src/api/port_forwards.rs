use axum::{Json, body::Body, extract::State, http::HeaderMap};
use serde::Serialize;

use super::{AppState, bearer, ensure_agent, read_body};
use crate::{
    error::{Error, Result},
    port_forwards::{self, MAX_BODY_BYTES, PortForwards},
    protocol::decode_port_forwards,
};

#[derive(Debug, Serialize)]
pub struct Applied {
    applied: usize,
}

/// Replace every port forward on this node with the list in the body.
///
/// The body is read only once the token has been checked, and must hash to the
/// token's `sha256` before it is parsed.
pub async fn replace(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<Applied>> {
    let claims = decode_port_forwards(bearer(&headers)?, &state.config)?;
    ensure_agent(&state)?;

    if !state.config.agent.port_forwards_enabled {
        return Err(Error::PortForwardsDisabled);
    }
    state.replay.admit(&claims)?;

    let body = read_body(&headers, body, MAX_BODY_BYTES, || {
        Error::PortForwardsTooLarge(MAX_BODY_BYTES)
    })
    .await?;
    port_forwards::verify(&claims.port_forwards.sha256, &body)?;
    let forwards = PortForwards::parse(&body)?;

    port_forwards::replace(&state.config.agent, &forwards, &body).await?;

    let applied = forwards.count();
    tracing::info!(applied, "port forwards applied");

    Ok(Json(Applied { applied }))
}
