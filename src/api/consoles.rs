use axum::{Json, extract::State, http::HeaderMap};
use serde::Serialize;

use super::{AppState, bearer, ensure_agent};
use crate::{error::Result, protocol::decode_console_close};

#[derive(Debug, Serialize)]
pub struct Closed {
    closed: usize,
}

/// Close the consoles the token names, and refuse the ones the panel had
/// already handed out a token for.
pub async fn close(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<Closed>> {
    let claims = decode_console_close(bearer(&headers)?, &state.config)?;
    ensure_agent(&state)?;
    state.replay.admit(&claims)?;

    let closed = state.sessions.close(claims.console_close, claims.iat)?;
    if closed > 0 {
        tracing::info!(closed, "closed consoles for the panel");
    }

    Ok(Json(Closed { closed }))
}
