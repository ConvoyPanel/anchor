use axum::{Extension, Json, extract::State, http::HeaderMap};
use serde::Serialize;
use url::Url;

use super::{AppState, bearer};
use crate::{
    error::{Error, Result},
    panel::settings::Rejection,
    protocol::decode_check_in,
    server::Peer,
};

/// The settings in effect once the heartbeat went through, as the next one
/// reports them.
#[derive(Debug, Serialize)]
pub struct CheckedIn {
    config: Config,
    /// The settings that came with the reply need a restart, which begins as
    /// soon as this is answered.
    restarting: bool,
}

#[derive(Debug, Serialize)]
struct Config {
    revision: Option<String>,
    error: Option<Rejection>,
}

/// Send the panel a heartbeat now, at the address in the token if it names
/// one, and take up the settings in the reply. Answers once that is done.
pub async fn check_in(
    State(state): State<AppState>,
    peer: Option<Extension<Peer>>,
    headers: HeaderMap,
) -> Result<Json<CheckedIn>> {
    let claims = decode_check_in(bearer(&headers)?, &state.config)?;
    state.replay.admit(&claims)?;
    state.heard_from_panel(peer);

    let panel_url = claims
        .check_in
        .panel_url
        .map(|url| {
            Url::parse(&url)
                .map_err(|error| Error::InvalidCheckIn(format!("\"{url}\" is not a URL: {error}")))
        })
        .transpose()?;
    let settled = state.check_ins.request(panel_url).await?;

    Ok(Json(CheckedIn {
        config: Config {
            revision: settled.revision,
            error: settled.error,
        },
        restarting: settled.restarting,
    }))
}
