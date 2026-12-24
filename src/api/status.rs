use std::time::Duration;

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, Method},
};

use super::{AppState, bearer};
use crate::{
    config::{Mode, Tls},
    error::Result,
    port_forwards,
    protocol::decode_status,
    pve::proxy::{PveProxy, REASON_HEADER},
    status::{Panel, PortForwards, Proxmox, Status},
};

/// pveproxy answers this one itself, in milliseconds.
const PROXMOX_TIMEOUT: Duration = Duration::from_secs(5);

/// What `anchor status` prints. It mints its own token, with the secret in the
/// `anchor.toml` both read.
pub async fn status(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<Status>> {
    decode_status(bearer(&headers)?, &state.config)?;

    let config = &state.config;
    let contact = state.contact.snapshot();
    let agent = config.mode == Mode::Agent;
    let (proxmox, port_forwards) = tokio::join!(
        async {
            match agent {
                true => Some(proxmox(state.pve.as_deref()).await),
                false => None,
            }
        },
        port_forwards::status(config),
    );
    let guest_networks = match &state.guest_networks {
        Some(guests) => guests.status().await,
        None => None,
    };

    let cut_off = state
        .guest_networks
        .as_ref()
        .and_then(|guests| guests.exposed())
        .map(|exposed| exposed.cut_off)
        .unwrap_or_default();

    Ok(Json(Status {
        version: env!("CARGO_PKG_VERSION").into(),
        listening: config.listener(),
        https: config.tls == Tls::Proxmox,
        panel: Panel {
            answered_seconds_ago: contact.answered.map(|elapsed| elapsed.as_secs()),
            error: contact.error,
            key_pinned: contact.pinned,
            settings_error: contact.settings,
        },
        proxmox,
        port_forwards: port_forwards.map(|(count, error)| PortForwards { count, error }),
        guest_networks,
        cut_off,
    }))
}

/// Make a call the way the panel's calls are made.
async fn proxmox(pve: Option<&PveProxy>) -> Proxmox {
    let Some(pve) = pve else {
        return Proxmox {
            error: Some(
                "this agent has no API token. Enroll it again with a new command from Convoy"
                    .into(),
            ),
        };
    };

    let headers = HeaderMap::new();
    let call = pve.forward(Method::GET, "/api2/json/version", &headers, Vec::new());
    let error = match tokio::time::timeout(PROXMOX_TIMEOUT, call).await {
        Err(_) => Some(format!(
            "no answer within {} seconds",
            PROXMOX_TIMEOUT.as_secs()
        )),
        Ok(Err(error)) => Some(error.to_string()),
        Ok(Ok(response)) if response.status().is_success() => None,
        Ok(Ok(response)) => {
            let reason = response
                .headers()
                .get(REASON_HEADER)
                .and_then(|reason| reason.to_str().ok())
                .unwrap_or_default();
            Some(
                format!("HTTP {} {reason}", response.status().as_u16())
                    .trim_end()
                    .to_owned(),
            )
        }
    };

    Proxmox { error }
}
