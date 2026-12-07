use std::time::Duration;

use reqwest::{Client, StatusCode};
use serde::Serialize;
use tokio::time::MissedTickBehavior;

use super::settings::{Outcome, Reply, Settings, Status};
use crate::{
    api::capabilities,
    config::Mode,
    protocol::{PROTOCOL_MAX, PROTOCOL_MIN},
    templates::Jobs,
};

#[derive(Debug, Serialize)]
struct Heartbeat<'a> {
    version: &'a str,
    mode: Mode,
    protocol: ProtocolRange,
    capabilities: Vec<&'static str>,
    /// Which revision of the panel's settings is in effect here, and the last
    /// one refused. A refusal reaches the panel no other way.
    config: Status<'a>,
}

#[derive(Debug, Serialize)]
struct ProtocolRange {
    min: u16,
    max: u16,
}

/// Report to the panel every minute and apply whatever settings it answers
/// with. Returns only when those settings need a restart, which the caller
/// carries out by exiting.
pub async fn run(mut settings: Settings, jobs: Jobs) {
    let client = Client::new();
    let mut interval = tokio::time::interval(Duration::from_secs(60));
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);

    loop {
        interval.tick().await;
        if beat(&client, &mut settings, jobs.restart_blocker()).await == Outcome::Restart {
            return;
        }
    }
}

/// One heartbeat: report, then act on the reply. `busy` is passed through to
/// [`Settings::offer`].
async fn beat(client: &Client, settings: &mut Settings, busy: Option<String>) -> Outcome {
    let reply = match send(client, settings).await {
        Ok(reply) => reply,
        Err(error) => {
            tracing::warn!(%error, "could not report heartbeat to the panel");
            return Outcome::Unchanged;
        }
    };

    match reply.config {
        Some(offer) => settings.offer(offer, busy).await,
        None => Outcome::Unchanged,
    }
}

async fn send(client: &Client, settings: &Settings) -> reqwest::Result<Reply> {
    // Read on every beat, because the last reply may have moved the panel.
    let config = settings.config();
    let endpoint = config
        .panel_url
        .join("api/anchor/heartbeat")
        .expect("validated panel URL accepts a relative endpoint");
    let response = client
        .post(endpoint)
        .bearer_auth(format!("{}.{}", config.installation_id, config.secret))
        .json(&heartbeat(settings))
        .send()
        .await?
        .error_for_status()?;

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

/// The same capabilities `/api/v1/info` reports, not just the console ones.
///
/// The panel overwrites what it knows about an agent with each heartbeat, so a
/// heartbeat that listed only the consoles took back, the moment the agent
/// started, every capability the configuration had granted -- and with them
/// the panel's permission to send this node templates or migrations.
fn heartbeat(settings: &Settings) -> Heartbeat<'_> {
    let config = settings.config();
    Heartbeat {
        version: env!("CARGO_PKG_VERSION"),
        mode: config.mode,
        protocol: ProtocolRange {
            min: PROTOCOL_MIN,
            max: PROTOCOL_MAX,
        },
        capabilities: capabilities(config),
        config: settings.status(),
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
        panel::settings::{
            previous_path,
            testing::{config, on_disk, written},
        },
    };

    async fn settings_for(config: Config) -> Settings {
        on_disk(config).await.2
    }

    #[tokio::test]
    async fn reports_what_the_configuration_grants() {
        let capabilities = heartbeat(&settings_for(config(Mode::Agent)).await).capabilities;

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

        let capabilities = heartbeat(&settings_for(config).await).capabilities;

        assert!(!capabilities.contains(&EXPORT_CAPABILITY));
        assert!(!capabilities.contains(&SNIPPETS_CAPABILITY));
        assert!(!capabilities.contains(&PORT_FORWARDS_CAPABILITY));
        assert!(capabilities.contains(&TEMPLATE_CAPABILITY));
    }

    #[tokio::test]
    async fn a_relay_reports_only_relay_capabilities() {
        let capabilities = heartbeat(&settings_for(config(Mode::Relay)).await).capabilities;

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

        beat(&Client::new(), &mut settings, None).await;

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

        beat(&Client::new(), &mut settings, None).await;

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
            beat(&Client::new(), &mut settings, None).await,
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
            beat(&Client::new(), &mut settings, None).await,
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
            beat(&Client::new(), &mut settings, None).await,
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

        assert_eq!(beat(&client, &mut settings, None).await, Outcome::Applied);
        assert_eq!(written(&path).await.panel_url, new_url);
        assert_eq!(written(&path).await.revision.as_deref(), Some("r2"));
        assert!(!previous_path(&path).exists());

        beat(&client, &mut settings, None).await;
        assert_eq!(old_seen.lock().unwrap().len(), 1);
        let request = new_seen.lock().unwrap()[0].clone();
        assert_eq!(request["config"]["revision"], "r2");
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
            beat(&Client::new(), &mut settings, None).await,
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

        assert_eq!(beat(&client, &mut settings, None).await, Outcome::Rejected);
        assert_eq!(beat(&client, &mut settings, None).await, Outcome::Unchanged);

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

    #[tokio::test]
    async fn an_unreadable_reply_is_ignored() {
        let (url, _) = panel(StatusCode::OK, Some(json!({ "config": "nonsense" }))).await;
        let (_dir, path, mut settings) = agent_at(&url).await;
        let before = tokio::fs::read(&path).await.unwrap();

        assert_eq!(
            beat(&Client::new(), &mut settings, None).await,
            Outcome::Unchanged
        );
        assert_eq!(tokio::fs::read(&path).await.unwrap(), before);
    }
}
