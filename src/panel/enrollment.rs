use std::path::{Path, PathBuf};

use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    config::{Config, Mode, Tls},
    error::{Error, Result},
    panel::{report::Report, settings},
    pve::token::{self as pve_token, ApiToken, Pveum, SystemPveum},
    tls,
};

#[derive(Debug, Serialize)]
struct EnrollmentRequest {
    token: String,
    /// Ignored by the panel on the targeted path, where the mode is already
    /// recorded against the row being re-keyed. Load-bearing when the token is
    /// an enrollment key: there is no row yet to disagree with.
    mode: Mode,
    report: Report,
}

#[derive(Debug, Deserialize)]
struct EnrollmentResponse {
    config: Config,
}

pub async fn enroll(panel_url: Url, token: String, mode: Mode, path: PathBuf) -> Result<()> {
    enroll_with(&SystemPveum::default(), panel_url, token, mode, path).await
}

async fn enroll_with(
    pveum: &impl Pveum,
    panel_url: Url,
    token: String,
    mode: Mode,
    path: PathBuf,
) -> Result<()> {
    let endpoint = panel_url
        .join("api/anchor/enroll")
        .map_err(|error| Error::Configuration(error.to_string()))?;

    // A relay is not on a Proxmox node, so it has no token to create. An agent
    // cannot do without one: the panel reaches this node's API only through it.
    let minted = match mode {
        Mode::Agent => Some(pve_token::mint(pveum).await.map_err(|error| {
            Error::Pveum(format!(
                "could not create the Proxmox API token Anchor calls this node's API with: {error}"
            ))
        })?),
        Mode::Relay => None,
    };

    // The token never leaves this host, so until it is in the configuration
    // nobody else holds it, and every failure on the way there removes it.
    let config = match register(endpoint, token, mode).await {
        Ok(mut config) => {
            config.agent.proxmox_token = minted.as_ref().map(ApiToken::credential);
            match save(&config, &path).await {
                Ok(()) => config,
                Err(error) => {
                    discard(pveum, minted.as_ref()).await;
                    return Err(error);
                }
            }
        }
        Err(error) => {
            discard(pveum, minted.as_ref()).await;
            return Err(error);
        }
    };

    // Both belong to whatever was enrolled here before. A refusal it recorded
    // names a revision of that installation's settings, and must not stop this
    // one's being applied.
    for stale in [
        settings::previous_path(&path),
        settings::rejected_path(&path),
    ] {
        if let Err(error) = tokio::fs::remove_file(&stale).await
            && error.kind() != std::io::ErrorKind::NotFound
        {
            eprintln!("warning: could not remove {}: {error}", stale.display());
        }
    }

    // Not fatal: the panel has already registered this node. But the first
    // start would fail, and this is the moment someone is watching.
    if config.tls == Tls::Proxmox
        && let Err(error) =
            tls::load_proxmox_certificate(Path::new(&config.agent.pve_local_dir)).await
    {
        eprintln!(
            "warning: the panel asked for HTTPS with this node's Proxmox certificate, \
             which could not be loaded, so Anchor will not start: {error}"
        );
    }

    // Only once this host is configured with the new token can the ones from
    // earlier enrollments of this host go.
    if let Some(minted) = &minted {
        for failure in pve_token::retire_previous(pveum, minted).await {
            eprintln!("warning: {failure}");
        }
    }

    Ok(())
}

/// Ask the panel to enroll this host, and hand back the configuration it
/// answers with.
async fn register(endpoint: Url, token: String, mode: Mode) -> Result<Config> {
    let response = reqwest::Client::new()
        .post(endpoint)
        .json(&EnrollmentRequest {
            token,
            mode,
            report: Report::gather(mode).await,
        })
        .send()
        .await?;

    if response.status() != StatusCode::OK {
        // The panel's own words where it has any: "this key does not admit an
        // agent" is the whole answer, and a bare status code sends an operator
        // to the panel's logs to rediscover it.
        let status = response.status();
        let detail = response
            .json::<serde_json::Value>()
            .await
            .ok()
            .and_then(|body| {
                body.get("message")
                    .and_then(|message| message.as_str())
                    .map(str::to_owned)
            });

        return Err(Error::Configuration(match detail {
            Some(message) => format!("panel rejected enrollment: {message}"),
            None => format!("panel rejected enrollment with HTTP {status}"),
        }));
    }

    Ok(response.json::<EnrollmentResponse>().await?.config)
}

async fn save(config: &Config, path: &Path) -> Result<()> {
    config.validate()?;
    if path.parent().is_none() {
        return Err(Error::Configuration(
            "configuration path has no parent".into(),
        ));
    }

    config.save(path).await
}

/// Removes a token no configuration holds, so a failed enrollment does not
/// leave a root token behind on the node.
async fn discard(pveum: &impl Pveum, minted: Option<&ApiToken>) {
    let Some(minted) = minted else {
        return;
    };

    if let Err(error) = pve_token::revoke(pveum, minted).await {
        eprintln!(
            "warning: could not remove the API token {} this enrollment created: {error}. \
             Remove it with `pveum user token remove root@pam {}`",
            minted.id,
            minted.name()
        );
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::{Json, Router, http::StatusCode, routing::post};
    use serde_json::{Value, json};

    use super::*;
    use crate::{
        config::ProxmoxToken,
        pve::token::fake::{FakePveum, added},
    };

    const SECRET: &str = "0b5fd8ae-6a3c-4f0e-9b1d-2c7e8f4a5d6b";

    /// A panel that answers every enrollment with `status` and `body`, and
    /// keeps the request it was sent.
    async fn panel(status: StatusCode, body: Value) -> (Url, Arc<Mutex<Option<Value>>>) {
        let seen = Arc::new(Mutex::new(None));
        let router = Router::new().route(
            "/api/anchor/enroll",
            post({
                let seen = Arc::clone(&seen);
                move |Json(request): Json<Value>| async move {
                    *seen.lock().unwrap() = Some(request);
                    (status, Json(body))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        (Url::parse(&format!("http://{address}/")).unwrap(), seen)
    }

    fn accepted(mode: Mode) -> Value {
        json!({
            "config": {
                "mode": mode,
                "installation_id": "anchor_1",
                "secret": "12345678901234567890123456789012",
                "panel_url": "https://panel.example.com",
            }
        })
    }

    /// A node with one token from an earlier enrollment and one an admin made.
    fn node(args: &[&str]) -> Result<String> {
        match args[2] {
            "add" => Ok(added(args, SECRET)),
            "list" => Ok(
                r#"[{"expire":0,"privsep":0,"tokenid":"convoy-anchor-0badf00d"},{"comment":"Convoy panel","expire":0,"privsep":0,"tokenid":"convoy"}]"#
                    .to_owned(),
            ),
            _ => Ok(String::new()),
        }
    }

    fn minted_name(pveum: &FakePveum<impl Fn(&[&str]) -> Result<String>>) -> String {
        pveum.calls()[0].split(' ').nth(4).unwrap().to_owned()
    }

    #[tokio::test]
    async fn keeps_a_new_token_and_retires_the_old_one() {
        let (url, seen) = panel(StatusCode::OK, accepted(Mode::Agent)).await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anchor.toml");
        let pveum = FakePveum::new(node);

        enroll_with(&pveum, url, "key".into(), Mode::Agent, path.clone())
            .await
            .unwrap();

        let name = minted_name(&pveum);
        let token = Config::load(&path).await.unwrap().agent.proxmox_token;
        assert_eq!(
            token,
            Some(ProxmoxToken {
                id: format!("root@pam!{name}"),
                secret: SECRET.into(),
            })
        );
        // The panel is told the agent can carry its API calls, and never
        // sees the secret.
        let request = seen.lock().unwrap().take().unwrap();
        assert!(!request.to_string().contains(SECRET));
        assert!(
            request["report"]["capabilities"]
                .as_array()
                .unwrap()
                .contains(&json!("pve.proxy"))
        );
        // The admin's own `convoy` token is never touched.
        assert_eq!(
            pveum.calls()[1..],
            [
                "user token list root@pam --output-format json",
                "user token remove root@pam convoy-anchor-0badf00d",
            ]
        );
    }

    #[tokio::test]
    async fn removes_the_new_token_when_the_panel_refuses() {
        let (url, _) = panel(
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({ "message": "this key has expired" }),
        )
        .await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anchor.toml");
        let pveum = FakePveum::new(node);

        let error = enroll_with(&pveum, url, "key".into(), Mode::Agent, path.clone())
            .await
            .unwrap_err();

        assert!(
            error.to_string().contains("this key has expired"),
            "{error}"
        );
        assert!(!error.to_string().contains(SECRET));
        assert!(!path.exists());
        let name = minted_name(&pveum);
        assert_eq!(
            pveum.calls()[1..],
            [format!("user token remove root@pam {name}")]
        );
    }

    #[tokio::test]
    async fn removes_the_new_token_when_the_panel_cannot_be_reached() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        drop(listener);
        let dir = tempfile::tempdir().unwrap();
        let pveum = FakePveum::new(node);

        enroll_with(
            &pveum,
            url,
            "key".into(),
            Mode::Agent,
            dir.path().join("anchor.toml"),
        )
        .await
        .unwrap_err();

        let name = minted_name(&pveum);
        assert_eq!(
            pveum.calls()[1..],
            [format!("user token remove root@pam {name}")]
        );
    }

    /// Without a token the panel could not manage the node at all, so the
    /// agent does not ask to be enrolled.
    #[tokio::test]
    async fn an_agent_does_not_enroll_without_a_token() {
        let (url, seen) = panel(StatusCode::OK, accepted(Mode::Agent)).await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anchor.toml");
        let pveum = FakePveum::new(|_: &[&str]| {
            Err(Error::Pveum("could not execute /usr/sbin/pveum".into()))
        });

        let error = enroll_with(&pveum, url, "key".into(), Mode::Agent, path.clone())
            .await
            .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("could not execute /usr/sbin/pveum"),
            "{error}"
        );
        assert!(seen.lock().unwrap().is_none());
        assert!(!path.exists());
        assert_eq!(pveum.calls().len(), 1);
    }

    /// The panel accepted, but the file could not be written, so nothing holds
    /// the new token and it goes.
    #[tokio::test]
    async fn removes_the_new_token_when_the_configuration_is_refused() {
        let (url, _) = panel(
            StatusCode::OK,
            json!({ "config": { "mode": "agent", "installation_id": "anchor_1", "secret": "short", "panel_url": "https://panel.example.com" } }),
        )
        .await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anchor.toml");
        let pveum = FakePveum::new(node);

        enroll_with(&pveum, url, "key".into(), Mode::Agent, path.clone())
            .await
            .unwrap_err();

        assert!(!path.exists());
        let name = minted_name(&pveum);
        assert_eq!(
            pveum.calls()[1..],
            [format!("user token remove root@pam {name}")]
        );
    }

    /// A current panel hands a new agent the HTTPS listener and the revision
    /// of the settings it holds. Both have to survive the trip into the file
    /// and back out of it.
    #[tokio::test]
    async fn writes_the_listener_and_revision_the_panel_chose() {
        let (url, seen) = panel(
            StatusCode::OK,
            json!({
                "config": {
                    "mode": "agent",
                    "listen_addr": "0.0.0.0:2115",
                    "installation_id": "anchor_1",
                    "secret": "12345678901234567890123456789012",
                    "panel_url": "https://panel.example.com/",
                    "tls": "proxmox",
                    "revision": "7f3c2a",
                }
            }),
        )
        .await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anchor.toml");
        // Left behind by an earlier installation on this host.
        std::fs::write(settings::previous_path(&path), "stale").unwrap();
        std::fs::write(
            settings::rejected_path(&path),
            r#"{"revision":"7f3c2a","message":"stale"}"#,
        )
        .unwrap();

        enroll_with(
            &FakePveum::new(node),
            url,
            "key".into(),
            Mode::Agent,
            path.clone(),
        )
        .await
        .unwrap();

        let written = Config::load(&path).await.unwrap();
        assert_eq!(written.tls, Tls::Proxmox);
        assert_eq!(written.revision.as_deref(), Some("7f3c2a"));
        assert_eq!(written.listen_addr, "0.0.0.0:2115".parse().unwrap());
        assert!(!settings::previous_path(&path).exists());
        assert!(!settings::rejected_path(&path).exists());
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        let request = seen.lock().unwrap().take().unwrap();
        assert!(
            request["report"]["capabilities"]
                .as_array()
                .unwrap()
                .contains(&json!("config.remote"))
        );
    }

    /// A file from a panel that knows nothing of either still loads, as the
    /// plain listener it always was.
    #[tokio::test]
    async fn an_older_panels_configuration_is_plain_http() {
        let (url, _) = panel(StatusCode::OK, accepted(Mode::Agent)).await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anchor.toml");

        enroll_with(
            &FakePveum::new(node),
            url,
            "key".into(),
            Mode::Agent,
            path.clone(),
        )
        .await
        .unwrap();

        let contents = std::fs::read_to_string(&path).unwrap();
        assert!(!contents.contains("revision"), "{contents}");
        let written = Config::load(&path).await.unwrap();
        assert_eq!(written.tls, Tls::Off);
        assert_eq!(written.revision, None);
    }

    #[tokio::test]
    async fn a_relay_never_creates_a_token() {
        let (url, seen) = panel(StatusCode::OK, accepted(Mode::Relay)).await;
        let dir = tempfile::tempdir().unwrap();
        let pveum = FakePveum::new(node);

        enroll_with(
            &pveum,
            url,
            "key".into(),
            Mode::Relay,
            dir.path().join("anchor.toml"),
        )
        .await
        .unwrap();

        let request = seen.lock().unwrap().take().unwrap();
        assert!(
            !request["report"]["capabilities"]
                .as_array()
                .unwrap()
                .contains(&json!("pve.proxy"))
        );
        assert!(pveum.calls().is_empty());
    }
}
