use std::{os::unix::fs::PermissionsExt, path::PathBuf};

use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    config::{Config, Mode},
    error::{Error, Result},
    panel::report::Report,
    pve::token::{self as pve_token, ApiToken, Pveum, SystemPveum},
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

    // A relay is not on a Proxmox node, so it has no token to create.
    let minted = match mode {
        Mode::Agent => match pve_token::mint(pveum).await {
            Ok(minted) => Some(minted),
            Err(error) => {
                // Not fatal: the panel decides whether it can do without one,
                // and says so in its own words if it cannot.
                eprintln!(
                    "warning: could not create a Proxmox API token, so enrolling without one: {error}"
                );
                None
            }
        },
        Mode::Relay => None,
    };

    let mut report = Report::gather(mode).await;
    report.proxmox_token = minted.clone();

    let response = match reqwest::Client::new()
        .post(endpoint)
        .json(&EnrollmentRequest {
            token,
            mode,
            report,
        })
        .send()
        .await
    {
        Ok(response) => response,
        Err(error) => {
            // A connection that never opened carried nothing, so the panel
            // cannot have the token. Any later failure might have come after
            // the panel stored it, and removing it then could break a node the
            // panel just created.
            if error.is_connect() {
                discard(pveum, minted.as_ref()).await;
            }
            return Err(error.into());
        }
    };

    if response.status() != StatusCode::OK {
        discard(pveum, minted.as_ref()).await;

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

    let response: EnrollmentResponse = response.json().await?;
    response.config.validate()?;
    let contents = toml::to_string_pretty(&response.config)?;
    let parent = path
        .parent()
        .ok_or_else(|| Error::Configuration("configuration path has no parent".into()))?;
    tokio::fs::create_dir_all(parent).await?;

    let temporary = path.with_extension("toml.tmp");
    tokio::fs::write(&temporary, contents).await?;
    tokio::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o600)).await?;
    tokio::fs::rename(temporary, path).await?;

    // Only once this host is configured: the panel now holds the new token,
    // so the ones it held for earlier enrollments of this host can go.
    if let Some(minted) = &minted {
        for failure in pve_token::retire_previous(pveum, minted).await {
            eprintln!("warning: {failure}");
        }
    }

    Ok(())
}

/// Removes a token the panel did not take, so a failed enrollment does not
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
    use crate::pve::token::fake::{FakePveum, added};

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
    async fn hands_the_panel_a_new_token_and_retires_the_old_one() {
        let (url, seen) = panel(StatusCode::OK, accepted(Mode::Agent)).await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anchor.toml");
        let pveum = FakePveum::new(node);

        enroll_with(&pveum, url, "key".into(), Mode::Agent, path.clone())
            .await
            .unwrap();

        let name = minted_name(&pveum);
        let request = seen.lock().unwrap().take().unwrap();
        assert_eq!(
            request["report"]["proxmox_token"],
            json!({ "id": format!("root@pam!{name}"), "secret": SECRET })
        );
        assert!(path.exists());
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

    #[tokio::test]
    async fn enrolls_without_a_token_it_could_not_create() {
        let (url, seen) = panel(StatusCode::OK, accepted(Mode::Agent)).await;
        let dir = tempfile::tempdir().unwrap();
        let pveum = FakePveum::new(|_: &[&str]| {
            Err(Error::Pveum("could not execute /usr/sbin/pveum".into()))
        });

        enroll_with(
            &pveum,
            url,
            "key".into(),
            Mode::Agent,
            dir.path().join("anchor.toml"),
        )
        .await
        .unwrap();

        let request = seen.lock().unwrap().take().unwrap();
        assert!(request["report"].get("proxmox_token").is_none());
        // Without a new token in the panel's hands, the old ones are still
        // the ones it uses.
        assert_eq!(pveum.calls().len(), 1);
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
        assert!(request["report"].get("proxmox_token").is_none());
        assert!(pveum.calls().is_empty());
    }
}
