//! Forwarding the panel's Proxmox API calls to this node's own pveproxy.
//!
//! The panel reaches the Proxmox API through the agent instead of calling port
//! 8006 itself. The API token stays on this host, and a node needs one port
//! open to the panel instead of two.

use std::{error::Error as _, path::Path, time::Duration};

use axum::{
    body::Body,
    http::{HeaderMap, HeaderValue, Method, header},
    response::Response,
};
use hyper::ext::ReasonPhrase;

use crate::{
    config::AgentConfig,
    error::{Error, Result},
    tls,
};

/// Carries Proxmox's reason phrase, which is where it puts its error messages
/// ("VM 101 not running"). Anchor also sends it on the status line, but a
/// reverse proxy in front of the agent rewrites that line, so the header is the
/// copy the panel reads. Only a response that came from Proxmox has it.
pub const REASON_HEADER: &str = "proxmox-reason";

/// pveproxy is on this host, so anything slower than this is not a slow
/// network: pveproxy is not running.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

pub struct PveProxy {
    client: reqwest::Client,
    /// `pve_api_url` without a trailing slash; the path is appended as sent.
    base: String,
    authorization: HeaderValue,
}

impl PveProxy {
    /// `None` when this agent holds no token to call the API with.
    pub fn new(agent: &AgentConfig) -> Result<Option<Self>> {
        let Some(token) = &agent.proxmox_token else {
            return Ok(None);
        };

        let mut authorization = HeaderValue::from_str(&token.authorization()).map_err(|_| {
            Error::Configuration(
                "agent.proxmox_token contains characters a header cannot carry".into(),
            )
        })?;
        authorization.set_sensitive(true);

        // No overall timeout: the panel sets its own, and when it gives up the
        // connection closes and this request is dropped with it.
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .http1_only()
            .connect_timeout(CONNECT_TIMEOUT);
        if agent.pve_api_url.scheme() == "https" {
            builder = builder.use_preconfigured_tls(tls::local_proxmox_client_config(Path::new(
                &agent.pve_local_dir,
            ))?);
        }

        Ok(Some(Self {
            client: builder.build()?,
            base: agent.pve_api_url.as_str().trim_end_matches('/').to_owned(),
            authorization,
        }))
    }

    /// Send one call to Proxmox and hand back its answer as it came: status,
    /// reason, content type and body. Nothing else of the caller's request is
    /// passed on, its `Authorization` least of all.
    pub async fn forward(
        &self,
        method: Method,
        path: &str,
        headers: &HeaderMap,
        body: Vec<u8>,
    ) -> Result<Response> {
        let mut request = self
            .client
            .request(method, format!("{}{path}", self.base))
            .header(header::AUTHORIZATION, self.authorization.clone());
        for name in [header::CONTENT_TYPE, header::ACCEPT] {
            if let Some(value) = headers.get(&name) {
                request = request.header(name, value.clone());
            }
        }

        let upstream = request
            .body(body)
            .send()
            .await
            .map_err(|error| Error::ProxmoxUnreachable(describe(&error)))?;

        let status = upstream.status();
        let reason = upstream
            .extensions()
            .get::<ReasonPhrase>()
            .map(|reason| reason.as_bytes().to_vec())
            .or_else(|| {
                status
                    .canonical_reason()
                    .map(|reason| reason.as_bytes().to_vec())
            });

        let mut response = Response::builder().status(status);
        if let Some(content_type) = upstream.headers().get(header::CONTENT_TYPE) {
            response = response.header(header::CONTENT_TYPE, content_type.clone());
        }
        if let Some(value) = reason
            .as_deref()
            .and_then(|reason| HeaderValue::from_bytes(reason).ok())
        {
            response = response.header(REASON_HEADER, value);
        }

        let mut response = response.body(Body::from_stream(upstream.bytes_stream()))?;
        if let Some(phrase) = reason.and_then(|reason| ReasonPhrase::try_from(reason).ok()) {
            response.extensions_mut().insert(phrase);
        }

        Ok(response)
    }
}

/// What went wrong, without the URL reqwest leads with: the causes, outermost
/// first, down to the one that says what happened ("Connection refused").
fn describe(error: &reqwest::Error) -> String {
    let mut causes = Vec::new();
    let mut source = error.source();
    while let Some(cause) = source {
        causes.push(cause.to_string());
        source = cause.source();
    }

    if causes.is_empty() {
        error.to_string()
    } else {
        causes.join(": ")
    }
}
