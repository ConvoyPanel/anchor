//! The panel's identity key, and the signature it puts on every reply.
//!
//! The panel holds an Ed25519 key and signs each response from
//! `/api/anchor/*` with it, bound to a nonce Anchor sent with the request.
//! Anchor pins the key at enrollment, by the fingerprint the enrollment
//! command carries, and from then on reads nothing from a reply the key did
//! not sign: no settings, no certificate list, no key rotation. The key also
//! signs the list of certificates the panel serves, which is how Anchor can
//! verify a panel no public CA issued a certificate for.
//!
//! The wire format is Convoy's panel identity protocol v1. The test vectors in
//! `tests/fixtures/identity-vectors.json` are the panel's too.

use std::{
    fmt,
    path::Path,
    str::FromStr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use reqwest::{RequestBuilder, StatusCode};
use ring::{
    rand::{SecureRandom, SystemRandom},
    signature::{ED25519, UnparsedPublicKey},
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use url::Url;

use crate::{
    config::{Config, PanelCertificate},
    error::{Error, Result, chain},
    tls,
};

/// 16 random bytes as hex, fresh for each request. The panel signs its reply
/// over it, so a reply can't be replayed to another request.
pub const NONCE_HEADER: &str = "convoy-nonce";
/// The key id of the key Anchor has pinned, so a panel in the middle of a
/// rotation signs with that one.
pub const KEY_HEADER: &str = "convoy-panel-key";
/// `v1 key=<key id> ts=<unix seconds> sig=<base64url>`, on every reply.
pub const SIGNATURE_HEADER: &str = "convoy-signature";

const RESPONSE_CONTEXT: &str = "convoy-anchor-response-v1";
const ROTATION_CONTEXT: &str = "convoy-panel-key-rotation-v1";

/// How far a reply's timestamp may be from this host's clock, in seconds.
pub const MAX_SKEW: u64 = 300;

/// The most of a reply Anchor reads. Every reply the panel sends is a small
/// JSON document, and the identity document comes over a connection that
/// accepts any certificate, so whatever answers must not be able to make
/// Anchor buffer without end. A reply cut short fails its signature.
const MAX_BODY: usize = 1024 * 1024;

const FETCH_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// The panel's Ed25519 public key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PanelKey([u8; 32]);

impl PanelKey {
    /// Standard base64, padded, as `anchor.toml` and the panel write it.
    pub fn from_base64(value: &str) -> Option<Self> {
        let bytes = STANDARD.decode(value.trim()).ok()?;
        Some(Self(bytes.try_into().ok()?))
    }

    pub fn to_base64(self) -> String {
        STANDARD.encode(self.0)
    }

    /// SHA-256 of the 32 raw key bytes.
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.0).into()
    }

    /// `sha256:<64 hex>`, as `convoy panel-key` prints it and
    /// `--panel-key` takes it.
    pub fn fingerprint(&self) -> String {
        format!("sha256:{}", hex::encode(self.digest()))
    }

    /// The first 16 hex digits of the fingerprint, which names the key in
    /// headers and heartbeats.
    pub fn id(&self) -> String {
        hex::encode(&self.digest()[..8])
    }

    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        UnparsedPublicKey::new(&ED25519, self.0)
            .verify(message, signature)
            .is_ok()
    }
}

impl fmt::Debug for PanelKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "PanelKey({})", self.fingerprint())
    }
}

/// What `--panel-key` and `anchor pin-panel-key` take.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pin {
    /// The SHA-256 of the key, from the enrollment command or `convoy
    /// panel-key`.
    Fingerprint([u8; 32]),
    /// Whatever key the panel presents. For the bundled relay, whose link to
    /// the panel never leaves the host.
    FirstUse,
}

impl FromStr for Pin {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        let value = value.trim();
        if value == "first-use" {
            return Ok(Self::FirstUse);
        }

        value
            .strip_prefix("sha256:")
            .and_then(|digits| hex::decode(digits).ok())
            .and_then(|bytes| bytes.try_into().ok())
            .map(Self::Fingerprint)
            .ok_or_else(|| {
                "the panel key must be `sha256:` followed by the 64 hex digits `convoy panel-key` \
                 prints on the panel, or `first-use`"
                    .to_owned()
            })
    }
}

impl Pin {
    /// The key id to name in the request, so a panel in the middle of a
    /// rotation signs with the key this pin is for.
    pub fn key_id(&self) -> Option<String> {
        match self {
            Self::Fingerprint(digest) => Some(hex::encode(&digest[..8])),
            Self::FirstUse => None,
        }
    }

    pub fn accepts(&self, key: &PanelKey) -> bool {
        match self {
            Self::Fingerprint(digest) => key.digest() == *digest,
            Self::FirstUse => true,
        }
    }
}

impl fmt::Display for Pin {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fingerprint(digest) => write!(formatter, "sha256:{}", hex::encode(digest)),
            Self::FirstUse => formatter.write_str("first-use"),
        }
    }
}

/// A fresh nonce for one request.
pub fn nonce() -> String {
    let mut bytes = [0u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .expect("the system's random number generator works");
    hex::encode(bytes)
}

/// This host's clock, in Unix seconds.
pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        .unwrap_or(0)
}

/// What the panel signs: the reply's status and body, bound to the request's
/// nonce and dated.
pub fn signed_message(status: u16, nonce: &str, ts: i64, body: &[u8]) -> String {
    format!(
        "{RESPONSE_CONTEXT}\n{status}\n{nonce}\n{ts}\n{}",
        hex::encode(Sha256::digest(body))
    )
}

/// Why a reply was not taken as the panel's.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    Unsigned,
    Malformed(&'static str),
    OtherKey { pinned: String, signed: String },
    BadSignature,
    Stale { skew: i64 },
}

impl fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsigned => formatter.write_str("it has no Convoy-Signature header"),
            Self::Malformed(why) => write!(formatter, "its Convoy-Signature header {why}"),
            Self::OtherKey { pinned, signed } => write!(
                formatter,
                "it is signed with key {signed}, not with the pinned key {pinned}"
            ),
            Self::BadSignature => formatter.write_str("its signature does not match the reply"),
            Self::Stale { skew } => write!(
                formatter,
                "its signature is dated {skew} seconds away from this host's clock, more than \
                 {MAX_SKEW}. Check the time on this host and on the panel"
            ),
        }
    }
}

struct Signature {
    key_id: String,
    ts: i64,
    bytes: Vec<u8>,
}

fn parse_signature(value: &str) -> std::result::Result<Signature, Refusal> {
    let mut parts = value.split(' ').filter(|part| !part.is_empty());
    if parts.next() != Some("v1") {
        return Err(Refusal::Malformed("is not version 1"));
    }

    let (mut key_id, mut ts, mut sig) = (None, None, None);
    for part in parts {
        match part.split_once('=') {
            Some(("key", value)) => key_id = Some(value),
            Some(("ts", value)) => ts = Some(value),
            Some(("sig", value)) => sig = Some(value),
            _ => {}
        }
    }

    Ok(Signature {
        key_id: key_id.ok_or(Refusal::Malformed("names no key"))?.to_owned(),
        ts: ts
            .and_then(|ts| ts.parse().ok())
            .ok_or(Refusal::Malformed("has no valid ts"))?,
        bytes: sig
            .and_then(|sig| URL_SAFE_NO_PAD.decode(sig).ok())
            .filter(|bytes| bytes.len() == 64)
            .ok_or(Refusal::Malformed("has no valid sig"))?,
    })
}

/// Check that `key` signed a reply with this `status` and `body` to the
/// request that sent `nonce`, within [`MAX_SKEW`] of `now`.
pub fn verify_response(
    key: &PanelKey,
    status: u16,
    nonce: &str,
    header: Option<&str>,
    body: &[u8],
    now: i64,
) -> std::result::Result<(), Refusal> {
    let signature = parse_signature(header.ok_or(Refusal::Unsigned)?)?;
    if signature.key_id != key.id() {
        return Err(Refusal::OtherKey {
            pinned: key.id(),
            signed: signature.key_id,
        });
    }
    let message = signed_message(status, nonce, signature.ts, body);
    if !key.verify(message.as_bytes(), &signature.bytes) {
        return Err(Refusal::BadSignature);
    }
    if now.abs_diff(signature.ts) > MAX_SKEW {
        return Err(Refusal::Stale {
            skew: signature.ts.saturating_sub(now),
        });
    }

    Ok(())
}

/// A reply from the panel, read in full, with what it takes to check it.
#[derive(Debug)]
pub struct Answer {
    pub status: StatusCode,
    pub body: Vec<u8>,
    /// The nonce the request carried.
    pub nonce: String,
    pub signature: Option<String>,
    /// The leaf certificate the connection presented, DER. None over plain
    /// HTTP.
    pub peer_certificate: Option<Vec<u8>>,
    /// Where the reply came from, after any redirect.
    pub url: Url,
}

impl Answer {
    pub fn verify(&self, key: &PanelKey) -> std::result::Result<(), Refusal> {
        verify_response(
            key,
            self.status.as_u16(),
            &self.nonce,
            self.signature.as_deref(),
            &self.body,
            now(),
        )
    }

    /// The `message` of a JSON reply, which is how the panel explains a
    /// refusal.
    pub fn message(&self) -> Option<String> {
        serde_json::from_slice::<serde_json::Value>(&self.body)
            .ok()?
            .get("message")?
            .as_str()
            .map(str::to_owned)
    }

    /// Whether there is anything in the body to read.
    pub fn is_empty(&self) -> bool {
        self.body.iter().all(u8::is_ascii_whitespace)
    }
}

/// Send `request` with a fresh nonce, and `key_id` when a key is pinned, and
/// read the reply. Nothing is checked here: the caller verifies the reply
/// against the key it expects.
pub async fn exchange(request: RequestBuilder, key_id: Option<&str>) -> reqwest::Result<Answer> {
    let nonce = nonce();
    let mut request = request.header(NONCE_HEADER, &nonce);
    if let Some(key_id) = key_id {
        request = request.header(KEY_HEADER, key_id);
    }

    let mut response = request.send().await?;
    let status = response.status();
    let url = response.url().clone();
    let signature = response
        .headers()
        .get(SIGNATURE_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let peer_certificate = response
        .extensions()
        .get::<reqwest::tls::TlsInfo>()
        .and_then(reqwest::tls::TlsInfo::peer_certificate)
        .map(<[u8]>::to_vec);

    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        let room = MAX_BODY - body.len();
        body.extend_from_slice(&chunk[..chunk.len().min(room)]);
        if body.len() == MAX_BODY {
            break;
        }
    }

    Ok(Answer {
        status,
        body,
        nonce,
        signature,
        peer_certificate,
        url,
    })
}

/// The identity document, and the `panel_identity` object enroll and
/// heartbeat replies carry: the key that signed the reply, a rotation if one
/// is pending, and the certificates the panel vouches for.
#[derive(Clone, Debug, Deserialize)]
pub struct Identity {
    pub key: KeyInfo,
    #[serde(default)]
    pub rotation: Option<Rotation>,
    #[serde(default)]
    pub certificates: Vec<PanelCertificate>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct KeyInfo {
    pub id: String,
    pub public_key: String,
    pub fingerprint: String,
}

impl KeyInfo {
    /// The key, once its id and fingerprint are checked against it.
    pub fn verified(&self) -> std::result::Result<PanelKey, String> {
        let key = PanelKey::from_base64(&self.public_key)
            .ok_or("its public key is not 32 bytes of base64")?;
        if !key.fingerprint().eq_ignore_ascii_case(&self.fingerprint) {
            return Err(format!(
                "its fingerprint {} does not match its public key",
                self.fingerprint
            ));
        }
        if key.id() != self.id {
            return Err(format!(
                "its key id {} does not match its public key",
                self.id
            ));
        }

        Ok(key)
    }
}

impl Identity {
    /// The certificate list, written the way Anchor compares it: lowercase hex
    /// with no colons. An entry that is not a SHA-256 is dropped.
    pub fn certificates(&self) -> Vec<PanelCertificate> {
        self.certificates
            .iter()
            .filter_map(|certificate| {
                Some(PanelCertificate {
                    sha256: hex::encode(tls::parse_sha256(&certificate.sha256)?),
                    names: certificate.names.clone(),
                    not_after: certificate.not_after.clone(),
                })
            })
            .collect()
    }
}

/// A move from the pinned key to a new one, signed by both.
#[derive(Clone, Debug, Deserialize)]
pub struct Rotation {
    pub public_key: String,
    pub id: String,
    pub fingerprint: String,
    pub issued_at: i64,
    pub old_signature: String,
    pub new_signature: String,
}

/// What both keys sign to move from the key `old_key_id` names to
/// `new_public_key`.
pub fn rotation_statement(old_key_id: &str, new_public_key: &str, issued_at: i64) -> String {
    format!("{ROTATION_CONTEXT}\n{old_key_id}\n{new_public_key}\n{issued_at}")
}

impl Rotation {
    /// The new key, if the statement checks out against `pinned`.
    pub fn verify(&self, pinned: &PanelKey) -> std::result::Result<PanelKey, String> {
        let new = KeyInfo {
            id: self.id.clone(),
            public_key: self.public_key.clone(),
            fingerprint: self.fingerprint.clone(),
        }
        .verified()?;
        if new == *pinned {
            return Err("it names the key already pinned".into());
        }

        let statement = rotation_statement(&pinned.id(), &new.to_base64(), self.issued_at);
        let signed_by = |key: &PanelKey, signature: &str| {
            URL_SAFE_NO_PAD
                .decode(signature)
                .is_ok_and(|signature| key.verify(statement.as_bytes(), &signature))
        };
        if !signed_by(pinned, &self.old_signature) {
            return Err("its old_signature does not verify with the pinned key".into());
        }
        if !signed_by(&new, &self.new_signature) {
            return Err("its new_signature does not verify with the new key".into());
        }

        Ok(new)
    }
}

/// Which key an identity document has to be signed with.
#[derive(Clone, Copy, Debug)]
pub enum Expected<'a> {
    /// The key this installation already has pinned.
    Pinned(&'a PanelKey),
    /// The pin from an enrollment command or `anchor pin-panel-key`.
    Pin(&'a Pin),
}

/// A checked identity document, and the key that signed it.
#[derive(Debug)]
pub struct Fetched {
    pub key: PanelKey,
    pub identity: Identity,
    /// Where the document came from, after any redirect.
    pub url: Url,
}

impl Fetched {
    /// The key to pin from here on: the new one, if the document carries a
    /// rotation that checks out.
    pub fn settled_key(&self) -> PanelKey {
        match &self.identity.rotation {
            None => self.key,
            Some(rotation) => match rotation.verify(&self.key) {
                Ok(new) => new,
                Err(why) => {
                    tracing::warn!(
                        rotation = rotation.id,
                        why,
                        "ignored a panel key rotation that does not check out"
                    );
                    self.key
                }
            },
        }
    }
}

/// Fetch `GET /api/anchor/identity` from `panel_url` over a connection that
/// accepts any certificate, and check it.
///
/// The request carries nothing but the nonce and the key id, so whatever
/// answers learns nothing from it, and the reply counts only if `expected`
/// signed it for that nonce.
pub async fn fetch(panel_url: &Url, expected: Expected<'_>) -> Result<Fetched> {
    let url = panel_url
        .join("api/anchor/identity")
        .map_err(|error| Error::Configuration(format!("panel URL {panel_url}: {error}")))?;
    let client = tls::any_certificate_client()?
        .timeout(FETCH_TIMEOUT)
        .connect_timeout(CONNECT_TIMEOUT)
        .build()?;
    let key_id = match expected {
        Expected::Pinned(key) => Some(key.id()),
        Expected::Pin(pin) => pin.key_id(),
    };

    let answer = exchange(client.get(url.clone()), key_id.as_deref())
        .await
        .map_err(|error| {
            Error::PanelIdentity(format!(
                "could not reach the panel at {}: {}",
                site(panel_url),
                chain(&error)
            ))
        })?;
    let document = serde_json::from_slice::<Identity>(&answer.body);

    let key = match expected {
        Expected::Pinned(key) => *key,
        Expected::Pin(pin) => {
            let document = document
                .as_ref()
                .map_err(|_| no_document(&url, answer.status))?;
            let key = document.key.verified().map_err(|why| {
                Error::PanelIdentity(format!("the panel's identity from {url} is invalid: {why}"))
            })?;
            if !pin.accepts(&key) {
                return Err(Error::PanelIdentity(format!(
                    "the panel at {url} has the key {}, not {pin}. Compare the fingerprint with \
                     `convoy panel-key` on the panel before you go on",
                    key.fingerprint()
                )));
            }
            key
        }
    };
    answer.verify(&key).map_err(|refusal| {
        Error::PanelIdentity(format!(
            "refused the panel's identity from {url}: {refusal}"
        ))
    })?;
    if answer.status != StatusCode::OK {
        return Err(no_document(&url, answer.status));
    }
    let identity = document.map_err(|_| no_document(&url, answer.status))?;

    Ok(Fetched {
        key,
        identity,
        url: answer.url,
    })
}

fn no_document(url: &Url, status: StatusCode) -> Error {
    Error::PanelIdentity(no_panel(url, status))
}

/// For an answer nothing in Convoy would give.
pub fn no_panel(url: &Url, status: StatusCode) -> String {
    if status.is_server_error() {
        return format!(
            "the panel at {} isn't working right now (HTTP {}). Try again when it is",
            site(url),
            status.as_u16()
        );
    }

    format!(
        "there's no Convoy panel at {}: it answered {} with HTTP {}. Check the address. If it is right, update Convoy, which is older than v6.0.0-alpha.5",
        site(url),
        url.path(),
        status.as_u16()
    )
}

/// `url` without its path: `https://panel.example.com`.
pub fn site(url: &Url) -> String {
    url.origin().ascii_serialization()
}

/// Where a request to `panel_url` ends up after redirects, or `None` when
/// nothing answers. Like [`fetch`], it sends nothing that is secret.
pub async fn landing(panel_url: &Url) -> Option<Url> {
    let client = tls::any_certificate_client()
        .ok()?
        .timeout(FETCH_TIMEOUT)
        .connect_timeout(CONNECT_TIMEOUT)
        .build()
        .ok()?;
    let url = panel_url.join("api/anchor/identity").ok()?;

    Some(client.get(url).send().await.ok()?.url().clone())
}

/// `anchor pin-panel-key`: pin the panel's key on an enrolled host, without a
/// token or a new enrollment.
pub async fn pin_panel_key(path: &Path, pin: &str) -> Result<()> {
    let pin = pin.parse::<Pin>().map_err(Error::Configuration)?;
    let mut config = Config::load(path).await?;
    if pin == Pin::FirstUse
        && let Some(key) = config.pinned_key()
    {
        println!(
            "The panel key {} is already pinned. Nothing to do.",
            key.fingerprint()
        );
        return Ok(());
    }

    let fetched = fetch(&config.panel_url, Expected::Pin(&pin)).await?;
    let key = fetched.settled_key();
    config.panel_key = Some(key.to_base64());
    config.panel_certificates = fetched.identity.certificates();
    config.save(path).await?;

    println!(
        "Pinned the panel key {}. Anchor checks the panel's replies with it from its next heartbeat.",
        key.fingerprint()
    );
    Ok(())
}

/// A key to sign with and a panel to answer with it, for the tests.
#[cfg(test)]
pub(crate) mod testing {
    use std::sync::{Arc, Mutex};

    use axum::{
        Router,
        body::Bytes,
        extract::State,
        http::{HeaderMap, Method, StatusCode, Uri},
        response::{IntoResponse, Response},
    };
    use ring::signature::Ed25519KeyPair;
    use serde_json::{Value, json};

    use super::*;
    use crate::tls::testing::{Leaf, serve_https};

    /// The vectors' seeds.
    pub const OLD_SEED: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    pub const NEXT_SEED: &str = "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";

    #[derive(Clone)]
    pub struct SigningKey([u8; 32]);

    impl SigningKey {
        pub fn from_seed(seed: &str) -> Self {
            Self(hex::decode(seed).unwrap().try_into().unwrap())
        }

        pub fn old() -> Self {
            Self::from_seed(OLD_SEED)
        }

        pub fn next() -> Self {
            Self::from_seed(NEXT_SEED)
        }

        fn pair(&self) -> Ed25519KeyPair {
            Ed25519KeyPair::from_seed_unchecked(&self.0).unwrap()
        }

        pub fn public(&self) -> PanelKey {
            use ring::signature::KeyPair;
            PanelKey(self.pair().public_key().as_ref().try_into().unwrap())
        }

        pub fn sign(&self, message: &[u8]) -> String {
            URL_SAFE_NO_PAD.encode(self.pair().sign(message))
        }

        pub fn header(&self, status: u16, nonce: &str, ts: i64, body: &[u8]) -> String {
            format!(
                "v1 key={} ts={ts} sig={}",
                self.public().id(),
                self.sign(signed_message(status, nonce, ts, body).as_bytes())
            )
        }

        pub fn key_info(&self) -> Value {
            let key = self.public();
            json!({ "id": key.id(), "public_key": key.to_base64(), "fingerprint": key.fingerprint() })
        }

        pub fn rotation_to(&self, next: &SigningKey, issued_at: i64) -> Value {
            let new = next.public();
            let statement = rotation_statement(&self.public().id(), &new.to_base64(), issued_at);
            json!({
                "public_key": new.to_base64(),
                "id": new.id(),
                "fingerprint": new.fingerprint(),
                "issued_at": issued_at,
                "old_signature": self.sign(statement.as_bytes()),
                "new_signature": next.sign(statement.as_bytes()),
            })
        }
    }

    /// One request the fake panel was sent.
    #[derive(Clone, Debug)]
    pub struct Seen {
        pub method: Method,
        pub path: String,
        pub headers: HeaderMap,
        pub body: Value,
    }

    /// How the fake panel answers. Changed between requests with
    /// [`FakePanel::set`].
    pub struct Behavior {
        /// The key it signs with. None answers unsigned, as a panel from
        /// before keys does, and has no identity document.
        pub key: Option<SigningKey>,
        /// Added to the signature's timestamp.
        pub skew: i64,
        /// Signs for this nonce instead of the request's.
        pub nonce: Option<String>,
        /// The SHA-256 of each certificate it vouches for.
        pub certificates: Vec<String>,
        pub rotation: Option<Value>,
        /// The heartbeat reply. None is a 204 with no body.
        pub heartbeat: Option<Value>,
        pub heartbeat_status: StatusCode,
        pub enroll: Value,
        pub enroll_status: StatusCode,
        /// Paths signed with another key, or with none, than `key`.
        pub signers: Vec<(&'static str, Option<SigningKey>)>,
        pub requests: Vec<Seen>,
    }

    #[derive(Clone)]
    pub struct FakePanel(Arc<Mutex<Behavior>>);

    impl FakePanel {
        pub fn signed_by(key: Option<SigningKey>) -> Self {
            Self(Arc::new(Mutex::new(Behavior {
                key,
                skew: 0,
                nonce: None,
                certificates: Vec::new(),
                rotation: None,
                heartbeat: None,
                heartbeat_status: StatusCode::NO_CONTENT,
                enroll: Value::Null,
                enroll_status: StatusCode::OK,
                signers: Vec::new(),
                requests: Vec::new(),
            })))
        }

        pub fn set(&self, change: impl FnOnce(&mut Behavior)) {
            change(&mut self.0.lock().unwrap());
        }

        pub fn requests(&self) -> Vec<Seen> {
            self.0.lock().unwrap().requests.clone()
        }

        /// The requests to `path`, in order.
        pub fn requests_to(&self, path: &str) -> Vec<Seen> {
            self.requests()
                .into_iter()
                .filter(|seen| seen.path == path)
                .collect()
        }

        fn router(&self) -> Router {
            Router::new().fallback(answer).with_state(self.clone())
        }

        pub async fn serve_http(&self) -> Url {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let router = self.router();
            tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

            Url::parse(&format!("http://{address}/")).unwrap()
        }

        /// Served with `leaf`, at `host`, which has to resolve to loopback.
        pub async fn serve_https(&self, leaf: &Leaf, host: &str) -> Url {
            let address = serve_https(leaf, self.router()).await;

            Url::parse(&format!("https://{host}:{}/", address.port())).unwrap()
        }
    }

    impl Behavior {
        pub fn identity(&self) -> Value {
            let key = self.key.as_ref().expect("a panel with a key");
            json!({
                "version": 1,
                "key": key.key_info(),
                "rotation": self.rotation,
                "certificates": self.certificates.iter().map(|sha256| json!({
                    "sha256": sha256,
                    "names": ["127.0.0.1"],
                    "not_after": null,
                })).collect::<Vec<_>>(),
            })
        }
    }

    async fn answer(
        State(panel): State<FakePanel>,
        method: Method,
        uri: Uri,
        headers: HeaderMap,
        body: Bytes,
    ) -> Response {
        let mut behavior = panel.0.lock().unwrap();
        behavior.requests.push(Seen {
            method: method.clone(),
            path: uri.path().to_owned(),
            headers: headers.clone(),
            body: serde_json::from_slice(&body).unwrap_or(Value::Null),
        });

        let (status, body) = match (uri.path(), behavior.key.is_some()) {
            ("/api/anchor/identity", true) => (StatusCode::OK, Some(behavior.identity())),
            ("/api/anchor/heartbeat", _) => (
                behavior.heartbeat_status,
                behavior
                    .heartbeat
                    .clone()
                    .map(|body| with_identity(&behavior, body)),
            ),
            ("/api/anchor/enroll", _) => (
                behavior.enroll_status,
                Some(with_identity(&behavior, behavior.enroll.clone())),
            ),
            _ => (
                StatusCode::NOT_FOUND,
                Some(json!({ "message": "Not Found" })),
            ),
        };
        let body = body.map(|body| body.to_string()).unwrap_or_default();

        let mut response = (status, body.clone()).into_response();
        response.headers_mut().insert(
            axum::http::header::CONTENT_TYPE,
            "application/json".parse().unwrap(),
        );
        let signer = behavior
            .signers
            .iter()
            .find(|(path, _)| *path == uri.path())
            .map_or_else(|| behavior.key.clone(), |(_, signer)| signer.clone());
        if let Some(key) = &signer {
            let nonce = behavior.nonce.clone().unwrap_or_else(|| {
                headers
                    .get(NONCE_HEADER)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default()
                    .to_owned()
            });
            let header = key.header(
                status.as_u16(),
                &nonce,
                now() + behavior.skew,
                body.as_bytes(),
            );
            response
                .headers_mut()
                .insert(SIGNATURE_HEADER, header.parse().unwrap());
        }

        response
    }

    /// A JSON object reply with `panel_identity` added, when the panel has a
    /// key and the reply is a success.
    fn with_identity(behavior: &Behavior, mut body: Value) -> Value {
        if behavior.key.is_some()
            && let Some(object) = body.as_object_mut()
        {
            object.insert("panel_identity".into(), behavior.identity());
        }
        body
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use serde_json::Value;

    use super::{
        testing::{FakePanel, SigningKey},
        *,
    };

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../../tests/fixtures/identity-vectors.json")).unwrap()
    }

    fn key(vectors: &Value, name: &str) -> PanelKey {
        PanelKey::from_base64(vectors["keys"][name]["public_key"].as_str().unwrap()).unwrap()
    }

    fn check(key: &PanelKey, case: &Value, now: i64) -> std::result::Result<(), Refusal> {
        verify_response(
            key,
            u16::try_from(case["status"].as_u64().unwrap()).unwrap(),
            case["nonce"].as_str().unwrap(),
            case["header"].as_str(),
            case["body"].as_str().unwrap().as_bytes(),
            now,
        )
    }

    #[test]
    fn tells_a_panel_that_is_down_from_another_site() {
        let url = Url::parse("https://panel.example.com/api/anchor/identity").unwrap();

        let other = no_panel(&url, StatusCode::NOT_FOUND);
        assert!(
            other.starts_with("there's no Convoy panel at https://panel.example.com:"),
            "{other}"
        );
        // Laravel's maintenance mode.
        let down = no_panel(&url, StatusCode::SERVICE_UNAVAILABLE);
        assert!(!down.contains("no Convoy panel"), "{down}");
        assert!(down.contains("HTTP 503"), "{down}");
    }

    #[test]
    fn derives_the_vectors_key_ids_and_fingerprints() {
        let vectors = vectors();
        for (name, seed) in [("old", testing::OLD_SEED), ("new", testing::NEXT_SEED)] {
            let expected = &vectors["keys"][name];
            assert_eq!(expected["seed_hex"], seed);
            let key = key(&vectors, name);

            assert_eq!(SigningKey::from_seed(seed).public(), key);
            assert_eq!(key.to_base64(), expected["public_key"]);
            assert_eq!(key.fingerprint(), expected["fingerprint"]);
            assert_eq!(key.id(), expected["key_id"]);
        }
    }

    #[test]
    fn accepts_the_vectors_signed_responses() {
        let vectors = vectors();
        let old = key(&vectors, "old");

        for case in vectors["responses"].as_array().unwrap() {
            let ts = case["ts"].as_i64().unwrap();
            let status = u16::try_from(case["status"].as_u64().unwrap()).unwrap();
            let nonce = case["nonce"].as_str().unwrap();
            let body = case["body"].as_str().unwrap().as_bytes();

            assert_eq!(
                signed_message(status, nonce, ts, body),
                case["signed_message"]
            );
            assert_eq!(check(&old, case, ts), Ok(()), "{case}");
            // Ed25519 is deterministic, so the test panel signs exactly as the
            // real one does.
            assert_eq!(
                SigningKey::old().header(status, nonce, ts, body),
                case["header"]
            );
        }
    }

    #[test]
    fn refuses_the_vectors_refused_responses() {
        let vectors = vectors();
        let old = key(&vectors, "old");

        for case in vectors["refused"].as_array().unwrap() {
            let ts = case["ts"].as_i64().unwrap();
            let refusal = check(&old, case, ts).unwrap_err();
            match case["why"].as_str().unwrap() {
                "signed by a key other than the pinned one" => assert_eq!(
                    refusal,
                    Refusal::OtherKey {
                        pinned: "56475aa75463474c".into(),
                        signed: "24f6ed6acbfe1009".into(),
                    }
                ),
                _ => assert_eq!(refusal, Refusal::BadSignature, "{case}"),
            }
        }
    }

    #[test]
    fn refuses_a_stale_or_future_signature() {
        let vectors = vectors();
        let old = key(&vectors, "old");
        let case = &vectors["responses"][0];
        let ts = case["ts"].as_i64().unwrap();

        assert_eq!(check(&old, case, ts + 300), Ok(()));
        assert_eq!(check(&old, case, ts - 300), Ok(()));
        assert_eq!(
            check(&old, case, ts + 301),
            Err(Refusal::Stale { skew: -301 })
        );
        assert_eq!(
            check(&old, case, ts - 301),
            Err(Refusal::Stale { skew: 301 })
        );
    }

    #[test]
    fn refuses_a_missing_or_malformed_header() {
        let old = SigningKey::old().public();
        let nonce = "00112233445566778899aabbccddeeff";

        assert_eq!(
            verify_response(&old, 200, nonce, None, b"{}", 0),
            Err(Refusal::Unsigned)
        );
        for header in [
            "v2 key=56475aa75463474c ts=0 sig=AA",
            "v1 ts=0 sig=AA",
            "v1 key=56475aa75463474c sig=AA",
            "v1 key=56475aa75463474c ts=soon sig=AA",
            "v1 key=56475aa75463474c ts=0 sig=not-64-bytes",
            "v1 key=56475aa75463474c ts=0",
        ] {
            assert!(
                matches!(
                    verify_response(&old, 200, nonce, Some(header), b"{}", 0),
                    Err(Refusal::Malformed(_))
                ),
                "{header}"
            );
        }
    }

    #[test]
    fn verifies_the_vectors_rotation() {
        let vectors = vectors();
        let old = key(&vectors, "old");
        let new = key(&vectors, "new");
        let rotation = &vectors["rotation"];
        let object: Rotation = serde_json::from_value(rotation["object"].clone()).unwrap();

        assert_eq!(
            rotation_statement(&old.id(), &new.to_base64(), object.issued_at),
            rotation["statement"]
        );
        assert_eq!(object.verify(&old), Ok(new));
        // From the new key's side the same statement names a different old
        // key, so it does not check out.
        assert!(object.verify(&new).is_err());
    }

    #[test]
    fn refuses_a_rotation_that_does_not_check_out() {
        let vectors = vectors();
        let old = key(&vectors, "old");
        let valid = vectors["rotation"]["object"].clone();

        let mut later = valid.clone();
        later["issued_at"] = (valid["issued_at"].as_i64().unwrap() + 1).into();
        let mut half = valid.clone();
        half["new_signature"] = valid["old_signature"].clone();
        let mut renamed = valid.clone();
        renamed["id"] = "0000000000000000".into();
        let mut refingerprinted = valid.clone();
        refingerprinted["fingerprint"] = vectors["keys"]["old"]["fingerprint"].clone();
        let to_itself = SigningKey::old().rotation_to(&SigningKey::old(), 1);
        let unsigned_by_old = SigningKey::next().rotation_to(&SigningKey::next(), 1);

        for (what, case) in [
            ("a changed issued_at", later),
            ("a new_signature from the old key", half),
            ("a key id that is not the new key's", renamed),
            ("a fingerprint that is not the new key's", refingerprinted),
            ("the pinned key itself", to_itself),
            ("a statement the pinned key did not sign", unsigned_by_old),
        ] {
            let rotation: Rotation = serde_json::from_value(case).unwrap();
            assert!(rotation.verify(&old).is_err(), "accepted {what}");
        }
    }

    #[test]
    fn checks_a_key_against_its_id_and_fingerprint() {
        let info = |id: &str, fingerprint: &str| KeyInfo {
            id: id.into(),
            public_key: SigningKey::old().public().to_base64(),
            fingerprint: fingerprint.into(),
        };
        let old = SigningKey::old().public();
        let next = SigningKey::next().public();

        assert_eq!(info(&old.id(), &old.fingerprint()).verified(), Ok(old));
        assert!(info(&next.id(), &old.fingerprint()).verified().is_err());
        assert!(info(&old.id(), &next.fingerprint()).verified().is_err());
    }

    #[test]
    fn reads_a_pin() {
        let old = SigningKey::old().public();

        let pin: Pin = old.fingerprint().parse().unwrap();
        assert!(pin.accepts(&old));
        assert!(!pin.accepts(&SigningKey::next().public()));
        assert_eq!(pin.key_id(), Some(old.id()));
        assert_eq!(pin.to_string(), old.fingerprint());
        assert_eq!(
            old.fingerprint()
                .to_uppercase()
                .replacen("SHA256", "sha256", 1)
                .parse::<Pin>(),
            Ok(pin)
        );
        assert_eq!("first-use".parse::<Pin>(), Ok(Pin::FirstUse));

        for wrong in ["", "56475aa75463474c", "sha256:abcd", "sha1:00"] {
            assert!(wrong.parse::<Pin>().is_err(), "{wrong}");
        }
        // The certificate fingerprint `--panel-tls-sha256` took is not a key.
        assert!(hex::encode(old.digest()).parse::<Pin>().is_err());
    }

    async fn enrolled_at(url: &Url, key: Option<&SigningKey>) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anchor.toml");
        let mut config = crate::panel::settings::testing::config(crate::config::Mode::Agent);
        config.panel_url = url.clone();
        config.panel_key = key.map(|key| key.public().to_base64());
        config.save(&path).await.unwrap();

        (dir, path)
    }

    fn signed_panel() -> FakePanel {
        let panel = FakePanel::signed_by(Some(SigningKey::old()));
        panel.set(|panel| panel.certificates = vec!["ab".repeat(32)]);
        panel
    }

    #[tokio::test]
    async fn pin_panel_key_writes_the_key_and_the_panels_list() {
        let panel = signed_panel();
        let url = panel.serve_http().await;
        let (_dir, path) = enrolled_at(&url, None).await;
        let before = Config::load(&path).await.unwrap();
        let old = SigningKey::old().public();

        pin_panel_key(&path, &old.fingerprint()).await.unwrap();

        let after = Config::load(&path).await.unwrap();
        assert_eq!(after.pinned_key(), Some(old));
        assert_eq!(after.panel_certificates.len(), 1);
        assert_eq!(after.panel_certificates[0].sha256, "ab".repeat(32));
        // The installation is the same one.
        assert_eq!(after.installation_id, before.installation_id);
        assert_eq!(after.secret, before.secret);
        // Asked for the key the fingerprint names, with no credential.
        let seen = &panel.requests()[0];
        assert_eq!(seen.path, "/api/anchor/identity");
        assert_eq!(seen.headers[KEY_HEADER], old.id().as_str());
        assert!(seen.headers.get("authorization").is_none());
    }

    #[tokio::test]
    async fn pin_panel_key_refuses_a_panel_with_another_key() {
        let panel = FakePanel::signed_by(Some(SigningKey::next()));
        let url = panel.serve_http().await;
        let (_dir, path) = enrolled_at(&url, None).await;
        let before = std::fs::read(&path).unwrap();

        let error = pin_panel_key(&path, &SigningKey::old().public().fingerprint())
            .await
            .unwrap_err();

        assert!(
            error
                .to_string()
                .contains(&SigningKey::next().public().fingerprint()),
            "{error}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    /// The bundled relay runs this at every start, so a second run must not
    /// replace the key it pinned the first time.
    #[tokio::test]
    async fn first_use_leaves_a_pinned_key_alone() {
        let panel = signed_panel();
        let url = panel.serve_http().await;
        let (_dir, path) = enrolled_at(&url, Some(&SigningKey::next())).await;

        pin_panel_key(&path, "first-use").await.unwrap();

        assert!(panel.requests().is_empty());
        assert_eq!(
            Config::load(&path).await.unwrap().pinned_key(),
            Some(SigningKey::next().public())
        );
    }

    #[tokio::test]
    async fn first_use_pins_the_key_the_panel_presents() {
        let panel = signed_panel();
        let url = panel.serve_http().await;
        let (_dir, path) = enrolled_at(&url, None).await;

        pin_panel_key(&path, "first-use").await.unwrap();

        assert_eq!(
            Config::load(&path).await.unwrap().pinned_key(),
            Some(SigningKey::old().public())
        );
        assert!(panel.requests()[0].headers.get(KEY_HEADER).is_none());
    }

    /// A panel from before keys has no identity document, and says nothing
    /// signed.
    #[tokio::test]
    async fn pin_panel_key_says_when_the_panel_has_no_key() {
        let panel = FakePanel::signed_by(None);
        let url = panel.serve_http().await;
        let (_dir, path) = enrolled_at(&url, None).await;

        let error = pin_panel_key(&path, "first-use").await.unwrap_err();

        assert!(error.to_string().contains("update Convoy"), "{error}");
        assert_eq!(Config::load(&path).await.unwrap().panel_key, None);
    }

    /// An identity document in the middle of a rotation pins the new key.
    #[tokio::test]
    async fn pin_panel_key_follows_a_rotation() {
        let panel = signed_panel();
        panel.set(|panel| {
            panel.rotation = Some(SigningKey::old().rotation_to(&SigningKey::next(), now()));
        });
        let url = panel.serve_http().await;
        let (_dir, path) = enrolled_at(&url, None).await;

        pin_panel_key(&path, &SigningKey::old().public().fingerprint())
            .await
            .unwrap();

        assert_eq!(
            Config::load(&path).await.unwrap().pinned_key(),
            Some(SigningKey::next().public())
        );
    }

    #[test]
    fn nonces_are_fresh_hex() {
        let (one, two) = (nonce(), nonce());

        assert_eq!(one.len(), 32);
        assert!(
            one.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        assert_ne!(one, two);
    }
}
