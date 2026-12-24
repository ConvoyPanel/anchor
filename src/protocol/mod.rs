use std::{
    collections::HashMap,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};

use crate::{
    config::{Config, with_suffix},
    error::{Error, Result},
};

pub const PROTOCOL_MIN: u16 = 1;
pub const PROTOCOL_MAX: u16 = 1;
pub const WEBSOCKET_PROTOCOL: &str = "anchor.v1";
pub const SESSION_PROTOCOL_PREFIX: &str = "anchor.session.";

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SessionClaims {
    pub iss: String,
    pub sub: String,
    pub aud: Audience,
    pub exp: f64,
    pub iat: f64,
    pub jti: String,
    pub protocol: u16,
    pub console: ConsoleTarget,
    /// Which of the user's sign-ins to the panel opened this console: an
    /// opaque value a [`ConsoleClose`] can name. Absent from a panel that
    /// doesn't close consoles.
    #[serde(default)]
    pub session: Option<String>,
    #[serde(default)]
    pub relay: Option<RelayTarget>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ConsoleTarget {
    QemuVnc { vm_id: u32, password: String },
    QemuTerminal { vm_id: u32 },
}

impl ConsoleTarget {
    pub fn vm_id(&self) -> u32 {
        match self {
            Self::QemuVnc { vm_id, .. } | Self::QemuTerminal { vm_id } => *vm_id,
        }
    }
}

/// Claims on a token that closes consoles.
///
/// The panel mints these when somebody signs out or loses access to a server,
/// which nothing else tells the agent.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ConsoleCloseClaims {
    pub iss: String,
    pub sub: String,
    pub aud: Audience,
    pub exp: f64,
    pub iat: f64,
    pub jti: String,
    pub protocol: u16,
    pub console_close: ConsoleClose,
}

/// Which consoles to close: those that match every field given. At least one
/// of `subject`, `session` and `vm_id` is needed.
///
/// An unknown field is refused, because ignoring one would close more than the
/// panel asked for.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleClose {
    /// The `sub` of the consoles' tokens: the user.
    #[serde(default)]
    pub subject: Option<String>,
    /// The `session` of the consoles' tokens: one of the user's sign-ins.
    #[serde(default)]
    pub session: Option<String>,
    #[serde(default)]
    pub vm_id: Option<u32>,
    /// Only consoles whose token was minted by this time, in seconds since
    /// 1970 on the panel's clock. For a close sent again later, so that it
    /// spares what was opened in between. This token's own `iat` when absent.
    #[serde(default)]
    pub before: Option<f64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RelayTarget {
    pub url: UrlString,
    pub token: String,
    /// The agent's cluster CA, PEM, possibly more than one certificate. When
    /// present the relay trusts only these for a `wss://` agent and does not
    /// check the name, because the agent serves its Proxmox certificate and is
    /// reached at an address that certificate does not name. Absent for an
    /// agent behind a proxy with a public certificate.
    #[serde(default)]
    pub ca: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(transparent)]
pub struct UrlString(pub String);

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(untagged)]
pub enum Audience {
    One(String),
    Many(Vec<String>),
}

/// Claims on a template-management token.
///
/// Deliberately a separate claim set from [`SessionClaims`] rather than another
/// `console` variant: these tokens are minted for the panel's own background
/// jobs, never for a user's browser, and carry no console target at all.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct TemplateClaims {
    pub iss: String,
    pub sub: String,
    pub aud: Audience,
    pub exp: f64,
    pub iat: f64,
    pub jti: String,
    pub protocol: u16,
    pub template: TemplateAction,
}

/// What a template token authorizes.
///
/// The work order travels *inside the token*, the same way [`ConsoleTarget`]
/// does, so a captured token can only ever replay the exact install it was
/// minted for — it cannot be pointed at a different URL, VMID or storage.
///
/// The migration contract calls this enum `Command`; it is `TemplateAction`
/// here because that is the name the install side already shipped, and
/// renaming it would churn the destination side for no gain. The variants are
/// the contract's, and `action` is still the tag on the wire.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum TemplateAction {
    Install(Box<InstallSpec>),
    /// Produce a migratable archive of one guest on this node.
    Export(Box<ExportSpec>),
    /// Read one finished archive. Kept separate from [`Self::Discard`] so a
    /// token minted to let a destination node *download* an artifact cannot
    /// also delete it; neither one authorizes the dump directory at large.
    Fetch {
        artifact: String,
    },
    /// Remove one finished archive.
    Discard {
        artifact: String,
    },
    /// Read how much room the export and download folders have.
    Space,
    Status {
        job: String,
    },
    Cancel {
        job: String,
    },
}

/// A request to dump one guest into an archive this node will then serve.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ExportSpec {
    pub vmid: u32,
    /// `stop` is the only mode a migration may use: a snapshot-mode archive is
    /// crash-consistent as of the moment it began, so every write the guest
    /// made during the transfer would be silently lost at cutover. The panel
    /// stops the guest before asking for the export and leaves it stopped until
    /// the destination is verified, so this restates in the protocol what the
    /// ordering already requires.
    #[serde(default)]
    pub mode: ExportMode,
    #[serde(default)]
    pub compress: Compression,
    /// Where the archive is written. `None` means the node's own dump
    /// directory, which in practice is a per-artifact directory Anchor owns
    /// under `agent.export_dir` and can therefore sweep.
    #[serde(default)]
    pub storage: Option<String>,
}

/// How `vzdump` treats the guest it is dumping.
///
/// One variant, deliberately. See [`ExportSpec::mode`]: the alternatives are
/// all wrong for a migration, so this exists to state the choice on the wire
/// rather than to offer a menu.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportMode {
    #[default]
    Stop,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Compression {
    /// `vzdump`'s own default, and much faster than gzip at a comparable ratio
    /// on the disk images this moves.
    #[default]
    Zstd,
    Lzo,
    None,
}

impl ExportMode {
    pub fn vzdump_arg(self) -> &'static str {
        match self {
            Self::Stop => "stop",
        }
    }
}

impl Compression {
    /// What `vzdump --compress` accepts. `0` is how it spells "none".
    pub fn vzdump_arg(self) -> &'static str {
        match self {
            Self::Zstd => "zstd",
            Self::Lzo => "lzo",
            Self::None => "0",
        }
    }

    /// The suffix `vzdump` gives an archive compressed this way. Used only to
    /// recognize the archive inside a directory Anchor owns, never to build a
    /// path from anything a caller supplied.
    pub fn archive_suffix(self) -> &'static str {
        match self {
            Self::Zstd => ".vma.zst",
            Self::Lzo => ".vma.lzo",
            Self::None => ".vma",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct InstallSpec {
    /// Registry template name, e.g. `debian-12-amd64`. Logging and display only.
    pub name: String,
    pub url: String,
    pub sha256: String,
    #[serde(default)]
    pub size: Option<u64>,
    pub vmid: u32,
    pub storage: String,
    /// Restore over an existing guest at this VMID instead of refusing.
    #[serde(default)]
    pub overwrite: bool,
    /// Convert the restored guest into a template when the restore finishes.
    ///
    /// True for an image import, which is the only thing this pipeline used to
    /// serve: Convoy offers a guest only when it reports `template: 1`, so an
    /// import that skipped this would appear to succeed and then be invisible.
    ///
    /// A migration needs the opposite. The restored guest is the tenant's own
    /// machine and templating it would leave them with something that cannot be
    /// started, so the panel sends `false`. Defaults to true, which keeps every
    /// existing import caller correct without changing what it sends.
    #[serde(default = "default_finalize_as_template")]
    pub finalize_as_template: bool,
    /// The CA to verify `url` against instead of the system's, PEM. A
    /// migration downloads straight from the source agent, which serves its
    /// Proxmox certificate, so the panel sends the source's cluster CA. As on
    /// the relay, the name in that certificate is not checked. Absent for a
    /// download from a CDN with a public certificate.
    #[serde(default)]
    pub ca: Option<String>,
}

fn default_finalize_as_template() -> bool {
    true
}

/// Claims on a schema-read token.
///
/// Its own claim set for the same reason [`TemplateClaims`] is: the panel mints
/// these for itself, never for a browser, and they authorize reading a
/// definition off this node rather than doing anything to it.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SchemaClaims {
    pub iss: String,
    pub sub: String,
    pub aud: Audience,
    pub exp: f64,
    pub iat: f64,
    pub jti: String,
    pub protocol: u16,
    pub schema: SchemaRequest,
}

/// Which definition a schema token authorizes reading.
///
/// An enum with one variant today, because the next thing the panel wants to
/// read off a node -- storage content types, say -- should be a new variant
/// rather than a new endpoint and a new token type.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum SchemaRequest {
    QemuCreate,
}

/// Claims on a provisioner-snippet token.
///
/// Its own claim set, like [`TemplateClaims`] and [`SchemaClaims`]: the panel
/// mints these for itself while it builds a server, never for a browser, and
/// what they authorize is narrower than anything a template token can do --
/// one file, in one storage, with one exact body.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SnippetClaims {
    pub iss: String,
    pub sub: String,
    pub aud: Audience,
    pub exp: f64,
    pub iat: f64,
    pub jti: String,
    pub protocol: u16,
    pub snippet: SnippetAction,
}

/// What a snippet token authorizes.
///
/// The work order is inside the token, so a captured `Write` can only ever put
/// back the bytes it was minted for -- `sha256` pins the body -- and only into
/// the one file it names. `Delete` is a separate action rather than a flag so a
/// token minted to clean up cannot also write.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum SnippetAction {
    Write {
        storage: String,
        name: String,
        sha256: String,
    },
    Delete {
        storage: String,
        name: String,
    },
}

/// Claims on a token for one Proxmox API call, which the agent forwards to
/// this node's own API.
///
/// Its own claim set, like the others. The panel mints one per request, and
/// the request is inside it: a captured token replays only the exact call it
/// was minted for, and only until it expires.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PveClaims {
    pub iss: String,
    pub sub: String,
    pub aud: Audience,
    pub exp: f64,
    pub iat: f64,
    pub jti: String,
    pub protocol: u16,
    pub pve: PveRequest,
}

/// The one call a Proxmox token authorizes.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PveRequest {
    /// Upper case, as it appears on the request line.
    pub method: String,
    /// The Proxmox path and query, exactly as sent after `/api/v1/pve`:
    /// `/api2/json/nodes/pve1/status?x=1`, still percent-encoded.
    pub path: String,
    /// SHA-256 of the request body, lower-case hex. An empty body has one too.
    pub sha256: String,
}

/// Claims on a port-forward token.
///
/// Its own claim set, like [`SnippetClaims`]: the panel mints these for itself
/// whenever a node's forwards change. The request body is the complete set of
/// forwards for the node, and the token pins it by digest, so a captured token
/// can only ever apply the set it was minted for.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PortForwardClaims {
    pub iss: String,
    pub sub: String,
    pub aud: Audience,
    pub exp: f64,
    pub iat: f64,
    pub jti: String,
    pub protocol: u16,
    pub port_forwards: PortForwardGrant,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PortForwardGrant {
    /// Lowercase hex SHA-256 of the exact request body.
    pub sha256: String,
}

/// Claims on a token that has Anchor report to the panel now.
///
/// Heartbeats are how settings arrive, so a panel that moved to a new address
/// can't tell an installation about it at the old one once that is gone. It
/// can still reach the installation, and this is how it says where it is.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CheckInClaims {
    pub iss: String,
    pub sub: String,
    pub aud: Audience,
    pub exp: f64,
    pub iat: f64,
    pub jti: String,
    pub protocol: u16,
    pub check_in: CheckIn,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct CheckIn {
    /// Where to send the heartbeat, when that isn't the address in effect.
    #[serde(default)]
    pub panel_url: Option<String>,
}

/// Claims on a token that reads how this Anchor is doing. `anchor status` mints
/// it itself: it runs on the same host and reads the same secret.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct StatusClaims {
    pub iss: String,
    pub sub: String,
    pub aud: Audience,
    pub exp: f64,
    pub iat: f64,
    pub jti: String,
    pub protocol: u16,
    pub status: StatusRequest,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct StatusRequest {}

/// A [`StatusClaims`] token for the Anchor that runs with `config`.
pub fn status_token(config: &Config) -> String {
    let now = now() as f64;
    let claims = StatusClaims {
        iss: config.installation_id.clone(),
        sub: "anchor status".into(),
        aud: Audience::One(config.installation_id.clone()),
        exp: now + 60.0,
        iat: now,
        jti: uuid::Uuid::new_v4().simple().to_string(),
        protocol: PROTOCOL_MAX,
        status: StatusRequest::default(),
    };

    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(config.secret.as_bytes()),
    )
    .expect("HS256 signing does not fail")
}

/// Claim sets that carry the protocol version Anchor negotiates on, and the id
/// and expiry [`ReplayGuard`] keeps them by.
pub trait Protocolled {
    fn protocol(&self) -> u16;
    fn jti(&self) -> &str;
    fn exp(&self) -> f64;
}

impl Protocolled for SessionClaims {
    fn protocol(&self) -> u16 {
        self.protocol
    }

    fn jti(&self) -> &str {
        &self.jti
    }

    fn exp(&self) -> f64 {
        self.exp
    }
}

impl Protocolled for TemplateClaims {
    fn protocol(&self) -> u16 {
        self.protocol
    }

    fn jti(&self) -> &str {
        &self.jti
    }

    fn exp(&self) -> f64 {
        self.exp
    }
}

impl Protocolled for SchemaClaims {
    fn protocol(&self) -> u16 {
        self.protocol
    }

    fn jti(&self) -> &str {
        &self.jti
    }

    fn exp(&self) -> f64 {
        self.exp
    }
}

impl Protocolled for SnippetClaims {
    fn protocol(&self) -> u16 {
        self.protocol
    }

    fn jti(&self) -> &str {
        &self.jti
    }

    fn exp(&self) -> f64 {
        self.exp
    }
}

impl Protocolled for PveClaims {
    fn protocol(&self) -> u16 {
        self.protocol
    }

    fn jti(&self) -> &str {
        &self.jti
    }

    fn exp(&self) -> f64 {
        self.exp
    }
}

impl Protocolled for ConsoleCloseClaims {
    fn protocol(&self) -> u16 {
        self.protocol
    }

    fn jti(&self) -> &str {
        &self.jti
    }

    fn exp(&self) -> f64 {
        self.exp
    }
}

impl Protocolled for PortForwardClaims {
    fn protocol(&self) -> u16 {
        self.protocol
    }

    fn jti(&self) -> &str {
        &self.jti
    }

    fn exp(&self) -> f64 {
        self.exp
    }
}

impl Protocolled for CheckInClaims {
    fn protocol(&self) -> u16 {
        self.protocol
    }

    fn jti(&self) -> &str {
        &self.jti
    }

    fn exp(&self) -> f64 {
        self.exp
    }
}

impl Protocolled for StatusClaims {
    fn protocol(&self) -> u16 {
        self.protocol
    }

    fn jti(&self) -> &str {
        &self.jti
    }

    fn exp(&self) -> f64 {
        self.exp
    }
}

pub fn decode_session(token: &str, config: &Config) -> Result<SessionClaims> {
    decode_claims(token, config)
}

pub fn decode_template(token: &str, config: &Config) -> Result<TemplateClaims> {
    decode_claims(token, config)
}

pub fn decode_schema(token: &str, config: &Config) -> Result<SchemaClaims> {
    decode_claims(token, config)
}

pub fn decode_snippet(token: &str, config: &Config) -> Result<SnippetClaims> {
    decode_claims(token, config)
}

pub fn decode_pve(token: &str, config: &Config) -> Result<PveClaims> {
    decode_claims(token, config)
}

pub fn decode_port_forwards(token: &str, config: &Config) -> Result<PortForwardClaims> {
    decode_claims(token, config)
}

pub fn decode_check_in(token: &str, config: &Config) -> Result<CheckInClaims> {
    decode_claims(token, config)
}

pub fn decode_status(token: &str, config: &Config) -> Result<StatusClaims> {
    decode_claims(token, config)
}

pub fn decode_console_close(token: &str, config: &Config) -> Result<ConsoleCloseClaims> {
    decode_claims(token, config)
}

fn decode_claims<T: DeserializeOwned + Protocolled>(token: &str, config: &Config) -> Result<T> {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.set_audience(&[&config.installation_id]);
    validation.validate_exp = true;

    let claims = decode::<T>(
        token,
        &DecodingKey::from_secret(config.secret.as_bytes()),
        &validation,
    )
    .map_err(|error| {
        tracing::debug!(kind = ?error.kind(), "session token validation failed");
        match error.kind() {
            jsonwebtoken::errors::ErrorKind::InvalidAudience => Error::InvalidAudience,
            _ => Error::InvalidSession,
        }
    })?
    .claims;

    if !(PROTOCOL_MIN..=PROTOCOL_MAX).contains(&claims.protocol()) {
        return Err(Error::UnsupportedProtocol(claims.protocol()));
    }

    Ok(claims)
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// How long past `exp` a token is still accepted: jsonwebtoken's default
/// leeway, which `decode_claims` leaves as it is.
const EXPIRY_LEEWAY: u64 = 60;

/// How often the guard forgets ids whose tokens have expired.
const PRUNE_INTERVAL: u64 = 30;

/// Refuses a token that has already been used.
///
/// The panel mints a token for one request, with an id of its own, but a
/// token alone does not stop the same request being sent again until it
/// expires: a captured call through the Proxmox proxy, an install or a port
/// forward list could be repeated for as long as two minutes. So the routes
/// that change something take each token id once, and remember it until the
/// token would have expired anyway.
///
/// Reads, and artifact downloads, which a destination repeats with one token
/// to resume, are not guarded.
///
/// The ids are also kept in a file, so a token used just before a restart is
/// refused after it. The file is in systemd's runtime directory, which a
/// reboot clears. Without that directory, as in a container, the ids are kept
/// in memory only.
#[derive(Debug, Default)]
pub struct ReplayGuard {
    seen: Mutex<Seen>,
}

#[derive(Debug, Default)]
struct Seen {
    /// SHA-256 of a token's id, in hex, to the time it can be forgotten.
    ids: HashMap<String, u64>,
    pruned_at: u64,
    /// Where the ids are kept across a restart. `None` once a write failed.
    file: Option<PathBuf>,
}

/// The name of the file in the runtime directory.
const USED_TOKENS: &str = "used-tokens";

impl ReplayGuard {
    /// The guard for a running Anchor, with the ids used before it started.
    pub fn from_environment() -> Self {
        // systemd sets this for the unit's `RuntimeDirectory=anchor`.
        std::env::var_os("RUNTIME_DIRECTORY")
            .filter(|dir| !dir.is_empty())
            .map_or_else(Self::default, |dir| {
                Self::open(Path::new(&dir).join(USED_TOKENS))
            })
    }

    fn open(path: PathBuf) -> Self {
        let now = now();
        let ids = match std::fs::read_to_string(&path) {
            Ok(contents) => contents
                .lines()
                .filter_map(|line| line.split_once(' '))
                .filter_map(|(forget_at, id)| Some((id.to_owned(), forget_at.parse().ok()?)))
                .filter(|(_, forget_at)| *forget_at > now)
                .collect(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => HashMap::new(),
            Err(error) => {
                tracing::warn!(path = %path.display(), %error, "could not read which tokens were used before the restart");
                HashMap::new()
            }
        };

        Self {
            seen: Mutex::new(Seen {
                ids,
                pruned_at: 0,
                file: Some(path),
            }),
        }
    }

    pub fn admit(&self, claims: &impl Protocolled) -> Result<()> {
        let jti = claims.jti();
        if jti.is_empty() {
            return Err(Error::InvalidSession);
        }

        let now = now();
        let forget_at = (claims.exp().max(0.0).ceil() as u64).saturating_add(EXPIRY_LEEWAY);
        let id = hex::encode(Sha256::digest(jti));
        let mut seen = self.seen.lock().expect("replay guard lock");

        if seen.ids.get(&id).is_some_and(|forget| *forget > now) {
            tracing::warn!(jti, "refused a token that was already used");
            return Err(Error::TokenReused);
        }
        seen.ids.insert(id.clone(), forget_at);

        if now.saturating_sub(seen.pruned_at) >= PRUNE_INTERVAL {
            seen.ids.retain(|_, forget| *forget > now);
            seen.pruned_at = now;
            seen.rewrite();
        } else {
            seen.append(&id, forget_at);
        }

        Ok(())
    }
}

impl Seen {
    fn append(&mut self, id: &str, forget_at: u64) {
        self.write(|path| {
            private_file()
                .append(true)
                .open(path)?
                .write_all(format!("{forget_at} {id}\n").as_bytes())
        });
    }

    /// Write the file again without the ids that were forgotten.
    fn rewrite(&mut self) {
        let mut contents = String::new();
        for (id, forget_at) in &self.ids {
            contents.push_str(&format!("{forget_at} {id}\n"));
        }
        self.write(|path| {
            let temporary = with_suffix(path, ".tmp");
            private_file()
                .write(true)
                .truncate(true)
                .open(&temporary)?
                .write_all(contents.as_bytes())?;
            std::fs::rename(&temporary, path)
        });
    }

    /// A request is served whether or not its id could be written: the guard
    /// still holds for as long as this process runs.
    fn write(&mut self, write: impl FnOnce(&Path) -> std::io::Result<()>) {
        let Some(path) = &self.file else {
            return;
        };
        if let Err(error) = write(path) {
            tracing::warn!(
                path = %path.display(),
                %error,
                "could not record which tokens were used; after a restart they are accepted until they expire"
            );
            self.file = None;
        }
    }
}

fn private_file() -> std::fs::OpenOptions {
    let mut options = std::fs::OpenOptions::new();
    options.create(true).mode(0o600);
    options
}

#[cfg(test)]
mod tests {
    /// An import that never heard of this field must keep templating, or every
    /// existing caller silently starts producing guests Convoy will not offer.
    #[test]
    fn an_install_spec_without_the_field_still_templates() {
        let spec: InstallSpec = serde_json::from_str(
            r#"{"name":"debian-12","url":"https://example.invalid/a.vma.zst",
                "sha256":"ab","vmid":900,"storage":"local"}"#,
        )
        .expect("spec parses");

        assert!(spec.finalize_as_template);
    }

    /// A migration says so explicitly, and must be taken at its word.
    #[test]
    fn a_migration_install_spec_opts_out_of_templating() {
        let spec: InstallSpec = serde_json::from_str(
            r#"{"name":"guest-101","url":"https://example.invalid/a.vma.zst",
                "sha256":"ab","vmid":901,"storage":"local","finalize_as_template":false}"#,
        )
        .expect("spec parses");

        assert!(!spec.finalize_as_template);
    }

    #[test]
    fn an_install_spec_without_a_ca_uses_the_system_roots() {
        let spec: InstallSpec = serde_json::from_str(
            r#"{"name":"debian-12","url":"https://example.invalid/a.vma.zst",
                "sha256":"ab","vmid":900,"storage":"local"}"#,
        )
        .expect("spec parses");

        assert!(spec.ca.is_none());
    }

    #[test]
    fn a_migration_install_spec_carries_the_source_cluster_ca() {
        let spec: InstallSpec = serde_json::from_str(
            r#"{"name":"guest-101","url":"https://100.64.0.7:2115/artifacts/x",
                "sha256":"ab","vmid":901,"storage":"local","finalize_as_template":false,
                "ca":"-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n"}"#,
        )
        .expect("spec parses");

        assert!(spec.ca.unwrap().starts_with("-----BEGIN CERTIFICATE-----"));
    }

    #[test]
    fn a_relay_target_may_carry_a_ca() {
        let without: RelayTarget =
            serde_json::from_str(r#"{"url":"wss://100.64.0.7:2115/api/v1/console","token":"t"}"#)
                .unwrap();
        assert!(without.ca.is_none());

        let with: RelayTarget = serde_json::from_str(
            r#"{"url":"wss://100.64.0.7:2115/api/v1/console","token":"t","ca":"pem"}"#,
        )
        .unwrap();
        assert_eq!(with.ca.as_deref(), Some("pem"));
    }

    use std::net::SocketAddr;

    use jsonwebtoken::{EncodingKey, Header, encode};
    use url::Url;

    use super::*;
    use crate::config::{AgentConfig, Mode};

    fn config() -> Config {
        Config {
            mode: Mode::Agent,
            listen_addr: "127.0.0.1:2115".parse::<SocketAddr>().unwrap(),
            installation_id: "agent_1".into(),
            secret: "12345678901234567890123456789012".into(),
            panel_url: Url::parse("https://panel.example.com").unwrap(),
            public_url: None,
            tls: Default::default(),
            revision: None,
            panel_key: None,
            tls_verify: true,
            panel_tls_sha256: None,
            panel_certificates: Vec::new(),
            agent: AgentConfig::default(),
        }
    }

    #[test]
    fn validates_audience_and_protocol() {
        let config = config();
        let claims = SessionClaims {
            iss: "https://panel.example.com".into(),
            sub: "user_1".into(),
            aud: Audience::One(config.installation_id.clone()),
            exp: (now() + 60) as f64,
            iat: now() as f64,
            jti: "session_1".into(),
            protocol: PROTOCOL_MAX,
            console: ConsoleTarget::QemuVnc {
                vm_id: 100,
                password: "12345678".into(),
            },
            session: None,
            relay: None,
        };
        let token = encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(config.secret.as_bytes()),
        )
        .unwrap();

        assert_eq!(decode_session(&token, &config).unwrap().sub, "user_1");
    }

    fn template_token(action: serde_json::Value, audience: &str, expires_in: i64) -> String {
        let claims = serde_json::json!({
            "iss": "https://panel.example.com",
            "sub": "panel",
            "aud": audience,
            "exp": now() as i64 + expires_in,
            "iat": now() as i64 - 1,
            "jti": "token_1",
            "protocol": PROTOCOL_MAX,
            "template": action,
        });

        encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(config().secret.as_bytes()),
        )
        .unwrap()
    }

    #[test]
    fn an_export_action_round_trips_through_a_token() {
        let token = template_token(
            serde_json::json!({
                "action": "export",
                "vmid": 100,
                "mode": "stop",
                "compress": "zstd",
                "storage": null,
            }),
            "agent_1",
            60,
        );

        let claims = decode_template(&token, &config()).unwrap();
        let TemplateAction::Export(spec) = claims.template else {
            panic!("expected an export action");
        };
        assert_eq!(spec.vmid, 100);
        assert_eq!(spec.mode, ExportMode::Stop);
        assert_eq!(spec.compress, Compression::Zstd);
        assert!(spec.storage.is_none());
    }

    /// A panel that omits the optional fields gets the only safe combination
    /// rather than a deserialization error.
    #[test]
    fn an_export_spec_defaults_to_a_stopped_zstd_dump() {
        let spec: ExportSpec = serde_json::from_value(serde_json::json!({ "vmid": 4001 })).unwrap();

        assert_eq!(spec.mode, ExportMode::Stop);
        assert_eq!(spec.compress, Compression::Zstd);
        assert_eq!(spec.storage, None);
    }

    #[test]
    fn fetch_and_discard_each_name_one_artifact() {
        for action in ["fetch", "discard"] {
            let token = template_token(
                serde_json::json!({ "action": action, "artifact": "artifact_1" }),
                "agent_1",
                60,
            );

            let named = match decode_template(&token, &config()).unwrap().template {
                TemplateAction::Fetch { artifact } | TemplateAction::Discard { artifact } => {
                    artifact
                }
                other => panic!("expected fetch or discard, got {other:?}"),
            };
            assert_eq!(named, "artifact_1");
        }
    }

    #[test]
    fn an_expired_artifact_token_is_rejected() {
        let token = template_token(
            serde_json::json!({ "action": "fetch", "artifact": "artifact_1" }),
            "agent_1",
            -120,
        );

        assert!(matches!(
            decode_template(&token, &config()),
            Err(Error::InvalidSession)
        ));
    }

    #[test]
    fn an_artifact_token_for_another_anchor_is_rejected() {
        let token = template_token(
            serde_json::json!({ "action": "fetch", "artifact": "artifact_1" }),
            "agent_2",
            60,
        );

        assert!(matches!(
            decode_template(&token, &config()),
            Err(Error::InvalidAudience)
        ));
    }

    #[test]
    fn compression_maps_onto_vzdumps_own_spelling() {
        assert_eq!(Compression::Zstd.vzdump_arg(), "zstd");
        assert_eq!(Compression::Lzo.vzdump_arg(), "lzo");
        assert_eq!(Compression::None.vzdump_arg(), "0");
        assert_eq!(ExportMode::Stop.vzdump_arg(), "stop");
        assert_eq!(Compression::None.archive_suffix(), ".vma");
        assert_eq!(Compression::Zstd.archive_suffix(), ".vma.zst");
    }

    fn snippet_token(action: serde_json::Value) -> String {
        let claims = serde_json::json!({
            "iss": "https://panel.example.com",
            "sub": "panel",
            "aud": "agent_1",
            "exp": now() as i64 + 60,
            "iat": now() as i64 - 1,
            "jti": "token_1",
            "protocol": PROTOCOL_MAX,
            "snippet": action,
        });

        encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(config().secret.as_bytes()),
        )
        .unwrap()
    }

    #[test]
    fn a_snippet_write_carries_its_storage_name_and_digest() {
        let token = snippet_token(serde_json::json!({
            "action": "write",
            "storage": "local",
            "name": "convoy-provisioner-1.yaml",
            "sha256": "ab".repeat(32),
        }));

        let SnippetAction::Write {
            storage,
            name,
            sha256,
        } = decode_snippet(&token, &config()).unwrap().snippet
        else {
            panic!("expected a write");
        };
        assert_eq!(storage, "local");
        assert_eq!(name, "convoy-provisioner-1.yaml");
        assert_eq!(sha256, "ab".repeat(32));
    }

    #[test]
    fn a_snippet_delete_carries_no_digest() {
        let token = snippet_token(serde_json::json!({
            "action": "delete",
            "storage": "local",
            "name": "convoy-provisioner-1.yaml",
        }));

        assert!(matches!(
            decode_snippet(&token, &config()).unwrap().snippet,
            SnippetAction::Delete { .. }
        ));
    }

    /// The claim sets do not stand in for one another: a template token signed
    /// with the same secret is still not a snippet token.
    #[test]
    fn a_template_token_is_not_a_snippet_token() {
        let token = template_token(
            serde_json::json!({ "action": "fetch", "artifact": "artifact_1" }),
            "agent_1",
            60,
        );

        assert!(matches!(
            decode_snippet(&token, &config()),
            Err(Error::InvalidSession)
        ));
    }

    fn port_forward_token(grant: serde_json::Value) -> String {
        let claims = serde_json::json!({
            "iss": "https://panel.example.com",
            "sub": "panel",
            "aud": "agent_1",
            "exp": now() as i64 + 60,
            "iat": now() as i64 - 1,
            "jti": "token_1",
            "protocol": PROTOCOL_MAX,
            "port_forwards": grant,
        });

        encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(config().secret.as_bytes()),
        )
        .unwrap()
    }

    #[test]
    fn a_port_forward_token_carries_the_digest_of_its_body() {
        let token = port_forward_token(serde_json::json!({ "sha256": "ab".repeat(32) }));

        let claims = decode_port_forwards(&token, &config()).unwrap();
        assert_eq!(claims.port_forwards.sha256, "ab".repeat(32));
    }

    #[test]
    fn a_port_forward_token_without_a_digest_is_rejected() {
        let token = port_forward_token(serde_json::json!({}));

        assert!(matches!(
            decode_port_forwards(&token, &config()),
            Err(Error::InvalidSession)
        ));
    }

    /// Same secret, same audience, different claim set.
    #[test]
    fn a_snippet_token_is_not_a_port_forward_token() {
        let token = snippet_token(serde_json::json!({
            "action": "write",
            "storage": "local",
            "name": "convoy-provisioner-1.yaml",
            "sha256": "ab".repeat(32),
        }));

        assert!(matches!(
            decode_port_forwards(&token, &config()),
            Err(Error::InvalidSession)
        ));
    }

    fn used_once(jti: &str, expires_in: i64) -> ConsoleCloseClaims {
        serde_json::from_value(serde_json::json!({
            "iss": "https://panel.example.com",
            "sub": "panel",
            "aud": "agent_1",
            "exp": now() as i64 + expires_in,
            "iat": now() as i64,
            "jti": jti,
            "protocol": PROTOCOL_MAX,
            "console_close": { "vm_id": 100 },
        }))
        .unwrap()
    }

    #[test]
    fn a_token_used_before_a_restart_is_refused_after_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(USED_TOKENS);
        let guard = ReplayGuard::open(path.clone());
        // The first writes the whole file, the second adds to it.
        guard.admit(&used_once("first", 60)).unwrap();
        guard.admit(&used_once("second", 60)).unwrap();
        drop(guard);

        let guard = ReplayGuard::open(path);

        for jti in ["first", "second"] {
            assert!(
                matches!(guard.admit(&used_once(jti, 60)), Err(Error::TokenReused)),
                "{jti}"
            );
        }
        assert!(guard.admit(&used_once("third", 60)).is_ok());
    }

    #[test]
    fn the_file_of_used_tokens_only_keeps_the_ones_that_could_still_be_used() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(USED_TOKENS);
        std::fs::write(&path, "12 expired\nnot a line this build wrote\n").unwrap();

        ReplayGuard::open(path.clone())
            .admit(&used_once("live", 60))
            .unwrap();

        let contents = std::fs::read_to_string(&path).unwrap();
        assert_eq!(contents.lines().count(), 1, "{contents}");
        assert!(contents.contains(&hex::encode(Sha256::digest("live"))));
    }

    /// Requests are served, and still only once each, when the ids can't be
    /// written.
    #[test]
    fn a_token_is_taken_once_without_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let guard = ReplayGuard::open(dir.path().join("missing").join(USED_TOKENS));

        guard.admit(&used_once("only", 60)).unwrap();

        assert!(matches!(
            guard.admit(&used_once("only", 60)),
            Err(Error::TokenReused)
        ));
    }

    #[test]
    fn the_wire_names_are_the_contracts() {
        assert_eq!(
            serde_json::to_value(ExportMode::Stop).unwrap(),
            serde_json::json!("stop")
        );
        assert_eq!(
            serde_json::to_value(Compression::None).unwrap(),
            serde_json::json!("none")
        );
    }
}
