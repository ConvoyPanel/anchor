use std::{
    ffi::OsStr,
    fmt,
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    str::FromStr,
};

use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use url::Url;

use crate::error::{Error, Result};

// `ValueEnum` so `anchor enroll --mode relay` accepts exactly the two values
// the wire format uses, rather than a free string validated after the request.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
#[value(rename_all = "snake_case")]
pub enum Mode {
    Agent,
    Relay,
}

impl fmt::Display for Mode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Agent => formatter.write_str("agent"),
            Self::Relay => formatter.write_str("relay"),
        }
    }
}

/// How the listener speaks to whoever connects to it.
///
/// `Off` is the default so that an agent installed behind Caddy, from before
/// the panel could say otherwise, keeps serving plain HTTP on loopback after an
/// upgrade. The panel turns `Proxmox` on for the agents it enrolls itself.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Tls {
    #[default]
    Off,
    /// Serve HTTPS with the certificate Proxmox serves on port 8006. The panel
    /// already holds the cluster CA that signed it, so it can verify the agent
    /// without anyone issuing a certificate for Anchor.
    Proxmox,
}

impl FromStr for Tls {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value {
            "off" => Ok(Self::Off),
            "proxmox" => Ok(Self::Proxmox),
            other => Err(format!(
                "tls must be \"off\" or \"proxmox\", got \"{other}\""
            )),
        }
    }
}

impl fmt::Display for Tls {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Off => formatter.write_str("off"),
            Self::Proxmox => formatter.write_str("proxmox"),
        }
    }
}

// Plain values come before `agent`: TOML cannot put a bare key after a table,
// and the field order here is the order `toml` writes them in.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Config {
    pub mode: Mode,
    #[serde(default = "default_listen_addr")]
    pub listen_addr: SocketAddr,
    pub installation_id: String,
    pub secret: String,
    pub panel_url: Url,
    /// SHA-256 of the certificate the panel serves, as 64 hex digits, for a
    /// panel whose certificate no public CA issued, such as one reached by IP
    /// address. Anchor then accepts that certificate as well as any a system
    /// CA vouches for. Set by `anchor enroll --panel-tls-sha256`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub panel_tls_sha256: Option<String>,
    #[serde(default)]
    pub public_url: Option<Url>,
    #[serde(default)]
    pub tls: Tls,
    /// Which revision of the panel's settings this file holds. Opaque: it is
    /// only ever compared with the one the panel sends back in a heartbeat.
    /// Absent in a file nobody but an admin has written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    #[serde(default)]
    pub agent: AgentConfig,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AgentConfig {
    /// Still used for VNC, which needs Proxmox to install a one-time password.
    #[serde(default = "default_qm_path")]
    pub qm_path: String,
    /// Where PVE keeps guest configs; read to find a VM's serial interface.
    #[serde(default = "default_qemu_config_dir")]
    pub qemu_config_dir: String,
    /// Where QEMU exposes each running guest's chardev sockets.
    #[serde(default = "default_qemu_run_dir")]
    pub qemu_run_dir: String,
    /// Restores a downloaded vzdump artifact into a guest.
    #[serde(default = "default_qmrestore_path")]
    pub qmrestore_path: String,
    /// Dumps a guest into an artifact another node can restore. The source
    /// half of a migration; `qmrestore_path` is the destination half.
    #[serde(default = "default_vzdump_path")]
    pub vzdump_path: String,
    /// pmxcfs mount point, read to learn which VMIDs the cluster already uses.
    #[serde(default = "default_pve_dir")]
    pub pve_dir: String,
    /// Scratch space for in-flight template downloads. Lives under the dump
    /// directory because that is the volume sized for whole guest images.
    #[serde(default = "default_template_temp_dir")]
    pub template_temp_dir: String,
    /// Proxmox's own API schema, shipped with `pve-docs`. Read so the panel can
    /// validate a hardware profile against the rules this node will enforce,
    /// instead of against whatever PVE release the panel was built for.
    #[serde(default = "default_apidoc_path")]
    pub apidoc_path: String,
    /// Whether this agent will install templates at all.
    #[serde(default = "default_true")]
    pub templates_enabled: bool,
    /// How many template installs may run at once. Each one holds a multi-GB
    /// artifact on disk and a `qmrestore` writing it out, so this is a disk
    /// budget as much as a CPU one. Exports draw on the same budget: a
    /// `vzdump` costs the node the same disk and the same I/O bandwidth.
    #[serde(default = "default_template_concurrency")]
    pub template_concurrency: usize,
    /// Whether this agent will export guests for migration at all. Separate
    /// from `templates_enabled` because reading a guest's whole disk out to a
    /// file another machine may download is a different grant from writing an
    /// image in, and an admin may well want one without the other.
    #[serde(default = "default_true")]
    pub exports_enabled: bool,
    /// Where exports are written when the request names no storage. A
    /// directory Anchor owns outright, so it can be swept without ever
    /// touching an admin's own backups.
    #[serde(default = "default_export_dir")]
    pub export_dir: String,
    /// How long a finished artifact survives before it is deleted, whether or
    /// not a migration ever claimed it. The failure this exists for is a
    /// multi-gigabyte file nobody remembers to discard, so it is a ceiling and
    /// not a hint: the sweeper does not ask whether anything is still using it.
    #[serde(default = "default_export_ttl_secs")]
    pub export_ttl_secs: u64,
    /// Whether this agent will write provisioner snippets at all. Proxmox reads
    /// custom cloud-init only from a storage with the `snippets` content type,
    /// and its API has no way to upload one, so this is the only route a
    /// server's provisioner scripts have onto the node.
    #[serde(default = "default_true")]
    pub snippets_enabled: bool,
    /// Asked which storages can hold snippets, and where a snippet on one of
    /// them lives. Proxmox's answer, rather than a path built here, because a
    /// storage's mount point is its configuration and not a convention.
    #[serde(default = "default_pvesm_path")]
    pub pvesm_path: String,
    /// Where this node's own Proxmox certificate and key live, which the
    /// listener serves when `tls = "proxmox"`. pmxcfs maps `/etc/pve/local` to
    /// the node it is mounted on.
    #[serde(default = "default_pve_local_dir")]
    pub pve_local_dir: String,
    /// This node's own Proxmox API, which the panel reaches through Anchor
    /// rather than directly. pveproxy listens on every address, so loopback is
    /// always there.
    #[serde(default = "default_pve_api_url")]
    pub pve_api_url: Url,
    /// The API token Anchor calls that API with. `anchor enroll` creates it
    /// and writes it here; it never leaves this host. Absent in a file written
    /// before Anchor carried the panel's Proxmox calls, and then the panel
    /// cannot manage this node until it is enrolled again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxmox_token: Option<ProxmoxToken>,
    /// Whether this agent will manage port forwards at all.
    #[serde(default = "default_true")]
    pub port_forwards_enabled: bool,
    /// Applies the port forwards, as one `nft -f -` transaction.
    #[serde(default = "default_nft_path")]
    pub nft_path: String,
    /// The last set of port forwards the panel sent, kept so they can be put
    /// back when Anchor starts after a reboot. nftables rules live only in the
    /// kernel.
    #[serde(default = "default_port_forwards_state_path")]
    pub port_forwards_state_path: String,
}

/// A Proxmox API token: the full id, `user@realm!name`, and its secret.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct ProxmoxToken {
    pub id: String,
    pub secret: String,
}

impl ProxmoxToken {
    /// The `Authorization` header value Proxmox expects for this token.
    pub fn authorization(&self) -> String {
        format!("PVEAPIToken={}={}", self.id, self.secret)
    }

    /// Whether a request header can carry [`Self::authorization`].
    pub fn usable(&self) -> bool {
        axum::http::HeaderValue::from_str(&self.authorization()).is_ok()
    }
}

/// The configuration derives `Debug`, and the secret must not reach a log
/// through it.
impl fmt::Debug for ProxmoxToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProxmoxToken")
            .field("id", &self.id)
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            qm_path: default_qm_path(),
            qemu_config_dir: default_qemu_config_dir(),
            qemu_run_dir: default_qemu_run_dir(),
            qmrestore_path: default_qmrestore_path(),
            vzdump_path: default_vzdump_path(),
            pve_dir: default_pve_dir(),
            template_temp_dir: default_template_temp_dir(),
            apidoc_path: default_apidoc_path(),
            templates_enabled: default_true(),
            template_concurrency: default_template_concurrency(),
            exports_enabled: default_true(),
            export_dir: default_export_dir(),
            export_ttl_secs: default_export_ttl_secs(),
            snippets_enabled: default_true(),
            pvesm_path: default_pvesm_path(),
            pve_local_dir: default_pve_local_dir(),
            pve_api_url: default_pve_api_url(),
            proxmox_token: None,
            port_forwards_enabled: default_true(),
            nft_path: default_nft_path(),
            port_forwards_state_path: default_port_forwards_state_path(),
        }
    }
}

impl Config {
    pub async fn load(path: &Path) -> Result<Self> {
        let contents =
            tokio::fs::read_to_string(path)
                .await
                .map_err(|error| match error.kind() {
                    std::io::ErrorKind::NotFound => Error::Configuration(format!(
                        "{} does not exist. Run the enrollment command from Convoy to create it",
                        path.display()
                    )),
                    _ => {
                        Error::Configuration(format!("could not read {}: {error}", path.display()))
                    }
                })?;
        let config: Self = toml::from_str(&contents)?;
        config.validate()?;
        Ok(config)
    }

    /// Write this configuration to `path` with [`write_private`]: it holds the
    /// installation secret.
    pub async fn save(&self, path: &Path) -> Result<()> {
        let contents = toml::to_string_pretty(self)?;
        write_private(path, contents.as_bytes()).await
    }

    pub fn validate(&self) -> Result<()> {
        if self.installation_id.trim().is_empty() {
            return Err(Error::Configuration(
                "installation_id must not be empty".into(),
            ));
        }
        if self.secret.len() < 32 {
            return Err(Error::Configuration(
                "secret must contain at least 32 characters".into(),
            ));
        }
        if let Some(pin) = &self.panel_tls_sha256
            && crate::tls::parse_sha256(pin).is_none()
        {
            return Err(Error::Configuration(
                "panel_tls_sha256 must be a SHA-256 fingerprint: 64 hex digits".into(),
            ));
        }

        // The heartbeat joins its endpoint onto this, which only works for a
        // URL that can have a path.
        if !matches!(self.panel_url.scheme(), "http" | "https") {
            return Err(Error::Configuration(
                "panel_url must be an http or https URL".into(),
            ));
        }
        // A relay is not on a Proxmox node, so there is no Proxmox certificate
        // to serve. It stays plain HTTP behind the proxy that terminates TLS.
        if self.mode == Mode::Relay && self.tls == Tls::Proxmox {
            return Err(Error::Configuration(
                "tls = \"proxmox\" is only valid for an agent".into(),
            ));
        }
        if self.mode == Mode::Agent
            && self.tls == Tls::Proxmox
            && self.agent.pve_local_dir.trim().is_empty()
        {
            return Err(Error::Configuration(
                "agent.pve_local_dir must not be empty when tls = \"proxmox\"".into(),
            ));
        }
        if self.mode == Mode::Agent && self.agent.qm_path.trim().is_empty() {
            return Err(Error::Configuration(
                "agent.qm_path must not be empty".into(),
            ));
        }
        if self.mode == Mode::Agent
            && self.agent.templates_enabled
            && self.agent.qmrestore_path.trim().is_empty()
        {
            return Err(Error::Configuration(
                "agent.qmrestore_path must not be empty when templates are enabled".into(),
            ));
        }
        if self.mode == Mode::Agent
            && self.agent.exports_enabled
            && self.agent.vzdump_path.trim().is_empty()
        {
            return Err(Error::Configuration(
                "agent.vzdump_path must not be empty when exports are enabled".into(),
            ));
        }
        if self.mode == Mode::Agent
            && self.agent.exports_enabled
            && self.agent.export_dir.trim().is_empty()
        {
            return Err(Error::Configuration(
                "agent.export_dir must not be empty when exports are enabled".into(),
            ));
        }
        if self.mode == Mode::Agent
            && self.agent.snippets_enabled
            && self.agent.pvesm_path.trim().is_empty()
        {
            return Err(Error::Configuration(
                "agent.pvesm_path must not be empty when snippets are enabled".into(),
            ));
        }
        if self.mode == Mode::Agent && !matches!(self.agent.pve_api_url.scheme(), "http" | "https")
        {
            return Err(Error::Configuration(
                "agent.pve_api_url must be an http or https URL".into(),
            ));
        }
        if let Some(token) = &self.agent.proxmox_token
            && (token.id.trim().is_empty() || token.secret.trim().is_empty())
        {
            return Err(Error::Configuration(
                "agent.proxmox_token needs both an id and a secret".into(),
            ));
        }
        if self.mode == Mode::Agent
            && self.agent.port_forwards_enabled
            && self.agent.nft_path.trim().is_empty()
        {
            return Err(Error::Configuration(
                "agent.nft_path must not be empty when port forwards are enabled".into(),
            ));
        }
        if self.mode == Mode::Agent
            && self.agent.port_forwards_enabled
            && self.agent.port_forwards_state_path.trim().is_empty()
        {
            return Err(Error::Configuration(
                "agent.port_forwards_state_path must not be empty when port forwards are enabled"
                    .into(),
            ));
        }
        if self.agent.template_concurrency == 0 {
            return Err(Error::Configuration(
                "agent.template_concurrency must be at least 1".into(),
            ));
        }
        // A zero TTL would sweep every artifact the instant it was registered,
        // so the export would succeed and the download would 404.
        if self.agent.exports_enabled && self.agent.export_ttl_secs == 0 {
            return Err(Error::Configuration(
                "agent.export_ttl_secs must be at least 1".into(),
            ));
        }
        Ok(())
    }
}

/// Replace `path` with `contents`, readable by the owner only.
///
/// Written to a temporary beside it and renamed over it, so whoever reads the
/// file -- including the next start of this process -- sees the old contents
/// or the new ones and never half of either. The temporary is created `0600`
/// rather than narrowed after the write, because the contents are a secret
/// from the first byte.
pub async fn write_private(path: &Path, contents: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }

    let temporary = with_suffix(path, ".tmp");
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&temporary)
        .await?;
    // `mode` only applies to a file this call creates. A temporary left behind
    // by a crash keeps whatever it had.
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
        .await?;
    file.write_all(contents).await?;
    file.sync_all().await?;
    drop(file);

    tokio::fs::rename(&temporary, path).await?;
    Ok(())
}

/// `path` with `suffix` added to its file name: `anchor.toml` becomes
/// `anchor.toml.previous`, not `anchor.previous`.
pub fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path
        .file_name()
        .map(OsStr::to_os_string)
        .unwrap_or_default();
    name.push(suffix);
    path.with_file_name(name)
}

fn default_listen_addr() -> SocketAddr {
    "127.0.0.1:2115"
        .parse()
        .expect("default listen address is valid")
}

fn default_qm_path() -> String {
    "/usr/sbin/qm".to_owned()
}

fn default_qemu_config_dir() -> String {
    "/etc/pve/qemu-server".to_owned()
}

fn default_qemu_run_dir() -> String {
    "/var/run/qemu-server".to_owned()
}

fn default_qmrestore_path() -> String {
    "/usr/sbin/qmrestore".to_owned()
}

fn default_vzdump_path() -> String {
    "/usr/bin/vzdump".to_owned()
}

pub(crate) fn default_pve_dir() -> String {
    "/etc/pve".to_owned()
}

fn default_template_temp_dir() -> String {
    "/var/lib/vz/dump/anchor-tmp".to_owned()
}

fn default_pvesm_path() -> String {
    "/usr/sbin/pvesm".to_owned()
}

pub(crate) fn default_pve_local_dir() -> String {
    "/etc/pve/local".to_owned()
}

fn default_pve_api_url() -> Url {
    Url::parse("https://127.0.0.1:8006").expect("default Proxmox API URL is valid")
}

fn default_nft_path() -> String {
    "/usr/sbin/nft".to_owned()
}

fn default_port_forwards_state_path() -> String {
    "/etc/anchor/port-forwards.json".to_owned()
}

fn default_apidoc_path() -> String {
    "/usr/share/pve-docs/api-viewer/apidoc.js".to_owned()
}

fn default_true() -> bool {
    true
}

fn default_template_concurrency() -> usize {
    2
}

fn default_export_dir() -> String {
    "/var/lib/vz/dump/anchor-exports".to_owned()
}

/// A day. Long enough that a slow transfer over a congested tailnet still
/// finds its artifact, short enough that a forgotten one does not outlive the
/// week.
fn default_export_ttl_secs() -> u64 {
    24 * 60 * 60
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn applies_safe_defaults() {
        let config: Config = toml::from_str(
            r#"
mode = "agent"
installation_id = "anchor_123"
secret = "12345678901234567890123456789012"
panel_url = "https://panel.example.com"
"#,
        )
        .unwrap();

        assert_eq!(config.listen_addr, "127.0.0.1:2115".parse().unwrap());
        assert_eq!(config.agent.qm_path, "/usr/sbin/qm");
        assert_eq!(config.agent.vzdump_path, "/usr/bin/vzdump");
        assert_eq!(config.agent.export_dir, "/var/lib/vz/dump/anchor-exports");
        assert_eq!(config.agent.export_ttl_secs, 86_400);
        assert!(config.agent.exports_enabled);
        assert!(config.agent.snippets_enabled);
        assert_eq!(config.agent.pvesm_path, "/usr/sbin/pvesm");
        assert_eq!(config.agent.pve_local_dir, "/etc/pve/local");
        assert!(config.agent.port_forwards_enabled);
        assert_eq!(config.agent.nft_path, "/usr/sbin/nft");
        assert_eq!(
            config.agent.port_forwards_state_path,
            "/etc/anchor/port-forwards.json"
        );
        // A file from before the panel delivered settings: still plain HTTP,
        // and no revision for the panel to compare against.
        assert_eq!(config.tls, Tls::Off);
        assert_eq!(config.revision, None);
        assert!(config.validate().is_ok());
    }

    /// The packaged example is what an admin copies from, so it has to load.
    #[test]
    fn the_example_configuration_is_valid() {
        let config: Config = toml::from_str(include_str!("../config/anchor.example.toml")).unwrap();

        assert!(config.validate().is_ok());
        assert_eq!(config.tls, Tls::Proxmox);
    }

    #[test]
    fn reads_the_listener_and_revision_the_panel_wrote() {
        let config: Config = toml::from_str(
            r#"
mode = "agent"
listen_addr = "0.0.0.0:2115"
installation_id = "anchor_123"
secret = "12345678901234567890123456789012"
panel_url = "https://panel.example.com"
tls = "proxmox"
revision = "7f3c2a"
"#,
        )
        .unwrap();

        assert_eq!(config.tls, Tls::Proxmox);
        assert_eq!(config.revision.as_deref(), Some("7f3c2a"));
        assert!(config.validate().is_ok());
    }

    #[test]
    fn round_trips_through_the_file() {
        let mut config: Config = toml::from_str(
            r#"
mode = "agent"
installation_id = "anchor_123"
secret = "12345678901234567890123456789012"
panel_url = "https://panel.example.com"

[agent]
templates_enabled = false
"#,
        )
        .unwrap();
        config.tls = Tls::Proxmox;
        config.revision = Some("7f3c2a".into());

        let written = toml::to_string_pretty(&config).unwrap();
        let read: Config = toml::from_str(&written).unwrap();

        assert_eq!(read.tls, Tls::Proxmox);
        assert_eq!(read.revision.as_deref(), Some("7f3c2a"));
        assert!(!read.agent.templates_enabled);
        assert!(written.contains("tls = \"proxmox\""), "{written}");
    }

    #[test]
    fn a_relay_cannot_serve_the_proxmox_certificate() {
        let config: Config = toml::from_str(
            r#"
mode = "relay"
installation_id = "anchor_123"
secret = "12345678901234567890123456789012"
panel_url = "https://panel.example.com"
tls = "proxmox"
"#,
        )
        .unwrap();

        assert!(matches!(config.validate(), Err(Error::Configuration(_))));
    }

    #[test]
    fn rejects_an_unknown_tls_mode() {
        assert!(
            toml::from_str::<Config>(
                r#"
mode = "agent"
installation_id = "anchor_123"
secret = "12345678901234567890123456789012"
panel_url = "https://panel.example.com"
tls = "acme"
"#,
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_a_panel_url_the_heartbeat_cannot_post_to() {
        let config: Config = toml::from_str(
            r#"
mode = "agent"
installation_id = "anchor_123"
secret = "12345678901234567890123456789012"
panel_url = "mailto:admin@example.com"
"#,
        )
        .unwrap();

        assert!(matches!(config.validate(), Err(Error::Configuration(_))));
    }

    #[tokio::test]
    async fn writes_the_file_for_its_owner_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anchor.toml");
        // A temporary left over from a crash, readable by anyone.
        std::fs::write(with_suffix(&path, ".tmp"), "old").unwrap();
        std::fs::set_permissions(
            with_suffix(&path, ".tmp"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();

        write_private(&path, b"secret = \"x\"").await.unwrap();

        assert_eq!(std::fs::read(&path).unwrap(), b"secret = \"x\"");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!with_suffix(&path, ".tmp").exists());
    }

    #[test]
    fn a_node_that_writes_snippets_needs_pvesm() {
        let config: Config = toml::from_str(
            r#"
mode = "agent"
installation_id = "anchor_123"
secret = "12345678901234567890123456789012"
panel_url = "https://panel.example.com"

[agent]
pvesm_path = ""
"#,
        )
        .unwrap();

        assert!(matches!(config.validate(), Err(Error::Configuration(_))));
    }

    #[test]
    fn a_node_without_snippets_need_not_have_pvesm() {
        let config: Config = toml::from_str(
            r#"
mode = "agent"
installation_id = "anchor_123"
secret = "12345678901234567890123456789012"
panel_url = "https://panel.example.com"

[agent]
snippets_enabled = false
pvesm_path = ""
"#,
        )
        .unwrap();

        assert!(config.validate().is_ok());
    }

    #[test]
    fn a_node_that_forwards_ports_needs_nft_and_a_state_file() {
        for agent in ["nft_path = \"\"", "port_forwards_state_path = \"\""] {
            let config: Config = toml::from_str(&format!(
                r#"
mode = "agent"
installation_id = "anchor_123"
secret = "12345678901234567890123456789012"
panel_url = "https://panel.example.com"

[agent]
{agent}
"#
            ))
            .unwrap();

            assert!(
                matches!(config.validate(), Err(Error::Configuration(_))),
                "{agent}"
            );
        }
    }

    #[test]
    fn a_node_without_port_forwards_need_not_have_nft() {
        let config: Config = toml::from_str(
            r#"
mode = "agent"
installation_id = "anchor_123"
secret = "12345678901234567890123456789012"
panel_url = "https://panel.example.com"

[agent]
port_forwards_enabled = false
nft_path = ""
port_forwards_state_path = ""
"#,
        )
        .unwrap();

        assert!(config.validate().is_ok());
    }

    #[test]
    fn rejects_an_export_ttl_that_would_sweep_every_artifact_immediately() {
        let config: Config = toml::from_str(
            r#"
mode = "agent"
installation_id = "anchor_123"
secret = "12345678901234567890123456789012"
panel_url = "https://panel.example.com"

[agent]
export_ttl_secs = 0
"#,
        )
        .unwrap();

        assert!(matches!(config.validate(), Err(Error::Configuration(_))));
    }

    #[test]
    fn a_node_that_never_exports_need_not_have_vzdump() {
        let config: Config = toml::from_str(
            r#"
mode = "agent"
installation_id = "anchor_123"
secret = "12345678901234567890123456789012"
panel_url = "https://panel.example.com"

[agent]
exports_enabled = false
vzdump_path = ""
export_ttl_secs = 0
"#,
        )
        .unwrap();

        assert!(config.validate().is_ok());
    }

    #[test]
    fn rejects_short_secrets() {
        let config: Config = toml::from_str(
            r#"
mode = "relay"
installation_id = "anchor_123"
secret = "short"
panel_url = "https://panel.example.com"
"#,
        )
        .unwrap();

        assert!(matches!(config.validate(), Err(Error::Configuration(_))));
    }
}
