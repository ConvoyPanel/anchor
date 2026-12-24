//! Settings the panel sends back in its heartbeat reply, and the two files
//! beside `anchor.toml` that let a bad revision undo itself.
//!
//! The panel is the one place an admin edits where an Anchor listens and how,
//! so a revision that cannot work must not be able to strand the node: Anchor
//! checks what it can before applying one, and keeps the previous file to fall
//! back to for what it can only find out by starting.

use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use url::Url;

use super::identity::{Identity, PanelKey};
use crate::{
    config::{Config, PanelCertificate, Tls, with_suffix, write_private},
    error::Error,
    tls,
};

/// The panel's answer to a heartbeat. Older panels send no body at all, which
/// is the same as sending no settings.
#[derive(Debug, Default, Deserialize)]
pub struct Reply {
    #[serde(default)]
    pub config: Option<Offer>,
    /// Send the cluster CA with the next heartbeat. The panel asks when the
    /// fingerprint it was sent doesn't match a CA it holds.
    #[serde(default)]
    pub send_proxmox_ca: bool,
    /// The panel's key, any pending rotation, and the certificates it vouches
    /// for. Read apart from the rest, so a malformed one costs only itself.
    #[serde(default)]
    pub panel_identity: Option<serde_json::Value>,
    /// What guests may reach on this node. Left as it is when absent. Read
    /// apart as well.
    #[serde(default)]
    pub guest_networks: Option<serde_json::Value>,
}

impl Reply {
    pub fn identity(&self) -> Option<Identity> {
        let value = self.panel_identity.clone()?;
        match serde_json::from_value(value) {
            Ok(identity) => Some(identity),
            Err(error) => {
                tracing::warn!(%error, "could not read the panel_identity in the panel's reply");
                None
            }
        }
    }
}

/// One revision of the settings the panel wants this installation to run
/// with. A field that is absent is left as it is.
///
/// The values are strings rather than their parsed types so that one this
/// build cannot use is a revision it refuses and reports, not a reply it
/// cannot read and the panel never hears about.
#[derive(Clone, Debug, Deserialize)]
pub struct Offer {
    pub revision: String,
    #[serde(default)]
    pub panel_url: Option<String>,
    #[serde(default)]
    pub listen_addr: Option<String>,
    #[serde(default)]
    pub tls: Option<String>,
}

/// A revision this installation refused, and why, in words the panel can show
/// an admin.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Rejection {
    pub revision: String,
    pub message: String,
    /// Anchor tries this revision again by itself. It was not wrong: the
    /// panel's new address didn't answer, or this node couldn't write or read
    /// a file. Not kept on disk, so a restart tries it again too.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub retrying: bool,
}

/// What the heartbeat tells the panel about its settings.
#[derive(Debug, Serialize)]
pub struct Status<'a> {
    pub revision: Option<&'a str>,
    pub error: Option<&'a Rejection>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Nothing to do: this revision is already in effect, or already refused.
    Unchanged,
    /// Written to disk and in effect from the next heartbeat.
    Applied,
    Rejected,
    /// Valid, but it needs a restart that would interrupt work in progress.
    /// The next heartbeat tries again.
    Deferred,
    /// Written to disk. The process has to exit so its supervisor starts it
    /// again with the new file.
    Restart,
    /// The revision moves the panel. Heartbeats go to the new address until
    /// it answers, and only then is anything applied.
    Trying,
}

/// How many heartbeats in a row the panel's new address may fail before the
/// revision is refused and the agent stays with the address it had.
pub const TRIAL_ATTEMPTS: u32 = 3;

/// How long after a revision failed for a reason that may pass it is tried
/// again. Each try of an address costs the heartbeat at the old one.
const RETRY_INTERVAL: Duration = Duration::from_secs(15 * 60);

/// A revision that moves the panel, waiting for the new address to answer.
///
/// A `panel_url` that is wrong would otherwise be the last setting the panel
/// could ever send: heartbeats are the only way settings arrive, and they
/// would all go to the wrong place. So the new address has to answer a
/// heartbeat first, and after [`TRIAL_ATTEMPTS`] failures the revision is
/// refused and reported to the panel at the old one.
struct Trial {
    offer: Offer,
    url: Url,
    failures: u32,
    /// How many failures in a row end it. One, for an address that was
    /// already tried and didn't answer.
    attempts: u32,
}

/// The settings the heartbeat runs with, and the file they came from.
pub struct Settings {
    path: PathBuf,
    /// What this process is running with. Only `panel_url` and `revision`
    /// change without a restart.
    config: Config,
    rejected: Option<Rejection>,
    /// When a refusal that is `retrying` is tried again.
    retry_at: Option<Instant>,
    /// The revision last deferred, so the log says so once rather than every
    /// minute until the work it waits for is done.
    deferred: Option<String>,
    trial: Option<Trial>,
}

impl Settings {
    pub async fn open(path: PathBuf, config: Config) -> Self {
        let rejected = read_rejection(&rejected_path(&path)).await;

        Self {
            path,
            config,
            rejected,
            retry_at: None,
            deferred: None,
            trial: None,
        }
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Where the next heartbeat goes: the panel's new address while one is
    /// being tried, the one in effect otherwise.
    pub fn endpoint(&self) -> &Url {
        self.trial
            .as_ref()
            .map_or(&self.config.panel_url, |trial| &trial.url)
    }

    pub fn trialing(&self) -> bool {
        self.trial.is_some()
    }

    /// The new address answered a heartbeat: apply the revision that named
    /// it.
    pub async fn trial_succeeded(&mut self, busy: Option<String>) -> Outcome {
        let Some(trial) = self.trial.take() else {
            return Outcome::Unchanged;
        };
        tracing::info!(panel_url = %trial.url, "the panel answers at its new address");

        self.offer(trial.offer, busy, &trial.url).await
    }

    /// The new address did not answer. After [`TRIAL_ATTEMPTS`] in a row
    /// heartbeats go back to the address in effect, and the new one is tried
    /// again every [`RETRY_INTERVAL`]: the panel may not be up there yet.
    pub async fn trial_failed(&mut self, error: &str) -> Outcome {
        let Some(trial) = self.trial.as_mut() else {
            return Outcome::Unchanged;
        };
        trial.failures += 1;
        if trial.failures < trial.attempts {
            tracing::warn!(
                panel_url = %trial.url,
                attempt = trial.failures,
                error,
                "the panel did not answer at its new address"
            );
            return Outcome::Trying;
        }

        let trial = self.trial.take().expect("a trial is under way");
        let message = format!(
            "could not reach the panel at {}: {error}. Anchor kept {}",
            trial.url, self.config.panel_url
        );
        self.reject_for_now(trial.offer.revision, message).await
    }

    /// Try a revision that failed again with the next reply that offers it,
    /// without waiting for [`RETRY_INTERVAL`].
    pub fn retry_now(&mut self) {
        self.retry_at = None;
    }

    /// Pin `key` and the certificate list the panel signed: written to the
    /// file first, and used only once it is there.
    ///
    /// Built on the file rather than on what this process runs with, so an
    /// admin's edit waiting for a restart is kept.
    pub async fn save_identity(
        &mut self,
        key: Option<&PanelKey>,
        certificates: Vec<PanelCertificate>,
    ) -> crate::Result<()> {
        let mut on_disk = match Config::load(&self.path).await {
            Ok(on_disk) => on_disk,
            Err(error) => {
                tracing::warn!(
                    path = %self.path.display(),
                    %error,
                    "could not read the configuration file back; writing the panel's key to the running one"
                );
                self.config.clone()
            }
        };
        on_disk.panel_key = key.copied().map(PanelKey::to_base64);
        on_disk.panel_certificates = certificates;
        on_disk.save(&self.path).await?;

        self.config.panel_key = on_disk.panel_key;
        self.config.panel_certificates = on_disk.panel_certificates;
        Ok(())
    }

    /// Take up the panel key and certificates in the file when they differ
    /// from the ones in use, as after `anchor pin-panel-key`, which writes the
    /// file while Anchor runs. Returns whether anything changed.
    pub async fn reload_identity(&mut self) -> bool {
        let Ok(on_disk) = Config::load(&self.path).await else {
            return false;
        };
        if on_disk.panel_key == self.config.panel_key
            && on_disk.panel_certificates == self.config.panel_certificates
            && on_disk.panel_tls_sha256 == self.config.panel_tls_sha256
        {
            return false;
        }

        if on_disk.panel_key != self.config.panel_key {
            tracing::info!(
                panel_key = on_disk.pinned_key().map(|key| key.fingerprint()),
                "using the panel key written to the configuration file"
            );
        }
        self.config.panel_key = on_disk.panel_key;
        self.config.panel_certificates = on_disk.panel_certificates;
        self.config.panel_tls_sha256 = on_disk.panel_tls_sha256;
        true
    }

    pub fn status(&self) -> Status<'_> {
        Status {
            revision: self.config.revision.as_deref(),
            error: self.rejected.as_ref(),
        }
    }

    /// Apply `offer` if it is new, valid, and can be applied now.
    ///
    /// `busy` says what a restart would interrupt right now, if anything.
    /// `answered_by` is the address whose reply carried the offer: one that
    /// names any other address for the panel is only applied once that
    /// address has answered too.
    pub async fn offer(
        &mut self,
        offer: Offer,
        busy: Option<String>,
        answered_by: &Url,
    ) -> Outcome {
        if self.config.revision.as_deref() == Some(offer.revision.as_str()) {
            return Outcome::Unchanged;
        }
        // A bad value is refused for good: the panel sends a new revision when
        // an admin changes something. What may pass is tried again, but not
        // every minute.
        let refused = self
            .rejected
            .as_ref()
            .filter(|rejected| rejected.revision == offer.revision);
        if let Some(refused) = refused
            && (!refused.retrying || self.retry_at.is_some_and(|at| Instant::now() < at))
        {
            return Outcome::Unchanged;
        }
        let attempts = if refused.is_some() { 1 } else { TRIAL_ATTEMPTS };

        let candidate = match self.candidate(&offer).await {
            Ok(candidate) => candidate,
            Err(message) => return self.reject(offer.revision, message).await,
        };

        if candidate.panel_url != *answered_by {
            tracing::info!(
                revision = offer.revision,
                panel_url = %candidate.panel_url,
                "checking that the panel answers at its new address before switching to it"
            );
            self.trial = Some(Trial {
                url: candidate.panel_url,
                offer,
                failures: 0,
                attempts,
            });
            return Outcome::Trying;
        }
        self.trial = None;

        if candidate.listen_addr == self.config.listen_addr && candidate.tls == self.config.tls {
            if let Err(error) = candidate.save(&self.path).await {
                let message = format!("could not write {}: {error}", self.path.display());
                return self.reject_for_now(offer.revision, message).await;
            }

            tracing::info!(
                revision = offer.revision,
                panel_url = %candidate.panel_url,
                "applied settings from the panel"
            );
            self.config.panel_url = candidate.panel_url;
            self.config.revision = candidate.revision;
            self.clear_rejection().await;
            return Outcome::Applied;
        }

        // Of everything a restart could fail on, the certificate is the one
        // that can be checked from here. A port already in use cannot be, and
        // that is what `anchor.toml.previous` is for.
        if candidate.tls == Tls::Proxmox
            && let Err(error) =
                tls::load_proxmox_certificate(Path::new(&candidate.agent.pve_local_dir)).await
        {
            return self.reject_for_now(offer.revision, error.to_string()).await;
        }

        // Jobs and exports live in memory only, so a restart now would fail a
        // migration part-way through. Settings can wait for it to finish.
        if let Some(busy) = busy {
            if self.deferred.as_deref() != Some(offer.revision.as_str()) {
                tracing::info!(
                    revision = offer.revision,
                    waiting_for = busy,
                    "the panel's new settings need a restart; waiting until nothing would be lost"
                );
                self.deferred = Some(offer.revision);
            }
            return Outcome::Deferred;
        }

        if let Err(message) = self.stage(&candidate).await {
            return self.reject_for_now(offer.revision, message).await;
        }

        tracing::warn!(
            revision = offer.revision,
            listen_addr = %candidate.listener(),
            tls = %candidate.tls,
            "restarting to apply the panel's new settings"
        );
        Outcome::Restart
    }

    /// The file as it would be with `offer` applied, or why it cannot be.
    ///
    /// Built on the file rather than on what this process is running with, so
    /// an admin's edit that is waiting for a restart is kept rather than
    /// overwritten.
    async fn candidate(&self, offer: &Offer) -> Result<Config, String> {
        let mut candidate = match Config::load(&self.path).await {
            Ok(on_disk) => on_disk,
            Err(error) => {
                tracing::warn!(
                    path = %self.path.display(),
                    %error,
                    "could not read the configuration file back; applying the panel's settings to the running one"
                );
                self.config.clone()
            }
        };

        let before = candidate.clone();
        candidate.revision = Some(offer.revision.clone());
        if let Some(panel_url) = &offer.panel_url {
            candidate.panel_url = Url::parse(panel_url)
                .map_err(|error| format!("panel_url \"{panel_url}\" is not a URL: {error}"))?;
        }
        if let Some(listen_addr) = &offer.listen_addr {
            candidate.listen_addr = listen_addr.parse().map_err(|error| {
                format!("listen_addr \"{listen_addr}\" is not an address and port: {error}")
            })?;
        }
        if let Some(tls) = &offer.tls {
            candidate.tls = tls.parse()?;
        }
        candidate.validate().map_err(|error| error.to_string())?;
        if before.panel_url.scheme() == "https" && candidate.panel_url.scheme() == "http" {
            return Err(format!(
                "panel_url \"{}\" is plain HTTP. Only an admin can set that, in anchor.toml on this host",
                candidate.panel_url
            ));
        }
        check_listener(&before, &candidate)?;

        Ok(candidate)
    }

    /// Keep the current file as `anchor.toml.previous`, then write the new one.
    async fn stage(&self, candidate: &Config) -> Result<(), String> {
        let previous = previous_path(&self.path);
        let current = tokio::fs::read(&self.path)
            .await
            .map_err(|error| format!("could not read {}: {error}", self.path.display()))?;
        write_private(&previous, &current)
            .await
            .map_err(|error| format!("could not write {}: {error}", previous.display()))?;

        if let Err(error) = candidate.save(&self.path).await {
            // The old file is still in place, so there is nothing to roll back
            // to and a stale copy would only confuse the next start.
            let _ = tokio::fs::remove_file(&previous).await;
            return Err(format!("could not write {}: {error}", self.path.display()));
        }

        Ok(())
    }

    /// Refuse a revision until [`RETRY_INTERVAL`] has passed, for a reason
    /// that has nothing to do with what it says.
    async fn reject_for_now(&mut self, revision: String, message: String) -> Outcome {
        tracing::warn!(
            revision,
            message,
            "could not apply settings from the panel; trying again in {} minutes",
            RETRY_INTERVAL.as_secs() / 60
        );
        self.clear_rejection().await;
        self.rejected = Some(Rejection {
            revision,
            message,
            retrying: true,
        });
        self.retry_at = Some(Instant::now() + RETRY_INTERVAL);
        self.deferred = None;

        Outcome::Rejected
    }

    async fn reject(&mut self, revision: String, message: String) -> Outcome {
        tracing::warn!(revision, message, "refused settings from the panel");
        let rejection = Rejection {
            revision,
            message,
            retrying: false,
        };
        write_rejection(&self.path, &rejection).await;
        self.rejected = Some(rejection);
        self.deferred = None;

        Outcome::Rejected
    }

    async fn clear_rejection(&mut self) {
        if self.rejected.take().is_some() {
            remove_rejection(&self.path).await;
        }
    }
}

/// Refuse a listener the panel has no reason to ask for, and that would put
/// this node's tokens on the wire in clear or leave the panel no way back.
///
/// Port 0 is whichever port is free, which the panel could never find. Plain
/// HTTP is for a proxy on this host, or one the admin put in front of it, so
/// only the admin's own edit turns it on: the panel may neither switch HTTPS
/// off nor move a plain HTTP listener to another address, except to loopback.
fn check_listener(before: &Config, after: &Config) -> Result<(), String> {
    // As the panel sent it, not as Anchor would listen: a node that quietly
    // left its address for loopback would be a node the panel lost.
    let address = after.configured_listener();
    if address.port() == 0 {
        return Err(format!(
            "listen_addr \"{}\" has no fixed port",
            after.listen_addr
        ));
    }
    if after.tls != Tls::Off || address.ip().is_loopback() {
        return Ok(());
    }
    if before.tls != Tls::Off || address.ip() != before.configured_listener().ip() {
        return Err(format!(
            "tls = \"off\" would serve plain HTTP on {address}. Only an admin can set that, in anchor.toml on this host"
        ));
    }

    Ok(())
}

/// Called once the listener is up.
///
/// If `anchor.toml.previous` exists, this start is the restart that applied new
/// settings, and they work: the copy kept to fall back to is finished with,
/// and so is any refusal of an older revision.
pub async fn confirm_start(path: &Path) {
    let previous = previous_path(path);
    match tokio::fs::remove_file(&previous).await {
        Ok(()) => {
            remove_rejection(path).await;
            tracing::info!("started with the settings the panel sent");
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            tracing::warn!(path = %previous.display(), %error, "could not remove the previous configuration");
        }
    }
}

/// Called when the listener could not start with `config`.
///
/// Without `anchor.toml.previous` this is an ordinary startup failure. With
/// it, the settings that failed are the panel's newest, so the previous file is
/// put back and the failure recorded for the heartbeat to report. Either way
/// the process exits non-zero, and the supervisor's next start uses whatever
/// `anchor.toml` now says.
pub async fn roll_back(path: &Path, config: &Config, error: Error) -> Error {
    let previous = previous_path(path);
    if !tokio::fs::try_exists(&previous).await.unwrap_or(false) {
        return error;
    }

    let rejection = Rejection {
        revision: config.revision.clone().unwrap_or_default(),
        message: format!(
            "could not start with listen_addr {} and tls = \"{}\": {error}",
            config.listener(),
            config.tls
        ),
        retrying: false,
    };

    if let Err(restore) = tokio::fs::rename(&previous, path).await {
        return Error::Configuration(format!(
            "{}; and could not restore {}: {restore}",
            rejection.message,
            previous.display()
        ));
    }
    write_rejection(path, &rejection).await;

    tracing::error!(
        revision = rejection.revision,
        message = rejection.message,
        "restored the previous configuration; the next start uses it"
    );
    Error::Restart(rejection.message)
}

/// `anchor.toml.previous`: the file as it was before a revision that needs a
/// restart was written. Present only between that write and a start that
/// either works or restores it.
pub fn previous_path(path: &Path) -> PathBuf {
    with_suffix(path, ".previous")
}

/// `anchor.rejected.json`: the last revision refused, kept across restarts so
/// the one that failed to start is not tried again, and so the panel hears why.
pub fn rejected_path(path: &Path) -> PathBuf {
    path.with_extension("rejected.json")
}

async fn read_rejection(path: &Path) -> Option<Rejection> {
    let contents = match tokio::fs::read(path).await {
        Ok(contents) => contents,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(error) => {
            tracing::warn!(path = %path.display(), %error, "could not read the refused settings");
            return None;
        }
    };

    match serde_json::from_slice(&contents) {
        Ok(rejection) => Some(rejection),
        Err(error) => {
            tracing::warn!(path = %path.display(), %error, "ignoring an unreadable record of refused settings");
            None
        }
    }
}

/// Best effort: a refusal that cannot be written is still remembered for as
/// long as this process runs, and still reported.
async fn write_rejection(config_path: &Path, rejection: &Rejection) {
    let path = rejected_path(config_path);
    let contents = serde_json::to_vec(rejection).expect("a rejection serializes");
    if let Err(error) = write_private(&path, &contents).await {
        tracing::warn!(path = %path.display(), %error, "could not record the refused settings");
    }
}

async fn remove_rejection(config_path: &Path) {
    let path = rejected_path(config_path);
    if let Err(error) = tokio::fs::remove_file(&path).await
        && error.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(path = %path.display(), %error, "could not remove the record of refused settings");
    }
}

/// Shared with the tests in `heartbeat`, which drive these files through a
/// fake panel.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use crate::config::{AgentConfig, Mode};

    pub fn config(mode: Mode) -> Config {
        Config {
            mode,
            listen_addr: "127.0.0.1:2115".parse().unwrap(),
            installation_id: "anchor_1".into(),
            secret: "12345678901234567890123456789012".into(),
            panel_url: Url::parse("https://panel.example.com").unwrap(),
            public_url: None,
            tls: Tls::Off,
            revision: Some("r1".into()),
            panel_key: None,
            tls_verify: true,
            panel_tls_sha256: None,
            panel_certificates: Vec::new(),
            agent: AgentConfig::default(),
        }
    }

    /// A configuration written to a scratch directory, the way enrollment
    /// leaves one, and the settings opened on it.
    pub async fn on_disk(config: Config) -> (tempfile::TempDir, PathBuf, Settings) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anchor.toml");
        config.save(&path).await.unwrap();
        let settings = Settings::open(path.clone(), config).await;

        (dir, path, settings)
    }

    pub fn offer(revision: &str) -> Offer {
        Offer {
            revision: revision.into(),
            panel_url: None,
            listen_addr: None,
            tls: None,
        }
    }

    pub async fn written(path: &Path) -> Config {
        Config::load(path).await.unwrap()
    }

    impl Settings {
        /// `offer` as the panel at the address in effect would send it.
        pub async fn offer_here(&mut self, offer: Offer, busy: Option<String>) -> Outcome {
            let answered_by = self.config.panel_url.clone();
            self.offer(offer, busy, &answered_by).await
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::{testing::*, *};
    use crate::{config::Mode, tls::testing::Ca};

    #[tokio::test]
    async fn the_same_revision_changes_nothing() {
        let (_dir, path, mut settings) = on_disk(config(Mode::Agent)).await;
        let before = tokio::fs::read(&path).await.unwrap();

        let mut same = offer("r1");
        same.panel_url = Some("https://elsewhere.example.com/".into());

        assert_eq!(settings.offer_here(same, None).await, Outcome::Unchanged);
        assert_eq!(tokio::fs::read(&path).await.unwrap(), before);
    }

    #[tokio::test]
    async fn a_new_panel_url_is_applied_without_a_restart() {
        let (_dir, path, mut settings) = on_disk(config(Mode::Agent)).await;

        let mut moved = offer("r2");
        moved.panel_url = Some("https://new-panel.example.com/".into());
        moved.listen_addr = Some("127.0.0.1:2115".into());
        moved.tls = Some("off".into());

        assert_eq!(settings.offer_here(moved, None).await, Outcome::Trying);
        assert_eq!(
            settings.endpoint().as_str(),
            "https://new-panel.example.com/"
        );
        // Nothing is written until the new address answers.
        assert_eq!(settings.status().revision, Some("r1"));
        assert_eq!(
            written(&path).await.panel_url.as_str(),
            "https://panel.example.com/"
        );

        assert_eq!(settings.trial_succeeded(None).await, Outcome::Applied);
        assert_eq!(
            settings.config().panel_url.as_str(),
            "https://new-panel.example.com/"
        );
        assert_eq!(settings.status().revision, Some("r2"));

        let written = written(&path).await;
        assert_eq!(written.panel_url.as_str(), "https://new-panel.example.com/");
        assert_eq!(written.revision.as_deref(), Some("r2"));
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!previous_path(&path).exists());
    }

    /// An admin's edit made since the last start survives the panel's change.
    #[tokio::test]
    async fn keeps_an_edit_waiting_for_a_restart() {
        let (_dir, path, mut settings) = on_disk(config(Mode::Agent)).await;
        let mut edited = config(Mode::Agent);
        edited.agent.templates_enabled = false;
        edited.save(&path).await.unwrap();

        let mut moved = offer("r2");
        moved.panel_url = Some("https://new-panel.example.com/".into());
        assert_eq!(settings.offer_here(moved, None).await, Outcome::Trying);
        assert_eq!(settings.trial_succeeded(None).await, Outcome::Applied);

        assert!(!written(&path).await.agent.templates_enabled);
    }

    #[tokio::test]
    async fn a_new_listener_is_staged_for_a_restart() {
        let (_dir, path, mut settings) = on_disk(config(Mode::Agent)).await;
        let before = tokio::fs::read(&path).await.unwrap();

        let mut opened = offer("r2");
        opened.listen_addr = Some("127.0.0.1:2116".into());

        assert_eq!(settings.offer_here(opened, None).await, Outcome::Restart);
        assert_eq!(tokio::fs::read(previous_path(&path)).await.unwrap(), before);
        assert_eq!(
            std::fs::metadata(previous_path(&path))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        let written = written(&path).await;
        assert_eq!(written.listen_addr, "127.0.0.1:2116".parse().unwrap());
        assert_eq!(written.revision.as_deref(), Some("r2"));
    }

    /// (tls, listen_addr) in the file, then in the panel's revision.
    #[tokio::test]
    async fn refuses_plain_http_the_admin_did_not_set_and_port_0() {
        let pve = tempfile::tempdir().unwrap();
        Ca::new("PVE Cluster Manager CA")
            .issue(&["pve1"])
            .install(pve.path(), "pve-ssl");

        for (tls, listen_addr, offered_tls, offered_addr, expected) in [
            // Turning HTTPS off, in place or on another address.
            (
                Tls::Proxmox,
                "0.0.0.0:2115",
                Some("off"),
                None,
                Some("plain HTTP"),
            ),
            (
                Tls::Proxmox,
                "0.0.0.0:2115",
                Some("off"),
                Some("198.51.100.7:2115"),
                Some("plain HTTP"),
            ),
            // Moving plain HTTP off loopback, or to another address.
            (
                Tls::Off,
                "127.0.0.1:2115",
                None,
                Some("0.0.0.0:2115"),
                Some("plain HTTP"),
            ),
            (
                Tls::Off,
                "10.0.0.2:2115",
                Some("off"),
                Some("198.51.100.7:2115"),
                Some("plain HTTP"),
            ),
            (
                Tls::Off,
                "127.0.0.1:2115",
                None,
                Some("127.0.0.1:0"),
                Some("no fixed port"),
            ),
            (
                Tls::Proxmox,
                "0.0.0.0:2115",
                None,
                Some("0.0.0.0:0"),
                Some("no fixed port"),
            ),
            // What the admin set stays allowed, and so does loopback.
            (
                Tls::Off,
                "10.0.0.2:2115",
                Some("off"),
                Some("10.0.0.2:2116"),
                None,
            ),
            (
                Tls::Proxmox,
                "0.0.0.0:2115",
                Some("off"),
                Some("127.0.0.1:2115"),
                None,
            ),
            // What the panel sends to an agent at the node's own address.
            (
                Tls::Off,
                "127.0.0.1:2115",
                Some("proxmox"),
                Some("0.0.0.0:2115"),
                None,
            ),
        ] {
            let mut config = config(Mode::Agent);
            config.tls = tls;
            config.listen_addr = listen_addr.parse().unwrap();
            config.agent.pve_local_dir = pve.path().display().to_string();
            let (_dir, path, mut settings) = on_disk(config).await;
            let mut revision = offer("r2");
            revision.tls = offered_tls.map(str::to_owned);
            revision.listen_addr = offered_addr.map(str::to_owned);

            let outcome = settings.offer_here(revision, None).await;

            let case = format!("{tls} {listen_addr} -> {offered_tls:?} {offered_addr:?}");
            match expected {
                Some(expected) => {
                    assert_eq!(outcome, Outcome::Rejected, "{case}");
                    let message = &settings.status().error.unwrap().message;
                    assert!(message.contains(expected), "{case}: {message}");
                    assert_eq!(written(&path).await.tls, tls, "{case}");
                }
                None => assert_eq!(outcome, Outcome::Restart, "{case}"),
            }
        }
    }

    /// An admin who pinned the listener to one address keeps it whatever the
    /// panel asks for, and a plain HTTP one there is the admin's choice.
    #[tokio::test]
    async fn the_admins_bind_address_outlives_a_revision() {
        let mut config = config(Mode::Agent);
        config.agent.bind_address = Some("100.64.0.7".parse().unwrap());
        let (_dir, path, mut settings) = on_disk(config).await;
        let mut opened = offer("r2");
        opened.listen_addr = Some("0.0.0.0:2116".into());

        assert_eq!(settings.offer_here(opened, None).await, Outcome::Restart);
        assert_eq!(
            written(&path).await.listener(),
            "100.64.0.7:2116".parse().unwrap()
        );
    }

    #[tokio::test]
    async fn switching_on_tls_checks_the_certificate_first() {
        let mut config = config(Mode::Agent);
        let pve = tempfile::tempdir().unwrap();
        config.agent.pve_local_dir = pve.path().display().to_string();
        let (_dir, path, mut settings) = on_disk(config).await;

        let mut secured = offer("r2");
        secured.listen_addr = Some("0.0.0.0:2115".into());
        secured.tls = Some("proxmox".into());

        assert_eq!(
            settings.offer_here(secured.clone(), None).await,
            Outcome::Rejected
        );
        let error = settings.status().error.unwrap().clone();
        assert_eq!(error.revision, "r2");
        assert!(error.message.contains("pve-ssl.pem"), "{}", error.message);
        assert_eq!(written(&path).await.tls, Tls::Off);
        assert!(!previous_path(&path).exists());

        assert!(error.retrying);

        // Tried again, but not with every heartbeat.
        Ca::new("PVE Cluster Manager CA")
            .issue(&["pve1"])
            .install(pve.path(), "pve-ssl");
        assert_eq!(
            settings.offer_here(secured.clone(), None).await,
            Outcome::Unchanged
        );
        settings.retry_at = Some(Instant::now());
        assert_eq!(settings.offer_here(secured, None).await, Outcome::Restart);
        assert_eq!(written(&path).await.tls, Tls::Proxmox);
    }

    /// What a revision says doesn't get better with time.
    #[tokio::test]
    async fn a_bad_value_is_refused_for_good() {
        let (_dir, path, mut settings) = on_disk(config(Mode::Agent)).await;
        let mut bad = offer("r2");
        bad.listen_addr = Some("0.0.0.0:0".into());
        assert_eq!(
            settings.offer_here(bad.clone(), None).await,
            Outcome::Rejected
        );
        let error = settings.status().error.unwrap().clone();
        assert!(!error.retrying);

        settings.retry_now();
        assert_eq!(
            settings.offer_here(bad.clone(), None).await,
            Outcome::Unchanged
        );
        // A restart reads the refusal back from disk.
        let mut restarted = Settings::open(path.clone(), written(&path).await).await;
        assert_eq!(restarted.status().error, Some(&error));
        assert_eq!(restarted.offer_here(bad, None).await, Outcome::Unchanged);

        // A new revision is a new attempt.
        let mut again = offer("r3");
        again.listen_addr = Some("127.0.0.1:2116".into());
        assert_eq!(restarted.offer_here(again, None).await, Outcome::Restart);
    }

    #[tokio::test]
    async fn refuses_what_it_cannot_parse_and_says_why() {
        for (field, value, expected) in [
            ("listen_addr", "everywhere", "listen_addr"),
            ("tls", "acme", "tls must be"),
            ("panel_url", "not a url", "panel_url"),
            ("panel_url", "ftp://panel.example.com/", "http or https"),
            // The one in the file is HTTPS.
            ("panel_url", "http://panel.example.com/", "plain HTTP"),
        ] {
            let (_dir, path, mut settings) = on_disk(config(Mode::Agent)).await;
            let before = tokio::fs::read(&path).await.unwrap();
            let mut bad = offer("r2");
            match field {
                "listen_addr" => bad.listen_addr = Some(value.into()),
                "tls" => bad.tls = Some(value.into()),
                _ => bad.panel_url = Some(value.into()),
            }

            assert_eq!(settings.offer_here(bad, None).await, Outcome::Rejected);
            let message = &settings.status().error.unwrap().message;
            assert!(message.contains(expected), "{field}={value}: {message}");
            assert_eq!(tokio::fs::read(&path).await.unwrap(), before);
            assert_eq!(settings.status().revision, Some("r1"));
        }
    }

    #[tokio::test]
    async fn a_relay_refuses_tls() {
        let (_dir, _path, mut settings) = on_disk(config(Mode::Relay)).await;
        let mut secured = offer("r2");
        secured.tls = Some("proxmox".into());

        assert_eq!(settings.offer_here(secured, None).await, Outcome::Rejected);
        assert!(
            settings
                .status()
                .error
                .unwrap()
                .message
                .contains("only valid for an agent")
        );
    }

    #[tokio::test]
    async fn a_later_revision_clears_the_refusal() {
        let (_dir, path, mut settings) = on_disk(config(Mode::Agent)).await;
        let mut bad = offer("r2");
        bad.tls = Some("acme".into());
        assert_eq!(settings.offer_here(bad, None).await, Outcome::Rejected);
        assert!(rejected_path(&path).exists());

        let mut good = offer("r3");
        good.panel_url = Some("https://new-panel.example.com/".into());
        assert_eq!(settings.offer_here(good, None).await, Outcome::Trying);
        assert_eq!(settings.trial_succeeded(None).await, Outcome::Applied);

        assert!(settings.status().error.is_none());
        assert!(!rejected_path(&path).exists());
    }

    #[tokio::test]
    async fn a_restart_waits_for_work_in_progress() {
        let (_dir, path, mut settings) = on_disk(config(Mode::Agent)).await;
        let before = tokio::fs::read(&path).await.unwrap();
        let mut opened = offer("r2");
        opened.listen_addr = Some("127.0.0.1:2116".into());

        assert_eq!(
            settings
                .offer_here(opened.clone(), Some("1 running job".into()))
                .await,
            Outcome::Deferred
        );
        assert_eq!(tokio::fs::read(&path).await.unwrap(), before);
        assert!(!previous_path(&path).exists());

        assert_eq!(settings.offer_here(opened, None).await, Outcome::Restart);
    }

    /// The new settings could not be served: the previous file goes back, the
    /// failure is recorded, and the next start reports it.
    #[tokio::test]
    async fn a_failed_start_restores_the_previous_file() {
        let (_dir, path, mut settings) = on_disk(config(Mode::Agent)).await;
        let before = tokio::fs::read(&path).await.unwrap();
        let mut opened = offer("r2");
        opened.listen_addr = Some("127.0.0.1:2116".into());
        assert_eq!(
            settings.offer_here(opened.clone(), None).await,
            Outcome::Restart
        );

        let failed = written(&path).await;
        let error = roll_back(
            &path,
            &failed,
            Error::Io(std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                "Cannot assign requested address",
            )),
        )
        .await;

        assert!(matches!(error, Error::Restart(_)));
        assert_eq!(tokio::fs::read(&path).await.unwrap(), before);
        assert!(!previous_path(&path).exists());

        let restarted = Settings::open(path.clone(), written(&path).await).await;
        let status = restarted.status();
        assert_eq!(status.revision, Some("r1"));
        let rejected = status.error.unwrap();
        assert_eq!(rejected.revision, "r2");
        assert!(
            rejected.message.contains("Cannot assign requested address"),
            "{}",
            rejected.message
        );

        // And the revision that failed is not tried a second time.
        let mut restarted = restarted;
        assert_eq!(restarted.offer_here(opened, None).await, Outcome::Unchanged);
    }

    /// Without a previous file there is nothing to go back to, and the start
    /// fails the way it always has.
    #[tokio::test]
    async fn a_failed_start_without_a_previous_file_is_an_ordinary_failure() {
        let (_dir, path, _settings) = on_disk(config(Mode::Agent)).await;
        let before = tokio::fs::read(&path).await.unwrap();

        let error = roll_back(
            &path,
            &written(&path).await,
            Error::Configuration("in use".into()),
        )
        .await;

        assert!(matches!(error, Error::Configuration(_)));
        assert_eq!(tokio::fs::read(&path).await.unwrap(), before);
        assert!(!rejected_path(&path).exists());
    }

    #[tokio::test]
    async fn a_clean_start_after_a_switch_discards_the_fallback() {
        let (_dir, path, mut settings) = on_disk(config(Mode::Agent)).await;
        let mut bad = offer("r2");
        bad.tls = Some("acme".into());
        settings.offer_here(bad, None).await;
        let mut opened = offer("r3");
        opened.listen_addr = Some("127.0.0.1:2116".into());
        assert_eq!(settings.offer_here(opened, None).await, Outcome::Restart);

        confirm_start(&path).await;

        assert!(!previous_path(&path).exists());
        assert!(!rejected_path(&path).exists());
        assert_eq!(written(&path).await.revision.as_deref(), Some("r3"));
    }

    /// An ordinary restart, with no switch behind it, keeps the refusal: the
    /// revision it names is still the one the panel would send.
    #[tokio::test]
    async fn an_ordinary_start_keeps_the_refusal() {
        let (_dir, path, mut settings) = on_disk(config(Mode::Agent)).await;
        let mut bad = offer("r2");
        bad.tls = Some("acme".into());
        settings.offer_here(bad, None).await;

        confirm_start(&path).await;

        assert!(rejected_path(&path).exists());
    }

    /// A wrong address must not be the last thing the panel can tell the
    /// agent: after three failed heartbeats they go back to the address in
    /// effect, which hears why. The panel may only be late in moving, so the
    /// new address is tried again later.
    #[tokio::test]
    async fn a_panel_url_that_does_not_answer_is_tried_again_later() {
        let (_dir, path, mut settings) = on_disk(config(Mode::Agent)).await;
        let mut moved = offer("r2");
        moved.panel_url = Some("https://typo.example.com/".into());
        assert_eq!(
            settings.offer_here(moved.clone(), None).await,
            Outcome::Trying
        );

        for _ in 1..TRIAL_ATTEMPTS {
            assert_eq!(
                settings.trial_failed("connection refused").await,
                Outcome::Trying
            );
        }
        assert_eq!(
            settings.trial_failed("connection refused").await,
            Outcome::Rejected
        );

        assert!(!settings.trialing());
        assert_eq!(settings.endpoint().as_str(), "https://panel.example.com/");
        assert_eq!(
            written(&path).await.panel_url.as_str(),
            "https://panel.example.com/"
        );
        let error = settings.status().error.unwrap();
        assert_eq!(error.revision, "r2");
        assert!(
            error.message.contains("typo.example.com"),
            "{}",
            error.message
        );
        assert!(error.retrying);
        assert!(!rejected_path(&path).exists());

        // One try each time, or the old address would hear nothing for three
        // minutes in every fifteen.
        assert_eq!(
            settings.offer_here(moved.clone(), None).await,
            Outcome::Unchanged
        );
        settings.retry_at = Some(Instant::now());
        assert_eq!(settings.offer_here(moved, None).await, Outcome::Trying);
        assert_eq!(
            settings.trial_failed("connection refused").await,
            Outcome::Rejected
        );
        assert!(settings.retry_at.is_some_and(|at| at > Instant::now()));
    }
}
