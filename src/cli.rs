use std::{net::IpAddr, path::PathBuf, sync::Arc, time::Duration};

use clap::{Parser, Subcommand};
use tokio::{net::TcpListener, sync::watch};
use tracing::info;

use crate::{
    Error, Result, api,
    config::{Config, Mode, Tls},
    guest_networks::GuestNetworks,
    panel::{
        check_in::CheckIns,
        enrollment, heartbeat, identity,
        settings::{self, Settings},
    },
    port_forwards,
    protocol::ReplayGuard,
    server::{self, Gate, PlainListener},
    templates,
    tls::{self, Certificates, TlsListener},
};

#[derive(Debug, Parser)]
#[command(name = "anchor", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the Anchor daemon.
    Serve {
        #[arg(short, long, default_value = "/etc/anchor/anchor.toml")]
        config: PathBuf,
    },
    /// Exchange a panel token for this installation's credentials.
    ///
    /// Works with both kinds of token: one issued for an Anchor the panel
    /// already has a row for, and an enrollment key that admits a machine the
    /// panel has never seen. The panel tells them apart; nothing here has to.
    Enroll {
        #[arg(long)]
        panel_url: url::Url,
        #[arg(long)]
        token: String,
        /// What this installation is going to run as. Only consulted when the
        /// token is an enrollment key -- otherwise the panel already knows.
        #[arg(long, value_enum, default_value_t = Mode::Agent)]
        mode: Mode,
        #[arg(short, long, default_value = "/etc/anchor/anchor.toml")]
        config: PathBuf,
        /// The panel's identity key: `sha256:<64 hex digits>`, as the panel's
        /// enrollment command and `convoy panel-key` give it. Every reply from
        /// the panel has to be signed with this key. `first-use` pins the key
        /// the panel presents, for a link that never leaves the host.
        #[arg(long, value_name = "sha256:<hex>|first-use")]
        panel_key: Option<String>,
        /// Accept any certificate from the panel. Anyone on the network path
        /// can then read the token, the installation secret in the panel's
        /// reply, and all later traffic. Replies still have to be signed with
        /// the panel's key.
        #[arg(long)]
        insecure_skip_tls_verify: bool,
        /// Deprecated, replaced by --panel-key: the SHA-256 of a panel
        /// certificate no public CA issued.
        #[arg(long, hide = true)]
        panel_tls_sha256: Option<String>,
        /// Listen only on this address of the node, such as its Tailscale
        /// address, instead of on every address. The panel has to reach the
        /// node there. Written as `agent.bind_address`, which the panel never
        /// changes and enrolling again keeps.
        #[arg(long, value_name = "IP")]
        bind_address: Option<IpAddr>,
    },
    /// Pin the panel's identity key on an enrolled host, without a token or a
    /// new enrollment.
    ///
    /// Fetches the panel's identity from the configured panel_url, checks it
    /// against the fingerprint, and writes the key and the certificates the
    /// panel vouches for to the configuration. A running Anchor uses them from
    /// its next heartbeat.
    PinPanelKey {
        /// `sha256:<64 hex digits>`, as `convoy panel-key` prints it, or
        /// `first-use` to pin the key the panel presents when none is pinned
        /// yet.
        #[arg(value_name = "sha256:<hex>|first-use")]
        key: String,
        #[arg(short, long, default_value = "/etc/anchor/anchor.toml")]
        config: PathBuf,
    },
    /// Validate a configuration file without starting Anchor.
    Validate {
        #[arg(short, long, default_value = "/etc/anchor/anchor.toml")]
        config: PathBuf,
    },
    /// Check a running Anchor health endpoint.
    Health {
        #[arg(long, default_value = "http://127.0.0.1:2115/health")]
        url: url::Url,
    },
}

pub async fn run() -> Result<()> {
    tls::install_default_provider();

    match Cli::parse().command.unwrap_or(Command::Serve {
        config: PathBuf::from("/etc/anchor/anchor.toml"),
    }) {
        Command::Serve { config } => serve(config).await,
        Command::Enroll {
            panel_url,
            token,
            mode,
            config,
            panel_key,
            insecure_skip_tls_verify,
            panel_tls_sha256,
            bind_address,
        } => {
            if panel_tls_sha256.is_some() {
                eprintln!(
                    "warning: --panel-tls-sha256 is deprecated and will be removed in the next release. Use \
                     --panel-key with the fingerprint `convoy panel-key` prints on the panel"
                );
            }
            let trust = enrollment::PanelTrustOptions {
                panel_key,
                tls_verify: !insecure_skip_tls_verify,
                panel_tls_sha256,
            };
            enrollment::enroll(panel_url, token, mode, config, trust, bind_address).await
        }
        Command::PinPanelKey { key, config } => identity::pin_panel_key(&config, &key).await,
        Command::Validate { config } => {
            Config::load(&config).await?;
            info!(path = %config.display(), "configuration is valid");
            Ok(())
        }
        Command::Health { url } => {
            let response = reqwest::get(url).await?;
            if !response.status().is_success() {
                return Err(Error::Health(response.status()));
            }
            Ok(())
        }
    }
}

async fn serve(path: PathBuf) -> Result<()> {
    let config = Config::load(&path).await?;
    let listener = match bind(&config).await {
        Ok(listener) => listener,
        Err(error) => return Err(settings::roll_back(&path, &config, error).await),
    };
    settings::confirm_start(&path).await;
    if !config.tls_verify {
        // Every start, so it is in the journal for as long as it is true.
        tracing::warn!(
            panel_url = %config.panel_url,
            "tls_verify = false: Anchor accepts any certificate from the panel, so anyone on the network path can read its traffic to the panel. {} Remove tls_verify from anchor.toml to check the panel's certificate again",
            if config.pinned_key().is_some() {
                "Replies are still checked against the pinned panel key."
            } else {
                "No panel key is pinned either, so nothing checks that the replies come from the panel."
            }
        );
    }
    if config.is_limited_to_loopback() {
        tracing::warn!(
            "tls = \"off\": Anchor serves plain HTTP on {} only, for a proxy on this host, and not on {} as listen_addr says. For a proxy on another machine, set bind_address under [agent] in anchor.toml to the address it connects to",
            config.listener(),
            config.listen_addr
        );
    }
    info!(
        mode = %config.mode,
        address = %config.listener(),
        tls = %config.tls,
        "Anchor is ready"
    );

    let config = Arc::new(config);
    let (check_ins, requested) = CheckIns::channel();
    let guest_networks = GuestNetworks::open(Arc::clone(&config)).await;
    let (router, jobs) = api::build(
        Arc::clone(&config),
        ReplayGuard::from_environment(),
        check_ins,
        guest_networks.clone(),
    );
    // Template jobs do not survive a restart, so a job directory still in the
    // scratch directory is an orphaned partial download on the dump volume.
    jobs.sweep_temp_dir().await;
    // Same reasoning for exports, which are larger still: the registry that
    // made them reachable is gone, so whatever is left is unreachable.
    jobs.artifacts().clear_root().await;
    // A restore that was under way when Anchor was killed left its guest.
    let unfinished = tokio::spawn(templates::unfinished::clean_up(
        Arc::clone(&config),
        templates::unfinished::records(&config).await,
    ));
    // Nothing else deletes an artifact whose migration failed before the panel
    // got as far as `Discard`.
    let sweeper = tokio::spawn(jobs.artifacts().clone().run_sweeper());
    // Forwards are kernel state and do not survive a reboot, nor a flush of
    // the ruleset. Put back in the background, so a failing `nft` never holds
    // up the listener, and kept there.
    let forwards = tokio::spawn(port_forwards::keep_applied(Arc::clone(&config)));
    let blocks = guest_networks
        .clone()
        .map(|guest_networks| tokio::spawn(guest_networks.keep_applied()));

    let certificates = match &listener {
        Bound::Plain(_) => None,
        Bound::Tls(_, certificates) => Some(Arc::clone(certificates)),
    };
    tls::log_unused(
        certificates
            .as_ref()
            .and_then(|certificates| certificates.unused())
            .as_deref(),
    );

    let node = heartbeat::Node {
        certificates,
        guest_networks,
    };

    // The heartbeat only returns when the panel's settings need a restart.
    let settings = Settings::open(path, (*config).clone()).await;
    let (restart, restarting) = watch::channel(false);
    let heartbeat = tokio::spawn({
        let jobs = jobs.clone();
        async move {
            heartbeat::run(settings, jobs, node, requested).await;
            let _ = restart.send(true);
        }
    });

    // Set once a stop has begun, for whatever reason.
    let (stopping, stopped) = watch::channel(false);
    let stop = {
        let restarting = restarting.clone();
        async move {
            tokio::select! {
                () = shutdown_signal() => {},
                () = restart_requested(restarting) => {},
            }
            let _ = stopping.send(true);
        }
    };
    // Jobs are canceled the moment a stop begins, alongside the requests in
    // flight rather than after them, so vzdump and qmrestore have the whole
    // of their grace to unlock and clean up inside the unit's TimeoutStopSec.
    let closing = {
        let jobs = jobs.clone();
        let mut stopped = stopped.clone();
        tokio::spawn(async move {
            if stopped.wait_for(|stopping| *stopping).await.is_ok() {
                jobs.close(JOB_SHUTDOWN_GRACE).await;
            }
        })
    };
    // Stopping waits for requests in flight, but not forever: an artifact
    // download can run for hours, and the destination resumes it.
    let deadline = {
        let mut stopped = stopped.clone();
        async move {
            if stopped.wait_for(|stopping| *stopping).await.is_err() {
                std::future::pending::<()>().await;
            }
            tokio::time::sleep(REQUEST_GRACE).await;
        }
    };

    let served = async {
        match listener {
            Bound::Plain(listener) => server::serve(listener, router, stop).await,
            Bound::Tls(listener, certificates) => {
                let reload = tokio::spawn(certificates.keep_fresh());
                let served = server::serve(listener, router, stop).await;
                reload.abort();
                served
            }
        }
    };
    tokio::select! {
        served = served => served?,
        () = deadline => tracing::warn!("requests were still in flight; stopping anyway"),
    }
    heartbeat.abort();
    sweeper.abort();
    forwards.abort();
    unfinished.abort();
    if let Some(blocks) = blocks {
        blocks.abort();
    }

    // Jobs outlive the listener. Their canceling is what lets vzdump and
    // qmrestore unlock and clean up before the process goes.
    let _ = closing.await;

    if *restarting.borrow() {
        // Exiting non-zero is the request: systemd's `Restart=on-failure` and
        // Docker's `unless-stopped` both start Anchor again, with the new file.
        return Err(Error::Restart(
            "restarting to apply the panel's new settings".into(),
        ));
    }

    Ok(())
}

/// How long a stop waits for canceled jobs to clean up. Past
/// `TERMINATE_GRACE`, so a tool that ignores SIGTERM is killed before this
/// runs out, and inside the unit's `TimeoutStopSec`.
const JOB_SHUTDOWN_GRACE: Duration = Duration::from_secs(150);

/// How long a stop waits for requests in flight.
const REQUEST_GRACE: Duration = Duration::from_secs(30);

enum Bound {
    Plain(PlainListener),
    Tls(TlsListener, Arc<Certificates>),
}

/// Bind the listener `config` asks for. The certificate is loaded first: it
/// has no side effects, and its error says more than a bind would.
async fn bind(config: &Config) -> Result<Bound> {
    let gate = Gate::new();
    match config.tls {
        Tls::Off => Ok(Bound::Plain(PlainListener::new(
            TcpListener::bind(config.listener()).await?,
            gate,
        ))),
        Tls::Proxmox => {
            let certificates = Certificates::load(&config.agent.pve_local_dir).await?;
            let server_config = Arc::new(certificates.server_config()?);
            let listener = TcpListener::bind(config.listener()).await?;
            Ok(Bound::Tls(
                TlsListener::new(listener, server_config, gate)?,
                certificates,
            ))
        }
    }
}

/// Resolves once the heartbeat has asked for a restart. Never resolves if the
/// heartbeat task ends without asking: that must not read as a request to stop.
async fn restart_requested(mut restarting: watch::Receiver<bool>) {
    if restarting.wait_for(|restart| *restart).await.is_err() {
        std::future::pending::<()>().await;
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install termination handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        panel::settings::{previous_path, rejected_path, testing::config},
        port_forwards::{PortForwards, testing::FakeNft},
    };

    /// The settings a restart was meant to apply, written the way the
    /// heartbeat writes them: the old file kept beside the new one.
    async fn switched(new: Config) -> (tempfile::TempDir, PathBuf, Vec<u8>) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anchor.toml");
        let mut old = config(Mode::Agent);
        old.listen_addr = "127.0.0.1:0".parse().unwrap();
        old.save(&previous_path(&path)).await.unwrap();
        new.save(&path).await.unwrap();
        let previous = std::fs::read(previous_path(&path)).unwrap();

        (dir, path, previous)
    }

    #[tokio::test]
    async fn an_address_in_use_puts_the_previous_settings_back() {
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut new = config(Mode::Agent);
        new.listen_addr = taken.local_addr().unwrap();
        new.revision = Some("r2".into());
        let (_dir, path, previous) = switched(new).await;

        let error = serve(path.clone()).await.unwrap_err();

        assert!(matches!(error, Error::Restart(_)), "{error}");
        assert_eq!(std::fs::read(&path).unwrap(), previous);
        assert!(!previous_path(&path).exists());
        let rejected: serde_json::Value =
            serde_json::from_slice(&std::fs::read(rejected_path(&path)).unwrap()).unwrap();
        assert_eq!(rejected["revision"], "r2");
        assert!(rejected["message"].as_str().unwrap().contains("in use"));
    }

    #[tokio::test]
    async fn a_certificate_that_will_not_load_puts_the_previous_settings_back() {
        let pve = tempfile::tempdir().unwrap();
        let mut new = config(Mode::Agent);
        new.listen_addr = "127.0.0.1:0".parse().unwrap();
        new.tls = Tls::Proxmox;
        new.agent.pve_local_dir = pve.path().display().to_string();
        new.revision = Some("r2".into());
        let (_dir, path, previous) = switched(new).await;

        let error = serve(path.clone()).await.unwrap_err();

        assert!(matches!(error, Error::Restart(_)), "{error}");
        assert_eq!(std::fs::read(&path).unwrap(), previous);
        let rejected: serde_json::Value =
            serde_json::from_slice(&std::fs::read(rejected_path(&path)).unwrap()).unwrap();
        assert_eq!(rejected["revision"], "r2");
        assert!(
            rejected["message"]
                .as_str()
                .unwrap()
                .contains("pve-ssl.pem")
        );
    }

    /// Without a previous file this is not a change going wrong, and nothing
    /// is touched.
    #[tokio::test]
    async fn an_ordinary_bind_failure_is_reported_as_it_was() {
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anchor.toml");
        let mut config = config(Mode::Agent);
        config.listen_addr = taken.local_addr().unwrap();
        config.save(&path).await.unwrap();
        let before = std::fs::read(&path).unwrap();

        let error = serve(path.clone()).await.unwrap_err();

        assert!(matches!(error, Error::Io(_)), "{error}");
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(!rejected_path(&path).exists());
    }

    /// nftables rules are gone after a reboot, so a start puts back the last
    /// set the panel sent.
    #[tokio::test]
    async fn startup_puts_the_saved_port_forwards_back() {
        let nft = FakeNft::recording();
        let body = br#"{"forwards":[{"protocol":"tcp","port":20022,"destination":"10.98.0.5","destination_port":22}]}"#;
        std::fs::create_dir_all(nft.state_path().parent().unwrap()).unwrap();
        std::fs::write(nft.state_path(), body).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anchor.toml");
        let mut config = config(Mode::Agent);
        config.listen_addr = "127.0.0.1:0".parse().unwrap();
        // Nothing listens here, so the heartbeat fails straight away.
        config.panel_url = url::Url::parse("http://127.0.0.1:9/").unwrap();
        config.agent.template_temp_dir = dir.path().join("tmp").display().to_string();
        config.agent.export_dir = dir.path().join("exports").display().to_string();
        nft.configure(&mut config.agent);
        config.save(&path).await.unwrap();

        let serving = tokio::spawn(serve(path));
        let scripts = tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                let scripts = nft.scripts();
                if !scripts.is_empty() {
                    break scripts;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the saved forwards are applied at startup");
        serving.abort();

        assert_eq!(scripts, [PortForwards::parse(body).unwrap().render()]);
    }

    /// A saved set nft refuses is logged, and Anchor serves regardless.
    #[tokio::test]
    async fn a_failed_restore_does_not_stop_startup() {
        let nft = FakeNft::failing();
        std::fs::create_dir_all(nft.state_path().parent().unwrap()).unwrap();
        std::fs::write(nft.state_path(), br#"{"forwards":[]}"#).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anchor.toml");
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = taken.local_addr().unwrap();
        drop(taken);
        let mut config = config(Mode::Agent);
        config.listen_addr = address;
        config.panel_url = url::Url::parse("http://127.0.0.1:9/").unwrap();
        config.agent.template_temp_dir = dir.path().join("tmp").display().to_string();
        config.agent.export_dir = dir.path().join("exports").display().to_string();
        nft.configure(&mut config.agent);
        config.save(&path).await.unwrap();

        let serving = tokio::spawn(serve(path));
        let healthy = tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                if let Ok(response) = reqwest::get(format!("http://{address}/health")).await
                    && response.status().is_success()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        serving.abort();

        assert!(
            healthy.is_ok(),
            "Anchor did not serve after a failed restore"
        );
    }
}
