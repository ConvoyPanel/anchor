use std::{
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
    time::Duration,
};

use clap::{Parser, Subcommand};
use tokio::{net::TcpListener, sync::watch};
use tracing::info;

use crate::{
    Error, Result, api,
    config::{Config, Mode, Tls},
    guest_networks::GuestNetworks,
    panel::{
        check_in::CheckIns,
        contact::Contact,
        enrollment, heartbeat, identity, report,
        service::Systemd,
        settings::{self, Settings},
    },
    port_forwards,
    protocol::ReplayGuard,
    server::{self, Gate, PlainListener},
    status, templates,
    tls::{self, Certificates, TlsListener},
};

/// Anchor connects this machine to a Convoy panel. On a Proxmox node it is the
/// agent the panel manages the node through. On any other machine it is a relay
/// that carries consoles.
#[derive(Debug, Parser)]
#[command(
    name = "anchor",
    version,
    about = "Connects this machine to a Convoy panel",
    long_about,
    after_help = "To connect a machine, run the `anchor enroll` command Convoy shows when you add a node or a relay.\n\
                  `anchor status` shows whether it works. The service is anchor.service, and its log is `journalctl -u anchor`."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

const ENROLL_EXAMPLES: &str = "\
Examples:
  Connect a Proxmox node. Convoy shows this command, filled in, when you add a
  node and on the node's Settings page:
    anchor enroll --panel-url https://panel.example.com \\
      --token 'the token from Convoy' --panel-key sha256:<64 hex digits>

  Connect a node the panel reaches over Tailscale only:
    anchor enroll --bind-address 100.64.0.7 --panel-url ... --token ... --panel-key ...

  Connect a relay, on a machine that isn't a Proxmox node:
    anchor enroll --mode relay --panel-url ... --token ... --panel-key ...";

#[derive(Debug, Subcommand)]
enum Command {
    /// Run Anchor. anchor.service does this.
    Serve {
        /// Anchor's configuration file.
        #[arg(short, long, default_value = CONFIG)]
        config: PathBuf,
    },
    /// Connect this machine to a panel.
    ///
    /// Trades the token for this machine's own credentials, writes them to the
    /// configuration file, and starts Anchor. Run it again with a new token to
    /// connect to another panel or to replace the credentials. The settings
    /// under [agent] in the file are kept.
    #[command(after_help = ENROLL_EXAMPLES)]
    Enroll {
        /// The panel's address, as you open it in a browser.
        #[arg(long, value_name = "URL", value_parser = panel_address)]
        panel_url: url::Url,
        /// The token in the command Convoy shows. It works once and expires.
        #[arg(long, value_parser = enrollment_token)]
        token: String,
        /// What this machine is: a Proxmox node (agent), or a relay for
        /// consoles.
        #[arg(long, value_enum, default_value_t = Mode::Agent)]
        mode: Mode,
        /// Where to write the configuration.
        #[arg(short, long, default_value = CONFIG)]
        config: PathBuf,
        /// The fingerprint of the panel's key, as Convoy's command and `convoy
        /// panel-key` on the panel give it. Every reply from the panel has to
        /// be signed with this key. `first-use` takes the key the panel
        /// presents, for a link that never leaves the host.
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
    /// Trust the panel's key on a machine that is already connected.
    ///
    /// For a node enrolled before panels had a key, or after the panel's key
    /// was replaced. Needs no token. Anchor uses the key from its next
    /// heartbeat, without a restart.
    PinPanelKey {
        /// `sha256:<64 hex digits>`, as `convoy panel-key` prints it on the
        /// panel, or `first-use` to take the key the panel presents when none
        /// is pinned yet.
        #[arg(value_name = "sha256:<hex>|first-use")]
        key: String,
        /// Anchor's configuration file.
        #[arg(short, long, default_value = CONFIG)]
        config: PathBuf,
    },
    /// Check the configuration file without starting Anchor.
    Validate {
        /// Anchor's configuration file.
        #[arg(short, long, default_value = CONFIG)]
        config: PathBuf,
    },
    /// Show how the Anchor on this machine is doing.
    ///
    /// The panel it is enrolled at and when that last answered, the address it
    /// listens on, whether Proxmox answers it, the port forwards, and the
    /// version. Exits non-zero when something is wrong.
    Status {
        /// Anchor's configuration file.
        #[arg(short, long, default_value = CONFIG)]
        config: PathBuf,
    },
    /// Check that Anchor is running and answers.
    ///
    /// Asks it at the address in the configuration file, over HTTPS if it
    /// serves that. Exits non-zero when it doesn't answer.
    Health {
        /// Anchor's configuration file.
        #[arg(short, long, default_value = CONFIG)]
        config: PathBuf,
        /// Ask at this address instead, without reading the configuration.
        #[arg(long, conflicts_with = "config")]
        url: Option<url::Url>,
    },
}

const CONFIG: &str = "/etc/anchor/anchor.toml";

/// `--panel-url`: the panel's scheme, host and port. Whatever page of it the
/// admin had open when they copied the address doesn't matter.
fn panel_address(text: &str) -> std::result::Result<url::Url, String> {
    let mut url = url::Url::parse(text.trim())
        .ok()
        .filter(|url| matches!(url.scheme(), "http" | "https") && url.host().is_some())
        .ok_or("it has to start with https://, as in https://panel.example.com")?;
    url.set_path("/");
    url.set_query(None);
    url.set_fragment(None);
    let _ = url.set_username("");
    let _ = url.set_password(None);

    Ok(url)
}

/// `--token`. An empty one is what a shell makes of an unset variable, and the
/// panel's answer to it would be about the token's form.
fn enrollment_token(text: &str) -> std::result::Result<String, String> {
    match text.trim() {
        "" => Err("it is empty. Copy the whole command from Convoy".into()),
        token => Ok(token.to_owned()),
    }
}

/// An agent's enrollment writes under /etc, runs `pveum` and starts a service.
/// Without root it would only find out after it used up the token.
fn require_root() -> Result<()> {
    // SAFETY: geteuid(2) takes nothing and can't fail.
    if unsafe { libc::geteuid() } == 0 {
        return Ok(());
    }

    Err(Error::Enrollment(
        "run this as root, or with sudo. Nothing was changed".into(),
    ))
}

fn done((): ()) -> ExitCode {
    ExitCode::SUCCESS
}

pub async fn run() -> Result<ExitCode> {
    tls::install_default_provider();

    match Cli::parse().command.unwrap_or(Command::Serve {
        config: PathBuf::from(CONFIG),
    }) {
        Command::Serve { config } => serve(config).await.map(done),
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
            // A relay enrolls as the user its container runs as.
            if mode == Mode::Agent {
                require_root()?;
            }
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
            enrollment::enroll(panel_url, token, mode, config, trust, bind_address)
                .await
                .map(done)
        }
        Command::PinPanelKey { key, config } => {
            identity::pin_panel_key(&config, &key).await.map(done)
        }
        Command::Validate { config } => {
            Config::load(&config).await?;
            println!("{} is valid", config.display());
            Ok(ExitCode::SUCCESS)
        }
        Command::Status { config } => {
            let config = Config::load(&config).await?;
            let name = match config.mode {
                Mode::Agent => report::node_name(Path::new(&config.agent.pve_local_dir)).await,
                Mode::Relay => None,
            };
            let summary = status::summary(&config, name.as_deref(), &Systemd).await;
            for line in &summary.lines {
                println!("{line}");
            }
            Ok(if summary.healthy {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        Command::Health { config, url } => {
            let (url, client) = match url {
                Some(url) => (url, reqwest::Client::builder().no_proxy()),
                None => {
                    let (base, client) = status::local(&Config::load(&config).await?)?;
                    (base.join("health").expect("a relative path joins"), client)
                }
            };
            status::health(client, &url).await?;
            println!("Anchor answers at {url}");
            Ok(ExitCode::SUCCESS)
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
    let contact = Arc::new(Contact::default());
    let (router, jobs) = api::build(
        Arc::clone(&config),
        ReplayGuard::from_environment(),
        check_ins,
        guest_networks.clone(),
        Arc::clone(&contact),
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
    // And an export left its guest locked.
    let cut_off = tokio::spawn(templates::cut_off::clean_up(
        Arc::clone(&config),
        templates::cut_off::records(&config).await,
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
        name: match config.mode {
            Mode::Agent => report::node_name(Path::new(&config.agent.pve_local_dir)).await,
            Mode::Relay => None,
        },
        contact,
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
    cut_off.abort();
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
            listen(config.listener()).await?,
            gate,
        ))),
        Tls::Proxmox => {
            let certificates = Certificates::load(&config.agent.pve_local_dir).await?;
            let server_config = Arc::new(certificates.server_config()?);
            let listener = listen(config.listener()).await?;
            Ok(Bound::Tls(
                TlsListener::new(listener, server_config, gate)?,
                certificates,
            ))
        }
    }
}

/// Bind `address`, with an error that says which one it was.
async fn listen(address: SocketAddr) -> std::io::Result<TcpListener> {
    TcpListener::bind(address).await.map_err(|error| {
        std::io::Error::new(
            error.kind(),
            format!("could not listen on {address}: {error}"),
        )
    })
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
    use std::collections::BTreeMap;

    use clap::CommandFactory;
    use clap_complete::Shell;

    use super::*;
    use crate::{
        panel::settings::{previous_path, rejected_path, testing::config},
        port_forwards::{PortForwards, testing::FakeNft},
    };

    #[test]
    fn the_command_line_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn takes_the_panels_address_from_any_of_its_pages() {
        for (typed, used) in [
            ("https://panel.example.com", "https://panel.example.com/"),
            (
                "https://panel.example.com/admin/nodes?page=2#x",
                "https://panel.example.com/",
            ),
            (" https://203.0.113.7:8443/ ", "https://203.0.113.7:8443/"),
            ("http://web:8081", "http://web:8081/"),
        ] {
            assert_eq!(panel_address(typed).unwrap().as_str(), used);
        }
        for wrong in ["panel.example.com", "panel.example.com:8443", "ftp://x", ""] {
            assert!(panel_address(wrong).unwrap_err().contains("https://"));
        }

        assert_eq!(enrollment_token(" abc\n").unwrap(), "abc");
        assert!(enrollment_token(" ").is_err());
    }

    /// The man page of `command` and of each of its own, by file name.
    fn man_pages(command: &clap::Command, pages: &mut BTreeMap<String, Vec<u8>>) {
        for subcommand in command.get_subcommands().filter(|one| !one.is_hide_set()) {
            man_pages(subcommand, pages);
        }

        // Without the version, or a release would change every page.
        let page = clap_mangen::Man::new(command.clone().version(None::<&'static str>)).source("");
        let mut text = Vec::new();
        page.render(&mut text).unwrap();
        let text = String::from_utf8(text)
            .unwrap()
            .replace(".SH EXTRA\n", ".SH NOTES\n");
        pages.insert(format!("man/{}", page.get_filename()), text.into());
    }

    /// The package has a man page for each command, and completions for three
    /// shells. This writes them again when the command line changed, and fails
    /// so that they are committed with it.
    #[test]
    fn the_man_pages_and_completions_are_up_to_date() {
        let mut command = Cli::command().disable_help_subcommand(true);
        command.build();
        let mut expected = BTreeMap::new();
        man_pages(&command, &mut expected);
        for (shell, name) in [
            (Shell::Bash, "completions/anchor.bash"),
            (Shell::Fish, "completions/anchor.fish"),
            (Shell::Zsh, "completions/_anchor"),
        ] {
            let mut script = Vec::new();
            clap_complete::generate(shell, &mut Cli::command(), "anchor", &mut script);
            expected.insert(name.to_owned(), script);
        }

        let packaging = Path::new(env!("CARGO_MANIFEST_DIR")).join("packaging");
        let mut stale = Vec::new();
        for (name, contents) in &expected {
            let path = packaging.join(name);
            if std::fs::read(&path).ok().as_ref() != Some(contents) {
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(&path, contents).unwrap();
                stale.push(name.clone());
            }
        }
        for folder in ["man", "completions"] {
            for entry in std::fs::read_dir(packaging.join(folder)).unwrap() {
                let entry = entry.unwrap();
                let name = format!("{folder}/{}", entry.file_name().to_string_lossy());
                if !expected.contains_key(&name) {
                    std::fs::remove_file(entry.path()).unwrap();
                    stale.push(name);
                }
            }
        }

        assert!(
            stale.is_empty(),
            "written again, commit them: {}",
            stale.join(", ")
        );
    }

    /// `cargo deb` only runs for a release.
    #[test]
    fn everything_the_package_takes_from_the_repository_is_there() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let manifest: toml::Value =
            toml::from_str(&std::fs::read_to_string(root.join("Cargo.toml")).unwrap()).unwrap();
        let assets = manifest["package"]["metadata"]["deb"]["assets"]
            .as_array()
            .unwrap();

        for asset in assets {
            let source = asset[0].as_str().unwrap();
            if source.starts_with("target/") {
                continue;
            }
            let source = root.join(source);
            let there = match source.file_name().and_then(|name| name.to_str()) {
                Some(name) if name.starts_with('*') => source
                    .parent()
                    .unwrap()
                    .read_dir()
                    .is_ok_and(|mut entries| entries.next().is_some()),
                _ => source.is_file(),
            };
            assert!(there, "{}", source.display());
        }
    }

    /// Over HTTPS with the node's certificate, which nothing else on the host
    /// trusts, and over plain HTTP.
    #[tokio::test]
    async fn health_asks_where_the_configuration_says() {
        tls::install_default_provider();
        let router = || axum::Router::new().route("/health", axum::routing::get(|| async { "ok" }));
        let pve = tempfile::tempdir().unwrap();
        let leaf = tls::testing::Ca::new("PVE Cluster Manager CA").issue(&["pve1"]);
        leaf.install(pve.path(), "pve-ssl");
        let mut secure = config(Mode::Agent);
        secure.tls = Tls::Proxmox;
        secure.agent.pve_local_dir = pve.path().display().to_string();
        secure.listen_addr = SocketAddr::new(
            std::net::Ipv4Addr::UNSPECIFIED.into(),
            tls::testing::serve_https(&leaf, router()).await.port(),
        );

        let ask = async |config: &Config| {
            let (base, client) = status::local(config).unwrap();
            let url = base.join("health").unwrap();
            status::health(client, &url).await.map(|()| url)
        };

        let url = ask(&secure).await.unwrap();
        assert_eq!(url.scheme(), "https");
        assert_eq!(url.host_str(), Some("127.0.0.1"));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut plain = config(Mode::Agent);
        plain.listen_addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router()).await.unwrap() });
        assert_eq!(ask(&plain).await.unwrap().scheme(), "http");

        plain.listen_addr = "127.0.0.1:9".parse().unwrap();
        let error = ask(&plain).await.unwrap_err();
        assert!(error.to_string().contains("http://127.0.0.1:9"), "{error}");
    }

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
