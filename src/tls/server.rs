use std::{
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::Duration,
};

use rustls::{
    RootCertStore, ServerConfig,
    client::verify_server_name,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
    server::{ClientHello, ParsedCertificate, ResolvesServerCert},
    sign::CertifiedKey,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::mpsc,
    task::JoinHandle,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

use super::provider;
use crate::{
    error::{Error, Result},
    server::{Gate, Gated, pause_after},
};

/// How often the certificate is read again. An ACME renewal lands well before
/// the old certificate expires, so the hour this can lag behind costs nothing,
/// and it saves restarting Anchor whenever pveproxy gets a new certificate.
const RELOAD_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// A client that opens a connection and never finishes the handshake would
/// otherwise hold its task and socket for as long as it liked.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// The certificates of this node that Anchor presents.
#[derive(Clone, Debug)]
pub struct NodeCertificates {
    /// `pve-ssl.pem`, which the cluster CA signed when the node joined. The
    /// panel holds that CA, so whoever it sends here can verify it, at any
    /// address.
    cluster: Arc<CertifiedKey>,
    /// `pveproxy-ssl.pem`, which an admin uploaded or ACME issued, if a public
    /// CA vouches for it. Verified by name, so it is presented only to a
    /// client that asked for a name in it.
    public: Option<Arc<CertifiedKey>>,
    /// Why there is a `pveproxy-ssl.pem` that isn't presented.
    unused: Option<String>,
}

impl NodeCertificates {
    fn for_name(&self, name: Option<&str>) -> &Arc<CertifiedKey> {
        self.public
            .as_ref()
            .filter(|key| {
                name.is_some_and(|name| {
                    key.cert
                        .first()
                        .is_some_and(|leaf| is_issued_for(leaf, name))
                })
            })
            .unwrap_or(&self.cluster)
    }

    fn same_as(&self, other: &Self) -> bool {
        self.cluster.cert == other.cluster.cert
            && self.public.as_ref().map(|key| &key.cert)
                == other.public.as_ref().map(|key| &key.cert)
    }
}

/// Which of the node's certificates one is, as the heartbeat reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CertificateKind {
    Cluster,
    Public,
}

/// One certificate this agent presents.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Presented {
    pub kind: CertificateKind,
    /// SHA-256 of the certificate's DER, 64 lowercase hex digits.
    pub sha256: String,
}

/// Read this node's certificates and keys from `dir`, normally
/// `/etc/pve/local`.
///
/// The cluster's own certificate is always there and is what everybody gets
/// by default. An uploaded one is left out unless a public CA vouches for it:
/// nothing that connects here could verify a certificate from a company's own
/// CA, or one that has expired.
pub async fn load_proxmox_certificate(dir: &Path) -> Result<NodeCertificates> {
    load_with(dir, super::public_roots).await
}

async fn load_with(dir: &Path, roots: fn() -> RootCertStore) -> Result<NodeCertificates> {
    let cluster = read_pair(dir, "pve-ssl").await;
    let uploaded = if exists(&dir.join("pveproxy-ssl.pem")).await
        && exists(&dir.join("pveproxy-ssl.key")).await
    {
        Some(
            read_pair(dir, "pveproxy-ssl")
                .await
                .map_err(|error| error.to_string())
                .and_then(|key| match super::verify_chain(&key.cert, roots()) {
                    Ok(()) => Ok(key),
                    Err(error) => Err(format!(
                        "no public CA vouches for {}: {error}",
                        dir.join("pveproxy-ssl.pem").display()
                    )),
                }),
        )
    } else {
        None
    };
    let (public, unused) = match uploaded {
        None => (None, None),
        Some(Ok(key)) => (Some(key), None),
        Some(Err(reason)) => (None, Some(reason)),
    };

    Ok(match (cluster, public) {
        (Ok(cluster), public) => NodeCertificates {
            cluster,
            public,
            unused,
        },
        (Err(error), Some(public)) => {
            tracing::warn!(%error, "serving only the uploaded certificate");
            NodeCertificates {
                cluster: Arc::clone(&public),
                public: Some(public),
                unused,
            }
        }
        (Err(error), None) => return Err(error),
    })
}

/// Read `<name>.pem` and `<name>.key` in `dir`.
async fn read_pair(dir: &Path, name: &str) -> Result<Arc<CertifiedKey>> {
    let cert_path = dir.join(format!("{name}.pem"));
    let key_path = dir.join(format!("{name}.key"));
    let cert_pem = read(&cert_path).await?;
    let key_pem = read(&key_path).await?;

    let chain = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|error| Error::Tls(format!("could not read {}: {error}", cert_path.display())))?;
    if chain.is_empty() {
        return Err(Error::Tls(format!(
            "{} contains no certificate",
            cert_path.display()
        )));
    }
    let key = PrivateKeyDer::from_pem_slice(&key_pem)
        .map_err(|error| Error::Tls(format!("could not read {}: {error}", key_path.display())))?;

    let certified = CertifiedKey::from_der(chain, key, &provider()).map_err(|error| {
        Error::Tls(format!(
            "could not use {} with {}: {error}",
            cert_path.display(),
            key_path.display()
        ))
    })?;

    Ok(Arc::new(certified))
}

fn is_issued_for(certificate: &CertificateDer<'_>, name: &str) -> bool {
    let (Ok(certificate), Ok(name)) = (
        ParsedCertificate::try_from(certificate),
        ServerName::try_from(name),
    ) else {
        return false;
    };

    verify_server_name(&certificate, &name).is_ok()
}

async fn exists(path: &Path) -> bool {
    tokio::fs::try_exists(path).await.unwrap_or(false)
}

async fn read(path: &Path) -> Result<Vec<u8>> {
    tokio::fs::read(path)
        .await
        .map_err(|error| Error::Tls(format!("could not read {}: {error}", path.display())))
}

/// The certificates the listener presents, swapped in place when one is
/// renewed.
///
/// A resolver rather than a fixed certificate in the `ServerConfig`, so a
/// renewal reaches the next handshake without rebuilding the listener or
/// dropping the connections it already has.
#[derive(Debug)]
pub struct Certificates {
    dir: PathBuf,
    /// The public CAs an uploaded certificate is checked against.
    roots: fn() -> RootCertStore,
    current: RwLock<NodeCertificates>,
}

impl Certificates {
    pub async fn load(dir: impl Into<PathBuf>) -> Result<Arc<Self>> {
        Self::load_with(dir.into(), super::public_roots).await
    }

    async fn load_with(dir: PathBuf, roots: fn() -> RootCertStore) -> Result<Arc<Self>> {
        let current = load_with(&dir, roots).await?;

        Ok(Arc::new(Self {
            dir,
            roots,
            current: RwLock::new(current),
        }))
    }

    /// Why the certificate an admin uploaded to Proxmox isn't presented.
    pub fn unused(&self) -> Option<String> {
        self.current
            .read()
            .expect("certificate lock")
            .unused
            .clone()
    }

    /// The certificates in use, for the heartbeat.
    pub fn presented(&self) -> Vec<Presented> {
        let current = self.current.read().expect("certificate lock");
        [
            (CertificateKind::Cluster, Some(&current.cluster)),
            (CertificateKind::Public, current.public.as_ref()),
        ]
        .into_iter()
        .filter_map(|(kind, key)| {
            Some(Presented {
                kind,
                sha256: hex::encode(Sha256::digest(key?.cert.first()?)),
            })
        })
        .collect()
    }

    /// Read the certificate again, keeping the one being served when the new
    /// one cannot be loaded -- a half-written renewal must not take the agent
    /// off the air. Returns whether anything changed.
    pub async fn reload(&self) -> bool {
        let loaded = match load_with(&self.dir, self.roots).await {
            Ok(loaded) => loaded,
            Err(error) => {
                tracing::warn!(%error, "could not reload the Proxmox certificate; still serving the previous one");
                return false;
            }
        };

        let mut current = self.current.write().expect("certificate lock");
        if loaded.unused.is_some() && loaded.unused != current.unused {
            log_unused(loaded.unused.as_deref());
        }
        let renewed = !current.same_as(&loaded);
        *current = loaded;
        if !renewed {
            return false;
        }
        tracing::info!(dir = %self.dir.display(), "serving a renewed Proxmox certificate");

        true
    }

    /// Reload every [`RELOAD_INTERVAL`]. Spawned by `serve`; never returns.
    pub async fn keep_fresh(self: Arc<Self>) {
        let mut ticker = tokio::time::interval(RELOAD_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // The first tick is immediate, and the certificate was loaded a moment
        // ago.
        ticker.tick().await;
        loop {
            ticker.tick().await;
            self.reload().await;
        }
    }

    pub fn server_config(self: &Arc<Self>) -> Result<ServerConfig> {
        let mut config = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(|error| Error::Tls(error.to_string()))?
            .with_no_client_auth()
            .with_cert_resolver(Arc::clone(self) as Arc<dyn ResolvesServerCert>);
        // axum is built for HTTP/1.1 only, and the console's WebSocket upgrade
        // is an HTTP/1.1 mechanism.
        config.alpn_protocols = vec![b"http/1.1".to_vec()];

        Ok(config)
    }
}

impl ResolvesServerCert for Certificates {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let current = self.current.read().expect("certificate lock");
        Some(Arc::clone(current.for_name(client_hello.server_name())))
    }
}

/// Say that the certificate uploaded to Proxmox is passed over, and why. Not a
/// problem in itself: the cluster's own certificate is presented instead.
pub fn log_unused(reason: Option<&str>) {
    if let Some(reason) = reason {
        tracing::info!(
            reason,
            "presenting the cluster's own certificate instead of the one uploaded to Proxmox"
        );
    }
}

/// A TCP listener that hands axum connections only once their TLS handshake
/// is done.
///
/// Each handshake runs in its own task. Done inline in `accept`, one client
/// that stalled mid-handshake would stop every other connection being accepted
/// behind it.
pub struct TlsListener {
    handshaken: mpsc::Receiver<(TlsStream<Gated<TcpStream>>, SocketAddr)>,
    local_addr: SocketAddr,
    acceptor: JoinHandle<()>,
}

impl TlsListener {
    /// Every connection is admitted through `gate` before its handshake, so
    /// a flood of half-open handshakes is bounded like everything else.
    pub fn new(
        listener: TcpListener,
        config: Arc<ServerConfig>,
        gate: Arc<Gate>,
    ) -> io::Result<Self> {
        let local_addr = listener.local_addr()?;
        let (sender, handshaken) = mpsc::channel(64);
        let acceptor = tokio::spawn(accept_loop(
            listener,
            TlsAcceptor::from(config),
            gate,
            sender,
        ));

        Ok(Self {
            handshaken,
            local_addr,
            acceptor,
        })
    }
}

impl Drop for TlsListener {
    fn drop(&mut self) {
        self.acceptor.abort();
    }
}

impl axum::serve::Listener for TlsListener {
    type Io = TlsStream<Gated<TcpStream>>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.handshaken.recv().await {
            Some(connection) => connection,
            // The accept loop only ends if it panicked. Hanging here leaves the
            // existing connections served, where panicking would not.
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(self.local_addr)
    }
}

async fn accept_loop(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    gate: Arc<Gate>,
    handshaken: mpsc::Sender<(TlsStream<Gated<TcpStream>>, SocketAddr)>,
) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                pause_after(&error).await;
                continue;
            }
        };
        let Some(pass) = gate.admit(peer) else {
            continue;
        };

        let acceptor = acceptor.clone();
        let handshaken = handshaken.clone();
        tokio::spawn(async move {
            let stream = Gated::new(stream, pass);
            match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                Ok(Ok(stream)) => {
                    let _ = handshaken.send((stream, peer)).await;
                }
                Ok(Err(error)) => tracing::debug!(%peer, %error, "TLS handshake failed"),
                Err(_) => tracing::debug!(%peer, "TLS handshake timed out"),
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use axum::{
        Router,
        extract::{WebSocketUpgrade, ws::Message as AxumMessage},
        routing::get,
    };
    use futures_util::{SinkExt, StreamExt};
    use rustls::pki_types::ServerName;
    use tokio_tungstenite::{Connector, connect_async_tls_with_config, tungstenite};

    use super::*;
    use crate::{
        api,
        config::{AgentConfig, Config, Mode, Tls},
        tls::{cluster_client_config, testing::Ca},
    };

    /// Serve `router` over TLS with whatever certificate is in `dir`, the way
    /// `serve` does, and return the address it is listening on.
    async fn serve_tls(dir: &Path, router: Router) -> (SocketAddr, Arc<Certificates>) {
        let certificates = Certificates::load(dir).await.unwrap();
        let config = Arc::new(certificates.server_config().unwrap());
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listener = TlsListener::new(tcp, config, Gate::new()).unwrap();
        let address = axum::serve::Listener::local_addr(&listener).unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        (address, certificates)
    }

    fn client(ca: &str) -> reqwest::Client {
        reqwest::Client::builder()
            .use_preconfigured_tls(cluster_client_config(ca).unwrap())
            .build()
            .unwrap()
    }

    fn agent_router() -> Router {
        api::router(Config {
            mode: Mode::Agent,
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            installation_id: "anchor_1".into(),
            secret: "12345678901234567890123456789012".into(),
            panel_url: url::Url::parse("https://panel.example.com").unwrap(),
            public_url: None,
            tls: Tls::Proxmox,
            revision: None,
            panel_key: None,
            tls_verify: true,
            panel_tls_sha256: None,
            panel_certificates: Vec::new(),
            agent: AgentConfig::default(),
        })
    }

    #[tokio::test]
    async fn serves_health_over_https_with_the_proxmox_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let ca = Ca::new("PVE Cluster Manager CA");
        ca.issue(&["pve1.cluster.invalid"])
            .install(dir.path(), "pve-ssl");
        let (address, _) = serve_tls(dir.path(), agent_router()).await;

        let response = client(&ca.pem)
            .get(format!("https://{address}/health"))
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), reqwest::StatusCode::OK);
        assert_eq!(
            response.json::<serde_json::Value>().await.unwrap(),
            serde_json::json!({ "status": "ok" })
        );
    }

    /// A panel installed on an IP address serves a self-signed certificate,
    /// marked as a CA, which webpki refuses as a server certificate whatever
    /// trusts it ("CaUsedAsEndEntity").
    #[tokio::test]
    async fn a_vouched_panel_certificate_is_trusted_even_where_webpki_refuses_it() {
        use crate::tls::{PanelTrust, panel_client, parse_sha256, testing::self_signed};

        let dir = tempfile::tempdir().unwrap();
        let leaf = self_signed(&["203.0.113.7"]);
        leaf.install(dir.path(), "pve-ssl");
        let (address, _) = serve_tls(dir.path(), agent_router()).await;

        let vouched = PanelTrust::new([parse_sha256(&leaf.sha256()).unwrap()]);
        let response = panel_client(&vouched, true)
            .unwrap()
            .build()
            .unwrap()
            .get(format!("https://{address}/health"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);

        let other = parse_sha256(&self_signed(&["203.0.113.7"]).sha256()).unwrap();
        for trust in [PanelTrust::default(), PanelTrust::new([other])] {
            let client = panel_client(&trust, true).unwrap().build().unwrap();
            assert!(
                client
                    .get(format!("https://{address}/health"))
                    .send()
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn a_client_trusting_another_ca_cannot_connect() {
        let dir = tempfile::tempdir().unwrap();
        let ca = Ca::new("PVE Cluster Manager CA");
        ca.issue(&["pve1.cluster.invalid"])
            .install(dir.path(), "pve-ssl");
        let (address, _) = serve_tls(dir.path(), agent_router()).await;

        let stranger = Ca::new("another cluster");
        let result = client(&stranger.pem)
            .get(format!("https://{address}/health"))
            .send()
            .await;

        assert!(result.is_err());
    }

    /// The console is a WebSocket, so the upgrade has to survive the TLS
    /// listener -- and the relay's pinned connector has to be able to make it.
    #[tokio::test]
    async fn carries_a_websocket_upgrade() {
        let dir = tempfile::tempdir().unwrap();
        let ca = Ca::new("PVE Cluster Manager CA");
        ca.issue(&["pve1.cluster.invalid"])
            .install(dir.path(), "pve-ssl");
        let router = Router::new().route(
            "/echo",
            get(|ws: WebSocketUpgrade| async move {
                ws.on_upgrade(|mut socket| async move {
                    while let Some(Ok(message)) = socket.recv().await {
                        if let AxumMessage::Text(_) = message {
                            socket.send(message).await.unwrap();
                        }
                    }
                })
            }),
        );
        let (address, _) = serve_tls(dir.path(), router).await;

        let connector = Connector::Rustls(Arc::new(cluster_client_config(&ca.pem).unwrap()));
        let (mut socket, _) = connect_async_tls_with_config(
            format!("wss://{address}/echo"),
            None,
            false,
            Some(connector),
        )
        .await
        .unwrap();
        socket
            .send(tungstenite::Message::Text("hello".into()))
            .await
            .unwrap();

        let reply = socket.next().await.unwrap().unwrap();
        assert_eq!(reply, tungstenite::Message::Text("hello".into()));
    }

    /// A node with the cluster's certificate and an uploaded one from `ca`, a
    /// public CA to everything in the test.
    struct Uploaded {
        dir: tempfile::TempDir,
        cluster: Ca,
        address: SocketAddr,
        certificates: Arc<Certificates>,
    }

    thread_local! {
        static PUBLIC: std::cell::RefCell<RootCertStore> =
            std::cell::RefCell::new(RootCertStore::empty());
    }

    fn test_roots() -> RootCertStore {
        PUBLIC.with_borrow(Clone::clone)
    }

    async fn uploaded(public: &Ca, trusted: bool, leaf: &crate::tls::testing::Leaf) -> Uploaded {
        let dir = tempfile::tempdir().unwrap();
        let cluster = Ca::new("PVE Cluster Manager CA");
        cluster.issue(&["pve1"]).install(dir.path(), "pve-ssl");
        leaf.install(dir.path(), "pveproxy-ssl");
        PUBLIC.set(if trusted {
            public.roots()
        } else {
            RootCertStore::empty()
        });

        let certificates = Certificates::load_with(dir.path().to_path_buf(), test_roots)
            .await
            .unwrap();
        let config = Arc::new(certificates.server_config().unwrap());
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listener = TlsListener::new(tcp, config, Gate::new()).unwrap();
        let address = axum::serve::Listener::local_addr(&listener).unwrap();
        tokio::spawn(async move { axum::serve(listener, agent_router()).await.unwrap() });

        Uploaded {
            dir,
            cluster,
            address,
            certificates,
        }
    }

    impl Uploaded {
        /// The certificate a client that trusts `config`'s CAs is presented
        /// when it asks for `name`.
        async fn presented_to(
            &self,
            name: &str,
            config: rustls::ClientConfig,
        ) -> std::io::Result<CertificateDer<'static>> {
            let tcp = TcpStream::connect(self.address).await.unwrap();
            let stream = tokio_rustls::TlsConnector::from(Arc::new(config))
                .connect(ServerName::try_from(name.to_owned()).unwrap(), tcp)
                .await?;

            Ok(stream.get_ref().1.peer_certificates().unwrap()[0]
                .clone()
                .into_owned())
        }
    }

    /// Only somebody who asked for its name can verify a public certificate.
    /// The panel reaches many nodes at a VPN address or a short name.
    #[tokio::test]
    async fn presents_an_acme_certificate_only_for_its_own_name() {
        let acme = Ca::new("ACME");
        let leaf = acme.issue(&["pve1.example.com"]);
        let node = uploaded(&acme, true, &leaf).await;
        let public = CertificateDer::from_pem_slice(leaf.cert_pem.as_bytes()).unwrap();
        let trust =
            || crate::tls::cluster_client_config_with(&node.cluster.pem, acme.roots()).unwrap();

        assert_eq!(
            node.presented_to("pve1.example.com", trust())
                .await
                .unwrap(),
            public
        );
        for name in ["127.0.0.1", "pve1", "pve1.tailnet.ts.net"] {
            assert_ne!(
                node.presented_to(name, trust()).await.unwrap(),
                public,
                "{name}"
            );
        }

        let presented = node.certificates.presented();
        assert_eq!(presented.len(), 2);
        assert_eq!(presented[0].kind, CertificateKind::Cluster);
        assert_eq!(
            serde_json::to_value(&presented[1]).unwrap(),
            serde_json::json!({ "kind": "public", "sha256": leaf.sha256() })
        );
        assert_eq!(node.certificates.unused(), None);
    }

    /// From a company's own CA, or expired: nobody who connects could verify
    /// it, and the node would go offline.
    #[tokio::test]
    async fn passes_over_an_uploaded_certificate_no_public_ca_vouches_for() {
        let public = Ca::new("ACME");
        let expired = public.issue_with(&["pve1.example.com"], |params| {
            params.not_before = rcgen::date_time_ymd(2020, 1, 1);
            params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        });
        let company = Ca::new("Example Inc. CA").issue(&["pve1.example.com"]);

        for leaf in [expired, company] {
            let node = uploaded(&public, true, &leaf).await;
            let trust = cluster_client_config(&node.cluster.pem).unwrap();

            assert!(node.presented_to("pve1.example.com", trust).await.is_ok());
            assert_eq!(node.certificates.presented().len(), 1);
            assert!(
                node.certificates
                    .unused()
                    .unwrap()
                    .contains("pveproxy-ssl.pem")
            );
        }
    }

    #[tokio::test]
    async fn an_uploaded_certificate_is_enough_without_the_clusters() {
        let acme = Ca::new("ACME");
        let node = uploaded(&acme, true, &acme.issue(&["pve1.example.com"])).await;
        std::fs::remove_file(node.dir.path().join("pve-ssl.pem")).unwrap();

        assert!(node.certificates.reload().await);
        assert_eq!(
            node.certificates.presented()[0].sha256,
            node.certificates.presented()[1].sha256
        );
    }

    /// Half of a custom certificate is not one.
    #[tokio::test]
    async fn ignores_a_custom_certificate_without_its_key() {
        let dir = tempfile::tempdir().unwrap();
        let cluster = Ca::new("PVE Cluster Manager CA");
        let node = cluster.issue(&["pve1"]);
        node.install(dir.path(), "pve-ssl");
        std::fs::write(
            dir.path().join("pveproxy-ssl.pem"),
            Ca::new("ACME").issue(&["pve1"]).cert_pem,
        )
        .unwrap();

        let loaded = load_proxmox_certificate(dir.path()).await.unwrap();

        assert_eq!(
            loaded.cluster.cert[0],
            CertificateDer::from_pem_slice(node.cert_pem.as_bytes()).unwrap()
        );
        assert!(loaded.public.is_none());
    }

    #[tokio::test]
    async fn refuses_a_key_that_does_not_match_the_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let ca = Ca::new("PVE Cluster Manager CA");
        let node = ca.issue(&["pve1"]);
        let other = ca.issue(&["pve2"]);
        std::fs::write(dir.path().join("pve-ssl.pem"), &node.cert_pem).unwrap();
        std::fs::write(dir.path().join("pve-ssl.key"), &other.key_pem).unwrap();

        assert!(load_proxmox_certificate(dir.path()).await.is_err());
    }

    #[tokio::test]
    async fn names_the_missing_file() {
        let dir = tempfile::tempdir().unwrap();

        let error = load_proxmox_certificate(dir.path()).await.unwrap_err();

        assert!(error.to_string().contains("pve-ssl.pem"), "{error}");
    }

    /// A renewal reaches the next handshake without a restart, and a broken
    /// file does not take the working certificate away.
    #[tokio::test]
    async fn picks_up_a_renewed_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let ca = Ca::new("PVE Cluster Manager CA");
        ca.issue(&["pve1"]).install(dir.path(), "pve-ssl");
        let (address, certificates) = serve_tls(dir.path(), agent_router()).await;

        let renewed = ca.issue(&["pve1"]);
        renewed.install(dir.path(), "pve-ssl");
        assert!(certificates.reload().await);
        assert!(!certificates.reload().await);

        std::fs::write(dir.path().join("pve-ssl.key"), "garbage").unwrap();
        assert!(!certificates.reload().await);

        // A fresh connection, so it cannot reuse the old handshake.
        let tcp = TcpStream::connect(address).await.unwrap();
        let connector =
            tokio_rustls::TlsConnector::from(Arc::new(cluster_client_config(&ca.pem).unwrap()));
        let stream = connector
            .connect(ServerName::try_from("pve1").unwrap(), tcp)
            .await
            .unwrap();
        let presented = stream.get_ref().1.peer_certificates().unwrap()[0].clone();
        assert_eq!(
            presented,
            CertificateDer::from_pem_slice(renewed.cert_pem.as_bytes()).unwrap()
        );
    }
}
