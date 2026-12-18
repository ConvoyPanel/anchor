use std::{
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::Duration,
};

use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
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

/// Read this node's certificate and key from `dir` (normally
/// `/etc/pve/local`), choosing the files the way pveproxy does.
///
/// `pveproxy-ssl.*` is the certificate an admin uploaded or ACME issued, and
/// takes over when both halves exist. Otherwise it is `pve-ssl.*`, the one the
/// cluster CA signed when the node joined.
pub async fn load_proxmox_certificate(dir: &Path) -> Result<Arc<CertifiedKey>> {
    let (cert_path, key_path) = certificate_paths(dir).await;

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

async fn certificate_paths(dir: &Path) -> (PathBuf, PathBuf) {
    let custom = (dir.join("pveproxy-ssl.pem"), dir.join("pveproxy-ssl.key"));
    if exists(&custom.0).await && exists(&custom.1).await {
        return custom;
    }

    (dir.join("pve-ssl.pem"), dir.join("pve-ssl.key"))
}

async fn exists(path: &Path) -> bool {
    tokio::fs::try_exists(path).await.unwrap_or(false)
}

async fn read(path: &Path) -> Result<Vec<u8>> {
    tokio::fs::read(path)
        .await
        .map_err(|error| Error::Tls(format!("could not read {}: {error}", path.display())))
}

/// The certificate the listener presents, swapped in place when it is renewed.
///
/// A resolver rather than a fixed certificate in the `ServerConfig`, so a
/// renewal reaches the next handshake without rebuilding the listener or
/// dropping the connections it already has.
#[derive(Debug)]
pub struct Certificates {
    dir: PathBuf,
    current: RwLock<Arc<CertifiedKey>>,
}

impl Certificates {
    pub async fn load(dir: impl Into<PathBuf>) -> Result<Arc<Self>> {
        let dir = dir.into();
        let current = load_proxmox_certificate(&dir).await?;

        Ok(Arc::new(Self {
            dir,
            current: RwLock::new(current),
        }))
    }

    /// Read the certificate again, keeping the one being served when the new
    /// one cannot be loaded -- a half-written renewal must not take the agent
    /// off the air. Returns whether anything changed.
    pub async fn reload(&self) -> bool {
        let loaded = match load_proxmox_certificate(&self.dir).await {
            Ok(loaded) => loaded,
            Err(error) => {
                tracing::warn!(%error, "could not reload the Proxmox certificate; still serving the previous one");
                return false;
            }
        };

        let mut current = self.current.write().expect("certificate lock");
        if current.cert == loaded.cert {
            return false;
        }
        *current = loaded;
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
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.current.read().expect("certificate lock")))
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
            panel_tls_sha256: None,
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

    /// The SHA-256 of `pem`'s certificate, as `anchor enroll` takes it.
    fn fingerprint(pem: &str) -> String {
        use rustls::pki_types::{CertificateDer, pem::PemObject};
        use sha2::{Digest, Sha256};

        let der = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
        hex::encode(Sha256::digest(der.as_ref()))
    }

    /// A panel installed on an IP address serves a self-signed certificate,
    /// marked as a CA, which webpki refuses as a server certificate whatever
    /// trusts it ("CaUsedAsEndEntity").
    #[tokio::test]
    async fn a_pinned_panel_certificate_is_trusted_even_where_webpki_refuses_it() {
        let dir = tempfile::tempdir().unwrap();
        let leaf = Ca::new("localhost").issue_with(&["203.0.113.7"], |params| {
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        });
        leaf.install(dir.path(), "pve-ssl");
        let (address, _) = serve_tls(dir.path(), agent_router()).await;

        let pinned = crate::tls::panel_client(Some(&fingerprint(&leaf.cert_pem)))
            .unwrap()
            .build()
            .unwrap();
        let response = pinned
            .get(format!("https://{address}/health"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);

        let unpinned = crate::tls::panel_client(None).unwrap().build().unwrap();
        assert!(
            unpinned
                .get(format!("https://{address}/health"))
                .send()
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn a_pin_for_another_certificate_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let ca = Ca::new("localhost");
        ca.issue(&["203.0.113.7"]).install(dir.path(), "pve-ssl");
        let (address, _) = serve_tls(dir.path(), agent_router()).await;

        let other = fingerprint(&ca.issue(&["203.0.113.7"]).cert_pem);
        let client = crate::tls::panel_client(Some(&other))
            .unwrap()
            .build()
            .unwrap();

        assert!(
            client
                .get(format!("https://{address}/health"))
                .send()
                .await
                .is_err()
        );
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

    /// pveproxy prefers an uploaded or ACME certificate over the cluster's own,
    /// and so does Anchor.
    #[tokio::test]
    async fn prefers_the_certificate_pveproxy_serves() {
        let dir = tempfile::tempdir().unwrap();
        let cluster = Ca::new("PVE Cluster Manager CA");
        let acme = Ca::new("ACME");
        cluster.issue(&["pve1"]).install(dir.path(), "pve-ssl");
        let custom = acme.issue(&["pve1.example.com"]);
        custom.install(dir.path(), "pveproxy-ssl");

        let loaded = load_proxmox_certificate(dir.path()).await.unwrap();

        assert_eq!(
            loaded.cert[0],
            CertificateDer::from_pem_slice(custom.cert_pem.as_bytes()).unwrap()
        );
    }

    /// Half of a custom certificate is not one. pveproxy falls back to the
    /// cluster certificate in that case, and so does Anchor.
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
            loaded.cert[0],
            CertificateDer::from_pem_slice(node.cert_pem.as_bytes()).unwrap()
        );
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
