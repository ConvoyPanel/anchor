//! The listener `anchor enroll` answers the panel's reachability check on.
//!
//! While it handles an enrollment, the panel tries `/health` on port 2115 at
//! each address the node might have, and the first that answers becomes the
//! node's address. The service is not running yet at that point, so
//! enrollment answers for it: HTTPS with the node's Proxmox certificate, the
//! same way the service will serve it, and nothing but `/health`.
//!
//! Not axum: the port has to be closed, and known to be, before the service
//! starts and binds it. A loop this module owns can promise that.

use std::{io, net::SocketAddr, path::Path, sync::Arc, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    task::JoinHandle,
};
use tokio_rustls::TlsAcceptor;

use crate::{error::Result, tls::Certificates};

/// The longest a request is read for before it is answered or dropped.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// A `GET /health` and its headers fit in far less. Anything larger is not
/// the panel's check.
const MAX_REQUEST_BYTES: usize = 8 * 1024;

const OK: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 15\r\nconnection: close\r\n\r\n{\"status\":\"ok\"}";
const NOT_FOUND: &[u8] =
    b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";

pub struct Answering {
    #[cfg(test)]
    local_addr: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl Answering {
    /// Bind `address` and answer on it until [`Answering::close`].
    pub async fn start(address: SocketAddr, pve_local_dir: &Path) -> Result<Self> {
        let certificates = Certificates::load(pve_local_dir).await?;
        let acceptor = TlsAcceptor::from(Arc::new(certificates.server_config()?));
        let listener = TcpListener::bind(address).await?;
        let (stop, stopped) = oneshot::channel();

        Ok(Self {
            #[cfg(test)]
            local_addr: listener.local_addr()?,
            stop: Some(stop),
            task: tokio::spawn(accept(listener, acceptor, stopped)),
        })
    }

    #[cfg(test)]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Close the port. Returns once it is closed.
    pub async fn close(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let _ = (&mut self.task).await;
    }
}

async fn accept(listener: TcpListener, acceptor: TlsAcceptor, mut stopped: oneshot::Receiver<()>) {
    loop {
        tokio::select! {
            _ = &mut stopped => return,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        let _ = tokio::time::timeout(REQUEST_TIMEOUT, respond(acceptor, stream)).await;
                    });
                }
                // Out of file descriptors, most likely. Not worth a busy loop.
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            },
        }
    }
}

async fn respond(acceptor: TlsAcceptor, stream: TcpStream) -> io::Result<()> {
    let mut stream = acceptor.accept(stream).await?;
    let mut request = Vec::new();
    let mut buffer = [0; 1024];

    while !request.windows(4).any(|window| window == b"\r\n\r\n") {
        if request.len() > MAX_REQUEST_BYTES {
            return Ok(());
        }
        let read = stream.read(&mut buffer).await?;
        if read == 0 {
            break;
        }
        request.extend_from_slice(&buffer[..read]);
    }

    let health = request.starts_with(b"GET /health ") || request.starts_with(b"GET /health?");
    stream
        .write_all(if health { OK } else { NOT_FOUND })
        .await?;
    stream.shutdown().await
}

#[cfg(test)]
pub(crate) mod testing {
    use rustls::pki_types::ServerName;
    use tokio_rustls::TlsConnector;

    use super::*;
    use crate::tls;

    /// Send `request` to `address` over TLS, trusting only `ca`, and return
    /// the whole response.
    pub async fn fetch(address: SocketAddr, ca: &str, request: &str) -> io::Result<String> {
        let connector = TlsConnector::from(Arc::new(tls::cluster_client_config(ca).unwrap()));
        let stream = TcpStream::connect(address).await?;
        let name = ServerName::try_from("anchor.invalid").unwrap();
        let mut stream = connector.connect(name, stream).await?;
        stream.write_all(request.as_bytes()).await?;
        let mut response = String::new();
        stream.read_to_string(&mut response).await?;
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::{testing::fetch, *};
    use crate::tls::{self, testing::Ca};

    async fn answering() -> (tempfile::TempDir, Ca, Answering) {
        tls::install_default_provider();
        let dir = tempfile::tempdir().unwrap();
        let ca = Ca::new("PVE Cluster Manager CA");
        ca.issue(&["pve1"]).install(dir.path(), "pve-ssl");
        let answering = Answering::start("127.0.0.1:0".parse().unwrap(), dir.path())
            .await
            .unwrap();

        (dir, ca, answering)
    }

    #[tokio::test]
    async fn answers_health_with_the_proxmox_certificate() {
        let (_dir, ca, answering) = answering().await;

        let response = fetch(
            answering.local_addr(),
            &ca.pem,
            "GET /health HTTP/1.1\r\nhost: pve1\r\n\r\n",
        )
        .await
        .unwrap();

        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(response.ends_with(r#"{"status":"ok"}"#), "{response}");
    }

    #[tokio::test]
    async fn answers_nothing_else() {
        let (_dir, ca, answering) = answering().await;

        let response = fetch(
            answering.local_addr(),
            &ca.pem,
            "GET /api/v1/info HTTP/1.1\r\nhost: pve1\r\n\r\n",
        )
        .await
        .unwrap();

        assert!(response.starts_with("HTTP/1.1 404"), "{response}");
    }

    /// The service binds the same port right after.
    #[tokio::test]
    async fn closing_frees_the_port() {
        let (_dir, _ca, answering) = answering().await;
        let address = answering.local_addr();

        answering.close().await;

        TcpListener::bind(address).await.unwrap();
    }

    #[tokio::test]
    async fn a_missing_certificate_is_an_error() {
        tls::install_default_provider();
        let dir = tempfile::tempdir().unwrap();

        assert!(
            Answering::start("127.0.0.1:0".parse().unwrap(), dir.path())
                .await
                .is_err()
        );
    }
}
