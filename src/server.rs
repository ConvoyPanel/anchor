//! The listener in front of the router: how many connections it holds, from
//! whom, and for how long one may take to send its request.
//!
//! An agent enrolled by a current panel listens on every address, so anyone
//! who can reach the port can open connections before showing a token.
//! `axum::serve` sets no limit on how many, nor on how long a connection may
//! sit without sending a request, so a few hundred idle sockets used to be
//! enough to use up the process's file descriptors: the panel could not
//! connect, and `qm` could not be started. Here every connection needs a
//! place under [`MAX_CONNECTIONS`], one address can hold at most
//! [`MAX_CONNECTIONS_PER_PEER`] of them, and a request's head has to arrive
//! within [`HEADER_READ_TIMEOUT`], which also closes a kept-alive connection
//! that has gone quiet.

use std::{
    collections::HashMap,
    future::Future,
    io,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{Router, serve::Listener};
use hyper::{
    Request,
    body::Incoming,
    server::conn::http1,
    service::{Service, service_fn},
};
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore, watch},
};

/// Connections held at once, consoles included. The unit raises the file
/// descriptor limit well past this, so the jobs' files and child processes
/// always have room.
pub const MAX_CONNECTIONS: usize = 4096;

/// Connections one address may hold at once. Enough for a busy panel, or for
/// a relay carrying a few hundred consoles to this node. Loopback is not
/// counted, because a proxy on the node carries everyone's connections.
pub const MAX_CONNECTIONS_PER_PEER: usize = 256;

/// How long a connection has to send a request's head, counted from when the
/// server is ready to read one: a new connection, or one kept alive after its
/// last response.
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Hands out a place for each connection, and takes it back when the
/// connection closes.
#[derive(Debug)]
pub struct Gate {
    total: Arc<Semaphore>,
    peers: Mutex<HashMap<IpAddr, usize>>,
    per_peer: usize,
    /// When a refusal was last logged, so a flood writes one line a minute
    /// rather than one per connection.
    last_warned: AtomicU64,
}

impl Gate {
    pub fn new() -> Arc<Self> {
        Self::with_limits(MAX_CONNECTIONS, MAX_CONNECTIONS_PER_PEER)
    }

    pub fn with_limits(total: usize, per_peer: usize) -> Arc<Self> {
        Arc::new(Self {
            total: Arc::new(Semaphore::new(total)),
            peers: Mutex::new(HashMap::new()),
            per_peer,
            last_warned: AtomicU64::new(0),
        })
    }

    /// A place for a connection from `peer`, or `None` when there is none to
    /// give and the connection should be closed straight away.
    pub fn admit(self: &Arc<Self>, peer: SocketAddr) -> Option<Pass> {
        let key = peer_key(peer.ip());

        let Ok(total) = Arc::clone(&self.total).try_acquire_owned() else {
            self.warn(peer, "Anchor is holding as many connections as it allows");
            return None;
        };

        if let Some(key) = key {
            let mut peers = self.peers.lock().expect("connection gate lock");
            let count = peers.entry(key).or_insert(0);
            if *count >= self.per_peer {
                drop(peers);
                self.warn(
                    peer,
                    "this address is holding as many connections as one may",
                );
                return None;
            }
            *count += 1;
        }

        Some(Pass {
            gate: Arc::clone(self),
            peer: key,
            _total: total,
        })
    }

    fn release(&self, key: IpAddr) {
        let mut peers = self.peers.lock().expect("connection gate lock");
        if let Some(count) = peers.get_mut(&key) {
            *count -= 1;
            if *count == 0 {
                peers.remove(&key);
            }
        }
    }

    fn warn(&self, peer: SocketAddr, reason: &str) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        let last = self.last_warned.load(Ordering::Relaxed);
        if now.saturating_sub(last) >= 60
            && self
                .last_warned
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            tracing::warn!(%peer, "refusing connections: {reason}");
        }
    }
}

/// The address a connection is counted against. IPv6 counts by `/64`, since
/// one host is handed a whole one. `None` for loopback, which is not counted.
fn peer_key(ip: IpAddr) -> Option<IpAddr> {
    let ip = ip.to_canonical();
    if ip.is_loopback() {
        return None;
    }

    Some(match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            let mut segments = v6.segments();
            segments[4..].fill(0);
            IpAddr::V6(Ipv6Addr::from(segments))
        }
    })
}

/// One connection's place. Dropped with the connection, including one that
/// became a WebSocket.
#[derive(Debug)]
pub struct Pass {
    gate: Arc<Gate>,
    peer: Option<IpAddr>,
    _total: OwnedSemaphorePermit,
}

impl Drop for Pass {
    fn drop(&mut self) {
        if let Some(peer) = self.peer {
            self.gate.release(peer);
        }
    }
}

/// A stream that holds its connection's [`Pass`] for as long as it is open.
#[derive(Debug)]
pub struct Gated<S> {
    inner: S,
    _pass: Pass,
}

impl<S> Gated<S> {
    pub fn new(inner: S, pass: Pass) -> Self {
        Self { inner, _pass: pass }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Gated<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Gated<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// Plain HTTP connections, each admitted through the [`Gate`].
pub struct PlainListener {
    listener: TcpListener,
    gate: Arc<Gate>,
}

impl PlainListener {
    pub fn new(listener: TcpListener, gate: Arc<Gate>) -> Self {
        Self { listener, gate }
    }
}

impl Listener for PlainListener {
    type Io = Gated<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.listener.accept().await {
                Ok((stream, peer)) => {
                    if let Some(pass) = self.gate.admit(peer) {
                        return (Gated::new(stream, pass), peer);
                    }
                }
                Err(error) => pause_after(&error).await,
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.listener.local_addr()
    }
}

/// The same policy as axum's own listener: an error about one connection is
/// that connection's problem, anything else (out of file descriptors, say) is
/// worth a pause before trying again.
pub async fn pause_after(error: &io::Error) {
    if !matches!(
        error.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
    ) {
        tracing::error!(%error, "could not accept a connection");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Who a request came from, as an extension of it.
#[derive(Clone, Copy, Debug)]
pub struct Peer(pub IpAddr);

/// Serve `router` on `listener` until `shutdown` resolves, then wait for the
/// requests in flight. A connection that became a WebSocket is not waited
/// for; it ends when the process does.
pub async fn serve<L>(
    listener: L,
    router: Router,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()>
where
    L: Listener<Addr = SocketAddr>,
{
    serve_with(listener, router, shutdown, HEADER_READ_TIMEOUT).await
}

async fn serve_with<L>(
    mut listener: L,
    router: Router,
    shutdown: impl Future<Output = ()>,
    header_read_timeout: Duration,
) -> io::Result<()>
where
    L: Listener<Addr = SocketAddr>,
{
    let (signal, signaled) = watch::channel(());
    let (finished, connections) = watch::channel(());
    tokio::pin!(shutdown);

    loop {
        let (io, peer) = tokio::select! {
            accepted = listener.accept() => accepted,
            () = &mut shutdown => break,
        };

        let router = TowerToHyperService::new(router.clone());
        let service = service_fn(move |mut request: Request<Incoming>| {
            request.extensions_mut().insert(Peer(peer.ip()));
            router.call(request)
        });
        let mut signaled = signaled.clone();
        let open = connections.clone();
        tokio::spawn(async move {
            let mut builder = http1::Builder::new();
            builder
                .timer(TokioTimer::new())
                .header_read_timeout(header_read_timeout);
            let connection = builder
                .serve_connection(TokioIo::new(io), service)
                .with_upgrades();
            tokio::pin!(connection);

            let outcome = tokio::select! {
                outcome = connection.as_mut() => outcome,
                _ = signaled.changed() => {
                    connection.as_mut().graceful_shutdown();
                    connection.await
                }
            };
            if let Err(error) = outcome {
                tracing::debug!(%peer, %error, "connection ended with an error");
            }
            drop(open);
        });
    }

    drop(listener);
    signal.send_replace(());
    drop(connections);
    finished.closed().await;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(address: &str) -> SocketAddr {
        address.parse().unwrap()
    }

    #[test]
    fn one_address_cannot_take_every_place() {
        let gate = Gate::with_limits(10, 2);

        let first = gate.admit(peer("198.51.100.7:1000")).unwrap();
        let _second = gate.admit(peer("198.51.100.7:1001")).unwrap();
        assert!(gate.admit(peer("198.51.100.7:1002")).is_none());
        // Someone else still gets in.
        assert!(gate.admit(peer("203.0.113.9:1000")).is_some());

        // A place comes back when its connection closes.
        drop(first);
        assert!(gate.admit(peer("198.51.100.7:1003")).is_some());
    }

    #[test]
    fn stops_admitting_at_the_total() {
        let gate = Gate::with_limits(2, 10);

        let _a = gate.admit(peer("198.51.100.1:1")).unwrap();
        let _b = gate.admit(peer("198.51.100.2:1")).unwrap();

        assert!(gate.admit(peer("198.51.100.3:1")).is_none());
    }

    /// A proxy on the node carries every client's connections.
    #[test]
    fn does_not_count_loopback_against_a_peer() {
        let gate = Gate::with_limits(10, 1);

        let _a = gate.admit(peer("127.0.0.1:1")).unwrap();
        let _b = gate.admit(peer("127.0.0.1:2")).unwrap();
        let _c = gate.admit(peer("[::1]:3")).unwrap();
    }

    /// One host is handed a whole /64, and can pick a new address per
    /// connection.
    #[test]
    fn counts_ipv6_by_its_64() {
        let gate = Gate::with_limits(10, 1);

        let _a = gate.admit(peer("[2001:db8:1:2::1]:1")).unwrap();
        assert!(gate.admit(peer("[2001:db8:1:2::ffff]:1")).is_none());
        assert!(gate.admit(peer("[2001:db8:1:3::1]:1")).is_some());
    }

    /// A client that connects and sends nothing is let go, so idle sockets
    /// cannot pile up.
    #[tokio::test]
    async fn closes_a_connection_that_never_sends_a_request() {
        use tokio::io::AsyncReadExt;

        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap();
        let listener = PlainListener::new(tcp, Gate::new());
        tokio::spawn(serve_with(
            listener,
            Router::new(),
            std::future::pending(),
            Duration::from_millis(200),
        ));

        let mut client = TcpStream::connect(address).await.unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut response))
            .await
            .expect("the server should have closed the idle connection")
            .ok();

        // Closed, with or without a 408 first.
        if !response.is_empty() {
            assert!(String::from_utf8_lossy(&response).contains("408"));
        }
    }

    #[tokio::test]
    async fn answers_requests_and_stops_on_shutdown() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap();
        let router = Router::new().route("/health", axum::routing::get(|| async { "ok" }));
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(serve(PlainListener::new(tcp, Gate::new()), router, async {
            let _ = stopped.await;
        }));

        let mut client = TcpStream::connect(address).await.unwrap();
        client
            .write_all(b"GET /health HTTP/1.1\r\nhost: anchor\r\nconnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");

        stop.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .expect("serve should return once told to stop")
            .unwrap()
            .unwrap();
    }
}
