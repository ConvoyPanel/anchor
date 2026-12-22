use std::{collections::HashMap, io::ErrorKind, path::Path, time::Duration};

use axum::{
    body::Bytes,
    extract::ws::{CloseFrame, Message, WebSocket, close_code},
};
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use tokio::{
    fs,
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::UnixStream,
    process::Command,
    sync::mpsc,
    task::JoinHandle,
    time::Instant,
};

use super::{MAX_SESSION, OpenSession, heartbeat};
use crate::{
    config::Config,
    error::{Error, Result},
    protocol::ConsoleTarget,
};

/// What a browser is told when a session reaches [`MAX_SESSION`].
const SESSION_LIMIT_REASON: &str = "Console sessions end after 12 hours. Reconnect to continue.";

/// What a browser is told when the panel closes its console.
const CLOSED_REASON: &str =
    "This console was closed because you signed out or your access to the server changed.";

/// How long the close frame may take to send. A client that stopped reading
/// would otherwise keep the session's task forever.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// How a session that did not fail came to an end.
#[derive(Debug, PartialEq, Eq)]
enum Ended {
    Normally,
    /// It reached [`MAX_SESSION`].
    Expired,
    /// The panel closed it.
    Closed,
}

pub async fn serve(
    mut socket: WebSocket,
    config: &Config,
    target: ConsoleTarget,
    open: &OpenSession,
) -> Result<()> {
    // A session's token is checked once, when it opens. The limit is what
    // makes a session go back to the panel, which checks again whether this
    // user may still see this server.
    let deadline = Instant::now() + MAX_SESSION;
    // Around the whole session rather than inside `bridge`, which waits on the
    // client when it stops reading. Dropping the session kills its `qm`.
    let outcome = tokio::select! {
        outcome = attach(&mut socket, config, target, deadline) => outcome,
        () = open.closed() => {
            tracing::info!("closing console session: the panel asked for it");
            Ok(Ended::Closed)
        },
    };

    // Every session ends with a close frame, success or failure. A dropped
    // socket reaches the browser as a bare 1006 that cannot be told apart from
    // a network fault, which is precisely the ambiguity that made console
    // failures unreadable.
    let frame = match &outcome {
        Ok(Ended::Normally) => CloseFrame {
            code: close_code::NORMAL,
            reason: "the console session ended".into(),
        },
        Ok(Ended::Expired) => CloseFrame {
            code: close_code::NORMAL,
            reason: SESSION_LIMIT_REASON.into(),
        },
        Ok(Ended::Closed) => CloseFrame {
            code: close_code::POLICY,
            reason: CLOSED_REASON.into(),
        },
        Err(error) => CloseFrame {
            code: close_code::ERROR,
            reason: close_reason(&error.to_string()).into(),
        },
    };
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, socket.send(Message::Close(Some(frame)))).await;

    outcome.map(drop)
}

async fn attach(
    socket: &mut WebSocket,
    config: &Config,
    target: ConsoleTarget,
    deadline: Instant,
) -> Result<Ended> {
    match target {
        // VNC keeps going through `qm`, and must: the socket is password
        // protected and only Proxmox can install that password (QMP
        // `set_password`, expiring after 30s). There is no way to answer the
        // prompt without it.
        ConsoleTarget::QemuVnc { vm_id, password } => {
            serve_qm(socket, config, vm_id, "vncproxy", Some(&password), deadline).await
        }
        ConsoleTarget::QemuTerminal { vm_id } => {
            serve_terminal(socket, config, vm_id, deadline).await
        }
    }
}

async fn serve_qm(
    socket: &mut WebSocket,
    config: &Config,
    vm_id: u32,
    command: &str,
    vnc_password: Option<&str>,
    deadline: Instant,
) -> Result<Ended> {
    let mut process = Command::new(&config.agent.qm_path);
    process
        .arg(command)
        .arg(vm_id.to_string())
        .kill_on_drop(true)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    if let Some(password) = vnc_password {
        process.env("LC_PVE_TICKET", password);
    }

    let mut child = process.spawn().map_err(|error| {
        Error::Console(format!(
            "could not execute {}: {error}",
            config.agent.qm_path
        ))
    })?;

    let stdin = child.stdin.take().expect("child stdin is piped");
    let stdout = child.stdout.take().expect("child stdout is piped");
    let mut stderr = child.stderr.take().expect("child stderr is piped");

    // Drain stderr concurrently with the session. A child that fills the pipe
    // buffer would otherwise block on its next write and wedge the console, and
    // this keeps its diagnostics available if it exits with an error.
    let stderr_task = tokio::spawn(async move {
        let mut message = String::new();
        let _ = stderr.read_to_string(&mut message).await;
        message
    });

    let bridge_end = bridge(socket, stdout, stdin, deadline).await;

    // The session is over. Signal the child and reap it for a deterministic exit
    // status instead of racing try_wait() against the process actually exiting.
    // If it already exited on its own, start_kill() is a no-op on the zombie and
    // wait() still yields its real status.
    let _ = child.start_kill();
    let status = child.wait().await?;
    let stderr_output = stderr_task.await.unwrap_or_default();

    match bridge_end? {
        // The console process closed its output first: surface a failure exit as
        // an error, using whatever it wrote to stderr as the detail.
        BridgeEnd::ProcessClosed if !status.success() => {
            let detail = stderr_output.trim();
            let message = if detail.is_empty() {
                format!("{} exited with {status}", config.agent.qm_path)
            } else {
                detail.to_owned()
            };

            // `serve` turns this into the close frame's reason, so whatever the
            // console process said about its own failure reaches the browser.
            Err(Error::Console(message))
        }
        // Either the process exited cleanly, or the client went away and we tore
        // the process down ourselves; neither is an error.
        BridgeEnd::ProcessClosed | BridgeEnd::ClientClosed => Ok(Ended::Normally),
        BridgeEnd::Expired => Ok(Ended::Expired),
    }
}

/// The interfaces PVE allows, in the order `qm terminal` prefers them.
const SERIAL_INTERFACES: [&str; 4] = ["serial0", "serial1", "serial2", "serial3"];

/// Attach to the VM's serial device.
///
/// `qm terminal` is deliberately not used here. All it does is read the config
/// for a serial interface, check the VM is running, and hand the chardev socket
/// to `socat ... STDIO,raw,echo=0` (`PVE::CLI::qm`). Those termios options need
/// stdin to be a TTY, so under Anchor's pipe socat dies on `tcgetattr` before
/// forwarding a byte -- and because `qm` runs it through `system()` without
/// checking the status, `qm` still exits 0 and the failure is invisible.
///
/// Connecting to the socket ourselves removes socat, the pseudo-terminal it
/// would need (only to immediately disable it), and the orphaned-child hazard
/// of killing a Perl parent that owns a socat grandchild holding the port open.
///
/// Unlike VNC there is nothing to arrange first: no password, no QMP, no state
/// Proxmox owns. The cost is depending on the config keys and the chardev path,
/// both mirrored from `qm.pm` below.
async fn serve_terminal(
    socket: &mut WebSocket,
    config: &Config,
    vm_id: u32,
    deadline: Instant,
) -> Result<Ended> {
    let path = Path::new(&config.agent.qemu_config_dir).join(format!("{vm_id}.conf"));
    let vm_config = fs::read_to_string(&path).await.map_err(|error| {
        Error::Console(match error.kind() {
            ErrorKind::NotFound => format!("VM {vm_id} does not exist on this node"),
            _ => format!("could not read the config for VM {vm_id}: {error}"),
        })
    })?;

    let interface = serial_interface(&vm_config).ok_or_else(|| {
        Error::Console(format!(
            "VM {vm_id} has no serial device, so there is no serial console to attach to",
        ))
    })?;

    let socket_path = Path::new(&config.agent.qemu_run_dir).join(format!("{vm_id}.{interface}"));
    let stream = UnixStream::connect(&socket_path).await.map_err(|error| {
        Error::Console(match error.kind() {
            // QEMU only creates the chardev socket while the guest runs, and
            // only for devices present at boot -- so this one message covers
            // both "powered off" and "serial device added since it last
            // started", which are the two cases a user actually hits.
            ErrorKind::NotFound => format!(
                "VM {vm_id} is not running, or its serial device was added after it last booted",
            ),
            _ => format!("could not attach to {interface} on VM {vm_id}: {error}"),
        })
    })?;

    let (reader, writer) = stream.into_split();

    Ok(match bridge(socket, reader, writer, deadline).await? {
        BridgeEnd::Expired => Ended::Expired,
        BridgeEnd::ProcessClosed | BridgeEnd::ClientClosed => Ended::Normally,
    })
}

/// The first serial interface backed by a host socket, matching the selection
/// `qm terminal` makes (`PVE::CLI::qm`: first of serial0..3 whose value is
/// exactly `socket`; a passed-through host device is not attachable this way).
fn serial_interface(vm_config: &str) -> Option<&'static str> {
    let mut configured = HashMap::new();

    for line in vm_config.lines() {
        let line = line.trim();

        // Snapshots and pending changes follow the live config as their own
        // sections; only the live config describes the running guest.
        if line.starts_with('[') {
            break;
        }

        if let Some((key, value)) = line.split_once(':') {
            configured.insert(key.trim(), value.trim());
        }
    }

    SERIAL_INTERFACES
        .into_iter()
        .find(|interface| configured.get(interface) == Some(&"socket"))
}

/// The most a close frame can carry: a control frame's payload caps at 125
/// bytes and the status code takes the first two.
const CLOSE_REASON_LIMIT: usize = 123;

/// Fit a console failure into a close frame's reason.
///
/// `qm` diagnostics can run to several lines, and the whole frame is dropped by
/// the peer if the reason overruns, so flatten to one line and cut to the limit
/// on a character boundary -- slicing mid-codepoint would panic.
fn close_reason(message: &str) -> String {
    let flattened = message.split_whitespace().collect::<Vec<_>>().join(" ");

    if flattened.len() <= CLOSE_REASON_LIMIT {
        return flattened;
    }

    let mut end = CLOSE_REASON_LIMIT;
    while !flattened.is_char_boundary(end) {
        end -= 1;
    }

    flattened[..end].to_owned()
}

/// How a [`bridge`] session ended, which decides whether a non-zero child exit
/// should be reported as an error.
enum BridgeEnd {
    /// The console process closed its output stream (it is exiting on its own).
    ProcessClosed,
    /// The WebSocket client disconnected or stopped answering keepalives.
    ClientClosed,
    /// The session reached [`MAX_SESSION`].
    Expired,
}

/// How many client frames may wait for the console to take them. A guest that
/// stops reading its serial port leaves them here, and once this is full the
/// client's input waits too, while output, keepalives and a close still go
/// through.
const INPUT_QUEUE: usize = 64;

/// How long the input already sent gets to reach the console once the client
/// has gone.
const INPUT_DRAIN: Duration = Duration::from_secs(1);

/// Aborts the task it holds when dropped.
struct AbortOnDrop<T>(JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Pump bytes between a WebSocket client and a console process until one side
/// hangs up. The socket is taken as a generic [`Stream`]/[`Sink`] (which the
/// real [`WebSocket`] satisfies) so the keepalive and teardown logic can be
/// exercised by tests with an in-memory socket.
///
/// Input goes to the console from a task of its own. Written inline, one
/// write to a guest that had stopped reading its serial port blocked this
/// loop: no output, no keepalive, and a client's close never noticed, for as
/// long as the guest stayed stuck.
async fn bridge<S, R, W>(
    socket: &mut S,
    mut reader: R,
    writer: W,
    deadline: Instant,
) -> Result<BridgeEnd>
where
    S: Stream<Item = std::result::Result<Message, axum::Error>>
        + Sink<Message, Error = axum::Error>
        + Unpin,
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (input, mut queued) = mpsc::channel::<Bytes>(INPUT_QUEUE);
    let mut writing = AbortOnDrop(tokio::spawn(async move {
        let mut writer = writer;
        while let Some(data) = queued.recv().await {
            writer.write_all(&data).await?;
        }
        writer.flush().await
    }));

    let mut buffer = vec![0_u8; 64 * 1024];
    let mut heartbeat = heartbeat();
    // Cleared each time we send a keepalive ping and set again on any inbound
    // frame (including the pong). A full interval with no client traffic means
    // the peer is gone, even if the underlying socket never signaled a close.
    let mut client_responsive = true;
    let expired = tokio::time::sleep_until(deadline);
    tokio::pin!(expired);

    let end = loop {
        tokio::select! {
            message = socket.next(), if input.capacity() > 0 => {
                let Some(message) = message else {
                    break BridgeEnd::ClientClosed;
                };
                let message = message.map_err(|error| Error::Console(error.to_string()))?;
                client_responsive = true;
                match message {
                    Message::Binary(data) => {
                        tracing::trace!(byte_count = data.len(), "forwarding WebSocket bytes to console");
                        let _ = input.try_send(data);
                    }
                    Message::Text(data) => {
                        tracing::trace!(byte_count = data.len(), "forwarding WebSocket text to console");
                        let _ = input.try_send(Bytes::copy_from_slice(data.as_bytes()));
                    }
                    Message::Ping(data) => socket.send(Message::Pong(data)).await?,
                    Message::Pong(_) => {}
                    Message::Close(_) => break BridgeEnd::ClientClosed,
                }
            },
            // The queue is full: wake when the console takes something.
            _ = input.reserve(), if input.capacity() == 0 => {},
            written = &mut writing.0 => {
                return match written {
                    Ok(Ok(())) => Ok(BridgeEnd::ProcessClosed),
                    Ok(Err(error)) => Err(error.into()),
                    Err(error) => Err(Error::Console(error.to_string())),
                };
            },
            read = reader.read(&mut buffer) => match read? {
                0 => break BridgeEnd::ProcessClosed,
                count => {
                    tracing::trace!(byte_count = count, "forwarding console bytes to WebSocket");
                    socket.send(Message::Binary(buffer[..count].to_vec().into())).await?;
                }
            },
            _ = heartbeat.tick() => {
                if !client_responsive {
                    tracing::debug!("closing console session: client stopped answering keepalives");
                    break BridgeEnd::ClientClosed;
                }
                client_responsive = false;
                socket.send(Message::Ping(Vec::new().into())).await?;
            },
            () = &mut expired => {
                tracing::info!(limit = MAX_SESSION.as_secs(), "closing console session: it reached the time limit");
                break BridgeEnd::Expired;
            },
        }
    };

    // Whatever the client typed just before it went still reaches the
    // console, if the console takes it promptly.
    drop(input);
    let _ = tokio::time::timeout(INPUT_DRAIN, &mut writing.0).await;

    Ok(end)
}

#[cfg(test)]
mod tests {
    use std::{
        net::SocketAddr,
        os::unix::fs::PermissionsExt,
        pin::Pin,
        task::{Context, Poll},
        time::Duration,
    };

    use futures_util::{Sink, SinkExt, Stream, StreamExt};
    use jsonwebtoken::{EncodingKey, Header, encode};
    use tempfile::TempDir;
    use tokio::{
        io::{AsyncReadExt, duplex, sink},
        net::TcpListener,
        sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel},
        time::timeout,
    };
    use tokio_tungstenite::{connect_async, tungstenite};
    use url::Url;

    use super::*;
    use crate::{
        config::{AgentConfig, Config, Mode, Tls},
        protocol::{
            Audience, ConsoleTarget, PROTOCOL_MAX, RelayTarget, SESSION_PROTOCOL_PREFIX,
            SessionClaims, UrlString, WEBSOCKET_PROTOCOL, now,
        },
        tls::{Certificates, TlsListener, testing::Ca},
    };

    const SECRET: &str = "12345678901234567890123456789012";

    // --- Unit tests for `bridge` driven by an in-memory socket -------------

    /// A [`Stream`]/[`Sink`] of [`Message`] backed by channels, standing in for
    /// the real `WebSocket` so we can inject frames and observe what the bridge
    /// emits without a network connection.
    struct TestSocket {
        inbound: UnboundedReceiver<std::result::Result<Message, axum::Error>>,
        outbound: UnboundedSender<Message>,
    }

    impl Stream for TestSocket {
        type Item = std::result::Result<Message, axum::Error>;

        fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            self.get_mut().inbound.poll_recv(cx)
        }
    }

    impl Sink<Message> for TestSocket {
        type Error = axum::Error;

        fn poll_ready(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn start_send(self: Pin<&mut Self>, item: Message) -> Result<(), Self::Error> {
            self.get_mut().outbound.send(item).map_err(axum::Error::new)
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }
    }

    fn far_off() -> Instant {
        Instant::now() + MAX_SESSION
    }

    /// A guest that stops reading its serial port must not stop the session
    /// from noticing that the client has gone.
    #[tokio::test]
    async fn a_console_that_stops_reading_does_not_wedge_the_session() {
        let (inbound, inbound_rx) = unbounded_channel();
        let (outbound, _outbound_rx) = unbounded_channel();
        let mut socket = TestSocket {
            inbound: inbound_rx,
            outbound,
        };
        // Takes 16 bytes and then nothing more, like a full UART.
        let (_stuck, writer) = duplex(16);
        let (_idle, reader) = duplex(64);

        for _ in 0..4 {
            inbound
                .send(Ok(Message::Binary(vec![b'x'; 1024].into())))
                .unwrap();
        }
        inbound.send(Ok(Message::Close(None))).unwrap();

        let end = timeout(
            Duration::from_secs(5),
            bridge(&mut socket, reader, writer, far_off()),
        )
        .await
        .expect("the bridge should notice the close")
        .unwrap();

        assert!(matches!(end, BridgeEnd::ClientClosed));
    }

    #[tokio::test(start_paused = true)]
    async fn ends_a_session_at_the_time_limit() {
        let (_inbound, inbound_rx) = unbounded_channel();
        let (outbound, _outbound_rx) = unbounded_channel();
        let mut socket = TestSocket {
            inbound: inbound_rx,
            outbound,
        };
        let (_process, reader) = duplex(64);

        let end = bridge(
            &mut socket,
            reader,
            sink(),
            Instant::now() + Duration::from_secs(10),
        )
        .await
        .unwrap();

        assert!(matches!(end, BridgeEnd::Expired));
    }

    #[tokio::test(start_paused = true)]
    async fn disconnects_a_client_that_stops_answering_keepalives() {
        // Hold the inbound sender so the socket never reports a close; the only
        // way out of the bridge is the keepalive giving up on a silent client.
        let (_inbound, inbound_rx) = unbounded_channel();
        let (outbound, mut outbound_rx) = unbounded_channel();
        let mut socket = TestSocket {
            inbound: inbound_rx,
            outbound,
        };
        // A reader that never yields data or EOF (its write half stays open).
        let (_process, reader) = duplex(64);

        let end = bridge(&mut socket, reader, sink(), far_off())
            .await
            .unwrap();

        assert!(matches!(end, BridgeEnd::ClientClosed));
        let mut pinged = false;
        while let Ok(message) = outbound_rx.try_recv() {
            pinged |= matches!(message, Message::Ping(_));
        }
        assert!(pinged, "expected the bridge to send a keepalive ping");
    }

    #[tokio::test]
    async fn forwards_client_frames_to_the_process() {
        let (inbound, inbound_rx) = unbounded_channel();
        let (outbound, _outbound_rx) = unbounded_channel();
        let mut socket = TestSocket {
            inbound: inbound_rx,
            outbound,
        };
        let (mut process, writer) = duplex(1024);
        let (_idle, reader) = duplex(64);

        inbound
            .send(Ok(Message::Binary(b"hello".to_vec().into())))
            .unwrap();
        inbound.send(Ok(Message::Close(None))).unwrap();

        let end = bridge(&mut socket, reader, writer, far_off())
            .await
            .unwrap();

        assert!(matches!(end, BridgeEnd::ClientClosed));
        let mut received = [0_u8; 5];
        process.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"hello");
    }

    // --- End-to-end tests through the real router and a stub `qm` ----------

    fn stub(script: &str) -> (TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("qm");
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let qm_path = path.to_str().unwrap().to_owned();
        (dir, qm_path)
    }

    fn config(qm_path: String) -> Config {
        // The serial path reads PVE's guest configs and QEMU's chardev sockets
        // rather than shelling out, so both live beside the `qm` stub.
        let base = Path::new(&qm_path).parent().unwrap();
        let qemu_config_dir = base.join("conf");
        let qemu_run_dir = base.join("run");
        std::fs::create_dir_all(&qemu_config_dir).unwrap();
        std::fs::create_dir_all(&qemu_run_dir).unwrap();

        Config {
            mode: Mode::Agent,
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            installation_id: "anchor_test".into(),
            secret: SECRET.into(),
            panel_url: Url::parse("https://panel.example.com").unwrap(),
            public_url: None,
            tls: Default::default(),
            revision: None,
            panel_key: None,
            tls_verify: true,
            panel_tls_sha256: None,
            panel_certificates: Vec::new(),
            agent: AgentConfig {
                qm_path,
                qemu_config_dir: qemu_config_dir.to_str().unwrap().to_owned(),
                qemu_run_dir: qemu_run_dir.to_str().unwrap().to_owned(),
                ..AgentConfig::default()
            },
        }
    }

    /// Write a guest config and, when `running`, stand up the chardev socket
    /// QEMU would expose for it — echoing back whatever the console sends.
    fn fake_vm(config: &Config, vm_id: u32, conf: &str, running: bool) {
        std::fs::write(
            Path::new(&config.agent.qemu_config_dir).join(format!("{vm_id}.conf")),
            conf,
        )
        .unwrap();

        if !running {
            return;
        }

        let path = Path::new(&config.agent.qemu_run_dir).join(format!("{vm_id}.serial0"));
        let listener = tokio::net::UnixListener::bind(path).unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (mut reader, mut writer) = stream.split();
                    let _ = tokio::io::copy(&mut reader, &mut writer).await;
                });
            }
        });
    }

    /// Read frames until the socket closes, returning the close frame's reason.
    async fn close_reason_of(
        ws: &mut tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
    ) -> String {
        timeout(Duration::from_secs(5), async {
            while let Some(Ok(message)) = ws.next().await {
                if let tungstenite::Message::Close(frame) = message {
                    return frame
                        .map(|frame| frame.reason.to_string())
                        .unwrap_or_default();
                }
            }
            panic!("socket ended without a close frame");
        })
        .await
        .expect("timed out waiting for the close frame")
    }

    /// The only target still routed through `qm`.
    fn vnc(vm_id: u32) -> ConsoleTarget {
        ConsoleTarget::QemuVnc {
            vm_id,
            password: "12345678".into(),
        }
    }

    fn token(config: &Config, console: ConsoleTarget) -> String {
        let claims = SessionClaims {
            iss: "https://panel.example.com".into(),
            sub: "user_1".into(),
            aud: Audience::One(config.installation_id.clone()),
            exp: (now() + 60) as f64,
            iat: now() as f64,
            jti: "session_1".into(),
            protocol: PROTOCOL_MAX,
            console,
            session: None,
            relay: None,
        };
        encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(config.secret.as_bytes()),
        )
        .unwrap()
    }

    async fn spawn(config: Config) -> SocketAddr {
        let listener = TcpListener::bind(config.listen_addr).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = crate::api::router(config);
        tokio::spawn(async move {
            axum::serve(listener, router.into_make_service())
                .await
                .unwrap();
        });
        addr
    }

    fn request(addr: SocketAddr, protocols: &str) -> tungstenite::http::Request<()> {
        tungstenite::http::Request::builder()
            .uri(format!("ws://{addr}/api/v1/console"))
            .header("Host", addr.to_string())
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header(
                "Sec-WebSocket-Key",
                tungstenite::handshake::client::generate_key(),
            )
            .header("Sec-WebSocket-Protocol", protocols)
            .body(())
            .unwrap()
    }

    fn session_protocols(token: &str) -> String {
        format!("{WEBSOCKET_PROTOCOL}, {SESSION_PROTOCOL_PREFIX}{token}")
    }

    #[tokio::test]
    async fn vnc_session_bridges_bytes_both_ways() {
        let (_dir, qm_path) = stub("#!/bin/sh\nexec cat\n");
        let config = config(qm_path);
        let token = token(&config, vnc(100));
        let addr = spawn(config).await;

        let (mut ws, _) = connect_async(request(addr, &session_protocols(&token)))
            .await
            .unwrap();
        ws.send(tungstenite::Message::Binary(b"ping".to_vec().into()))
            .await
            .unwrap();

        // Skip keepalive pings the bridge may interleave and wait for the echo.
        let echoed = timeout(Duration::from_secs(5), async {
            while let Some(Ok(message)) = ws.next().await {
                if let tungstenite::Message::Binary(data) = message {
                    return data;
                }
            }
            panic!("socket closed before the console echoed");
        })
        .await
        .expect("timed out waiting for the console to echo");
        assert_eq!(echoed.as_ref(), b"ping");
    }

    /// A close token, minted the way the panel does.
    fn close_token(secret: &str, audience: &str, close: serde_json::Value) -> String {
        let claims = serde_json::json!({
            "iss": "https://panel.example.com",
            "sub": "panel",
            "aud": audience,
            "exp": now() + 60,
            "iat": now(),
            "jti": uuid::Uuid::new_v4().to_string(),
            "protocol": PROTOCOL_MAX,
            "console_close": close,
        });

        encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(secret.as_bytes()),
        )
        .unwrap()
    }

    async fn close_consoles(
        addr: SocketAddr,
        secret: &str,
        audience: &str,
        close: serde_json::Value,
    ) -> (reqwest::StatusCode, serde_json::Value) {
        let token = close_token(secret, audience, close);
        let response = reqwest::Client::new()
            .post(format!("http://{addr}/api/v1/console/close"))
            .bearer_auth(token)
            .send()
            .await
            .unwrap();

        (response.status(), response.json().await.unwrap())
    }

    #[tokio::test]
    async fn the_panel_closes_an_open_console() {
        let (_dir, qm_path) = stub("#!/bin/sh\nexec cat\n");
        let config = config(qm_path);
        let token = token(&config, vnc(100));
        let addr = spawn(config).await;
        let (mut ws, _) = connect_async(request(addr, &session_protocols(&token)))
            .await
            .unwrap();
        ws.send(tungstenite::Message::Binary(b"ping".to_vec().into()))
            .await
            .unwrap();
        assert_eq!(first_binary(&mut ws).await.as_deref(), Some(&b"ping"[..]));

        let (status, body) = close_consoles(
            addr,
            SECRET,
            "anchor_test",
            serde_json::json!({ "subject": "user_1", "vm_id": 200 }),
        )
        .await;
        assert_eq!((status.as_u16(), &body["closed"]), (200, &0.into()));

        let (status, body) = close_consoles(
            addr,
            SECRET,
            "anchor_test",
            serde_json::json!({ "subject": "user_1" }),
        )
        .await;
        assert_eq!((status.as_u16(), &body["closed"]), (200, &1.into()));
        assert_eq!(close_reason_of(&mut ws).await, CLOSED_REASON);
        assert!(CLOSED_REASON.len() <= CLOSE_REASON_LIMIT);
    }

    #[tokio::test]
    async fn a_close_needs_a_token_minted_for_it() {
        let (_dir, qm_path) = stub("#!/bin/sh\nexec cat\n");
        let config = config(qm_path);
        let console = token(&config, vnc(100));
        let addr = spawn(config).await;
        let subject = serde_json::json!({ "subject": "user_1" });

        for (secret, audience, close, expected) in [
            (
                "another-secret-of-32-characters!",
                "anchor_test",
                subject.clone(),
                401,
            ),
            (SECRET, "anchor_other", subject, 401),
            // A field this build doesn't know might have narrowed the close.
            (
                SECRET,
                "anchor_test",
                serde_json::json!({ "vm_id": 100, "team": 1 }),
                401,
            ),
            (SECRET, "anchor_test", serde_json::json!({}), 400),
        ] {
            let (status, _) = close_consoles(addr, secret, audience, close).await;
            assert_eq!(status.as_u16(), expected);
        }

        let status = reqwest::Client::new()
            .post(format!("http://{addr}/api/v1/console/close"))
            .bearer_auth(console)
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(status.as_u16(), 401);
    }

    /// The browser is connected to the relay, and the panel tells the agent.
    #[tokio::test]
    async fn a_close_on_the_agent_reaches_the_browser_through_a_relay() {
        let (_dir, qm_path) = stub("#!/bin/sh\nexec cat\n");
        let agent_config = Config {
            tls: Tls::Proxmox,
            ..config(qm_path)
        };
        let ca = Ca::new("PVE Cluster Manager CA");
        let (agent, _pve) = spawn_tls_agent(agent_config.clone(), &ca).await;
        let (relay, relay_token) = spawn_relay(&agent_config, agent, Some(ca.pem.clone())).await;
        let (mut ws, _) = connect_async(request(relay, &session_protocols(&relay_token)))
            .await
            .unwrap();
        ws.send(tungstenite::Message::Binary(b"ping".to_vec().into()))
            .await
            .unwrap();
        assert_eq!(first_binary(&mut ws).await.as_deref(), Some(&b"ping"[..]));

        let token = close_token(SECRET, "anchor_test", serde_json::json!({ "vm_id": 100 }));
        let status = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .build()
            .unwrap()
            .post(format!("https://{agent}/api/v1/console/close"))
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
            .status();

        assert_eq!(status.as_u16(), 200);
        assert_eq!(close_reason_of(&mut ws).await, CLOSED_REASON);
    }

    #[tokio::test]
    async fn drains_stderr_so_a_chatty_process_cannot_deadlock() {
        // Flood well past the 64 KiB pipe buffer to stderr *before* emitting the
        // stdout marker. If stderr were left undrained the child would block on
        // the full pipe and the marker would never arrive.
        let (_dir, qm_path) = stub("#!/bin/sh\nyes flood | head -c 200000 1>&2\nprintf DONE\n");
        let config = config(qm_path);
        let token = token(&config, vnc(1));
        let addr = spawn(config).await;

        let (mut ws, _) = connect_async(request(addr, &session_protocols(&token)))
            .await
            .unwrap();

        let received = timeout(Duration::from_secs(5), async {
            let mut buffer = Vec::new();
            while let Some(Ok(message)) = ws.next().await {
                if let tungstenite::Message::Binary(data) = message {
                    buffer.extend_from_slice(&data);
                    if buffer.windows(4).any(|window| window == b"DONE") {
                        break;
                    }
                }
            }
            buffer
        })
        .await
        .expect("timed out: draining stderr concurrently should prevent a deadlock");

        assert!(received.windows(4).any(|window| window == b"DONE"));
    }

    #[tokio::test]
    async fn client_socket_closes_when_the_process_exits() {
        let (_dir, qm_path) = stub("#!/bin/sh\nexit 0\n");
        let config = config(qm_path);
        let token = token(&config, vnc(1));
        let addr = spawn(config).await;

        let (mut ws, _) = connect_async(request(addr, &session_protocols(&token)))
            .await
            .unwrap();

        // The stub exits immediately; the session must tear down promptly rather
        // than hang on reaping an already-exited child.
        let closed = timeout(Duration::from_secs(5), async {
            while let Some(message) = ws.next().await {
                if matches!(message, Ok(tungstenite::Message::Close(_)) | Err(_)) {
                    return;
                }
            }
        })
        .await;

        assert!(closed.is_ok(), "expected the client socket to close");
    }

    #[tokio::test]
    async fn tells_the_client_why_the_console_could_not_start() {
        // `qm vncproxy` refusing: a line on stderr and a non-zero exit.
        let (_dir, qm_path) = stub("#!/bin/sh\necho 'VM 100 not running' 1>&2\nexit 255\n");
        let config = config(qm_path);
        let token = token(&config, vnc(100));
        let addr = spawn(config).await;

        let (mut ws, _) = connect_async(request(addr, &session_protocols(&token)))
            .await
            .unwrap();

        let frame = timeout(Duration::from_secs(5), async {
            while let Some(Ok(message)) = ws.next().await {
                if let tungstenite::Message::Close(frame) = message {
                    return frame;
                }
            }
            panic!("socket ended without a close frame");
        })
        .await
        .expect("timed out waiting for the close frame")
        .expect("close frame should carry a reason");

        assert!(
            frame.reason.contains("VM 100 not running"),
            "close reason should carry qm's diagnostic, got {:?}",
            frame.reason,
        );
    }

    #[tokio::test]
    async fn terminal_attaches_to_the_serial_socket() {
        // No `qm` involved: if the stub were reached it would hang on `cat`,
        // and the echo below would never arrive.
        let (_dir, qm_path) = stub("#!/bin/sh\nexec cat\n");
        let config = config(qm_path);
        fake_vm(
            &config,
            100,
            "name: test\nserial0: socket\ncores: 2\n",
            true,
        );
        let token = token(&config, ConsoleTarget::QemuTerminal { vm_id: 100 });
        let addr = spawn(config).await;

        let (mut ws, _) = connect_async(request(addr, &session_protocols(&token)))
            .await
            .unwrap();
        ws.send(tungstenite::Message::Binary(b"ping".to_vec().into()))
            .await
            .unwrap();

        let echoed = timeout(Duration::from_secs(5), async {
            while let Some(Ok(message)) = ws.next().await {
                if let tungstenite::Message::Binary(data) = message {
                    return data;
                }
            }
            panic!("socket closed before the serial device echoed");
        })
        .await
        .expect("timed out waiting for the serial device to echo");
        assert_eq!(echoed.as_ref(), b"ping");
    }

    #[tokio::test]
    async fn terminal_says_when_the_vm_has_no_serial_device() {
        let (_dir, qm_path) = stub("#!/bin/sh\nexec cat\n");
        let config = config(qm_path);
        fake_vm(&config, 100, "name: test\ncores: 2\n", false);
        let token = token(&config, ConsoleTarget::QemuTerminal { vm_id: 100 });
        let addr = spawn(config).await;

        let (mut ws, _) = connect_async(request(addr, &session_protocols(&token)))
            .await
            .unwrap();

        assert!(
            close_reason_of(&mut ws).await.contains("no serial device"),
            "the close frame should name the missing device",
        );
    }

    #[tokio::test]
    async fn terminal_says_when_the_serial_socket_is_absent() {
        // Configured but not running — also the shape of a serial device added
        // to a VM that has not been restarted since.
        let (_dir, qm_path) = stub("#!/bin/sh\nexec cat\n");
        let config = config(qm_path);
        fake_vm(&config, 100, "serial0: socket\n", false);
        let token = token(&config, ConsoleTarget::QemuTerminal { vm_id: 100 });
        let addr = spawn(config).await;

        let (mut ws, _) = connect_async(request(addr, &session_protocols(&token)))
            .await
            .unwrap();

        assert!(
            close_reason_of(&mut ws).await.contains("not running"),
            "the close frame should say the guest is not running",
        );
    }

    #[test]
    fn serial_interface_matches_proxmox_selection() {
        // Lowest-numbered socket-backed interface wins.
        assert_eq!(
            serial_interface("serial1: socket\nserial0: socket\n"),
            Some("serial0"),
        );
        // A passed-through host device is not attachable this way.
        assert_eq!(serial_interface("serial0: /dev/ttyS0\n"), None);
        assert_eq!(
            serial_interface("serial0: /dev/ttyS0\nserial2: socket\n"),
            Some("serial2"),
        );
        assert_eq!(serial_interface("name: test\ncores: 2\n"), None);
        // Snapshots and pending changes trail the live config; a serial device
        // that only exists in one of them is not on the running guest.
        assert_eq!(
            serial_interface("name: test\n\n[snapshot]\nserial0: socket\n"),
            None,
        );
    }

    #[test]
    fn close_reason_is_flattened_and_fits_a_control_frame() {
        let reason = close_reason("first line\n  second line\n");
        assert_eq!(reason, "first line second line");

        // A multibyte tail must not be sliced mid-character.
        let long = close_reason(&"é".repeat(200));
        assert!(long.len() <= CLOSE_REASON_LIMIT);
        assert!(long.chars().all(|character| character == 'é'));
    }

    #[tokio::test]
    async fn rejects_a_connection_without_a_session_token() {
        let (_dir, qm_path) = stub("#!/bin/sh\nexec cat\n");
        let addr = spawn(config(qm_path)).await;

        // Offer only the base subprotocol, with no `anchor.session.<jwt>`.
        let result = connect_async(request(addr, WEBSOCKET_PROTOCOL)).await;

        assert!(result.is_err());
    }

    // --- Through a relay, to an agent serving its Proxmox certificate -------

    /// An agent on TLS with a certificate the cluster CA issued for its node
    /// name, which is not the address anyone reaches it at.
    async fn spawn_tls_agent(config: Config, ca: &Ca) -> (SocketAddr, TempDir) {
        let pve = tempfile::tempdir().unwrap();
        ca.issue(&["pve1.cluster.invalid"])
            .install(pve.path(), "pve-ssl");
        let certificates = Certificates::load(pve.path()).await.unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let listener = TlsListener::new(
            tcp,
            std::sync::Arc::new(certificates.server_config().unwrap()),
            crate::server::Gate::new(),
        )
        .unwrap();
        let router = crate::api::router(config);
        tokio::spawn(async move {
            axum::serve(listener, router.into_make_service())
                .await
                .unwrap();
        });

        (addr, pve)
    }

    /// A relay, and a session for it that nests `agent_token` for the agent at
    /// `agent` with `ca`.
    async fn spawn_relay(
        agent_config: &Config,
        agent: SocketAddr,
        ca: Option<String>,
    ) -> (SocketAddr, String) {
        let agent_token = token(agent_config, vnc(100));
        let config = Config {
            mode: Mode::Relay,
            installation_id: "relay_test".into(),
            tls: Tls::Off,
            ..agent_config.clone()
        };
        let claims = SessionClaims {
            iss: "https://panel.example.com".into(),
            sub: "user_1".into(),
            aud: Audience::One(config.installation_id.clone()),
            exp: (now() + 60) as f64,
            iat: now() as f64,
            jti: "session_2".into(),
            protocol: PROTOCOL_MAX,
            console: vnc(100),
            session: None,
            relay: Some(RelayTarget {
                url: UrlString(format!("wss://{agent}/api/v1/console")),
                token: agent_token,
                ca,
            }),
        };
        let token = encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(config.secret.as_bytes()),
        )
        .unwrap();

        (spawn(config).await, token)
    }

    /// The first binary frame the console sends back, or `None` if the socket
    /// ends first.
    async fn first_binary(
        ws: &mut tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
    ) -> Option<Vec<u8>> {
        timeout(Duration::from_secs(5), async {
            while let Some(Ok(message)) = ws.next().await {
                if let tungstenite::Message::Binary(data) = message {
                    return Some(data.to_vec());
                }
            }
            None
        })
        .await
        .expect("timed out waiting for the console")
    }

    #[tokio::test]
    async fn a_relay_reaches_a_tls_agent_with_its_cluster_ca() {
        let (_dir, qm_path) = stub("#!/bin/sh\nexec cat\n");
        let agent_config = Config {
            tls: Tls::Proxmox,
            ..config(qm_path)
        };
        let ca = Ca::new("PVE Cluster Manager CA");
        let (agent, _pve) = spawn_tls_agent(agent_config.clone(), &ca).await;
        let (relay, relay_token) = spawn_relay(&agent_config, agent, Some(ca.pem.clone())).await;

        let (mut ws, _) = connect_async(request(relay, &session_protocols(&relay_token)))
            .await
            .unwrap();
        ws.send(tungstenite::Message::Binary(b"ping".to_vec().into()))
            .await
            .unwrap();

        assert_eq!(first_binary(&mut ws).await.as_deref(), Some(&b"ping"[..]));
    }

    /// The CA is the whole of the trust: a session naming another cluster's
    /// gets nowhere.
    #[tokio::test]
    async fn a_relay_refuses_an_agent_its_ca_did_not_sign() {
        let (_dir, qm_path) = stub("#!/bin/sh\nexec cat\n");
        let agent_config = config(qm_path);
        let (agent, _pve) = spawn_tls_agent(agent_config.clone(), &Ca::new("ours")).await;
        let (relay, relay_token) =
            spawn_relay(&agent_config, agent, Some(Ca::new("theirs").pem)).await;

        let (mut ws, _) = connect_async(request(relay, &session_protocols(&relay_token)))
            .await
            .unwrap();
        let _ = ws
            .send(tungstenite::Message::Binary(b"ping".to_vec().into()))
            .await;

        assert_eq!(first_binary(&mut ws).await, None);
    }
}
