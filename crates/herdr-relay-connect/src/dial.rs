use std::process::ExitCode;
use std::time::Duration;

use bytes::Bytes;
use futures_util::stream::SplitSink;
use futures_util::{SinkExt as _, StreamExt as _};
use herdr_relay_core::crypto::{DataInitiator, NoiseSession};
use herdr_relay_core::error::{CoreError, ErrorCode};
use herdr_relay_core::protocol::{
    ClientStreamMsg, ClientStreamServerMsg, MAX_SUBFRAME_PLAINTEXT, PATH_CLIENT_STREAM, SubFrame,
};
use herdr_relay_core::storage::BindingFile;
use herdr_relay_core::tls::install_crypto_provider;
use herdr_relay_core::types::BindingId;
use herdr_relay_core::ws::{
    HeartbeatAction, HeartbeatState, WsStream, connect_wss, recv_binary, recv_json, send_binary,
    send_json,
};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::Message;

use crate::config::ConnectConfig;

const PERMISSION_DENIED_REVOKED: &str =
    "Permission denied (publickey): client revoked; re-pair with herdr-relay connect add --replace";
const PERMISSION_DENIED_E2EE: &str = "Permission denied (publickey): E2EE authentication failed; re-pair with herdr-relay connect add --replace";
// Exit 255 avoids hc's Windows fallback probe while mapping to unreachable or needs_login.
const EXIT_TRANSPORT_ERROR: u8 = 255;
const OUTBOUND_CHANNEL_CAPACITY: usize = 16;
const STDIN_CHANNEL_CAPACITY: usize = 8;
const STDIN_DUPLEX_BUFFER_BYTES: usize = 64 * 1024;
const UNBIND_CLOSE_WAIT: Duration = Duration::from_millis(500);

enum HandshakeFailure {
    Auth(&'static str),
    Transport(String),
}

enum LoopAction {
    Continue,
    Done(u8),
}

struct DialIo<R, W, E> {
    stdin: R,
    stdout: W,
    stderr: E,
}

fn map_remote_exit_code(code: i32) -> u8 {
    u8::try_from(code).unwrap_or(EXIT_TRANSPORT_ERROR)
}

async fn write_err_line<E: AsyncWrite + Unpin>(stderr: &mut E, line: &str) {
    drop(stderr.write_all(line.as_bytes()).await);
    drop(stderr.write_all(b"\n").await);
    drop(stderr.flush().await);
}

async fn flush_outputs<W, E>(stdout: &mut W, stderr: &mut E)
where
    W: AsyncWrite + Unpin,
    E: AsyncWrite + Unpin,
{
    drop(stdout.flush().await);
    drop(stderr.flush().await);
}

async fn connect_and_authenticate(
    config: &ConnectConfig,
    binding: &BindingFile,
) -> Result<WsStream, HandshakeFailure> {
    let mut ws = connect_wss(
        &binding.relay_url,
        PATH_CLIENT_STREAM,
        binding.relay_fp.as_ref(),
        config.ws_limits,
        config.connect_timeout,
    )
    .await
    .map_err(|err| HandshakeFailure::Transport(err.to_string()))?;

    let auth = ClientStreamMsg::Auth {
        host_id: binding.host_id.clone(),
        client_id: binding.client_id.clone(),
        reconnect_token: binding.reconnect_token.clone(),
    };
    send_json(&mut ws, &auth)
        .await
        .map_err(|err| HandshakeFailure::Transport(err.to_string()))?;

    let reply: ClientStreamServerMsg = recv_json(&mut ws, config.connect_timeout)
        .await
        .map_err(|err| HandshakeFailure::Transport(err.to_string()))?;
    match reply {
        ClientStreamServerMsg::Ready => Ok(ws),
        ClientStreamServerMsg::Error {
            code: ErrorCode::ClientRevoked | ErrorCode::AuthFailed,
            ..
        } => Err(HandshakeFailure::Auth(PERMISSION_DENIED_REVOKED)),
        ClientStreamServerMsg::Error { code, message } => {
            Err(HandshakeFailure::Transport(format!("{code}: {message}")))
        }
    }
}

async fn establish_data_session(
    config: &ConnectConfig,
    binding: &BindingFile,
    remote_cmd: String,
) -> Result<(WsStream, NoiseSession), HandshakeFailure> {
    let mut ws = connect_and_authenticate(config, binding).await?;

    let (initiator, msg1) = DataInitiator::start(&binding.csk, &binding.hpk)
        .map_err(|err| HandshakeFailure::Transport(err.to_string()))?;
    send_binary(&mut ws, msg1)
        .await
        .map_err(|err| HandshakeFailure::Transport(err.to_string()))?;

    let msg2 = match recv_binary(&mut ws, config.connect_timeout).await {
        Ok(bytes) => bytes,
        Err(CoreError::Closed(_) | CoreError::InvalidFrame(_)) => {
            return Err(HandshakeFailure::Auth(PERMISSION_DENIED_E2EE));
        }
        Err(err) => return Err(HandshakeFailure::Transport(err.to_string())),
    };
    let mut noise = initiator
        .finish(&msg2)
        .map_err(|_| HandshakeFailure::Auth(PERMISSION_DENIED_E2EE))?;

    let open_plain = SubFrame::Open { cmd: remote_cmd }
        .encode()
        .map_err(|err| HandshakeFailure::Transport(err.to_string()))?;
    let open_ct = noise
        .encrypt(&open_plain)
        .map_err(|err| HandshakeFailure::Transport(err.to_string()))?;
    send_binary(&mut ws, open_ct)
        .await
        .map_err(|err| HandshakeFailure::Transport(err.to_string()))?;
    Ok((ws, noise))
}

async fn run_ws_writer(
    mut sink: SplitSink<WsStream, Message>,
    mut rx: mpsc::Receiver<Message>,
    write_timeout: Duration,
) {
    while let Some(msg) = rx.recv().await {
        let sent = tokio::time::timeout(write_timeout, sink.send(msg)).await;
        if !matches!(sent, Ok(Ok(()))) {
            break;
        }
    }
    drop(tokio::time::timeout(Duration::from_secs(1), sink.close()).await);
}

fn spawn_ws_writer(
    sink: SplitSink<WsStream, Message>,
    rx: mpsc::Receiver<Message>,
    write_timeout: Duration,
) -> JoinHandle<()> {
    tokio::spawn(run_ws_writer(sink, rx, write_timeout))
}

async fn read_stdin_with_permit<R: AsyncRead + Unpin>(
    tx: &mpsc::Sender<Message>,
    stdin: &mut R,
    buf: &mut [u8],
) -> Option<(mpsc::OwnedPermit<Message>, usize)> {
    let permit = tx.clone().reserve_owned().await.ok()?;
    let read_len = stdin.read(buf).await.unwrap_or(0);
    Some((permit, read_len))
}

async fn enqueue_control_msg(tx: &mpsc::Sender<Message>, msg: Message, timeout: Duration) -> bool {
    match tx.try_send(msg) {
        Ok(()) => true,
        Err(mpsc::error::TrySendError::Full(retry)) => {
            matches!(
                tokio::time::timeout(timeout, tx.send(retry)).await,
                Ok(Ok(()))
            )
        }
        Err(mpsc::error::TrySendError::Closed(_)) => false,
    }
}

async fn handle_decrypted_subframe<W, E>(
    subframe: SubFrame,
    stdout: &mut W,
    stderr: &mut E,
) -> LoopAction
where
    W: AsyncWrite + Unpin,
    E: AsyncWrite + Unpin,
{
    match subframe {
        SubFrame::Stdout(data) => {
            if stdout.write_all(&data).await.is_err() || stdout.flush().await.is_err() {
                return LoopAction::Done(EXIT_TRANSPORT_ERROR);
            }
            LoopAction::Continue
        }
        SubFrame::Stderr(data) => {
            drop(stderr.write_all(&data).await);
            drop(stderr.flush().await);
            LoopAction::Continue
        }
        SubFrame::Exit(code) => {
            flush_outputs(stdout, stderr).await;
            LoopAction::Done(map_remote_exit_code(code))
        }
        SubFrame::Error { code, message } => {
            let line = if code == ErrorCode::ClientRevoked.as_str()
                || code == ErrorCode::AuthFailed.as_str()
            {
                format!(
                    "Permission denied (publickey): {message}; re-pair with herdr-relay connect add --replace"
                )
            } else {
                format!("herdr-relay connect dial: {code}: {message}")
            };
            write_err_line(stderr, &line).await;
            LoopAction::Done(EXIT_TRANSPORT_ERROR)
        }
        SubFrame::Open { .. }
        | SubFrame::Stdin(_)
        | SubFrame::EofStdin
        | SubFrame::PairAck
        | SubFrame::Unbind => {
            write_err_line(
                stderr,
                "herdr-relay connect dial: unexpected subframe from remote host",
            )
            .await;
            LoopAction::Done(EXIT_TRANSPORT_ERROR)
        }
    }
}

struct StreamContext<'a> {
    noise: &'a mut NoiseSession,
    heartbeat: &'a mut HeartbeatState,
    tx: &'a mpsc::Sender<Message>,
    pong_timeout: Duration,
}

async fn handle_ws_message<W, E>(
    msg: Message,
    ctx: &mut StreamContext<'_>,
    stdout: &mut W,
    stderr: &mut E,
) -> LoopAction
where
    W: AsyncWrite + Unpin,
    E: AsyncWrite + Unpin,
{
    match msg {
        Message::Binary(ciphertext) => {
            let plain = match ctx.noise.decrypt(&ciphertext) {
                Ok(bytes) => bytes,
                Err(err) => {
                    write_err_line(
                        stderr,
                        &format!("herdr-relay connect dial: decrypt failed: {err}"),
                    )
                    .await;
                    return LoopAction::Done(EXIT_TRANSPORT_ERROR);
                }
            };
            let subframe = match SubFrame::decode(&plain) {
                Ok(frame) => frame,
                Err(err) => {
                    write_err_line(
                        stderr,
                        &format!("herdr-relay connect dial: invalid subframe: {err}"),
                    )
                    .await;
                    return LoopAction::Done(EXIT_TRANSPORT_ERROR);
                }
            };
            handle_decrypted_subframe(subframe, stdout, stderr).await
        }
        Message::Ping(data) => {
            if !enqueue_control_msg(ctx.tx, Message::Pong(data), ctx.pong_timeout).await {
                return LoopAction::Done(EXIT_TRANSPORT_ERROR);
            }
            LoopAction::Continue
        }
        Message::Pong(_) => {
            ctx.heartbeat.on_pong();
            LoopAction::Continue
        }
        Message::Close(_) => {
            flush_outputs(stdout, stderr).await;
            write_err_line(
                stderr,
                "herdr-relay connect dial: remote stream closed before exit",
            )
            .await;
            LoopAction::Done(EXIT_TRANSPORT_ERROR)
        }
        Message::Text(_) | Message::Frame(_) => {
            write_err_line(
                stderr,
                "herdr-relay connect dial: unexpected non-binary websocket frame",
            )
            .await;
            LoopAction::Done(EXIT_TRANSPORT_ERROR)
        }
    }
}

async fn handle_stdin_event<E: AsyncWrite + Unpin>(
    event: Option<(mpsc::OwnedPermit<Message>, usize)>,
    buf: &[u8],
    noise: &mut NoiseSession,
    stdin_closed: &mut bool,
    stderr: &mut E,
) -> LoopAction {
    let Some((permit, n)) = event else {
        write_err_line(stderr, "herdr-relay connect dial: outbound stream closed").await;
        return LoopAction::Done(EXIT_TRANSPORT_ERROR);
    };
    let subframe = if n == 0 {
        *stdin_closed = true;
        SubFrame::EofStdin
    } else {
        let Some(slice) = buf.get(..n) else {
            return LoopAction::Done(EXIT_TRANSPORT_ERROR);
        };
        SubFrame::Stdin(Bytes::copy_from_slice(slice))
    };
    let encoded = match subframe.encode().and_then(|plain| noise.encrypt(&plain)) {
        Ok(ct) => ct,
        Err(err) => {
            write_err_line(
                stderr,
                &format!("herdr-relay connect dial: encrypt failed: {err}"),
            )
            .await;
            return LoopAction::Done(EXIT_TRANSPORT_ERROR);
        }
    };
    permit.send(Message::Binary(Bytes::from(encoded)));
    LoopAction::Continue
}

async fn handle_heartbeat_tick<E: AsyncWrite + Unpin>(
    heartbeat: &mut HeartbeatState,
    tx: &mpsc::Sender<Message>,
    pong_timeout: Duration,
    stderr: &mut E,
) -> LoopAction {
    match heartbeat.on_deadline() {
        HeartbeatAction::SendPing => {
            if enqueue_control_msg(tx, Message::Ping(Bytes::new()), pong_timeout).await {
                LoopAction::Continue
            } else {
                LoopAction::Done(EXIT_TRANSPORT_ERROR)
            }
        }
        HeartbeatAction::TimedOut => {
            write_err_line(
                stderr,
                "herdr-relay connect dial: websocket heartbeat timed out",
            )
            .await;
            LoopAction::Done(EXIT_TRANSPORT_ERROR)
        }
    }
}

async fn handle_ws_next<W, E>(
    next_ws: Option<Result<Message, tokio_tungstenite::tungstenite::Error>>,
    ctx: &mut StreamContext<'_>,
    stdout: &mut W,
    stderr: &mut E,
) -> LoopAction
where
    W: AsyncWrite + Unpin,
    E: AsyncWrite + Unpin,
{
    match next_ws {
        Some(Ok(msg)) => handle_ws_message(msg, ctx, stdout, stderr).await,
        Some(Err(err)) => {
            flush_outputs(stdout, stderr).await;
            write_err_line(
                stderr,
                &format!("herdr-relay connect dial: websocket error: {err}"),
            )
            .await;
            LoopAction::Done(EXIT_TRANSPORT_ERROR)
        }
        None => {
            flush_outputs(stdout, stderr).await;
            write_err_line(
                stderr,
                "herdr-relay connect dial: remote stream closed before exit",
            )
            .await;
            LoopAction::Done(EXIT_TRANSPORT_ERROR)
        }
    }
}

async fn run_stream_loop<R, W, E>(
    ws: WsStream,
    mut noise: NoiseSession,
    config: &ConnectConfig,
    io: &mut DialIo<R, W, E>,
) -> u8
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    E: AsyncWrite + Unpin,
{
    let (ws_sink, mut ws_stream) = ws.split();
    let (tx, rx) = mpsc::channel::<Message>(OUTBOUND_CHANNEL_CAPACITY);
    let writer_task = spawn_ws_writer(ws_sink, rx, config.heartbeat.pong_timeout);

    let mut heartbeat = HeartbeatState::new(config.heartbeat);
    // Heap-allocate the 32 KiB stdin buffer so the async future stays small.
    let mut stdin_buf = vec![0_u8; MAX_SUBFRAME_PLAINTEXT];
    let mut stdin_closed = false;

    let exit_code = loop {
        let deadline = heartbeat.next_deadline();
        let action = tokio::select! {
            () = tokio::time::sleep_until(deadline) => {
                handle_heartbeat_tick(&mut heartbeat, &tx, config.heartbeat.pong_timeout, &mut io.stderr).await
            }
            next_ws = ws_stream.next() => {
                let mut ctx = StreamContext {
                    noise: &mut noise,
                    heartbeat: &mut heartbeat,
                    tx: &tx,
                    pong_timeout: config.heartbeat.pong_timeout,
                };
                handle_ws_next(next_ws, &mut ctx, &mut io.stdout, &mut io.stderr).await
            }
            stdin_ev = read_stdin_with_permit(&tx, &mut io.stdin, &mut stdin_buf), if !stdin_closed => {
                handle_stdin_event(stdin_ev, &stdin_buf, &mut noise, &mut stdin_closed, &mut io.stderr).await
            }
        };
        if let LoopAction::Done(code) = action {
            break code;
        }
    };

    drop(tx);
    drop(tokio::time::timeout(Duration::from_secs(1), writer_task).await);
    exit_code
}

pub async fn dial_with_io<R, W, E>(
    config: &ConnectConfig,
    binding_id: &BindingId,
    remote_cmd: Option<String>,
    stdin: R,
    stdout: W,
    mut stderr: E,
) -> u8
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    E: AsyncWrite + Unpin,
{
    install_crypto_provider();
    let binding = match BindingFile::load(&config.config_dir, binding_id) {
        Ok(file) => file,
        Err(err) => {
            write_err_line(
                &mut stderr,
                &format!("herdr-relay connect dial: failed to load binding {binding_id}: {err}"),
            )
            .await;
            return EXIT_TRANSPORT_ERROR;
        }
    };

    let (ws, noise) =
        match establish_data_session(config, &binding, remote_cmd.unwrap_or_default()).await {
            Ok(session) => session,
            Err(HandshakeFailure::Auth(msg)) => {
                write_err_line(&mut stderr, msg).await;
                return EXIT_TRANSPORT_ERROR;
            }
            Err(HandshakeFailure::Transport(msg)) => {
                write_err_line(&mut stderr, &format!("herdr-relay connect dial: {msg}")).await;
                return EXIT_TRANSPORT_ERROR;
            }
        };

    let mut io = DialIo {
        stdin,
        stdout,
        stderr,
    };
    run_stream_loop(ws, noise, config, &mut io).await
}

fn read_stdin_once(stdin: &mut std::io::StdinLock<'_>, buf: &mut [u8]) -> Option<usize> {
    use std::io::Read as _;
    loop {
        match stdin.read(buf) {
            Ok(0) => return None,
            Ok(n) => return Some(n),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
}

fn pump_blocking_stdin(tx: &mpsc::Sender<Vec<u8>>) {
    let mut stdin = std::io::stdin().lock();
    let mut buf = vec![0_u8; MAX_SUBFRAME_PLAINTEXT];
    while let Some(n) = read_stdin_once(&mut stdin, &mut buf) {
        let Some(slice) = buf.get(..n) else {
            break;
        };
        if tx.blocking_send(slice.to_vec()).is_err() {
            break;
        }
    }
}

async fn forward_stdin_chunks(
    mut rx: mpsc::Receiver<Vec<u8>>,
    mut writer: tokio::io::DuplexStream,
) {
    while let Some(chunk) = rx.recv().await {
        if writer.write_all(&chunk).await.is_err() {
            break;
        }
    }
    drop(writer.shutdown().await);
}

fn spawn_detached_stdin_bridge() -> (tokio::io::DuplexStream, JoinHandle<()>) {
    let (tx, rx) = mpsc::channel::<Vec<u8>>(STDIN_CHANNEL_CAPACITY);
    // Dedicated OS thread avoids hanging Tokio's BlockingPool::shutdown on an open stdin fd.
    drop(
        std::thread::Builder::new()
            .name("herdr-relay-stdin".to_owned())
            .spawn(move || pump_blocking_stdin(&tx)),
    );
    let (writer, reader) = tokio::io::duplex(STDIN_DUPLEX_BUFFER_BYTES);
    let bridge_task = tokio::spawn(forward_stdin_chunks(rx, writer));
    (reader, bridge_task)
}

pub async fn run_connect_dial(
    config: &ConnectConfig,
    binding_id: &BindingId,
    remote_cmd: Option<String>,
) -> ExitCode {
    let (stdin_reader, bridge_task) = spawn_detached_stdin_bridge();
    let code = dial_with_io(
        config,
        binding_id,
        remote_cmd,
        stdin_reader,
        tokio::io::stdout(),
        tokio::io::stderr(),
    )
    .await;
    bridge_task.abort();
    ExitCode::from(code)
}

async fn send_unbind_subframe(mut ws: WsStream, binding: &BindingFile, deadline: Instant) -> bool {
    let Ok((initiator, msg1)) = DataInitiator::start(&binding.csk, &binding.hpk) else {
        return false;
    };
    if send_binary(&mut ws, msg1).await.is_err() {
        return false;
    }
    let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
        return false;
    };
    let Ok(msg2) = recv_binary(&mut ws, remaining).await else {
        return false;
    };
    let Ok(mut noise) = initiator.finish(&msg2) else {
        return false;
    };
    let Ok(ct) = SubFrame::Unbind
        .encode()
        .and_then(|plain| noise.encrypt(&plain))
    else {
        return false;
    };
    if send_binary(&mut ws, ct).await.is_err() {
        return false;
    }
    drop(ws.flush().await);
    let wait = deadline
        .checked_duration_since(Instant::now())
        .map_or(Duration::ZERO, |rem| rem.min(UNBIND_CLOSE_WAIT));
    drop(tokio::time::timeout(wait, ws.next()).await);
    drop(ws.close(None).await);
    true
}

async fn send_revoke_self(
    config: &ConnectConfig,
    binding: &BindingFile,
    deadline: Instant,
) -> bool {
    let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
        return false;
    };
    let Ok(mut ws) = connect_wss(
        &binding.relay_url,
        PATH_CLIENT_STREAM,
        binding.relay_fp.as_ref(),
        config.ws_limits,
        remaining,
    )
    .await
    else {
        return false;
    };
    let msg = ClientStreamMsg::RevokeSelf {
        host_id: binding.host_id.clone(),
        client_id: binding.client_id.clone(),
        reconnect_token: binding.reconnect_token.clone(),
    };
    if send_json(&mut ws, &msg).await.is_err() {
        return false;
    }
    if let Some(rem) = deadline.checked_duration_since(Instant::now()) {
        drop(recv_json::<_, ClientStreamServerMsg>(&mut ws, rem).await);
    }
    drop(ws.close(None).await);
    true
}

async fn try_unbind_or_revoke(
    config: &ConnectConfig,
    binding: &BindingFile,
    deadline: Instant,
) -> bool {
    let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
        return false;
    };
    let Ok(mut ws) = connect_wss(
        &binding.relay_url,
        PATH_CLIENT_STREAM,
        binding.relay_fp.as_ref(),
        config.ws_limits,
        remaining,
    )
    .await
    else {
        return false;
    };

    let auth = ClientStreamMsg::Auth {
        host_id: binding.host_id.clone(),
        client_id: binding.client_id.clone(),
        reconnect_token: binding.reconnect_token.clone(),
    };
    if send_json(&mut ws, &auth).await.is_err() {
        return false;
    }
    let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
        return false;
    };
    match recv_json::<_, ClientStreamServerMsg>(&mut ws, rem).await {
        Ok(ClientStreamServerMsg::Ready) => send_unbind_subframe(ws, binding, deadline).await,
        Ok(ClientStreamServerMsg::Error {
            code: ErrorCode::HostOffline | ErrorCode::StreamTimeout,
            ..
        }) => {
            drop(ws);
            send_revoke_self(config, binding, deadline).await
        }
        Ok(ClientStreamServerMsg::Error { .. }) | Err(_) => false,
    }
}

pub async fn best_effort_unbind(config: &ConnectConfig, binding: &BindingFile) -> bool {
    install_crypto_provider();
    let deadline = Instant::now() + config.unbind_timeout;
    tokio::time::timeout_at(deadline, try_unbind_or_revoke(config, binding, deadline))
        .await
        .unwrap_or(false)
}
