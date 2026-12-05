use std::collections::VecDeque;
use std::path::Path;
use std::pin::Pin;
use std::process::ExitCode;
use std::task::Poll;
use std::time::Duration;

use bytes::{Buf as _, Bytes};
use futures_util::stream::SplitSink;
use futures_util::{SinkExt as _, StreamExt as _};
use herdr_relay_core::crypto::{DataInitiator, NoiseSession};
use herdr_relay_core::error::{CoreError, ErrorCode};
use herdr_relay_core::logging::Logger;
use herdr_relay_core::protocol::{
    ClientStreamMsg, ClientStreamServerMsg, MAX_SUBFRAME_PLAINTEXT, PATH_CLIENT_STREAM, SubFrame,
    WS_CLOSE_AUTH_FAILED, WS_CLOSE_CLIENT_REVOKED,
};
use herdr_relay_core::storage::BindingFile;
use herdr_relay_core::tls::install_crypto_provider;
use herdr_relay_core::types::{BindingId, is_valid_machine_name};
use herdr_relay_core::ws::{
    HeartbeatAction, HeartbeatState, WsStream, connect_wss, recv_binary, recv_json,
    send_binary_timeout, send_json_timeout,
};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::Message;

use crate::config::{ConnectConfig, log_info, log_warn};

const PERMISSION_DENIED_REVOKED: &str =
    "Permission denied (publickey): client revoked; re-pair with herdr-relay connect add --replace";
const PERMISSION_DENIED_E2EE: &str = "Permission denied (publickey): E2EE authentication failed; re-pair with herdr-relay connect add --replace";
// Exit 255 avoids hc's Windows fallback probe while mapping to unreachable or needs_login.
const EXIT_TRANSPORT_ERROR: u8 = 255;
const OUTBOUND_CTRL_CAPACITY: usize = 16;
const OUTBOUND_CHANNEL_CAPACITY: usize = 16;
const MAX_STDOUT_QUEUE_CHUNKS: usize = 16;
const STDIN_CHANNEL_CAPACITY: usize = 8;
const STDIN_DUPLEX_BUFFER_BYTES: usize = 64 * 1024;
const UNBIND_CLOSE_WAIT: Duration = Duration::from_millis(500);

enum HandshakeFailure {
    Auth {
        stderr_msg: &'static str,
        stage: &'static str,
        reason: String,
    },
    Transport(String),
}

enum LoopAction {
    Continue,
    Done {
        exit_code: u8,
        reason: String,
        auth_error: Option<String>,
    },
}

impl LoopAction {
    fn done(exit_code: u8, reason: impl Into<String>) -> Self {
        Self::Done {
            exit_code,
            reason: reason.into(),
            auth_error: None,
        }
    }
}

struct StreamStats {
    bytes_tx: u64,
    bytes_rx: u64,
}

struct StreamOutcome {
    exit_code: u8,
    bytes_tx: u64,
    bytes_rx: u64,
    duration_ms: u128,
    reason: String,
    auth_error: Option<String>,
}

struct DialIo<R, W, E> {
    stdin: R,
    stdout: W,
    stderr: E,
}

fn add_bytes(counter: &mut u64, len: usize) {
    *counter = counter.saturating_add(u64::try_from(len).unwrap_or(u64::MAX));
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
    send_json_timeout(&mut ws, &auth, config.connect_timeout)
        .await
        .map_err(|err| HandshakeFailure::Transport(err.to_string()))?;

    let reply: ClientStreamServerMsg = recv_json(&mut ws, config.connect_timeout)
        .await
        .map_err(|err| HandshakeFailure::Transport(err.to_string()))?;
    match reply {
        ClientStreamServerMsg::Ready => Ok(ws),
        ClientStreamServerMsg::Error {
            code: code @ (ErrorCode::ClientRevoked | ErrorCode::AuthFailed),
            ..
        } => Err(HandshakeFailure::Auth {
            stderr_msg: PERMISSION_DENIED_REVOKED,
            stage: "relay_auth",
            reason: code.as_str().to_owned(),
        }),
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
    send_binary_timeout(&mut ws, msg1, config.connect_timeout)
        .await
        .map_err(|err| HandshakeFailure::Transport(err.to_string()))?;

    let msg2 = match recv_binary(&mut ws, config.connect_timeout).await {
        Ok(bytes) => bytes,
        Err(CoreError::ClosedWithCode { code, reason })
            if code == WS_CLOSE_AUTH_FAILED || code == WS_CLOSE_CLIENT_REVOKED =>
        {
            return Err(HandshakeFailure::Auth {
                stderr_msg: if code == WS_CLOSE_CLIENT_REVOKED {
                    PERMISSION_DENIED_REVOKED
                } else {
                    PERMISSION_DENIED_E2EE
                },
                stage: "noise_handshake",
                reason,
            });
        }
        Err(err) => return Err(HandshakeFailure::Transport(err.to_string())),
    };
    let mut noise = initiator
        .finish(&msg2)
        .map_err(|_| HandshakeFailure::Auth {
            stderr_msg: PERMISSION_DENIED_E2EE,
            stage: "noise_handshake",
            reason: "noise_verify_failed".to_owned(),
        })?;

    let open_plain = SubFrame::Open { cmd: remote_cmd }
        .encode()
        .map_err(|err| HandshakeFailure::Transport(err.to_string()))?;
    let open_ct = noise
        .encrypt(&open_plain)
        .map_err(|err| HandshakeFailure::Transport(err.to_string()))?;
    send_binary_timeout(&mut ws, open_ct, config.connect_timeout)
        .await
        .map_err(|err| HandshakeFailure::Transport(err.to_string()))?;
    Ok((ws, noise))
}

struct WsSenders<'a> {
    ctrl: &'a mpsc::Sender<Message>,
    data: &'a mpsc::Sender<Message>,
}

async fn recv_optional_ctrl(rx: &mut mpsc::Receiver<Message>, closed: bool) -> Option<Message> {
    if closed {
        std::future::pending().await
    } else {
        rx.recv().await
    }
}

async fn run_ws_writer(
    mut sink: SplitSink<WsStream, Message>,
    mut ctrl_rx: mpsc::Receiver<Message>,
    mut data_rx: mpsc::Receiver<Message>,
    write_timeout: Duration,
) {
    let mut ctrl_closed = false;
    loop {
        let msg = tokio::select! {
            biased;
            maybe_ctrl = recv_optional_ctrl(&mut ctrl_rx, ctrl_closed) => {
                let Some(msg) = maybe_ctrl else {
                    ctrl_closed = true;
                    continue;
                };
                msg
            }
            maybe_data = data_rx.recv() => {
                let Some(msg) = maybe_data else {
                    break;
                };
                msg
            }
        };
        let sent = tokio::time::timeout(write_timeout, sink.send(msg)).await;
        if !matches!(sent, Ok(Ok(()))) {
            break;
        }
    }
    drop(tokio::time::timeout(Duration::from_secs(1), sink.close()).await);
}

fn spawn_ws_writer(
    sink: SplitSink<WsStream, Message>,
    ctrl_rx: mpsc::Receiver<Message>,
    data_rx: mpsc::Receiver<Message>,
    write_timeout: Duration,
) -> JoinHandle<()> {
    tokio::spawn(run_ws_writer(sink, ctrl_rx, data_rx, write_timeout))
}

async fn read_optional_stdin<R: AsyncRead + Unpin>(
    stdin: &mut R,
    buf: &mut [u8],
    paused: bool,
) -> usize {
    if paused {
        std::future::pending().await
    } else {
        stdin.read(buf).await.unwrap_or(0)
    }
}

async fn read_optional_ws_frame(
    ws: &mut futures_util::stream::SplitStream<WsStream>,
    paused: bool,
) -> Option<Result<Message, tokio_tungstenite::tungstenite::Error>> {
    if paused {
        std::future::pending().await
    } else {
        ws.next().await
    }
}

fn poll_stdout_step<W: AsyncWrite + Unpin>(
    cx: &mut std::task::Context<'_>,
    stdout: &mut W,
    queue: &mut VecDeque<Bytes>,
    need_flush: &mut bool,
) -> Poll<std::io::Result<()>> {
    if let Some(front) = queue.front_mut() {
        let n = match Pin::new(&mut *stdout).poll_write(cx, front) {
            Poll::Ready(Ok(n)) => n,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Pending => return Poll::Pending,
        };
        if n == 0 {
            return Poll::Ready(Err(std::io::Error::from(std::io::ErrorKind::WriteZero)));
        }
        front.advance(n);
        if front.is_empty() {
            queue.pop_front();
        }
        *need_flush = true;
        return Poll::Ready(Ok(()));
    }
    if *need_flush && let Poll::Ready(res) = Pin::new(&mut *stdout).poll_flush(cx) {
        if res.is_ok() {
            *need_flush = false;
        }
        return Poll::Ready(res);
    }
    Poll::Pending
}

async fn drive_stdout_queue<W: AsyncWrite + Unpin>(
    stdout: &mut W,
    queue: &mut VecDeque<Bytes>,
    need_flush: &mut bool,
) -> std::io::Result<()> {
    std::future::poll_fn(|cx| poll_stdout_step(cx, stdout, queue, need_flush)).await
}

async fn flush_remaining_stdout<W: AsyncWrite + Unpin>(
    stdout: &mut W,
    queue: &mut VecDeque<Bytes>,
    need_flush: bool,
) -> bool {
    while let Some(chunk) = queue.pop_front() {
        if stdout.write_all(&chunk).await.is_err() {
            return false;
        }
    }
    !(need_flush && stdout.flush().await.is_err())
}

async fn reserve_optional_permit(
    tx: &mpsc::Sender<Message>,
    active: bool,
) -> Option<mpsc::OwnedPermit<Message>> {
    if active {
        tx.clone().reserve_owned().await.ok()
    } else {
        std::future::pending().await
    }
}

fn update_binding_host_name(
    config_dir: &Path,
    binding_id: &BindingId,
    cached_host_name: &mut String,
    new_name: &str,
) {
    if !is_valid_machine_name(new_name) || cached_host_name == new_name {
        return;
    }
    new_name.clone_into(cached_host_name);
    if let Ok(mut binding) = BindingFile::load(config_dir, binding_id) {
        new_name.clone_into(&mut binding.host_name);
        drop(binding.save(config_dir));
    }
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
    ctx: &mut StreamContext<'_>,
    stdout: &mut W,
    stderr: &mut E,
) -> LoopAction
where
    W: AsyncWrite + Unpin,
    E: AsyncWrite + Unpin,
{
    match subframe {
        SubFrame::Stdout(data) => {
            add_bytes(&mut ctx.stats.bytes_rx, data.len());
            ctx.stdout_queue.push_back(data);
            LoopAction::Continue
        }
        SubFrame::Stderr(data) => {
            add_bytes(&mut ctx.stats.bytes_rx, data.len());
            drop(stderr.write_all(&data).await);
            drop(stderr.flush().await);
            LoopAction::Continue
        }
        SubFrame::HostMeta { host_name } => {
            update_binding_host_name(
                ctx.config_dir,
                ctx.binding_id,
                ctx.binding_host_name,
                &host_name,
            );
            LoopAction::Continue
        }
        SubFrame::Exit(code) => {
            let drained =
                flush_remaining_stdout(stdout, ctx.stdout_queue, *ctx.stdout_need_flush).await;
            *ctx.stdout_need_flush = false;
            flush_outputs(stdout, stderr).await;
            if drained {
                LoopAction::done(map_remote_exit_code(code), "remote_exit")
            } else {
                LoopAction::done(EXIT_TRANSPORT_ERROR, "stdout_write_failed")
            }
        }
        SubFrame::Error { code, message } => handle_subframe_error(&code, &message, stderr).await,
        SubFrame::Open { .. }
        | SubFrame::Stdin(_)
        | SubFrame::EofStdin
        | SubFrame::PairAck
        | SubFrame::PairCommitted
        | SubFrame::Unbind => {
            write_err_line(
                stderr,
                "herdr-relay connect dial: unexpected subframe from remote host",
            )
            .await;
            LoopAction::done(EXIT_TRANSPORT_ERROR, "unexpected_subframe")
        }
    }
}

async fn handle_subframe_error<E: AsyncWrite + Unpin>(
    code: &str,
    message: &str,
    stderr: &mut E,
) -> LoopAction {
    let is_auth =
        code == ErrorCode::ClientRevoked.as_str() || code == ErrorCode::AuthFailed.as_str();
    let line = if is_auth {
        format!(
            "Permission denied (publickey): {message}; re-pair with herdr-relay connect add --replace"
        )
    } else {
        format!("herdr-relay connect dial: {code}: {message}")
    };
    write_err_line(stderr, &line).await;
    LoopAction::Done {
        exit_code: EXIT_TRANSPORT_ERROR,
        reason: format!("remote_error:{code}"),
        auth_error: is_auth.then(|| code.to_owned()),
    }
}

struct StreamContext<'a> {
    noise: &'a mut NoiseSession,
    heartbeat: &'a mut HeartbeatState,
    tx: &'a mpsc::Sender<Message>,
    pong_timeout: Duration,
    stats: &'a mut StreamStats,
    stdout_queue: &'a mut VecDeque<Bytes>,
    stdout_need_flush: &'a mut bool,
    config_dir: &'a Path,
    binding_id: &'a BindingId,
    binding_host_name: &'a mut String,
}

async fn handle_binary_frame<W, E>(
    ciphertext: &[u8],
    ctx: &mut StreamContext<'_>,
    stdout: &mut W,
    stderr: &mut E,
) -> LoopAction
where
    W: AsyncWrite + Unpin,
    E: AsyncWrite + Unpin,
{
    let plain = match ctx.noise.decrypt(ciphertext) {
        Ok(bytes) => bytes,
        Err(err) => {
            write_err_line(
                stderr,
                &format!("herdr-relay connect dial: decrypt failed: {err}"),
            )
            .await;
            return LoopAction::done(EXIT_TRANSPORT_ERROR, "decrypt_failed");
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
            return LoopAction::done(EXIT_TRANSPORT_ERROR, "invalid_subframe");
        }
    };
    handle_decrypted_subframe(subframe, ctx, stdout, stderr).await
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
            ctx.heartbeat.on_pong();
            handle_binary_frame(&ciphertext, ctx, stdout, stderr).await
        }
        Message::Ping(data) => {
            if !enqueue_control_msg(ctx.tx, Message::Pong(data), ctx.pong_timeout).await {
                return LoopAction::done(EXIT_TRANSPORT_ERROR, "outbound_closed");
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
            LoopAction::done(EXIT_TRANSPORT_ERROR, "remote_closed_before_exit")
        }
        Message::Text(_) | Message::Frame(_) => {
            write_err_line(
                stderr,
                "herdr-relay connect dial: unexpected non-binary websocket frame",
            )
            .await;
            LoopAction::done(EXIT_TRANSPORT_ERROR, "unexpected_ws_frame")
        }
    }
}

struct StdinEncodeState<'a> {
    noise: &'a mut NoiseSession,
    stdin_closed: &'a mut bool,
    pending: &'a mut Option<Message>,
    stats: &'a mut StreamStats,
}

async fn encode_stdin_chunk<E: AsyncWrite + Unpin>(
    read_len: usize,
    buf: &[u8],
    st: &mut StdinEncodeState<'_>,
    stderr: &mut E,
) -> LoopAction {
    let subframe = if read_len == 0 {
        *st.stdin_closed = true;
        SubFrame::EofStdin
    } else {
        let Some(slice) = buf.get(..read_len) else {
            return LoopAction::done(EXIT_TRANSPORT_ERROR, "stdin_slice_failed");
        };
        add_bytes(&mut st.stats.bytes_tx, read_len);
        SubFrame::Stdin(Bytes::copy_from_slice(slice))
    };
    let encoded = match subframe.encode().and_then(|plain| st.noise.encrypt(&plain)) {
        Ok(ct) => ct,
        Err(err) => {
            write_err_line(
                stderr,
                &format!("herdr-relay connect dial: encrypt failed: {err}"),
            )
            .await;
            return LoopAction::done(EXIT_TRANSPORT_ERROR, "encrypt_failed");
        }
    };
    *st.pending = Some(Message::Binary(Bytes::from(encoded)));
    LoopAction::Continue
}

async fn flush_pending_stdin<E: AsyncWrite + Unpin>(
    permit: Option<mpsc::OwnedPermit<Message>>,
    pending: &mut Option<Message>,
    stderr: &mut E,
) -> LoopAction {
    let Some(slot) = permit else {
        write_err_line(stderr, "herdr-relay connect dial: outbound stream closed").await;
        return LoopAction::done(EXIT_TRANSPORT_ERROR, "outbound_closed");
    };
    if let Some(msg) = pending.take() {
        slot.send(msg);
    }
    LoopAction::Continue
}

async fn handle_heartbeat_tick<E: AsyncWrite + Unpin>(
    rt: &mut LoopRuntime,
    tx: &mpsc::Sender<Message>,
    pong_timeout: Duration,
    backpressured: bool,
    stderr: &mut E,
) -> LoopAction {
    if backpressured {
        rt.heartbeat.on_pong();
        rt.backpressure_pong_at = Some(Instant::now() + rt.keepalive_step);
        // Unsolicited RFC 6455 Pong lets Relay know we are draining under TCP backpressure.
        if enqueue_control_msg(tx, Message::Pong(Bytes::new()), pong_timeout).await {
            return LoopAction::Continue;
        }
        return LoopAction::done(EXIT_TRANSPORT_ERROR, "outbound_closed");
    }
    rt.backpressure_pong_at = None;
    match rt.heartbeat.on_deadline() {
        HeartbeatAction::SendPing => {
            if enqueue_control_msg(tx, Message::Ping(Bytes::new()), pong_timeout).await {
                LoopAction::Continue
            } else {
                LoopAction::done(EXIT_TRANSPORT_ERROR, "outbound_closed")
            }
        }
        HeartbeatAction::TimedOut => {
            write_err_line(
                stderr,
                "herdr-relay connect dial: websocket heartbeat timed out",
            )
            .await;
            LoopAction::done(EXIT_TRANSPORT_ERROR, "heartbeat_timeout")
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
            let _drained =
                flush_remaining_stdout(stdout, ctx.stdout_queue, *ctx.stdout_need_flush).await;
            *ctx.stdout_need_flush = false;
            flush_outputs(stdout, stderr).await;
            write_err_line(
                stderr,
                &format!("herdr-relay connect dial: websocket error: {err}"),
            )
            .await;
            LoopAction::done(EXIT_TRANSPORT_ERROR, "ws_read_error")
        }
        None => {
            let _drained =
                flush_remaining_stdout(stdout, ctx.stdout_queue, *ctx.stdout_need_flush).await;
            *ctx.stdout_need_flush = false;
            flush_outputs(stdout, stderr).await;
            write_err_line(
                stderr,
                "herdr-relay connect dial: remote stream closed before exit",
            )
            .await;
            LoopAction::done(EXIT_TRANSPORT_ERROR, "remote_closed_before_exit")
        }
    }
}

struct LoopRuntime {
    heartbeat: HeartbeatState,
    backpressure_pong_at: Option<Instant>,
    keepalive_step: Duration,
    stdin_buf: Vec<u8>,
    stdin_closed: bool,
    pending_stdin: Option<Message>,
    stdout_queue: VecDeque<Bytes>,
    stdout_need_flush: bool,
    stats: StreamStats,
    binding_id: BindingId,
    binding_host_name: String,
}

impl LoopRuntime {
    fn new(config: &ConnectConfig, binding: &BindingFile) -> Self {
        let keepalive_step = (config
            .heartbeat
            .ping_interval
            .min(config.heartbeat.pong_timeout)
            / 2)
        .max(Duration::from_millis(50));
        Self {
            heartbeat: HeartbeatState::new(config.heartbeat),
            backpressure_pong_at: None,
            keepalive_step,
            stdin_buf: vec![0_u8; MAX_SUBFRAME_PLAINTEXT],
            stdin_closed: false,
            pending_stdin: None,
            stdout_queue: VecDeque::new(),
            stdout_need_flush: false,
            stats: StreamStats {
                bytes_tx: 0,
                bytes_rx: 0,
            },
            binding_id: binding.binding_id.clone(),
            binding_host_name: binding.host_name.clone(),
        }
    }

    fn prepare_schedule(&mut self) -> (Instant, bool, bool, bool) {
        let pause_stdin = self.stdin_closed || self.pending_stdin.is_some();
        let pause_ws_read = self.stdout_queue.len() >= MAX_STDOUT_QUEUE_CHUNKS;
        let backpressured = pause_ws_read;
        if backpressured && self.backpressure_pong_at.is_none() {
            self.backpressure_pong_at = Some(Instant::now() + self.keepalive_step);
        } else if !backpressured {
            self.backpressure_pong_at = None;
        }
        let deadline = self.backpressure_pong_at.map_or_else(
            || self.heartbeat.next_deadline(),
            |bp| self.heartbeat.next_deadline().min(bp),
        );
        (deadline, pause_stdin, pause_ws_read, backpressured)
    }
}

async fn run_stream_loop<R, W, E>(
    ws: WsStream,
    mut noise: NoiseSession,
    config: &ConnectConfig,
    binding: &BindingFile,
    io: &mut DialIo<R, W, E>,
) -> StreamOutcome
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    E: AsyncWrite + Unpin,
{
    let started = Instant::now();
    let (ws_sink, mut ws_stream) = ws.split();
    let (ctrl_tx, ctrl_rx) = mpsc::channel::<Message>(OUTBOUND_CTRL_CAPACITY);
    let (data_tx, data_rx) = mpsc::channel::<Message>(OUTBOUND_CHANNEL_CAPACITY);
    let data_write_timeout = config
        .heartbeat
        .ping_interval
        .saturating_add(config.heartbeat.pong_timeout);
    let mut writer_task = spawn_ws_writer(ws_sink, ctrl_rx, data_rx, data_write_timeout);
    let mut rt = LoopRuntime::new(config, binding);
    let senders = WsSenders {
        ctrl: &ctrl_tx,
        data: &data_tx,
    };

    let (exit_code, reason, auth_error) = loop {
        let action = step_stream_loop(
            &mut writer_task,
            &mut ws_stream,
            &mut noise,
            &senders,
            config,
            &mut rt,
            io,
        )
        .await;
        if let LoopAction::Done {
            exit_code,
            reason,
            auth_error,
        } = action
        {
            break (exit_code, reason, auth_error);
        }
    };

    drop(ctrl_tx);
    drop(data_tx);
    drop(tokio::time::timeout(Duration::from_secs(1), writer_task).await);
    StreamOutcome {
        exit_code,
        bytes_tx: rt.stats.bytes_tx,
        bytes_rx: rt.stats.bytes_rx,
        duration_ms: started.elapsed().as_millis(),
        reason,
        auth_error,
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "Coordinates single select step across stream state"
)]
async fn step_stream_loop<R, W, E>(
    writer_task: &mut JoinHandle<()>,
    ws_stream: &mut futures_util::stream::SplitStream<WsStream>,
    noise: &mut NoiseSession,
    senders: &WsSenders<'_>,
    config: &ConnectConfig,
    rt: &mut LoopRuntime,
    io: &mut DialIo<R, W, E>,
) -> LoopAction
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    E: AsyncWrite + Unpin,
{
    let (deadline, pause_stdin, pause_ws_read, backpressured) = rt.prepare_schedule();
    tokio::select! {
        _ = &mut *writer_task => LoopAction::done(EXIT_TRANSPORT_ERROR, "ws_writer_exited"),
        () = tokio::time::sleep_until(deadline) => {
            handle_heartbeat_tick(rt, senders.ctrl, config.heartbeat.pong_timeout, backpressured, &mut io.stderr).await
        }
        next_ws = read_optional_ws_frame(ws_stream, pause_ws_read) => {
            let mut ctx = StreamContext {
                noise,
                heartbeat: &mut rt.heartbeat,
                tx: senders.ctrl,
                pong_timeout: config.heartbeat.pong_timeout,
                stats: &mut rt.stats,
                stdout_queue: &mut rt.stdout_queue,
                stdout_need_flush: &mut rt.stdout_need_flush,
                config_dir: &config.config_dir,
                binding_id: &rt.binding_id,
                binding_host_name: &mut rt.binding_host_name,
            };
            handle_ws_next(next_ws, &mut ctx, &mut io.stdout, &mut io.stderr).await
        }
        write_res = drive_stdout_queue(&mut io.stdout, &mut rt.stdout_queue, &mut rt.stdout_need_flush) => {
            map_stdout_write_result(write_res.is_err())
        }
        read_len = read_optional_stdin(&mut io.stdin, &mut rt.stdin_buf, pause_stdin) => {
            let mut st = StdinEncodeState {
                noise,
                stdin_closed: &mut rt.stdin_closed,
                pending: &mut rt.pending_stdin,
                stats: &mut rt.stats,
            };
            encode_stdin_chunk(read_len, &rt.stdin_buf, &mut st, &mut io.stderr).await
        }
        permit = reserve_optional_permit(senders.data, rt.pending_stdin.is_some()) => {
            flush_pending_stdin(permit, &mut rt.pending_stdin, &mut io.stderr).await
        }
    }
}

fn map_stdout_write_result(is_err: bool) -> LoopAction {
    if is_err {
        LoopAction::done(EXIT_TRANSPORT_ERROR, "stdout_write_failed")
    } else {
        LoopAction::Continue
    }
}

async fn report_handshake_failure<E: AsyncWrite + Unpin>(
    logger: Option<&Logger>,
    binding: &BindingFile,
    failure: HandshakeFailure,
    stderr: &mut E,
) {
    match failure {
        HandshakeFailure::Auth {
            stderr_msg,
            stage,
            reason,
        } => {
            log_warn(
                logger,
                "connect.dial",
                "dial_auth_failed",
                &[
                    ("binding_id", &binding.binding_id),
                    ("client_id", &binding.client_id),
                    ("relay", &binding.relay_url),
                    ("stage", &stage),
                    ("reason", &reason),
                ],
            );
            write_err_line(stderr, stderr_msg).await;
        }
        HandshakeFailure::Transport(msg) => {
            log_warn(
                logger,
                "connect.dial",
                "dial_transport_failed",
                &[
                    ("binding_id", &binding.binding_id),
                    ("relay", &binding.relay_url),
                    ("err", &msg),
                ],
            );
            write_err_line(stderr, &format!("herdr-relay connect dial: {msg}")).await;
        }
    }
}

fn log_dial_outcome(logger: Option<&Logger>, binding: &BindingFile, outcome: &StreamOutcome) {
    if let Some(reason) = &outcome.auth_error {
        log_warn(
            logger,
            "connect.dial",
            "dial_auth_failed",
            &[
                ("binding_id", &binding.binding_id),
                ("client_id", &binding.client_id),
                ("relay", &binding.relay_url),
                ("stage", &"host_subframe"),
                ("reason", reason),
            ],
        );
    }
    let fields: [(&str, &dyn std::fmt::Display); 7] = [
        ("binding_id", &binding.binding_id),
        ("client_id", &binding.client_id),
        ("exit_code", &outcome.exit_code),
        ("bytes_tx", &outcome.bytes_tx),
        ("bytes_rx", &outcome.bytes_rx),
        ("duration_ms", &outcome.duration_ms),
        ("reason", &outcome.reason),
    ];
    if outcome.reason == "remote_exit" {
        log_info(logger, "connect.dial", "dial_closed", &fields);
    } else {
        log_warn(logger, "connect.dial", "dial_closed", &fields);
    }
}

async fn load_binding_or_report<E: AsyncWrite + Unpin>(
    config: &ConnectConfig,
    binding_id: &BindingId,
    logger: Option<&Logger>,
    stderr: &mut E,
) -> Option<BindingFile> {
    match BindingFile::load(&config.config_dir, binding_id) {
        Ok(file) => Some(file),
        Err(err) => {
            log_warn(
                logger,
                "connect.dial",
                "dial_transport_failed",
                &[
                    ("binding_id", binding_id),
                    ("relay", &"unknown"),
                    ("err", &err),
                ],
            );
            write_err_line(
                stderr,
                &format!("herdr-relay connect dial: failed to load binding {binding_id}: {err}"),
            )
            .await;
            None
        }
    }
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
    let logger = config.open_logger();
    let Some(binding) =
        load_binding_or_report(config, binding_id, logger.as_ref(), &mut stderr).await
    else {
        return EXIT_TRANSPORT_ERROR;
    };

    let has_remote_cmd = remote_cmd.as_deref().is_some_and(|cmd| !cmd.is_empty());
    log_info(
        logger.as_ref(),
        "connect.dial",
        "dial_started",
        &[
            ("binding_id", binding_id),
            ("host_id", &binding.host_id),
            ("client_id", &binding.client_id),
            ("relay", &binding.relay_url),
            ("has_remote_cmd", &has_remote_cmd),
        ],
    );

    let handshake_started = Instant::now();
    let (ws, noise) =
        match establish_data_session(config, &binding, remote_cmd.unwrap_or_default()).await {
            Ok(session) => session,
            Err(failure) => {
                report_handshake_failure(logger.as_ref(), &binding, failure, &mut stderr).await;
                return EXIT_TRANSPORT_ERROR;
            }
        };

    let handshake_ms = handshake_started.elapsed().as_millis();
    log_info(
        logger.as_ref(),
        "connect.dial",
        "dial_connected",
        &[
            ("binding_id", binding_id),
            ("host_id", &binding.host_id),
            ("client_id", &binding.client_id),
            ("relay", &binding.relay_url),
            ("handshake_ms", &handshake_ms),
        ],
    );

    let mut io = DialIo {
        stdin,
        stdout,
        stderr,
    };
    let outcome = run_stream_loop(ws, noise, config, &binding, &mut io).await;
    log_dial_outcome(logger.as_ref(), &binding, &outcome);
    outcome.exit_code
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
    let Some(rem_msg1) = deadline.checked_duration_since(Instant::now()) else {
        return false;
    };
    if send_binary_timeout(&mut ws, msg1, rem_msg1).await.is_err() {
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
    let Some(rem_ct) = deadline.checked_duration_since(Instant::now()) else {
        return false;
    };
    if send_binary_timeout(&mut ws, ct, rem_ct).await.is_err() {
        return false;
    }
    drop(tokio::time::timeout(rem_ct.min(UNBIND_CLOSE_WAIT), ws.flush()).await);
    let wait = deadline
        .checked_duration_since(Instant::now())
        .map_or(Duration::ZERO, |left| left.min(UNBIND_CLOSE_WAIT));
    drop(tokio::time::timeout(wait, ws.next()).await);
    drop(tokio::time::timeout(UNBIND_CLOSE_WAIT, ws.close(None)).await);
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
    let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
        return false;
    };
    if send_json_timeout(&mut ws, &msg, rem).await.is_err() {
        return false;
    }
    if let Some(left) = deadline.checked_duration_since(Instant::now()) {
        drop(recv_json::<_, ClientStreamServerMsg>(&mut ws, left).await);
    }
    drop(tokio::time::timeout(UNBIND_CLOSE_WAIT, ws.close(None)).await);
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
    let Some(rem_auth) = deadline.checked_duration_since(Instant::now()) else {
        return false;
    };
    if send_json_timeout(&mut ws, &auth, rem_auth).await.is_err() {
        return false;
    }
    let Some(rem_reply) = deadline.checked_duration_since(Instant::now()) else {
        return false;
    };
    match recv_json::<_, ClientStreamServerMsg>(&mut ws, rem_reply).await {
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
