use std::fmt;
use std::path::Path;
use std::process::{ExitStatus, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::{SinkExt as _, StreamExt as _};
use herdr_relay_core::crypto::{DataResponder, NoiseSession};
use herdr_relay_core::protocol::{HostControlMsg, MAX_SUBFRAME_PLAINTEXT, SubFrame};
use herdr_relay_core::storage::now_unix;
use herdr_relay_core::types::{ClientId, SecretString, StreamId};
use herdr_relay_core::ws::{HeartbeatAction, HeartbeatState, WsStream, recv_binary, send_binary};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;

use crate::error::HostError;
use crate::pool::{RelayHandle, RelayPool, connect_host_stream};

const STDIN_QUEUE_CHUNKS: usize = 32;
const MAX_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug)]
pub(crate) struct DataStreamArgs {
    pub(crate) pool: Arc<RelayPool>,
    pub(crate) relay_handle: Arc<RelayHandle>,
    pub(crate) stream_id: StreamId,
    pub(crate) host_stream_token: SecretString,
    pub(crate) client_id: ClientId,
}

pub(crate) async fn handle_data_stream(args: DataStreamArgs) {
    let Some((mut ws, mut noise)) = open_and_authenticate_data_stream(&args).await else {
        return;
    };
    let timeout = args.pool.config().connect_timeout;
    let close_timeout = close_grace_timeout(args.pool.config().heartbeat.pong_timeout);
    // Wait for the first decrypted transport frame before spawning any local child process.
    let first_frame = match recv_encrypted_subframe(&mut ws, &mut noise, timeout).await {
        Ok(frame) => frame,
        Err(err) => {
            log_session_rejected(&args, &err);
            close_ws_bounded(&mut ws, close_timeout).await;
            return;
        }
    };
    let still_authorized = args
        .pool
        .store()
        .get_client(args.relay_handle.relay_url(), &args.client_id)
        .ok()
        .flatten()
        .is_some();
    if !still_authorized {
        log_session_rejected(&args, &"client_revoked");
        close_ws_bounded(&mut ws, close_timeout).await;
        return;
    }
    dispatch_initial_frame(&args, first_frame, ws, noise).await;
}

async fn open_and_authenticate_data_stream(
    args: &DataStreamArgs,
) -> Option<(WsStream, NoiseSession)> {
    let config = args.pool.config();
    let close_timeout = close_grace_timeout(config.heartbeat.pong_timeout);
    let fp = args.relay_handle.relay_fp();
    let mut ws = match connect_host_stream(
        args.relay_handle.relay_url(),
        fp.as_ref(),
        &args.stream_id,
        args.host_stream_token.clone(),
        config.ws_limits,
        config.connect_timeout,
    )
    .await
    {
        Ok(ws) => ws,
        Err(err) => {
            log_session_rejected(args, &err);
            return None;
        }
    };

    let Ok(Some(authorized)) = args
        .pool
        .store()
        .get_client(args.relay_handle.relay_url(), &args.client_id)
    else {
        log_session_rejected(args, &"client_unauthorized");
        args.relay_handle
            .send_control_nowait(HostControlMsg::RevokeClient {
                client_id: args.client_id.clone(),
            });
        close_ws_bounded(&mut ws, close_timeout).await;
        return None;
    };

    let host_noise_sk = match args.pool.identity().host_noise_sk() {
        Ok(sk) => sk,
        Err(err) => {
            log_session_rejected(args, &err);
            close_ws_bounded(&mut ws, close_timeout).await;
            return None;
        }
    };
    let noise = match accept_data_noise(
        &mut ws,
        &host_noise_sk,
        &authorized.cpk,
        config.connect_timeout,
    )
    .await
    {
        Ok(noise) => noise,
        Err(err) => {
            log_session_rejected(args, &err);
            close_ws_bounded(&mut ws, close_timeout).await;
            return None;
        }
    };
    Some((ws, noise))
}

async fn dispatch_initial_frame(
    args: &DataStreamArgs,
    first_frame: SubFrame,
    mut ws: WsStream,
    mut noise: NoiseSession,
) {
    let close_timeout = close_grace_timeout(args.pool.config().heartbeat.pong_timeout);
    match first_frame {
        SubFrame::Unbind => {
            log_client_unbound(args);
            drop(args.pool.revoke_client_fast(&args.client_id));
            close_ws_bounded(&mut ws, close_timeout).await;
        }
        SubFrame::Open { cmd } => {
            Box::pin(run_process_session(args, &cmd, ws, noise)).await;
        }
        _ => {
            log_session_rejected(args, &"invalid_initial_frame");
            let err_frame = SubFrame::Error {
                code: "invalid_frame".to_owned(),
                message: "expected OPEN or UNBIND as initial data frame".to_owned(),
            };
            drop(send_encrypted_bounded(&mut ws, &mut noise, &err_frame, close_timeout).await);
            close_ws_bounded(&mut ws, close_timeout).await;
        }
    }
}

fn log_session_rejected(args: &DataStreamArgs, reason: &dyn fmt::Display) {
    args.pool.logger().warn(
        "host.session",
        "session_rejected",
        &[
            ("relay", args.relay_handle.relay_url()),
            ("client_id", &args.client_id),
            ("stream_id", &args.stream_id),
            ("reason", reason),
        ],
    );
}

fn log_client_unbound(args: &DataStreamArgs) {
    args.pool.logger().info(
        "host.session",
        "client_unbound",
        &[
            ("relay", args.relay_handle.relay_url()),
            ("client_id", &args.client_id),
            ("stream_id", &args.stream_id),
        ],
    );
}

async fn accept_data_noise(
    ws: &mut WsStream,
    host_noise_sk: &herdr_relay_core::types::SecretBytes32,
    expected_client_pk: &herdr_relay_core::types::KeyBytes32,
    timeout: Duration,
) -> Result<NoiseSession, HostError> {
    let msg1_bytes = recv_binary(ws, timeout).await?;
    let (noise, msg2_bytes) =
        DataResponder::accept(host_noise_sk, expected_client_pk, &msg1_bytes)?;
    tokio::time::timeout(timeout, send_binary(ws, msg2_bytes))
        .await
        .map_err(|_| {
            HostError::Core(herdr_relay_core::error::CoreError::Timeout(
                "sending data noise msg2",
            ))
        })??;
    Ok(noise)
}

async fn recv_encrypted_subframe(
    ws: &mut WsStream,
    noise: &mut NoiseSession,
    timeout: Duration,
) -> Result<SubFrame, HostError> {
    let cipher = recv_binary(ws, timeout).await?;
    let plain = noise.decrypt(&cipher)?;
    Ok(SubFrame::decode(&plain)?)
}

async fn send_encrypted_bounded(
    ws: &mut WsStream,
    noise: &mut NoiseSession,
    frame: &SubFrame,
    timeout: Duration,
) -> Result<(), HostError> {
    let plain = frame.encode()?;
    let cipher = noise.encrypt(&plain)?;
    tokio::time::timeout(timeout, send_binary(ws, cipher))
        .await
        .map_err(|_| {
            HostError::Core(herdr_relay_core::error::CoreError::Timeout(
                "sending encrypted subframe",
            ))
        })??;
    Ok(())
}

async fn send_ws_cancellable(
    ws: &mut WsStream,
    message: Message,
    cancel_rx: &mut watch::Receiver<bool>,
    timeout: Duration,
) -> bool {
    if *cancel_rx.borrow() {
        return false;
    }
    tokio::select! {
        changed = cancel_rx.changed() => {
            if changed.is_err() || *cancel_rx.borrow() {
                return false;
            }
            false
        }
        res = tokio::time::timeout(timeout, ws.send(message)) => {
            matches!(res, Ok(Ok(())))
        }
    }
}

fn close_grace_timeout(pong_timeout: Duration) -> Duration {
    pong_timeout.min(MAX_CLOSE_TIMEOUT)
}

async fn close_ws_bounded(ws: &mut WsStream, timeout: Duration) {
    drop(tokio::time::timeout(timeout, ws.close(None)).await);
}

async fn run_process_session(
    args: &DataStreamArgs,
    cmd: &str,
    mut ws: WsStream,
    mut noise: NoiseSession,
) {
    let started_at = Instant::now();
    let (_guard, cancel_rx) = args.pool.active_streams().register(
        args.relay_handle.relay_url().clone(),
        args.client_id.clone(),
    );
    args.pool.store().update_client_last_seen(
        args.relay_handle.relay_url(),
        &args.client_id,
        now_unix(),
    );

    let close_timeout = close_grace_timeout(args.pool.config().heartbeat.pong_timeout);
    let mut child = match spawn_remote_command(cmd, &args.pool.config().hc_bin) {
        Ok(child) => child,
        Err(err) => {
            log_spawn_failed(args, &err);
            report_spawn_error(&mut ws, &mut noise, &err, close_timeout).await;
            return;
        }
    };

    let Some(stdin) = child.stdin.take() else {
        log_spawn_failed(args, &"child stdin pipe unavailable");
        terminate_child(&mut child);
        close_ws_bounded(&mut ws, close_timeout).await;
        return;
    };
    log_session_started(args, cmd);

    let (stdin_tx, stdin_task) = spawn_stdin_writer(stdin);
    let mut io_state = build_io_state(args, &mut ws, &mut noise, child, stdin_tx, cancel_rx);

    let (exit_code, reason) = Box::pin(pump_process_io(&mut io_state)).await;
    let bytes_in = io_state.bytes_in;
    let bytes_out = io_state.bytes_out;
    drop(io_state.stdin_tx.take());
    stdin_task.abort();
    terminate_child(&mut io_state.child);

    if let Some(code) = exit_code {
        drop(
            send_encrypted_bounded(&mut ws, &mut noise, &SubFrame::Exit(code), close_timeout).await,
        );
    }
    close_ws_bounded(&mut ws, close_timeout).await;
    log_session_closed(
        args,
        exit_code,
        bytes_in,
        bytes_out,
        started_at.elapsed().as_millis(),
        reason,
    );
}

fn build_io_state<'a>(
    args: &'a DataStreamArgs,
    ws: &'a mut WsStream,
    noise: &'a mut NoiseSession,
    mut child: Child,
    stdin_tx: mpsc::Sender<Bytes>,
    cancel_rx: watch::Receiver<bool>,
) -> ProcessIoState<'a> {
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let heartbeat = args.pool.config().heartbeat;
    ProcessIoState {
        args,
        ws,
        noise,
        child,
        stdout,
        stderr,
        stdin_tx: Some(stdin_tx),
        pending_stdin: None,
        eof_after_pending: false,
        cancel_rx,
        heartbeat: HeartbeatState::new(heartbeat),
        control_write_timeout: heartbeat.pong_timeout,
        data_write_timeout: heartbeat
            .ping_interval
            .saturating_add(heartbeat.pong_timeout),
        stdout_buf: vec![0_u8; MAX_SUBFRAME_PLAINTEXT],
        stderr_buf: vec![0_u8; MAX_SUBFRAME_PLAINTEXT],
        exit_code: None,
        bytes_in: 0,
        bytes_out: 0,
    }
}

fn log_spawn_failed(args: &DataStreamArgs, err: &dyn fmt::Display) {
    args.pool.logger().warn(
        "host.session",
        "spawn_failed",
        &[
            ("relay", args.relay_handle.relay_url()),
            ("client_id", &args.client_id),
            ("stream_id", &args.stream_id),
            ("err", err),
        ],
    );
}

fn log_session_started(args: &DataStreamArgs, cmd: &str) {
    let cmd_kind = if cmd.trim().is_empty() {
        "hc_connect"
    } else {
        "shell"
    };
    let cmd_len = cmd.len();
    args.pool.logger().info(
        "host.session",
        "session_started",
        &[
            ("relay", args.relay_handle.relay_url()),
            ("client_id", &args.client_id),
            ("stream_id", &args.stream_id),
            ("cmd_kind", &cmd_kind),
            ("cmd_len", &cmd_len),
        ],
    );
}

fn log_session_closed(
    args: &DataStreamArgs,
    exit_code: Option<i32>,
    bytes_in: u64,
    bytes_out: u64,
    duration_ms: u128,
    reason: &'static str,
) {
    let exit_str = exit_code.map_or_else(|| "none".to_owned(), |code| code.to_string());
    args.pool.logger().info(
        "host.session",
        "session_closed",
        &[
            ("relay", args.relay_handle.relay_url()),
            ("client_id", &args.client_id),
            ("stream_id", &args.stream_id),
            ("exit_code", &exit_str),
            ("bytes_in", &bytes_in),
            ("bytes_out", &bytes_out),
            ("duration_ms", &duration_ms),
            ("reason", &reason),
        ],
    );
}

async fn report_spawn_error(
    ws: &mut WsStream,
    noise: &mut NoiseSession,
    err: &std::io::Error,
    timeout: Duration,
) {
    let err_frame = SubFrame::Error {
        code: "spawn_failed".to_owned(),
        message: format!("failed to spawn command: {err}"),
    };
    drop(send_encrypted_bounded(ws, noise, &err_frame, timeout).await);
    close_ws_bounded(ws, timeout).await;
}

struct ProcessIoState<'a> {
    args: &'a DataStreamArgs,
    ws: &'a mut WsStream,
    noise: &'a mut NoiseSession,
    child: Child,
    stdout: Option<ChildStdout>,
    stderr: Option<ChildStderr>,
    stdin_tx: Option<mpsc::Sender<Bytes>>,
    pending_stdin: Option<Bytes>,
    eof_after_pending: bool,
    cancel_rx: watch::Receiver<bool>,
    heartbeat: HeartbeatState,
    control_write_timeout: Duration,
    data_write_timeout: Duration,
    stdout_buf: Vec<u8>,
    stderr_buf: Vec<u8>,
    exit_code: Option<i32>,
    bytes_in: u64,
    bytes_out: u64,
}

async fn pump_process_io(state: &mut ProcessIoState<'_>) -> (Option<i32>, &'static str) {
    while state.exit_code.is_none() || state.stdout.is_some() || state.stderr.is_some() {
        if *state.cancel_rx.borrow() {
            return (None, "cancelled");
        }
        match pump_step(state).await {
            PumpStep::Continue => {}
            PumpStep::Abort(reason) => return (None, reason),
        }
    }
    (state.exit_code, "process_exited")
}

enum PumpStep {
    Continue,
    Abort(&'static str),
}

async fn pump_step(state: &mut ProcessIoState<'_>) -> PumpStep {
    let sleep = tokio::time::sleep_until(state.heartbeat.next_deadline());
    tokio::pin!(sleep);
    let can_read_ws = state.pending_stdin.is_none();
    let has_pending_stdin = state.pending_stdin.is_some() && state.stdin_tx.is_some();

    tokio::select! {
        changed = state.cancel_rx.changed() => {
            if changed.is_err() || *state.cancel_rx.borrow() {
                return PumpStep::Abort("cancelled");
            }
            PumpStep::Continue
        }
        () = &mut sleep => handle_heartbeat(state).await,
        res = read_optional_pipe(state.stdout.as_mut(), &mut state.stdout_buf), if state.stdout.is_some() => {
            handle_stdout_result(state, &res).await
        }
        res = read_optional_pipe(state.stderr.as_mut(), &mut state.stderr_buf), if state.stderr.is_some() => {
            handle_stderr_result(state, &res).await
        }
        status = state.child.wait(), if state.exit_code.is_none() => {
            state.exit_code = Some(status.map_or(-1, exit_code_from_status));
            PumpStep::Continue
        }
        permit = reserve_optional_stdin(state.stdin_tx.clone()), if has_pending_stdin => {
            flush_pending_stdin(permit, &mut state.stdin_tx, &mut state.pending_stdin, &mut state.eof_after_pending);
            PumpStep::Continue
        }
        frame = state.ws.next(), if can_read_ws => handle_ws_message(state, frame).await,
    }
}

async fn handle_heartbeat(state: &mut ProcessIoState<'_>) -> PumpStep {
    match state.heartbeat.on_deadline() {
        HeartbeatAction::SendPing => {
            let sent = send_ws_cancellable(
                state.ws,
                Message::Ping(Bytes::new()),
                &mut state.cancel_rx,
                state.control_write_timeout,
            )
            .await;
            if sent {
                PumpStep::Continue
            } else {
                PumpStep::Abort("ping_send_failed")
            }
        }
        HeartbeatAction::TimedOut => PumpStep::Abort("heartbeat_timeout"),
    }
}

async fn read_optional_pipe<R>(pipe: Option<&mut R>, buf: &mut [u8]) -> std::io::Result<usize>
where
    R: tokio::io::AsyncRead + Unpin,
{
    match pipe {
        Some(reader) => reader.read(buf).await,
        None => Ok(0),
    }
}

async fn handle_stdout_result(
    state: &mut ProcessIoState<'_>,
    res: &std::io::Result<usize>,
) -> PumpStep {
    let Some(chunk) = extract_pipe_chunk(res, &state.stdout_buf) else {
        state.stdout = None;
        return PumpStep::Continue;
    };
    let len = u64::try_from(chunk.len()).unwrap_or(0);
    send_pipe_frame(state, SubFrame::Stdout(chunk), len).await
}

async fn handle_stderr_result(
    state: &mut ProcessIoState<'_>,
    res: &std::io::Result<usize>,
) -> PumpStep {
    let Some(chunk) = extract_pipe_chunk(res, &state.stderr_buf) else {
        state.stderr = None;
        return PumpStep::Continue;
    };
    let len = u64::try_from(chunk.len()).unwrap_or(0);
    send_pipe_frame(state, SubFrame::Stderr(chunk), len).await
}

fn extract_pipe_chunk(res: &std::io::Result<usize>, buf: &[u8]) -> Option<Bytes> {
    let Ok(&n) = res.as_ref() else {
        return None;
    };
    if n == 0 {
        return None;
    }
    buf.get(..n).map(Bytes::copy_from_slice)
}

async fn send_pipe_frame(
    state: &mut ProcessIoState<'_>,
    frame: SubFrame,
    payload_bytes: u64,
) -> PumpStep {
    let Ok(plain) = frame.encode() else {
        return PumpStep::Abort("encode_failed");
    };
    let Ok(cipher) = state.noise.encrypt(&plain) else {
        return PumpStep::Abort("encrypt_failed");
    };
    let sent = send_ws_cancellable(
        state.ws,
        Message::Binary(Bytes::from(cipher)),
        &mut state.cancel_rx,
        state.data_write_timeout,
    )
    .await;
    if sent {
        state.bytes_out = state.bytes_out.saturating_add(payload_bytes);
        PumpStep::Continue
    } else {
        PumpStep::Abort("ws_send_failed")
    }
}

async fn reserve_optional_stdin(
    tx: Option<mpsc::Sender<Bytes>>,
) -> Result<mpsc::OwnedPermit<Bytes>, mpsc::error::SendError<()>> {
    match tx {
        Some(sender) => sender.reserve_owned().await,
        None => Err(mpsc::error::SendError(())),
    }
}

fn flush_pending_stdin(
    permit: Result<mpsc::OwnedPermit<Bytes>, mpsc::error::SendError<()>>,
    stdin_tx: &mut Option<mpsc::Sender<Bytes>>,
    pending_stdin: &mut Option<Bytes>,
    eof_after_pending: &mut bool,
) {
    let Some(bytes) = pending_stdin.take() else {
        return;
    };
    if let Ok(slot) = permit {
        drop(slot.send(bytes));
        if *eof_after_pending {
            *eof_after_pending = false;
            *stdin_tx = None;
        }
    } else {
        *stdin_tx = None;
        *eof_after_pending = false;
    }
}

async fn handle_ws_message(
    state: &mut ProcessIoState<'_>,
    frame: Option<Result<Message, tokio_tungstenite::tungstenite::Error>>,
) -> PumpStep {
    let message = match frame {
        Some(Ok(message)) => message,
        Some(Err(_)) => return PumpStep::Abort("ws_read_error"),
        None => return PumpStep::Abort("ws_closed"),
    };
    match message {
        Message::Binary(data) => handle_encrypted_client_frame(state, &data),
        Message::Ping(payload) => {
            let sent = send_ws_cancellable(
                state.ws,
                Message::Pong(payload),
                &mut state.cancel_rx,
                state.control_write_timeout,
            )
            .await;
            if sent {
                PumpStep::Continue
            } else {
                PumpStep::Abort("pong_send_failed")
            }
        }
        Message::Pong(_) => {
            state.heartbeat.on_pong();
            PumpStep::Continue
        }
        Message::Close(_) => PumpStep::Abort("ws_closed"),
        Message::Text(_) | Message::Frame(_) => PumpStep::Abort("unexpected_ws_frame"),
    }
}

fn handle_encrypted_client_frame(state: &mut ProcessIoState<'_>, cipher: &[u8]) -> PumpStep {
    let Ok(plain) = state.noise.decrypt(cipher) else {
        return PumpStep::Abort("decrypt_failed");
    };
    let Ok(subframe) = SubFrame::decode(&plain) else {
        return PumpStep::Abort("invalid_subframe");
    };
    match subframe {
        SubFrame::Stdin(data) => {
            let len = u64::try_from(data.len()).unwrap_or(0);
            state.bytes_in = state.bytes_in.saturating_add(len);
            enqueue_stdin(&mut state.stdin_tx, &mut state.pending_stdin, data);
        }
        SubFrame::EofStdin => {
            if state.pending_stdin.is_some() {
                state.eof_after_pending = true;
            } else {
                state.stdin_tx = None;
            }
        }
        SubFrame::Unbind => {
            log_client_unbound(state.args);
            drop(state.args.pool.revoke_client_fast(&state.args.client_id));
            return PumpStep::Abort("client_unbound");
        }
        _ => {}
    }
    PumpStep::Continue
}

fn enqueue_stdin(
    stdin_tx: &mut Option<mpsc::Sender<Bytes>>,
    pending_stdin: &mut Option<Bytes>,
    data: Bytes,
) {
    let Some(tx) = stdin_tx.as_ref() else {
        return;
    };
    match tx.try_send(data) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(unsent)) => {
            *pending_stdin = Some(unsent);
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            *stdin_tx = None;
        }
    }
}

fn spawn_stdin_writer(stdin: ChildStdin) -> (mpsc::Sender<Bytes>, JoinHandle<()>) {
    let (tx, rx) = mpsc::channel::<Bytes>(STDIN_QUEUE_CHUNKS);
    let handle = tokio::spawn(run_stdin_writer(stdin, rx));
    (tx, handle)
}

async fn run_stdin_writer(mut stdin: ChildStdin, mut rx: mpsc::Receiver<Bytes>) {
    while let Some(chunk) = rx.recv().await {
        if write_stdin_chunk(&mut stdin, &chunk).await.is_err() {
            break;
        }
    }
    drop(stdin.shutdown().await);
}

async fn write_stdin_chunk(stdin: &mut ChildStdin, chunk: &[u8]) -> std::io::Result<()> {
    stdin.write_all(chunk).await?;
    stdin.flush().await
}

fn spawn_remote_command(cmd: &str, hc_bin: &Path) -> std::io::Result<Child> {
    let mut command = if cmd.trim().is_empty() {
        let mut proc_cmd = Command::new(hc_bin);
        proc_cmd.arg("connect");
        proc_cmd
    } else {
        shell_command(cmd)
    };
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
}

#[cfg(unix)]
fn shell_command(cmd: &str) -> Command {
    let mut proc_cmd = Command::new("/bin/sh");
    proc_cmd.arg("-c").arg(cmd);
    proc_cmd
}

#[cfg(windows)]
fn shell_command(cmd: &str) -> Command {
    let mut proc_cmd = Command::new("cmd.exe");
    proc_cmd.args(["/d", "/s", "/c", cmd]);
    proc_cmd
}

fn terminate_child(child: &mut Child) {
    drop(child.start_kill());
}

fn exit_code_from_status(status: ExitStatus) -> i32 {
    status.code().unwrap_or(-1)
}
