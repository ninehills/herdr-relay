use std::fmt;
use std::path::Path;
use std::process::{ExitStatus, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt as _, StreamExt as _};
use herdr_relay_core::crypto::{DataResponder, NoiseSession};
use herdr_relay_core::protocol::{
    HostControlMsg, MAX_SUBFRAME_PLAINTEXT, SubFrame, WS_CLOSE_AUTH_FAILED, WS_CLOSE_CLIENT_REVOKED,
};
use herdr_relay_core::storage::now_unix;
use herdr_relay_core::types::{ClientId, SecretString, StreamId};
use herdr_relay_core::ws::{
    HeartbeatAction, HeartbeatState, WsStream, close_frame, recv_binary, send_binary_timeout,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;

use crate::error::HostError;
use crate::pool::{RelayHandle, RelayPool, connect_host_stream};

const STDIN_QUEUE_CHUNKS: usize = 32;
const OUTBOUND_CTRL_CAPACITY: usize = 16;
const OUTBOUND_WS_CAPACITY: usize = 32;
const MAX_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
const PIPE_DRAIN_AFTER_EXIT: Duration = Duration::from_millis(500);
const CHILD_WAIT_GRACE: Duration = Duration::from_millis(50);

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
            close_ws_with(&mut ws, Message::Close(None), close_timeout).await;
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
        close_ws_with(
            &mut ws,
            close_frame(WS_CLOSE_CLIENT_REVOKED, "client_revoked"),
            close_timeout,
        )
        .await;
        return;
    }
    dispatch_initial_frame(&args, first_frame, ws, noise).await;
}

async fn open_and_authenticate_data_stream(
    args: &DataStreamArgs,
) -> Option<(WsStream, NoiseSession)> {
    let mut ws = connect_data_ws(args).await?;
    let authorized = lookup_authorized_client(args, &mut ws).await?;
    let close_timeout = close_grace_timeout(args.pool.config().heartbeat.pong_timeout);
    let host_noise_sk = match args.pool.identity().host_noise_sk() {
        Ok(sk) => sk,
        Err(err) => {
            log_session_rejected(args, &err);
            close_ws_with(&mut ws, Message::Close(None), close_timeout).await;
            return None;
        }
    };
    match accept_data_noise(
        &mut ws,
        &host_noise_sk,
        &authorized.cpk,
        args.pool.config().connect_timeout,
    )
    .await
    {
        Ok(noise) => Some((ws, noise)),
        Err(err) => {
            log_session_rejected(args, &err);
            close_ws_with(
                &mut ws,
                close_frame(WS_CLOSE_AUTH_FAILED, "auth_failed"),
                close_timeout,
            )
            .await;
            None
        }
    }
}

async fn connect_data_ws(args: &DataStreamArgs) -> Option<WsStream> {
    let config = args.pool.config();
    let fp = args.relay_handle.relay_fp();
    match connect_host_stream(
        args.relay_handle.relay_url(),
        fp.as_ref(),
        &args.stream_id,
        args.host_stream_token.clone(),
        config.ws_limits,
        config.connect_timeout,
    )
    .await
    {
        Ok(ws) => Some(ws),
        Err(err) => {
            log_session_rejected(args, &err);
            None
        }
    }
}

async fn lookup_authorized_client(
    args: &DataStreamArgs,
    ws: &mut WsStream,
) -> Option<herdr_relay_core::storage::AuthorizedClient> {
    let close_timeout = close_grace_timeout(args.pool.config().heartbeat.pong_timeout);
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
        close_ws_with(
            ws,
            close_frame(WS_CLOSE_CLIENT_REVOKED, "client_revoked"),
            close_timeout,
        )
        .await;
        return None;
    };
    Some(authorized)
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
            close_ws_with(&mut ws, Message::Close(None), close_timeout).await;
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
            close_ws_with(&mut ws, Message::Close(None), close_timeout).await;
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
    send_binary_timeout(ws, msg2_bytes, timeout).await?;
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
    send_binary_timeout(ws, cipher, timeout).await?;
    Ok(())
}

fn close_grace_timeout(pong_timeout: Duration) -> Duration {
    pong_timeout.min(MAX_CLOSE_TIMEOUT)
}

async fn close_ws_with(ws: &mut WsStream, close_msg: Message, timeout: Duration) {
    drop(tokio::time::timeout(timeout, ws.send(close_msg)).await);
}

struct WsWriterChannels {
    ctrl: mpsc::Receiver<Message>,
    data: mpsc::Receiver<Message>,
    cancel: watch::Receiver<bool>,
}

enum OutboundNext {
    Cancel,
    Ctrl(Option<Message>),
    Data(Option<Message>),
}

async fn recv_optional_ws_outbound(
    rx: &mut mpsc::Receiver<Message>,
    closed: bool,
) -> Option<Message> {
    if closed {
        std::future::pending().await
    } else {
        rx.recv().await
    }
}

async fn next_ws_outbound(ch: &mut WsWriterChannels, ctrl_closed: bool) -> OutboundNext {
    tokio::select! {
        biased;
        changed = ch.cancel.changed() => {
            drop(changed);
            OutboundNext::Cancel
        }
        msg = recv_optional_ws_outbound(&mut ch.ctrl, ctrl_closed) => OutboundNext::Ctrl(msg),
        msg = ch.data.recv() => OutboundNext::Data(msg),
    }
}

async fn run_ws_writer(
    mut sink: SplitSink<WsStream, Message>,
    mut ch: WsWriterChannels,
    write_timeout: Duration,
    close_timeout: Duration,
) {
    let mut ctrl_closed = false;
    loop {
        let msg = match next_ws_outbound(&mut ch, ctrl_closed).await {
            OutboundNext::Cancel => break,
            OutboundNext::Ctrl(Some(msg)) | OutboundNext::Data(Some(msg)) => msg,
            OutboundNext::Ctrl(None) => {
                ctrl_closed = true;
                continue;
            }
            OutboundNext::Data(None) => {
                drop(tokio::time::timeout(close_timeout, sink.close()).await);
                return;
            }
        };
        if !matches!(
            tokio::time::timeout(write_timeout, sink.send(msg)).await,
            Ok(Ok(()))
        ) {
            break;
        }
    }
    drop(tokio::time::timeout(close_timeout, sink.send(Message::Close(None))).await);
}

fn spawn_session_ws_writer(
    args: &DataStreamArgs,
    ws_sink: SplitSink<WsStream, Message>,
    cancel: watch::Receiver<bool>,
    close_timeout: Duration,
) -> (mpsc::Sender<Message>, mpsc::Sender<Message>, JoinHandle<()>) {
    let (ctrl_tx, ctrl) = mpsc::channel::<Message>(OUTBOUND_CTRL_CAPACITY);
    let (data_tx, data) = mpsc::channel::<Message>(OUTBOUND_WS_CAPACITY);
    let hb = args.pool.config().heartbeat;
    let write_timeout = hb.ping_interval.saturating_add(hb.pong_timeout);
    let task = tokio::spawn(run_ws_writer(
        ws_sink,
        WsWriterChannels { ctrl, data, cancel },
        write_timeout,
        close_timeout,
    ));
    (ctrl_tx, data_tx, task)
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
    let Some(mut child) = spawn_session_child(args, cmd, &mut ws, &mut noise, close_timeout).await
    else {
        return;
    };
    let pgid = child.id();
    let Some(stdin) = take_child_stdin(args, &mut child, pgid, &mut ws, close_timeout).await else {
        return;
    };
    log_session_started(args, cmd);

    let (ws_sink, ws_stream) = ws.split();
    let (ws_ctrl_tx, ws_data_tx, mut writer_task) =
        spawn_session_ws_writer(args, ws_sink, cancel_rx.clone(), close_timeout);

    let (stdin_tx, stdin_task) = spawn_stdin_writer(stdin);
    let name_rx = args.pool.identity().subscribe_host_name();
    let mut io_state = build_io_state(ProcessIoInit {
        args,
        ws_stream,
        ws_ctrl_tx,
        ws_data_tx,
        noise: &mut noise,
        child,
        stdin_tx,
        cancel_rx,
        name_rx,
    });

    drive_process_session(
        io_state.args,
        &mut io_state,
        &mut writer_task,
        stdin_task,
        pgid,
        started_at,
    )
    .await;
}

async fn spawn_session_child(
    args: &DataStreamArgs,
    cmd: &str,
    ws: &mut WsStream,
    noise: &mut NoiseSession,
    close_timeout: Duration,
) -> Option<Child> {
    match spawn_remote_command(cmd, &args.pool.config().hc_bin) {
        Ok(child) => Some(child),
        Err(err) => {
            log_spawn_failed(args, &err);
            report_spawn_error(ws, noise, &err, close_timeout).await;
            None
        }
    }
}

async fn take_child_stdin(
    args: &DataStreamArgs,
    child: &mut Child,
    pgid: Option<u32>,
    ws: &mut WsStream,
    close_timeout: Duration,
) -> Option<ChildStdin> {
    let Some(stdin) = child.stdin.take() else {
        log_spawn_failed(args, &"child stdin pipe unavailable");
        terminate_child_and_group(child, pgid).await;
        close_ws_with(ws, Message::Close(None), close_timeout).await;
        return None;
    };
    Some(stdin)
}

async fn drive_process_session(
    args: &DataStreamArgs,
    io_state: &mut ProcessIoState<'_>,
    writer_task: &mut JoinHandle<()>,
    stdin_task: JoinHandle<()>,
    pgid: Option<u32>,
    started_at: Instant,
) {
    let close_timeout = close_grace_timeout(args.pool.config().heartbeat.pong_timeout);
    let initial_meta = SubFrame::HostMeta {
        host_name: args.pool.host_name(),
    };
    if !send_subframe_queued(io_state, &initial_meta).await {
        finish_aborted_session(io_state, writer_task, stdin_task, pgid, close_timeout).await;
        log_session_closed(
            args,
            None,
            io_state.bytes_in,
            io_state.bytes_out,
            started_at.elapsed().as_millis(),
            "meta_send_failed",
        );
        return;
    }

    let (exit_code, reason) = Box::pin(pump_process_io(io_state, writer_task)).await;
    drop(io_state.stdin_tx.take());
    stdin_task.abort();
    terminate_child_and_group(&mut io_state.child, pgid).await;

    if let Some(msg) = io_state.pending_out.take() {
        let _flushed = enqueue_ws_msg(
            io_state.ws_data_tx.as_ref(),
            msg,
            &mut io_state.cancel_rx,
            io_state.data_write_timeout,
        )
        .await;
    }
    if let Some(code) = exit_code {
        let _sent = send_subframe_queued(io_state, &SubFrame::Exit(code)).await;
    }
    drop(io_state.ws_ctrl_tx.take());
    drop(io_state.ws_data_tx.take());
    drop(tokio::time::timeout(close_timeout, writer_task).await);
    log_session_closed(
        args,
        exit_code,
        io_state.bytes_in,
        io_state.bytes_out,
        started_at.elapsed().as_millis(),
        reason,
    );
}

async fn finish_aborted_session(
    io_state: &mut ProcessIoState<'_>,
    writer_task: &mut JoinHandle<()>,
    stdin_task: JoinHandle<()>,
    pgid: Option<u32>,
    close_timeout: Duration,
) {
    drop(io_state.stdin_tx.take());
    stdin_task.abort();
    terminate_child_and_group(&mut io_state.child, pgid).await;
    drop(io_state.ws_ctrl_tx.take());
    drop(io_state.ws_data_tx.take());
    drop(tokio::time::timeout(close_timeout, writer_task).await);
}

struct ProcessIoInit<'a> {
    args: &'a DataStreamArgs,
    ws_stream: SplitStream<WsStream>,
    ws_ctrl_tx: mpsc::Sender<Message>,
    ws_data_tx: mpsc::Sender<Message>,
    noise: &'a mut NoiseSession,
    child: Child,
    stdin_tx: mpsc::Sender<Bytes>,
    cancel_rx: watch::Receiver<bool>,
    name_rx: watch::Receiver<String>,
}

fn build_io_state(mut init: ProcessIoInit<'_>) -> ProcessIoState<'_> {
    let stdout = init.child.stdout.take();
    let stderr = init.child.stderr.take();
    let heartbeat = init.args.pool.config().heartbeat;
    ProcessIoState {
        args: init.args,
        ws_stream: init.ws_stream,
        ws_ctrl_tx: Some(init.ws_ctrl_tx),
        ws_data_tx: Some(init.ws_data_tx),
        noise: init.noise,
        child: init.child,
        stdout,
        stderr,
        stdin_tx: Some(init.stdin_tx),
        pending_stdin: None,
        pending_out: None,
        eof_after_pending: false,
        cancel_rx: init.cancel_rx,
        name_rx: init.name_rx,
        heartbeat: HeartbeatState::new(heartbeat),
        control_write_timeout: heartbeat.pong_timeout,
        data_write_timeout: heartbeat
            .ping_interval
            .saturating_add(heartbeat.pong_timeout),
        stdout_buf: vec![0_u8; MAX_SUBFRAME_PLAINTEXT],
        stderr_buf: vec![0_u8; MAX_SUBFRAME_PLAINTEXT],
        exit_code: None,
        drain_deadline: None,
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
    close_ws_with(ws, Message::Close(None), timeout).await;
}

struct ProcessIoState<'a> {
    args: &'a DataStreamArgs,
    ws_stream: SplitStream<WsStream>,
    ws_ctrl_tx: Option<mpsc::Sender<Message>>,
    ws_data_tx: Option<mpsc::Sender<Message>>,
    noise: &'a mut NoiseSession,
    child: Child,
    stdout: Option<ChildStdout>,
    stderr: Option<ChildStderr>,
    stdin_tx: Option<mpsc::Sender<Bytes>>,
    pending_stdin: Option<Bytes>,
    pending_out: Option<Message>,
    eof_after_pending: bool,
    cancel_rx: watch::Receiver<bool>,
    name_rx: watch::Receiver<String>,
    heartbeat: HeartbeatState,
    control_write_timeout: Duration,
    data_write_timeout: Duration,
    stdout_buf: Vec<u8>,
    stderr_buf: Vec<u8>,
    exit_code: Option<i32>,
    drain_deadline: Option<tokio::time::Instant>,
    bytes_in: u64,
    bytes_out: u64,
}

async fn pump_process_io(
    state: &mut ProcessIoState<'_>,
    writer_task: &mut JoinHandle<()>,
) -> (Option<i32>, &'static str) {
    while state.exit_code.is_none()
        || state.stdout.is_some()
        || state.stderr.is_some()
        || state.pending_out.is_some()
    {
        if *state.cancel_rx.borrow() {
            return (None, "cancelled");
        }
        if let Some(deadline) = state.drain_deadline
            && tokio::time::Instant::now() >= deadline
        {
            state.stdout = None;
            state.stderr = None;
            break;
        }
        match pump_step(state, writer_task).await {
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

async fn wait_optional_drain(deadline: Option<tokio::time::Instant>) {
    if let Some(ts) = deadline {
        tokio::time::sleep_until(ts).await;
    } else {
        std::future::pending::<()>().await;
    }
}

async fn wait_optional_child_exit(
    child: &mut Child,
    already_exited: bool,
) -> std::io::Result<ExitStatus> {
    if already_exited {
        std::future::pending().await
    } else {
        child.wait().await
    }
}

async fn read_optional_ws(
    ws: &mut SplitStream<WsStream>,
    paused: bool,
) -> Option<Result<Message, tokio_tungstenite::tungstenite::Error>> {
    if paused {
        std::future::pending().await
    } else {
        ws.next().await
    }
}

enum LifecycleEvent {
    CancelChanged(Result<(), watch::error::RecvError>),
    WriterExited,
    DrainExpired,
    ChildExited(std::io::Result<ExitStatus>),
}

async fn wait_lifecycle_event(
    cancel_rx: &mut watch::Receiver<bool>,
    writer_task: &mut JoinHandle<()>,
    drain_deadline: Option<tokio::time::Instant>,
    child: &mut Child,
    already_exited: bool,
) -> LifecycleEvent {
    tokio::select! {
        changed = cancel_rx.changed() => LifecycleEvent::CancelChanged(changed),
        _ = writer_task => LifecycleEvent::WriterExited,
        () = wait_optional_drain(drain_deadline) => LifecycleEvent::DrainExpired,
        status = wait_optional_child_exit(child, already_exited) => LifecycleEvent::ChildExited(status),
    }
}

fn handle_lifecycle_event(state: &mut ProcessIoState<'_>, event: &LifecycleEvent) -> PumpStep {
    match event {
        LifecycleEvent::CancelChanged(changed) => handle_cancel_change(state, changed),
        LifecycleEvent::WriterExited => PumpStep::Abort("ws_writer_exited"),
        LifecycleEvent::DrainExpired => clear_pipes_on_drain(state),
        LifecycleEvent::ChildExited(status) => record_child_exit(state, status),
    }
}

async fn pump_step(state: &mut ProcessIoState<'_>, writer_task: &mut JoinHandle<()>) -> PumpStep {
    let sleep = tokio::time::sleep_until(state.heartbeat.next_deadline());
    tokio::pin!(sleep);
    let can_read_ws = state.pending_stdin.is_none();
    let pause_pipes = state.pending_out.is_some();
    let drain_deadline = state.drain_deadline;
    let stdin_tx = state
        .pending_stdin
        .is_some()
        .then(|| state.stdin_tx.clone())
        .flatten();
    let out_tx = pause_pipes.then(|| state.ws_data_tx.clone()).flatten();
    let already_exited = state.exit_code.is_some();

    tokio::select! {
        ev = wait_lifecycle_event(
            &mut state.cancel_rx,
            writer_task,
            drain_deadline,
            &mut state.child,
            already_exited,
        ) => handle_lifecycle_event(state, &ev),
        changed = state.name_rx.changed() => handle_host_name_change(state, changed).await,
        () = &mut sleep => handle_heartbeat(state, can_read_ws).await,
        res = read_optional_pipe(state.stdout.as_mut(), &mut state.stdout_buf, pause_pipes) => {
            handle_stdout_result(state, &res)
        }
        res = read_optional_pipe(state.stderr.as_mut(), &mut state.stderr_buf, pause_pipes) => {
            handle_stderr_result(state, &res)
        }
        permit = reserve_optional_slot(out_tx) => {
            flush_pending_out(permit, &mut state.ws_data_tx, &mut state.pending_out)
        }
        permit = reserve_optional_slot(stdin_tx) => {
            flush_pending_stdin(permit, &mut state.stdin_tx, &mut state.pending_stdin, &mut state.eof_after_pending);
            PumpStep::Continue
        }
        frame = read_optional_ws(&mut state.ws_stream, !can_read_ws) => handle_ws_message(state, frame).await,
    }
}

fn handle_cancel_change(
    state: &ProcessIoState<'_>,
    changed: &Result<(), watch::error::RecvError>,
) -> PumpStep {
    if changed.is_err() || *state.cancel_rx.borrow() {
        PumpStep::Abort("cancelled")
    } else {
        PumpStep::Continue
    }
}

fn clear_pipes_on_drain(state: &mut ProcessIoState<'_>) -> PumpStep {
    state.stdout = None;
    state.stderr = None;
    PumpStep::Continue
}

fn record_child_exit(
    state: &mut ProcessIoState<'_>,
    status: &std::io::Result<ExitStatus>,
) -> PumpStep {
    state.exit_code = Some(status.as_ref().map_or(-1, |st| exit_code_from_status(*st)));
    state.drain_deadline = Some(tokio::time::Instant::now() + PIPE_DRAIN_AFTER_EXIT);
    PumpStep::Continue
}

async fn handle_host_name_change(
    state: &mut ProcessIoState<'_>,
    changed: Result<(), watch::error::RecvError>,
) -> PumpStep {
    if changed.is_err() {
        return PumpStep::Continue;
    }
    let new_name = state.name_rx.borrow_and_update().clone();
    let frame = SubFrame::HostMeta {
        host_name: new_name,
    };
    if send_subframe_queued(state, &frame).await {
        PumpStep::Continue
    } else {
        PumpStep::Abort("ws_send_failed")
    }
}

async fn send_subframe_queued(state: &mut ProcessIoState<'_>, frame: &SubFrame) -> bool {
    let Ok(plain) = frame.encode() else {
        return false;
    };
    let Ok(cipher) = state.noise.encrypt(&plain) else {
        return false;
    };
    enqueue_ws_msg(
        state.ws_data_tx.as_ref(),
        Message::Binary(Bytes::from(cipher)),
        &mut state.cancel_rx,
        state.data_write_timeout,
    )
    .await
}

async fn enqueue_ws_msg(
    ws_tx: Option<&mpsc::Sender<Message>>,
    msg: Message,
    cancel_rx: &mut watch::Receiver<bool>,
    timeout: Duration,
) -> bool {
    let Some(tx) = ws_tx else {
        return false;
    };
    if *cancel_rx.borrow() {
        return false;
    }
    tokio::select! {
        changed = cancel_rx.changed() => {
            drop(changed);
            false
        }
        res = tokio::time::timeout(timeout, tx.send(msg)) => {
            matches!(res, Ok(Ok(())))
        }
    }
}

async fn handle_heartbeat(state: &mut ProcessIoState<'_>, can_read_ws: bool) -> PumpStep {
    if !can_read_ws {
        // WS reads are paused due to stdin backpressure; send unsolicited Pong keepalive.
        state.heartbeat.on_pong();
        let sent = enqueue_ws_msg(
            state.ws_ctrl_tx.as_ref(),
            Message::Pong(Bytes::new()),
            &mut state.cancel_rx,
            state.control_write_timeout,
        )
        .await;
        return if sent {
            PumpStep::Continue
        } else {
            PumpStep::Abort("pong_send_failed")
        };
    }
    match state.heartbeat.on_deadline() {
        HeartbeatAction::SendPing => {
            let sent = enqueue_ws_msg(
                state.ws_ctrl_tx.as_ref(),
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

async fn read_optional_pipe<R>(
    pipe: Option<&mut R>,
    buf: &mut [u8],
    paused: bool,
) -> std::io::Result<usize>
where
    R: tokio::io::AsyncRead + Unpin,
{
    if paused {
        return std::future::pending().await;
    }
    match pipe {
        Some(reader) => reader.read(buf).await,
        None => std::future::pending().await,
    }
}

fn handle_stdout_result(state: &mut ProcessIoState<'_>, res: &std::io::Result<usize>) -> PumpStep {
    let Some(chunk) = extract_pipe_chunk(res, &state.stdout_buf) else {
        state.stdout = None;
        return PumpStep::Continue;
    };
    let len = u64::try_from(chunk.len()).unwrap_or(0);
    send_pipe_frame(state, &SubFrame::Stdout(chunk), len)
}

fn handle_stderr_result(state: &mut ProcessIoState<'_>, res: &std::io::Result<usize>) -> PumpStep {
    let Some(chunk) = extract_pipe_chunk(res, &state.stderr_buf) else {
        state.stderr = None;
        return PumpStep::Continue;
    };
    let len = u64::try_from(chunk.len()).unwrap_or(0);
    send_pipe_frame(state, &SubFrame::Stderr(chunk), len)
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

fn send_pipe_frame(
    state: &mut ProcessIoState<'_>,
    frame: &SubFrame,
    payload_bytes: u64,
) -> PumpStep {
    let Some(tx) = state.ws_data_tx.as_ref() else {
        return PumpStep::Abort("ws_send_failed");
    };
    let Ok(plain) = frame.encode() else {
        return PumpStep::Abort("ws_send_failed");
    };
    let Ok(cipher) = state.noise.encrypt(&plain) else {
        return PumpStep::Abort("ws_send_failed");
    };
    let msg = Message::Binary(Bytes::from(cipher));
    match tx.try_send(msg) {
        Ok(()) => {
            state.bytes_out = state.bytes_out.saturating_add(payload_bytes);
            PumpStep::Continue
        }
        Err(mpsc::error::TrySendError::Full(unsent)) => {
            state.pending_out = Some(unsent);
            state.bytes_out = state.bytes_out.saturating_add(payload_bytes);
            PumpStep::Continue
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            state.ws_data_tx = None;
            PumpStep::Abort("ws_send_failed")
        }
    }
}

async fn reserve_optional_slot<T>(
    tx: Option<mpsc::Sender<T>>,
) -> Result<mpsc::OwnedPermit<T>, mpsc::error::SendError<()>> {
    match tx {
        Some(sender) => sender.reserve_owned().await,
        None => std::future::pending().await,
    }
}

fn flush_pending_out(
    permit: Result<mpsc::OwnedPermit<Message>, mpsc::error::SendError<()>>,
    ws_data_tx: &mut Option<mpsc::Sender<Message>>,
    pending_out: &mut Option<Message>,
) -> PumpStep {
    let Some(msg) = pending_out.take() else {
        return PumpStep::Continue;
    };
    permit.map_or_else(
        |_| {
            *ws_data_tx = None;
            PumpStep::Abort("ws_send_failed")
        },
        |slot| {
            drop(slot.send(msg));
            PumpStep::Continue
        },
    )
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
        Message::Binary(data) => {
            state.heartbeat.on_pong();
            handle_encrypted_client_frame(state, &data)
        }
        Message::Ping(payload) => {
            let sent = enqueue_ws_msg(
                state.ws_ctrl_tx.as_ref(),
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
    #[cfg(unix)]
    command.process_group(0);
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

async fn terminate_child_and_group(child: &mut Child, pgid: Option<u32>) {
    #[cfg(unix)]
    if let Some(pid) = pgid.filter(|&p| p > 1 && p != std::process::id()) {
        let neg_pgid = format!("-{pid}");
        drop(
            Command::new("kill")
                .args(["-9", "--", &neg_pgid])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await,
        );
    }
    #[cfg(not(unix))]
    let _ = pgid;
    drop(child.start_kill());
    drop(tokio::time::timeout(CHILD_WAIT_GRACE, child.wait()).await);
}

fn exit_code_from_status(status: ExitStatus) -> i32 {
    status.code().unwrap_or(-1)
}
