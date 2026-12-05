use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant as StdInstant};

use bytes::Bytes;
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt as _, StreamExt as _};
use herdr_relay_core::crypto::random_b64url;
use herdr_relay_core::error::ErrorCode;
use herdr_relay_core::protocol::{
    ClientStreamMsg, ClientStreamServerMsg, HostStreamMsg, HostStreamServerMsg, StreamKind,
};
use herdr_relay_core::types::{ClientId, HostId, SecretString, StreamId};
use herdr_relay_core::ws::{
    HeartbeatAction, HeartbeatState, WsHeartbeatConfig, WsStream, recv_json, send_json_timeout,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;

use crate::state::{HostControlCommand, RelayState};

const BRIDGE_CHANNEL_CAP: usize = 64;
const CTRL_CHANNEL_CAP: usize = 8;
const MAX_LOGGED_STREAM_ID_LEN: usize = 64;

#[derive(Debug, Clone, Copy)]
pub(super) struct BridgeParams {
    pub(super) max_frame_bytes: usize,
    pub(super) buffer_bytes: usize,
    pub(super) heartbeat: WsHeartbeatConfig,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct BridgeStats {
    pub(super) bytes_c2h: u64,
    pub(super) bytes_h2c: u64,
    pub(super) duration_ms: u128,
    pub(super) reason: &'static str,
}

enum BridgeDataItem {
    Binary(Bytes, OwnedSemaphorePermit),
    Close(Option<CloseFrame>),
}

struct ClientAuthReq {
    peer: IpAddr,
    host_id: HostId,
    client_id: ClientId,
    reconnect_token: SecretString,
}

fn signal_abort(abort_tx: &watch::Sender<bool>) {
    let _ = abort_tx.send_replace(true);
}

fn sanitize_stream_id_for_log(raw: &str) -> String {
    raw.chars().take(MAX_LOGGED_STREAM_ID_LEN).collect()
}

fn log_client_auth_rejected(
    state: &RelayState,
    peer: IpAddr,
    host_id: &str,
    client_id: &str,
    code: ErrorCode,
    reason: &str,
) {
    state.logger().warn(
        "relay.stream",
        "client_auth_rejected",
        &[
            ("peer", &peer),
            ("host_id", &host_id),
            ("client_id", &client_id),
            ("code", &code),
            ("reason", &reason),
        ],
    );
}

pub(super) async fn handle_client_stream(
    mut ws: WsStream,
    state: Arc<RelayState>,
    client_ip: IpAddr,
    shutdown_rx: watch::Receiver<bool>,
) {
    let timeout = state.config().stream_timeout;
    let Ok(msg) = recv_json::<WsStream, ClientStreamMsg>(&mut ws, timeout).await else {
        log_client_auth_rejected(
            &state,
            client_ip,
            "unknown",
            "unknown",
            ErrorCode::AuthFailed,
            "invalid_or_missing_client_msg",
        );
        drop(tokio::time::timeout(timeout, ws.send(Message::Close(None))).await);
        return;
    };

    match msg {
        ClientStreamMsg::Auth {
            host_id,
            client_id,
            reconnect_token,
        } => {
            let req = ClientAuthReq {
                peer: client_ip,
                host_id,
                client_id,
                reconnect_token,
            };
            handle_client_auth(ws, state, req, shutdown_rx).await;
        }
        ClientStreamMsg::RevokeSelf {
            host_id,
            client_id,
            reconnect_token,
        } => {
            let req = ClientAuthReq {
                peer: client_ip,
                host_id,
                client_id,
                reconnect_token,
            };
            handle_client_revoke_self(ws, state, &req).await;
        }
    }
}

async fn send_client_error(ws: &mut WsStream, state: &RelayState, code: ErrorCode, message: &str) {
    let msg = ClientStreamServerMsg::Error {
        code,
        message: message.to_owned(),
    };
    let timeout = state
        .config()
        .stream_timeout
        .min(state.config().heartbeat.pong_timeout);
    drop(send_json_timeout(ws, &msg, timeout).await);
}

async fn handle_client_revoke_self(mut ws: WsStream, state: Arc<RelayState>, req: &ClientAuthReq) {
    let write_timeout = state
        .config()
        .stream_timeout
        .min(state.config().heartbeat.pong_timeout);
    match state.revoke_self(&req.host_id, &req.client_id, &req.reconnect_token) {
        Ok(()) => {
            if state.persist_state().await.is_err() {
                state.logger().error(
                    "relay.stream",
                    "client_revoke_self",
                    &[
                        ("peer", &req.peer),
                        ("host_id", &req.host_id),
                        ("client_id", &req.client_id),
                        ("outcome", &"persist_failed"),
                        ("code", &ErrorCode::AuthFailed),
                    ],
                );
                send_client_error(
                    &mut ws,
                    &state,
                    ErrorCode::AuthFailed,
                    "failed to persist revoke",
                )
                .await;
            } else {
                state.logger().info(
                    "relay.stream",
                    "client_revoke_self",
                    &[
                        ("peer", &req.peer),
                        ("host_id", &req.host_id),
                        ("client_id", &req.client_id),
                        ("outcome", &"revoked"),
                        ("code", &"ok"),
                    ],
                );
                drop(
                    send_json_timeout(&mut ws, &ClientStreamServerMsg::Ready, write_timeout).await,
                );
            }
        }
        Err(code) => {
            state.logger().warn(
                "relay.stream",
                "client_revoke_self",
                &[
                    ("peer", &req.peer),
                    ("host_id", &req.host_id),
                    ("client_id", &req.client_id),
                    ("outcome", &"rejected"),
                    ("code", &code),
                ],
            );
            send_client_error(&mut ws, &state, code, "client revocation rejected").await;
        }
    }
    drop(tokio::time::timeout(write_timeout, ws.send(Message::Close(None))).await);
}

async fn reject_client_auth(
    ws: &mut WsStream,
    state: &RelayState,
    req: &ClientAuthReq,
    code: ErrorCode,
    reason: &str,
) {
    log_client_auth_rejected(
        state,
        req.peer,
        req.host_id.as_str(),
        req.client_id.as_str(),
        code,
        reason,
    );
    send_client_error(ws, state, code, reason).await;
    let close_timeout = state
        .config()
        .stream_timeout
        .min(state.config().heartbeat.pong_timeout);
    drop(tokio::time::timeout(close_timeout, ws.send(Message::Close(None))).await);
}

async fn handle_client_auth(
    mut ws: WsStream,
    state: Arc<RelayState>,
    req: ClientAuthReq,
    shutdown_rx: watch::Receiver<bool>,
) {
    if let Err(code) =
        state.verify_committed_client(&req.host_id, &req.client_id, &req.reconnect_token)
    {
        reject_client_auth(&mut ws, &state, &req, code, "client authorization failed").await;
        return;
    }

    let Some(host_tx) = state.host_control_sender(&req.host_id) else {
        reject_client_auth(
            &mut ws,
            &state,
            &req,
            ErrorCode::HostOffline,
            "host is offline",
        )
        .await;
        return;
    };

    let (_active_guard, cancel_rx) =
        state.register_active_stream(req.host_id.clone(), req.client_id.clone());
    let (stream_id, host_ws) = match request_host_data_stream(
        &state,
        &host_tx,
        req.client_id.clone(),
        cancel_rx.clone(),
        shutdown_rx.clone(),
    )
    .await
    {
        Ok(pair) => pair,
        Err(code) => {
            reject_client_auth(
                &mut ws,
                &state,
                &req,
                code,
                "failed to establish host data stream",
            )
            .await;
            return;
        }
    };

    finish_client_data_bridge(
        ws,
        host_ws,
        &state,
        DataBridgeContext {
            peer: req.peer,
            host_id: req.host_id,
            client_id: req.client_id,
            stream_id,
        },
        cancel_rx,
        shutdown_rx,
    )
    .await;
}

struct DataBridgeContext {
    peer: IpAddr,
    host_id: HostId,
    client_id: ClientId,
    stream_id: StreamId,
}

async fn finish_client_data_bridge(
    mut ws: WsStream,
    host_ws: WsStream,
    state: &RelayState,
    ctx: DataBridgeContext,
    cancel_rx: watch::Receiver<bool>,
    shutdown_rx: watch::Receiver<bool>,
) {
    let send_timeout = state
        .config()
        .stream_timeout
        .min(state.config().heartbeat.pong_timeout);
    if send_json_timeout(&mut ws, &ClientStreamServerMsg::Ready, send_timeout)
        .await
        .is_err()
    {
        return;
    }

    state.logger().info(
        "relay.stream",
        "client_stream_ready",
        &[
            ("peer", &ctx.peer),
            ("host_id", &ctx.host_id),
            ("client_id", &ctx.client_id),
            ("stream_id", &ctx.stream_id),
        ],
    );
    state.logger().info(
        "relay.stream",
        "bridge_started",
        &[
            ("kind", &"data"),
            ("host_id", &ctx.host_id),
            ("client_id", &ctx.client_id),
            ("stream_id", &ctx.stream_id),
        ],
    );

    let params = BridgeParams {
        max_frame_bytes: state.config().max_ws_frame_bytes,
        buffer_bytes: state.config().stream_buffer_bytes,
        heartbeat: state.config().heartbeat,
    };
    let summary = bridge_streams(ws, host_ws, params, cancel_rx, shutdown_rx).await;
    state.logger().info(
        "relay.stream",
        "bridge_closed",
        &[
            ("kind", &"data"),
            ("host_id", &ctx.host_id),
            ("client_id", &ctx.client_id),
            ("stream_id", &ctx.stream_id),
            ("bytes_c2h", &summary.bytes_c2h),
            ("bytes_h2c", &summary.bytes_h2c),
            ("duration_ms", &summary.duration_ms),
            ("reason", &summary.reason),
        ],
    );
}

pub(super) async fn send_open_stream_cmd(
    host_tx: &mpsc::Sender<HostControlCommand>,
    open_cmd: HostControlCommand,
    timeout: Duration,
) -> Result<(), ErrorCode> {
    match tokio::time::timeout(timeout, host_tx.send(open_cmd)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err(ErrorCode::HostOffline),
        Err(_) => Err(ErrorCode::StreamTimeout),
    }
}

async fn request_host_data_stream(
    state: &RelayState,
    host_tx: &mpsc::Sender<HostControlCommand>,
    client_id: ClientId,
    cancel_rx: watch::Receiver<bool>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(StreamId, WsStream), ErrorCode> {
    let stream_id = StreamId::generate().map_err(|_| ErrorCode::StreamTimeout)?;
    let token_raw = random_b64url(16).map_err(|_| ErrorCode::StreamTimeout)?;
    let host_stream_token = SecretString::new(token_raw);
    let host_ws_rx = state.register_pending_stream(stream_id.clone(), host_stream_token.clone());

    let open_cmd = HostControlCommand::OpenStream {
        stream_id: stream_id.clone(),
        host_stream_token,
        kind: StreamKind::Data,
        client_id,
        code_hash: None,
    };
    let stream_timeout = state.config().stream_timeout;
    if let Err(code) = send_open_stream_cmd(host_tx, open_cmd, stream_timeout).await {
        state.cancel_pending_stream(&stream_id);
        return Err(code);
    }

    match await_host_stream(host_ws_rx, stream_timeout, cancel_rx, shutdown_rx).await {
        Ok(stream) => Ok((stream_id, stream)),
        Err(code) => {
            state.cancel_pending_stream(&stream_id);
            if code == ErrorCode::StreamTimeout {
                drop(host_tx.try_send(HostControlCommand::ProbeLiveness));
            }
            Err(code)
        }
    }
}

async fn reject_host_stream(
    ws: &mut WsStream,
    state: &RelayState,
    peer: IpAddr,
    stream_id: &str,
    log_reason: &str,
    wire_msg: &str,
) {
    state.logger().warn(
        "relay.stream",
        "host_stream_rejected",
        &[
            ("peer", &peer),
            ("stream_id", &stream_id),
            ("reason", &log_reason),
        ],
    );
    send_host_stream_error(ws, state, ErrorCode::AuthFailed, wire_msg).await;
    let close_timeout = state
        .config()
        .stream_timeout
        .min(state.config().heartbeat.pong_timeout);
    drop(tokio::time::timeout(close_timeout, ws.send(Message::Close(None))).await);
}

pub(super) async fn handle_host_stream(
    mut ws: WsStream,
    state: Arc<RelayState>,
    client_ip: IpAddr,
    raw_stream_id: String,
) {
    let sanitized_id = sanitize_stream_id_for_log(&raw_stream_id);
    let Ok(stream_id) = StreamId::parse(raw_stream_id) else {
        reject_host_stream(
            &mut ws,
            &state,
            client_ip,
            &sanitized_id,
            "invalid_stream_id",
            "invalid stream_id",
        )
        .await;
        return;
    };

    let timeout = state.config().stream_timeout;
    let Ok(HostStreamMsg::HostStreamAuth { host_stream_token }) =
        recv_json::<WsStream, HostStreamMsg>(&mut ws, timeout).await
    else {
        reject_host_stream(
            &mut ws,
            &state,
            client_ip,
            stream_id.as_str(),
            "invalid_host_stream_auth",
            "invalid host stream auth",
        )
        .await;
        return;
    };

    let Some(responder) = state.claim_pending_stream(&stream_id, &host_stream_token) else {
        reject_host_stream(
            &mut ws,
            &state,
            client_ip,
            stream_id.as_str(),
            "unknown_stream_or_invalid_token",
            "unknown stream_id or invalid host_stream_token",
        )
        .await;
        return;
    };

    if send_json_timeout(&mut ws, &HostStreamServerMsg::Ready, timeout)
        .await
        .is_err()
    {
        return;
    }
    state.logger().info(
        "relay.stream",
        "host_stream_attached",
        &[("peer", &client_ip), ("stream_id", &stream_id)],
    );
    drop(responder.send(ws));
}

async fn send_host_stream_error(
    ws: &mut WsStream,
    state: &RelayState,
    code: ErrorCode,
    message: &str,
) {
    let msg = HostStreamServerMsg::Error {
        code,
        message: message.to_owned(),
    };
    let timeout = state
        .config()
        .stream_timeout
        .min(state.config().heartbeat.pong_timeout);
    drop(send_json_timeout(ws, &msg, timeout).await);
}

pub(super) async fn await_host_stream(
    host_ws_rx: oneshot::Receiver<WsStream>,
    timeout: Duration,
    mut cancel_rx: watch::Receiver<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<WsStream, ErrorCode> {
    if *cancel_rx.borrow() {
        return Err(ErrorCode::ClientRevoked);
    }
    if *shutdown_rx.borrow() {
        return Err(ErrorCode::HostOffline);
    }

    let timer = tokio::time::sleep(timeout);
    tokio::pin!(timer);

    tokio::select! {
        res = host_ws_rx => res.map_err(|_| ErrorCode::StreamTimeout),
        () = &mut timer => Err(ErrorCode::StreamTimeout),
        _ = cancel_rx.changed() => Err(ErrorCode::ClientRevoked),
        _ = shutdown_rx.changed() => Err(ErrorCode::HostOffline),
    }
}

struct BridgeEndpoints {
    client_reader: ReaderChannels,
    host_reader: ReaderChannels,
    client_writer: WriterChannels,
    host_writer: WriterChannels,
    abort_tx: watch::Sender<bool>,
}

fn build_bridge_endpoints(buffer_bytes: usize) -> BridgeEndpoints {
    let (abort_tx, abort_rx) = watch::channel(false);
    let (tx_c2h, rx_c2h) = mpsc::channel(BRIDGE_CHANNEL_CAP);
    let (tx_h2c, rx_h2c) = mpsc::channel(BRIDGE_CHANNEL_CAP);
    let (c_pong_out_tx, c_pong_out_rx) = mpsc::channel(CTRL_CHANNEL_CAP);
    let (h_pong_out_tx, h_pong_out_rx) = mpsc::channel(CTRL_CHANNEL_CAP);
    let (c_pong_in_tx, c_pong_in_rx) = mpsc::channel(CTRL_CHANNEL_CAP);
    let (h_pong_in_tx, h_pong_in_rx) = mpsc::channel(CTRL_CHANNEL_CAP);

    let c_paused = Arc::new(AtomicBool::new(false));
    let h_paused = Arc::new(AtomicBool::new(false));

    BridgeEndpoints {
        client_reader: ReaderChannels {
            peer_tx: tx_c2h,
            out_budget: Arc::new(Semaphore::new(buffer_bytes)),
            local_pong_out_tx: c_pong_out_tx,
            local_pong_in_tx: c_pong_in_tx,
            paused_for_backpressure: Arc::clone(&c_paused),
            abort_tx: abort_tx.clone(),
            abort_rx: abort_rx.clone(),
        },
        host_reader: ReaderChannels {
            peer_tx: tx_h2c,
            out_budget: Arc::new(Semaphore::new(buffer_bytes)),
            local_pong_out_tx: h_pong_out_tx,
            local_pong_in_tx: h_pong_in_tx,
            paused_for_backpressure: Arc::clone(&h_paused),
            abort_tx: abort_tx.clone(),
            abort_rx: abort_rx.clone(),
        },
        client_writer: WriterChannels {
            data_rx: rx_h2c,
            pong_out_rx: c_pong_out_rx,
            pong_in_rx: c_pong_in_rx,
            reader_paused: c_paused,
            abort_tx: abort_tx.clone(),
            abort_rx: abort_rx.clone(),
        },
        host_writer: WriterChannels {
            data_rx: rx_c2h,
            pong_out_rx: h_pong_out_rx,
            pong_in_rx: h_pong_in_rx,
            reader_paused: h_paused,
            abort_tx: abort_tx.clone(),
            abort_rx,
        },
        abort_tx,
    }
}

fn select_bridge_reason(reasons: [&'static str; 4]) -> &'static str {
    for candidate in [
        "heartbeat_timeout",
        "frame_too_large",
        "unexpected_frame",
        "ws_error",
        "write_failed",
        "close_frame",
        "eof",
    ] {
        if reasons.contains(&candidate) {
            return candidate;
        }
    }
    "closed"
}

impl BridgeStats {
    fn immediate(reason: &'static str) -> Self {
        Self {
            bytes_c2h: 0,
            bytes_h2c: 0,
            duration_ms: 0,
            reason,
        }
    }
}

pub(super) async fn bridge_streams(
    client_ws: WsStream,
    host_ws: WsStream,
    params: BridgeParams,
    mut cancel_rx: watch::Receiver<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> BridgeStats {
    if *cancel_rx.borrow() {
        return BridgeStats::immediate("revoked");
    }
    if *shutdown_rx.borrow() {
        return BridgeStats::immediate("shutdown");
    }

    let started = StdInstant::now();
    let (client_sink, client_stream) = client_ws.split();
    let (host_sink, host_stream) = host_ws.split();
    let endpoints = build_bridge_endpoints(params.buffer_bytes);
    let abort_tx = endpoints.abort_tx;

    let abort_watcher = async move {
        tokio::select! {
            _ = cancel_rx.changed() => {
                signal_abort(&abort_tx);
                "revoked"
            }
            _ = shutdown_rx.changed() => {
                signal_abort(&abort_tx);
                "shutdown"
            }
        }
    };

    let bridge_fut = async move {
        tokio::join!(
            run_side_reader(client_stream, endpoints.client_reader, params),
            run_side_reader(host_stream, endpoints.host_reader, params),
            run_side_writer(client_sink, endpoints.client_writer, params.heartbeat),
            run_side_writer(host_sink, endpoints.host_writer, params.heartbeat),
        )
    };
    tokio::pin!(bridge_fut);
    tokio::pin!(abort_watcher);

    let (
        abort_reason,
        ((bytes_c2h, client_read), (bytes_h2c, host_read), client_write, host_write),
    ) = tokio::select! {
        res = &mut bridge_fut => (None, res),
        reason = &mut abort_watcher => (Some(reason), bridge_fut.await),
    };

    let reason = abort_reason.unwrap_or_else(|| {
        select_bridge_reason([client_read, host_read, client_write, host_write])
    });
    BridgeStats {
        bytes_c2h,
        bytes_h2c,
        duration_ms: started.elapsed().as_millis(),
        reason,
    }
}

struct ReaderChannels {
    peer_tx: mpsc::Sender<BridgeDataItem>,
    out_budget: Arc<Semaphore>,
    local_pong_out_tx: mpsc::Sender<Bytes>,
    local_pong_in_tx: mpsc::Sender<()>,
    paused_for_backpressure: Arc<AtomicBool>,
    abort_tx: watch::Sender<bool>,
    abort_rx: watch::Receiver<bool>,
}

struct BackpressurePauseGuard<'a>(&'a AtomicBool);

impl<'a> BackpressurePauseGuard<'a> {
    fn enter(flag: &'a AtomicBool) -> Self {
        flag.store(true, Ordering::Release);
        Self(flag)
    }
}

impl Drop for BackpressurePauseGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

enum ReaderStep {
    Continue(u64),
    Stop(&'static str),
}

async fn run_side_reader(
    mut stream: SplitStream<WsStream>,
    mut ch: ReaderChannels,
    params: BridgeParams,
) -> (u64, &'static str) {
    let mut forwarded: u64 = 0;
    loop {
        if *ch.abort_rx.borrow() {
            return (forwarded, "aborted");
        }
        let next = tokio::select! {
            _ = ch.abort_rx.changed() => return (forwarded, "aborted"),
            item = stream.next() => item,
        };
        let Some(frame_res) = next else {
            return (forwarded, "eof");
        };
        let Ok(frame) = frame_res else {
            signal_abort(&ch.abort_tx);
            return (forwarded, "ws_error");
        };
        match process_reader_frame(frame, &mut ch, params).await {
            ReaderStep::Continue(n) => forwarded = forwarded.saturating_add(n),
            ReaderStep::Stop(reason) => return (forwarded, reason),
        }
    }
}

async fn process_reader_frame(
    frame: Message,
    ch: &mut ReaderChannels,
    params: BridgeParams,
) -> ReaderStep {
    match frame {
        Message::Binary(payload) => {
            let _ = ch.local_pong_in_tx.try_send(()).ok();
            forward_binary_frame(payload, ch, params).await
        }
        Message::Ping(data) => {
            drop(ch.local_pong_out_tx.try_send(data));
            ReaderStep::Continue(0)
        }
        Message::Pong(_) => {
            let _ = ch.local_pong_in_tx.try_send(()).ok();
            ReaderStep::Continue(0)
        }
        Message::Close(close_frame) => {
            let _sent = tokio::time::timeout(
                Duration::from_millis(250),
                ch.peer_tx.send(BridgeDataItem::Close(close_frame)),
            )
            .await;
            ReaderStep::Stop("close_frame")
        }
        Message::Text(_) | Message::Frame(_) => {
            signal_abort(&ch.abort_tx);
            ReaderStep::Stop("unexpected_frame")
        }
    }
}

async fn forward_binary_frame(
    payload: Bytes,
    ch: &mut ReaderChannels,
    params: BridgeParams,
) -> ReaderStep {
    if payload.len() > params.max_frame_bytes {
        signal_abort(&ch.abort_tx);
        return ReaderStep::Stop("frame_too_large");
    }
    let payload_len = u64::try_from(payload.len()).unwrap_or(u64::MAX);
    let cost = u32::try_from(payload.len().clamp(1, params.buffer_bytes)).unwrap_or(u32::MAX);
    let _pause_guard = BackpressurePauseGuard::enter(&ch.paused_for_backpressure);
    let permit_fut = Arc::clone(&ch.out_budget).acquire_many_owned(cost);
    let permit = tokio::select! {
        _ = ch.abort_rx.changed() => return ReaderStep::Stop("aborted"),
        res = permit_fut => match res {
            Ok(permit) => permit,
            Err(_) => return ReaderStep::Stop("aborted"),
        },
    };
    let item = BridgeDataItem::Binary(payload, permit);
    tokio::select! {
        _ = ch.abort_rx.changed() => ReaderStep::Stop("aborted"),
        res = ch.peer_tx.send(item) => {
            if res.is_ok() {
                ReaderStep::Continue(payload_len)
            } else {
                ReaderStep::Stop("eof")
            }
        }
    }
}

struct WriterChannels {
    data_rx: mpsc::Receiver<BridgeDataItem>,
    pong_out_rx: mpsc::Receiver<Bytes>,
    pong_in_rx: mpsc::Receiver<()>,
    reader_paused: Arc<AtomicBool>,
    abort_tx: watch::Sender<bool>,
    abort_rx: watch::Receiver<bool>,
}

async fn send_with_cancel(
    sink: &mut SplitSink<WsStream, Message>,
    msg: Message,
    write_timeout: Duration,
    abort_rx: &mut watch::Receiver<bool>,
) -> bool {
    let send_fut = sink.send(msg);
    let timer = tokio::time::sleep(write_timeout);
    tokio::pin!(timer);

    tokio::select! {
        res = send_fut => res.is_ok(),
        () = &mut timer => false,
        _ = abort_rx.changed() => false,
    }
}

async fn run_side_writer(
    mut sink: SplitSink<WsStream, Message>,
    mut ch: WriterChannels,
    hb_cfg: WsHeartbeatConfig,
) -> &'static str {
    let mut heartbeat = HeartbeatState::new(hb_cfg);
    let write_timeout = hb_cfg.ping_interval + hb_cfg.pong_timeout;

    loop {
        if *ch.abort_rx.borrow() {
            return "aborted";
        }
        if let Some(reason) =
            maybe_fire_heartbeat(&mut sink, &mut ch, &mut heartbeat, write_timeout).await
        {
            return reason;
        }
        if let Some(reason) =
            run_writer_step(&mut sink, &mut ch, &mut heartbeat, hb_cfg, write_timeout).await
        {
            return reason;
        }
    }
}

async fn run_writer_step(
    sink: &mut SplitSink<WsStream, Message>,
    ch: &mut WriterChannels,
    heartbeat: &mut HeartbeatState,
    hb_cfg: WsHeartbeatConfig,
    write_timeout: Duration,
) -> Option<&'static str> {
    let sleep = tokio::time::sleep_until(heartbeat.next_deadline());
    tokio::pin!(sleep);

    tokio::select! {
        biased;
        _ = ch.abort_rx.changed() => Some("aborted"),
        Some(()) = ch.pong_in_rx.recv() => {
            heartbeat.on_pong();
            None
        }
        Some(pong_payload) = ch.pong_out_rx.recv() => {
            send_pong_or_abort(sink, ch, pong_payload, write_timeout).await
        }
        () = &mut sleep => {
            maybe_fire_heartbeat(sink, ch, heartbeat, write_timeout).await
        }
        item = ch.data_rx.recv() => {
            handle_writer_data_item(sink, ch, item, hb_cfg.pong_timeout, write_timeout).await
        }
    }
}

async fn send_pong_or_abort(
    sink: &mut SplitSink<WsStream, Message>,
    ch: &mut WriterChannels,
    payload: Bytes,
    write_timeout: Duration,
) -> Option<&'static str> {
    let ok = send_with_cancel(
        sink,
        Message::Pong(payload),
        write_timeout,
        &mut ch.abort_rx,
    )
    .await;
    if !ok {
        signal_abort(&ch.abort_tx);
        return Some("write_failed");
    }
    None
}

async fn handle_writer_data_item(
    sink: &mut SplitSink<WsStream, Message>,
    ch: &mut WriterChannels,
    item: Option<BridgeDataItem>,
    close_timeout: Duration,
    write_timeout: Duration,
) -> Option<&'static str> {
    let (payload, permit) = match item {
        None => {
            let _ =
                send_with_cancel(sink, Message::Close(None), close_timeout, &mut ch.abort_rx).await;
            signal_abort(&ch.abort_tx);
            return Some("eof");
        }
        Some(BridgeDataItem::Close(close_frame)) => {
            let _ = send_with_cancel(
                sink,
                Message::Close(close_frame),
                close_timeout,
                &mut ch.abort_rx,
            )
            .await;
            signal_abort(&ch.abort_tx);
            return Some("close_frame");
        }
        Some(BridgeDataItem::Binary(payload, permit)) => (payload, permit),
    };
    let ok = send_with_cancel(
        sink,
        Message::Binary(payload),
        write_timeout,
        &mut ch.abort_rx,
    )
    .await;
    // Release byte-budget permits strictly after downstream flush completes.
    drop(permit);
    if !ok {
        signal_abort(&ch.abort_tx);
        return Some("write_failed");
    }
    None
}

async fn maybe_fire_heartbeat(
    sink: &mut SplitSink<WsStream, Message>,
    ch: &mut WriterChannels,
    heartbeat: &mut HeartbeatState,
    write_timeout: Duration,
) -> Option<&'static str> {
    while ch.pong_in_rx.try_recv().is_ok() {
        heartbeat.on_pong();
    }
    if Instant::now() < heartbeat.next_deadline() {
        return None;
    }
    if ch.reader_paused.load(Ordering::Acquire) {
        // Reader is blocked on downstream backpressure so inbound Pong frames cannot be drained.
        heartbeat.on_pong();
        return None;
    }
    let reason = match heartbeat.on_deadline() {
        HeartbeatAction::SendPing => {
            let ok = send_with_cancel(
                sink,
                Message::Ping(Bytes::new()),
                write_timeout,
                &mut ch.abort_rx,
            )
            .await;
            if ok { None } else { Some("write_failed") }
        }
        HeartbeatAction::TimedOut => Some("heartbeat_timeout"),
    };
    if reason.is_some() {
        signal_abort(&ch.abort_tx);
    }
    reason
}
