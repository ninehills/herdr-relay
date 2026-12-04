use std::sync::Arc;
use std::time::Duration;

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
    HeartbeatAction, HeartbeatState, WsHeartbeatConfig, WsStream, recv_json, send_json,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::Message;

use crate::state::{HostControlCommand, RelayState};

const BRIDGE_CHANNEL_CAP: usize = 64;
const CTRL_CHANNEL_CAP: usize = 8;

#[derive(Debug, Clone, Copy)]
pub(super) struct BridgeParams {
    pub(super) max_frame_bytes: usize,
    pub(super) buffer_bytes: usize,
    pub(super) heartbeat: WsHeartbeatConfig,
}

enum BridgeDataItem {
    Binary(Bytes, OwnedSemaphorePermit),
}

fn signal_abort(abort_tx: &watch::Sender<bool>) {
    let _ = abort_tx.send_replace(true);
}

pub(super) async fn handle_client_stream(
    mut ws: WsStream,
    state: Arc<RelayState>,
    shutdown_rx: watch::Receiver<bool>,
) {
    let timeout = state.config().stream_timeout;
    let Ok(msg) = recv_json::<WsStream, ClientStreamMsg>(&mut ws, timeout).await else {
        drop(ws.send(Message::Close(None)).await);
        return;
    };

    match msg {
        ClientStreamMsg::Auth {
            host_id,
            client_id,
            reconnect_token,
        } => {
            handle_client_auth(ws, state, host_id, client_id, reconnect_token, shutdown_rx).await;
        }
        ClientStreamMsg::RevokeSelf {
            host_id,
            client_id,
            reconnect_token,
        } => {
            handle_client_revoke_self(ws, state, &host_id, &client_id, &reconnect_token).await;
        }
    }
}

async fn send_client_error(ws: &mut WsStream, code: ErrorCode, message: &str) {
    let msg = ClientStreamServerMsg::Error {
        code,
        message: message.to_owned(),
    };
    drop(send_json(ws, &msg).await);
}

async fn handle_client_revoke_self(
    mut ws: WsStream,
    state: Arc<RelayState>,
    host_id: &HostId,
    client_id: &ClientId,
    reconnect_token: &SecretString,
) {
    match state.revoke_self(host_id, client_id, reconnect_token) {
        Ok(()) => {
            if state.persist_state().await.is_err() {
                send_client_error(&mut ws, ErrorCode::AuthFailed, "failed to persist revoke").await;
            } else {
                drop(send_json(&mut ws, &ClientStreamServerMsg::Ready).await);
            }
        }
        Err(code) => {
            send_client_error(&mut ws, code, "client revocation rejected").await;
        }
    }
    drop(ws.send(Message::Close(None)).await);
}

async fn handle_client_auth(
    mut ws: WsStream,
    state: Arc<RelayState>,
    host_id: HostId,
    client_id: ClientId,
    reconnect_token: SecretString,
    shutdown_rx: watch::Receiver<bool>,
) {
    if let Err(code) = state.verify_committed_client(&host_id, &client_id, &reconnect_token) {
        send_client_error(&mut ws, code, "client authorization failed").await;
        drop(ws.send(Message::Close(None)).await);
        return;
    }

    let Some(host_tx) = state.host_control_sender(&host_id) else {
        send_client_error(&mut ws, ErrorCode::HostOffline, "host is offline").await;
        drop(ws.send(Message::Close(None)).await);
        return;
    };

    let (_active_guard, cancel_rx) = state.register_active_stream(host_id, client_id.clone());
    let host_ws = match request_host_data_stream(
        &state,
        &host_tx,
        client_id,
        cancel_rx.clone(),
        shutdown_rx.clone(),
    )
    .await
    {
        Ok(stream) => stream,
        Err(code) => {
            send_client_error(&mut ws, code, "failed to establish host data stream").await;
            drop(ws.send(Message::Close(None)).await);
            return;
        }
    };

    if send_json(&mut ws, &ClientStreamServerMsg::Ready)
        .await
        .is_err()
    {
        return;
    }

    let params = BridgeParams {
        max_frame_bytes: state.config().max_ws_frame_bytes,
        buffer_bytes: state.config().stream_buffer_bytes,
        heartbeat: state.config().heartbeat,
    };
    bridge_streams(ws, host_ws, params, cancel_rx, shutdown_rx).await;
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
) -> Result<WsStream, ErrorCode> {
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
        Ok(stream) => Ok(stream),
        Err(code) => {
            state.cancel_pending_stream(&stream_id);
            Err(code)
        }
    }
}

pub(super) async fn handle_host_stream(
    mut ws: WsStream,
    state: Arc<RelayState>,
    raw_stream_id: String,
) {
    let Ok(stream_id) = StreamId::parse(raw_stream_id) else {
        send_host_stream_error(&mut ws, ErrorCode::AuthFailed, "invalid stream_id").await;
        drop(ws.send(Message::Close(None)).await);
        return;
    };

    let timeout = state.config().stream_timeout;
    let Ok(HostStreamMsg::HostStreamAuth { host_stream_token }) =
        recv_json::<WsStream, HostStreamMsg>(&mut ws, timeout).await
    else {
        send_host_stream_error(&mut ws, ErrorCode::AuthFailed, "invalid host stream auth").await;
        drop(ws.send(Message::Close(None)).await);
        return;
    };

    let Some(responder) = state.claim_pending_stream(&stream_id, &host_stream_token) else {
        send_host_stream_error(
            &mut ws,
            ErrorCode::AuthFailed,
            "unknown stream_id or invalid host_stream_token",
        )
        .await;
        drop(ws.send(Message::Close(None)).await);
        return;
    };

    if send_json(&mut ws, &HostStreamServerMsg::Ready)
        .await
        .is_err()
    {
        return;
    }
    drop(responder.send(ws));
}

async fn send_host_stream_error(ws: &mut WsStream, code: ErrorCode, message: &str) {
    let msg = HostStreamServerMsg::Error {
        code,
        message: message.to_owned(),
    };
    drop(send_json(ws, &msg).await);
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

    BridgeEndpoints {
        client_reader: ReaderChannels {
            peer_tx: tx_c2h,
            out_budget: Arc::new(Semaphore::new(buffer_bytes)),
            local_pong_out_tx: c_pong_out_tx,
            local_pong_in_tx: c_pong_in_tx,
            abort_tx: abort_tx.clone(),
            abort_rx: abort_rx.clone(),
        },
        host_reader: ReaderChannels {
            peer_tx: tx_h2c,
            out_budget: Arc::new(Semaphore::new(buffer_bytes)),
            local_pong_out_tx: h_pong_out_tx,
            local_pong_in_tx: h_pong_in_tx,
            abort_tx: abort_tx.clone(),
            abort_rx: abort_rx.clone(),
        },
        client_writer: WriterChannels {
            data_rx: rx_h2c,
            pong_out_rx: c_pong_out_rx,
            pong_in_rx: c_pong_in_rx,
            abort_tx: abort_tx.clone(),
            abort_rx: abort_rx.clone(),
        },
        host_writer: WriterChannels {
            data_rx: rx_c2h,
            pong_out_rx: h_pong_out_rx,
            pong_in_rx: h_pong_in_rx,
            abort_tx: abort_tx.clone(),
            abort_rx,
        },
        abort_tx,
    }
}

pub(super) async fn bridge_streams(
    client_ws: WsStream,
    host_ws: WsStream,
    params: BridgeParams,
    mut cancel_rx: watch::Receiver<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    if *cancel_rx.borrow() || *shutdown_rx.borrow() {
        return;
    }

    let (client_sink, client_stream) = client_ws.split();
    let (host_sink, host_stream) = host_ws.split();
    let endpoints = build_bridge_endpoints(params.buffer_bytes);
    let abort_tx = endpoints.abort_tx;

    let abort_watcher = async move {
        tokio::select! {
            _ = cancel_rx.changed() => signal_abort(&abort_tx),
            _ = shutdown_rx.changed() => signal_abort(&abort_tx),
        }
    };

    let bridge_fut = async move {
        tokio::join!(
            run_side_reader(client_stream, endpoints.client_reader, params),
            run_side_reader(host_stream, endpoints.host_reader, params),
            run_side_writer(client_sink, endpoints.client_writer, params.heartbeat),
            run_side_writer(host_sink, endpoints.host_writer, params.heartbeat),
        );
    };
    tokio::pin!(bridge_fut);
    tokio::pin!(abort_watcher);

    tokio::select! {
        () = &mut bridge_fut => {}
        () = &mut abort_watcher => {
            bridge_fut.await;
        }
    }
}

struct ReaderChannels {
    peer_tx: mpsc::Sender<BridgeDataItem>,
    out_budget: Arc<Semaphore>,
    local_pong_out_tx: mpsc::Sender<Bytes>,
    local_pong_in_tx: mpsc::Sender<()>,
    abort_tx: watch::Sender<bool>,
    abort_rx: watch::Receiver<bool>,
}

async fn run_side_reader(
    mut stream: SplitStream<WsStream>,
    mut ch: ReaderChannels,
    params: BridgeParams,
) {
    loop {
        if *ch.abort_rx.borrow() {
            break;
        }
        let next = tokio::select! {
            _ = ch.abort_rx.changed() => break,
            item = stream.next() => item,
        };
        let Some(frame_res) = next else {
            break;
        };
        let Ok(frame) = frame_res else {
            signal_abort(&ch.abort_tx);
            break;
        };
        if !process_reader_frame(frame, &mut ch, params).await {
            break;
        }
    }
}

async fn process_reader_frame(
    frame: Message,
    ch: &mut ReaderChannels,
    params: BridgeParams,
) -> bool {
    match frame {
        Message::Binary(payload) => forward_binary_frame(payload, ch, params).await,
        Message::Ping(data) => {
            drop(ch.local_pong_out_tx.try_send(data));
            true
        }
        Message::Pong(_) => {
            let _ = ch.local_pong_in_tx.try_send(()).ok();
            true
        }
        Message::Close(_) => false,
        Message::Text(_) | Message::Frame(_) => {
            signal_abort(&ch.abort_tx);
            false
        }
    }
}

async fn forward_binary_frame(
    payload: Bytes,
    ch: &mut ReaderChannels,
    params: BridgeParams,
) -> bool {
    if payload.len() > params.max_frame_bytes {
        signal_abort(&ch.abort_tx);
        return false;
    }
    let cost = u32::try_from(payload.len().clamp(1, params.buffer_bytes)).unwrap_or(u32::MAX);
    let permit_fut = Arc::clone(&ch.out_budget).acquire_many_owned(cost);
    let permit = tokio::select! {
        _ = ch.abort_rx.changed() => return false,
        res = permit_fut => match res {
            Ok(permit) => permit,
            Err(_) => return false,
        },
    };
    let item = BridgeDataItem::Binary(payload, permit);
    tokio::select! {
        _ = ch.abort_rx.changed() => false,
        res = ch.peer_tx.send(item) => res.is_ok(),
    }
}

struct WriterChannels {
    data_rx: mpsc::Receiver<BridgeDataItem>,
    pong_out_rx: mpsc::Receiver<Bytes>,
    pong_in_rx: mpsc::Receiver<()>,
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
) {
    let mut heartbeat = HeartbeatState::new(hb_cfg);
    let write_timeout = hb_cfg.ping_interval + hb_cfg.pong_timeout;

    loop {
        if *ch.abort_rx.borrow() {
            break;
        }
        if !maybe_fire_heartbeat(&mut sink, &mut ch, &mut heartbeat, write_timeout).await {
            break;
        }
        if !run_writer_step(&mut sink, &mut ch, &mut heartbeat, hb_cfg, write_timeout).await {
            break;
        }
    }
}

async fn run_writer_step(
    sink: &mut SplitSink<WsStream, Message>,
    ch: &mut WriterChannels,
    heartbeat: &mut HeartbeatState,
    hb_cfg: WsHeartbeatConfig,
    write_timeout: Duration,
) -> bool {
    let sleep = tokio::time::sleep_until(heartbeat.next_deadline());
    tokio::pin!(sleep);

    tokio::select! {
        _ = ch.abort_rx.changed() => false,
        Some(()) = ch.pong_in_rx.recv() => {
            heartbeat.on_pong();
            true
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
) -> bool {
    let ok = send_with_cancel(
        sink,
        Message::Pong(payload),
        write_timeout,
        &mut ch.abort_rx,
    )
    .await;
    if !ok {
        signal_abort(&ch.abort_tx);
    }
    ok
}

async fn handle_writer_data_item(
    sink: &mut SplitSink<WsStream, Message>,
    ch: &mut WriterChannels,
    item: Option<BridgeDataItem>,
    close_timeout: Duration,
    write_timeout: Duration,
) -> bool {
    let Some(BridgeDataItem::Binary(payload, permit)) = item else {
        let _ = send_with_cancel(sink, Message::Close(None), close_timeout, &mut ch.abort_rx).await;
        signal_abort(&ch.abort_tx);
        return false;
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
    }
    ok
}

async fn maybe_fire_heartbeat(
    sink: &mut SplitSink<WsStream, Message>,
    ch: &mut WriterChannels,
    heartbeat: &mut HeartbeatState,
    write_timeout: Duration,
) -> bool {
    while ch.pong_in_rx.try_recv().is_ok() {
        heartbeat.on_pong();
    }
    if Instant::now() < heartbeat.next_deadline() {
        return true;
    }
    let ok = match heartbeat.on_deadline() {
        HeartbeatAction::SendPing => {
            send_with_cancel(
                sink,
                Message::Ping(Bytes::new()),
                write_timeout,
                &mut ch.abort_rx,
            )
            .await
        }
        HeartbeatAction::TimedOut => false,
    };
    if !ok {
        signal_abort(&ch.abort_tx);
    }
    ok
}
