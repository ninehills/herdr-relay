use std::net::IpAddr;
use std::sync::Arc;

use futures_util::SinkExt as _;
use herdr_relay_core::crypto::{random_b64url, sha256_hex};
use herdr_relay_core::error::ErrorCode;
use herdr_relay_core::protocol::{PairClientMsg, PairServerMsg, StreamKind};
use herdr_relay_core::types::{ClientId, HostId, SecretString, StreamId};
use herdr_relay_core::ws::{WsStream, recv_json, send_json};
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::tungstenite::Message;

use crate::state::{ConsumeCodeResult, HostControlCommand, RelayState};
use crate::stream::{BridgeParams, await_host_stream, bridge_streams, send_open_stream_cmd};

pub(super) async fn handle_pair(
    mut ws: WsStream,
    state: Arc<RelayState>,
    client_ip: IpAddr,
    shutdown_rx: watch::Receiver<bool>,
) {
    let Some((host_id, code_hash)) = accept_pair_request(&mut ws, &state, client_ip).await else {
        drop(ws.send(Message::Close(None)).await);
        return;
    };

    let Some(host_tx) = state.host_control_sender(&host_id) else {
        state.record_pair_failure(Some(&host_id));
        send_pair_error(&mut ws, ErrorCode::HostOffline, "host is offline").await;
        drop(ws.send(Message::Close(None)).await);
        return;
    };

    let Some(setup) = generate_pair_credentials(host_id, code_hash) else {
        drop(ws.send(Message::Close(None)).await);
        return;
    };

    open_and_bridge_pair(ws, state, host_tx, setup, shutdown_rx).await;
}

struct PairSetup {
    host_id: HostId,
    code_hash: String,
    client_id: ClientId,
    reconnect_token: SecretString,
    token_hash: String,
    stream_id: StreamId,
    host_stream_token: SecretString,
}

async fn open_and_bridge_pair(
    mut ws: WsStream,
    state: Arc<RelayState>,
    host_tx: mpsc::Sender<HostControlCommand>,
    setup: PairSetup,
    shutdown_rx: watch::Receiver<bool>,
) {
    state.insert_uncommitted_pair(
        setup.host_id.clone(),
        setup.client_id.clone(),
        setup.token_hash.clone(),
    );
    let (_active_guard, cancel_rx) =
        state.register_active_stream(setup.host_id.clone(), setup.client_id.clone());
    let host_ws_rx =
        state.register_pending_stream(setup.stream_id.clone(), setup.host_stream_token.clone());

    let open_cmd = HostControlCommand::OpenStream {
        stream_id: setup.stream_id.clone(),
        host_stream_token: setup.host_stream_token,
        kind: StreamKind::Pair,
        client_id: setup.client_id.clone(),
        code_hash: Some(setup.code_hash),
    };
    let stream_timeout = state.config().stream_timeout;
    if let Err(code) = send_open_stream_cmd(&host_tx, open_cmd, stream_timeout).await {
        cleanup_failed_pair(&state, &setup.stream_id, &setup.host_id, &setup.client_id);
        send_pair_error(&mut ws, code, "failed to dispatch pairing stream to host").await;
        drop(tokio::time::timeout(stream_timeout, ws.send(Message::Close(None))).await);
        return;
    }

    let host_ws = match await_host_stream(
        host_ws_rx,
        stream_timeout,
        cancel_rx.clone(),
        shutdown_rx.clone(),
    )
    .await
    {
        Ok(stream) => stream,
        Err(code) => {
            cleanup_failed_pair(&state, &setup.stream_id, &setup.host_id, &setup.client_id);
            send_pair_error(&mut ws, code, "host did not establish pairing stream").await;
            drop(tokio::time::timeout(stream_timeout, ws.send(Message::Close(None))).await);
            return;
        }
    };

    let ready = PairServerMsg::PairReady {
        host_id: setup.host_id,
        client_id: setup.client_id,
        reconnect_token: setup.reconnect_token,
    };
    if send_json(&mut ws, &ready).await.is_err() {
        return;
    }

    let params = BridgeParams {
        max_frame_bytes: state.config().max_ws_frame_bytes,
        buffer_bytes: state.config().stream_buffer_bytes,
        heartbeat: state.config().heartbeat,
    };
    bridge_streams(ws, host_ws, params, cancel_rx, shutdown_rx).await;
}

fn generate_pair_credentials(host_id: HostId, code_hash: String) -> Option<PairSetup> {
    let client_id = ClientId::generate().ok()?;
    let reconnect_raw = random_b64url(32).ok()?;
    let token_hash = sha256_hex(reconnect_raw.as_bytes());
    let stream_id = StreamId::generate().ok()?;
    let host_stream_token = SecretString::new(random_b64url(16).ok()?);
    Some(PairSetup {
        host_id,
        code_hash,
        client_id,
        reconnect_token: SecretString::new(reconnect_raw),
        token_hash,
        stream_id,
        host_stream_token,
    })
}

fn cleanup_failed_pair(
    state: &RelayState,
    stream_id: &StreamId,
    host_id: &HostId,
    client_id: &ClientId,
) {
    state.cancel_pending_stream(stream_id);
    state.remove_uncommitted_pair(host_id, client_id);
    state.record_pair_failure(Some(host_id));
}

async fn send_pair_error(ws: &mut WsStream, code: ErrorCode, message: &str) {
    let msg = PairServerMsg::Error {
        code,
        message: message.to_owned(),
    };
    drop(send_json(ws, &msg).await);
}

async fn accept_pair_request(
    ws: &mut WsStream,
    state: &RelayState,
    client_ip: IpAddr,
) -> Option<(HostId, String)> {
    let timeout = state.config().stream_timeout;
    let Ok(PairClientMsg::Pair { code }) = recv_json::<WsStream, PairClientMsg>(ws, timeout).await
    else {
        return None;
    };
    if !state.check_pair_attempt(client_ip) {
        send_pair_error(ws, ErrorCode::RateLimited, "pairing rate limit exceeded").await;
        return None;
    }
    match state.consume_code(code.expose()) {
        ConsumeCodeResult::Valid { host_id, code_hash } => {
            if !state.check_pair_host_allowed(&host_id) {
                send_pair_error(
                    ws,
                    ErrorCode::RateLimited,
                    "host pairing failure rate limit exceeded",
                )
                .await;
                return None;
            }
            Some((host_id, code_hash))
        }
        ConsumeCodeResult::Expired { host_id } => {
            state.record_pair_failure(Some(&host_id));
            send_pair_error(ws, ErrorCode::CodeExpired, "pairing code expired").await;
            None
        }
        ConsumeCodeResult::Invalid => {
            state.record_pair_failure(None);
            send_pair_error(ws, ErrorCode::CodeInvalid, "pairing code invalid").await;
            None
        }
    }
}
