use std::net::IpAddr;
use std::sync::Arc;

use futures_util::SinkExt as _;
use herdr_relay_core::crypto::{random_b64url, sha256_hex};
use herdr_relay_core::error::ErrorCode;
use herdr_relay_core::protocol::{PairClientMsg, PairServerMsg, StreamKind};
use herdr_relay_core::types::{ClientId, HostId, SecretString, StreamId};
use herdr_relay_core::ws::{WsStream, recv_json, send_json_timeout};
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
    state
        .logger()
        .info("relay.pair", "pair_attempt", &[("peer", &client_ip)]);

    let Some((host_id, code_hash)) = accept_pair_request(&mut ws, &state, client_ip).await else {
        let close_timeout = state
            .config()
            .stream_timeout
            .min(state.config().heartbeat.pong_timeout);
        drop(tokio::time::timeout(close_timeout, ws.send(Message::Close(None))).await);
        return;
    };

    let Some(host_tx) = state.host_control_sender(&host_id) else {
        state.record_pair_failure(Some(&host_id));
        log_pair_rejected(
            &state,
            client_ip,
            host_id.as_str(),
            ErrorCode::HostOffline,
            "host is offline",
        );
        send_pair_error(&mut ws, &state, ErrorCode::HostOffline, "host is offline").await;
        let close_timeout = state
            .config()
            .stream_timeout
            .min(state.config().heartbeat.pong_timeout);
        drop(tokio::time::timeout(close_timeout, ws.send(Message::Close(None))).await);
        return;
    };

    let Some(setup) = generate_pair_credentials(client_ip, host_id, code_hash) else {
        let close_timeout = state
            .config()
            .stream_timeout
            .min(state.config().heartbeat.pong_timeout);
        drop(tokio::time::timeout(close_timeout, ws.send(Message::Close(None))).await);
        return;
    };

    open_and_bridge_pair(ws, state, host_tx, setup, shutdown_rx).await;
}

struct PairSetup {
    peer: IpAddr,
    host_id: HostId,
    code_hash: String,
    client_id: ClientId,
    reconnect_token: SecretString,
    token_hash: String,
    stream_id: StreamId,
    host_stream_token: SecretString,
}

fn log_pair_rejected(
    state: &RelayState,
    peer: IpAddr,
    host_id: &str,
    code: ErrorCode,
    reason: &str,
) {
    state.logger().warn(
        "relay.pair",
        "pair_rejected",
        &[
            ("peer", &peer),
            ("host_id", &host_id),
            ("code", &code),
            ("reason", &reason),
        ],
    );
}

async fn reject_failed_pair(
    ws: &mut WsStream,
    state: &RelayState,
    setup: &PairSetup,
    code: ErrorCode,
    reason: &str,
) {
    cleanup_failed_pair(state, &setup.stream_id, &setup.host_id, &setup.client_id);
    log_pair_rejected(state, setup.peer, setup.host_id.as_str(), code, reason);
    send_pair_error(ws, state, code, reason).await;
    let close_timeout = state
        .config()
        .stream_timeout
        .min(state.config().heartbeat.pong_timeout);
    drop(tokio::time::timeout(close_timeout, ws.send(Message::Close(None))).await);
}

async fn establish_pair_host_stream(
    ws: &mut WsStream,
    state: &RelayState,
    host_tx: &mpsc::Sender<HostControlCommand>,
    setup: &PairSetup,
    cancel_rx: watch::Receiver<bool>,
    shutdown_rx: watch::Receiver<bool>,
) -> Option<WsStream> {
    let host_ws_rx =
        state.register_pending_stream(setup.stream_id.clone(), setup.host_stream_token.clone());
    let open_cmd = HostControlCommand::OpenStream {
        stream_id: setup.stream_id.clone(),
        host_stream_token: setup.host_stream_token.clone(),
        kind: StreamKind::Pair,
        client_id: setup.client_id.clone(),
        code_hash: Some(setup.code_hash.clone()),
    };
    let stream_timeout = state.config().stream_timeout;
    if let Err(code) = send_open_stream_cmd(host_tx, open_cmd, stream_timeout).await {
        reject_failed_pair(
            ws,
            state,
            setup,
            code,
            "failed to dispatch pairing stream to host",
        )
        .await;
        return None;
    }
    match await_host_stream(host_ws_rx, stream_timeout, cancel_rx, shutdown_rx).await {
        Ok(stream) => Some(stream),
        Err(code) => {
            if code == ErrorCode::StreamTimeout {
                drop(host_tx.try_send(HostControlCommand::ProbeLiveness));
            }
            reject_failed_pair(
                ws,
                state,
                setup,
                code,
                "host did not establish pairing stream",
            )
            .await;
            None
        }
    }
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

    let Some(host_ws) = establish_pair_host_stream(
        &mut ws,
        &state,
        &host_tx,
        &setup,
        cancel_rx.clone(),
        shutdown_rx.clone(),
    )
    .await
    else {
        return;
    };

    finish_pair_bridge(
        ws,
        host_ws,
        &state,
        PairBridgeContext {
            peer: setup.peer,
            host_id: setup.host_id,
            client_id: setup.client_id,
            reconnect_token: setup.reconnect_token,
            stream_id: setup.stream_id,
        },
        cancel_rx,
        shutdown_rx,
    )
    .await;
}

struct PairBridgeContext {
    peer: IpAddr,
    host_id: HostId,
    client_id: ClientId,
    reconnect_token: SecretString,
    stream_id: StreamId,
}

async fn finish_pair_bridge(
    mut ws: WsStream,
    host_ws: WsStream,
    state: &RelayState,
    ctx: PairBridgeContext,
    cancel_rx: watch::Receiver<bool>,
    shutdown_rx: watch::Receiver<bool>,
) {
    let ready = PairServerMsg::PairReady {
        host_id: ctx.host_id.clone(),
        client_id: ctx.client_id.clone(),
        reconnect_token: ctx.reconnect_token,
    };
    let send_timeout = state
        .config()
        .stream_timeout
        .min(state.config().heartbeat.pong_timeout);
    if send_json_timeout(&mut ws, &ready, send_timeout)
        .await
        .is_err()
    {
        return;
    }

    state.logger().info(
        "relay.pair",
        "pair_ready",
        &[
            ("peer", &ctx.peer),
            ("host_id", &ctx.host_id),
            ("client_id", &ctx.client_id),
            ("stream_id", &ctx.stream_id),
        ],
    );
    state.logger().info(
        "relay.pair",
        "bridge_started",
        &[
            ("kind", &"pair"),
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
        "relay.pair",
        "bridge_closed",
        &[
            ("kind", &"pair"),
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

fn generate_pair_credentials(
    peer: IpAddr,
    host_id: HostId,
    code_hash: String,
) -> Option<PairSetup> {
    let client_id = ClientId::generate().ok()?;
    let reconnect_raw = random_b64url(32).ok()?;
    let token_hash = sha256_hex(reconnect_raw.as_bytes());
    let stream_id = StreamId::generate().ok()?;
    let host_stream_token = SecretString::new(random_b64url(16).ok()?);
    Some(PairSetup {
        peer,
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

async fn send_pair_error(ws: &mut WsStream, state: &RelayState, code: ErrorCode, message: &str) {
    let msg = PairServerMsg::Error {
        code,
        message: message.to_owned(),
    };
    let timeout = state
        .config()
        .stream_timeout
        .min(state.config().heartbeat.pong_timeout);
    drop(send_json_timeout(ws, &msg, timeout).await);
}

async fn reject_pair_request(
    ws: &mut WsStream,
    state: &RelayState,
    peer: IpAddr,
    host_id: &str,
    code: ErrorCode,
    reason: &str,
) {
    log_pair_rejected(state, peer, host_id, code, reason);
    send_pair_error(ws, state, code, reason).await;
}

async fn consume_and_validate_code(
    ws: &mut WsStream,
    state: &RelayState,
    client_ip: IpAddr,
    code: &SecretString,
) -> Option<(HostId, String)> {
    match state.consume_code(code.expose()) {
        ConsumeCodeResult::Valid { host_id, code_hash } => {
            if !state.check_pair_host_allowed(&host_id) {
                reject_pair_request(
                    ws,
                    state,
                    client_ip,
                    host_id.as_str(),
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
            reject_pair_request(
                ws,
                state,
                client_ip,
                host_id.as_str(),
                ErrorCode::CodeExpired,
                "pairing code expired",
            )
            .await;
            None
        }
        ConsumeCodeResult::Invalid => {
            state.record_pair_failure(None);
            reject_pair_request(
                ws,
                state,
                client_ip,
                "unknown",
                ErrorCode::CodeInvalid,
                "pairing code invalid",
            )
            .await;
            None
        }
    }
}

async fn accept_pair_request(
    ws: &mut WsStream,
    state: &RelayState,
    client_ip: IpAddr,
) -> Option<(HostId, String)> {
    let timeout = state.config().stream_timeout;
    let Ok(PairClientMsg::Pair { code }) = recv_json::<WsStream, PairClientMsg>(ws, timeout).await
    else {
        log_pair_rejected(
            state,
            client_ip,
            "unknown",
            ErrorCode::AuthFailed,
            "invalid_or_missing_pair_msg",
        );
        return None;
    };
    if !state.check_pair_attempt(client_ip) {
        reject_pair_request(
            ws,
            state,
            client_ip,
            "unknown",
            ErrorCode::RateLimited,
            "pairing rate limit exceeded",
        )
        .await;
        return None;
    }
    consume_and_validate_code(ws, state, client_ip, &code).await
}
