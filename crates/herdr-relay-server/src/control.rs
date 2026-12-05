use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::{SinkExt as _, StreamExt as _};
use herdr_relay_core::crypto::{
    b64url_decode_64, b64url_encode, ct_eq_secret_str, derive_host_id, random_bytes,
    verify_host_challenge,
};
use herdr_relay_core::error::ErrorCode;
use herdr_relay_core::protocol::{
    HostControlMsg, ServerControlMsg, StreamKind, WS_CLOSE_SESSION_REPLACED,
    is_valid_wire_host_name,
};
use herdr_relay_core::types::{ClientId, HostId, KeyBytes32, SecretString};
use herdr_relay_core::ws::{
    HeartbeatAction, HeartbeatState, WsStream, close_frame, close_going_away, recv_json, send_json,
};
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::tungstenite::Message;

use crate::state::{HostControlCommand, RelayState};

pub(super) async fn handle_host_control(
    mut ws: WsStream,
    state: Arc<RelayState>,
    client_ip: IpAddr,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let write_timeout = state.config().heartbeat.pong_timeout;
    let Some(host_id) = authenticate_host(&mut ws, &state, client_ip, write_timeout).await else {
        let _ = send_control_frame(&mut ws, Message::Close(None), write_timeout).await;
        return;
    };

    let connected_at = Instant::now();
    let (_guard, mut cmd_rx, replaced) = state.install_host_session(host_id.clone());
    let host_name = state.host_name(&host_id).unwrap_or_default();
    state.logger().info(
        "relay.control",
        "host_registered",
        &[
            ("peer", &client_ip),
            ("host_id", &host_id),
            ("host_name", &host_name),
            ("replaced", &replaced),
        ],
    );

    if !send_control_json(&mut ws, &ServerControlMsg::Registered, write_timeout).await {
        log_host_disconnected(
            &state,
            &host_id,
            client_ip,
            "registered_send_failed",
            connected_at,
        );
        return;
    }

    let reason = run_control_loop(&mut ws, &state, &host_id, &mut cmd_rx, &mut shutdown_rx).await;
    log_host_disconnected(&state, &host_id, client_ip, reason, connected_at);
    let close_msg = match reason {
        "replaced" => close_frame(WS_CLOSE_SESSION_REPLACED, "session_replaced"),
        "shutdown" => close_going_away("server_shutdown"),
        _ => Message::Close(None),
    };
    let _ = send_control_frame(&mut ws, close_msg, write_timeout).await;
}

fn log_host_disconnected(
    state: &RelayState,
    host_id: &HostId,
    peer: IpAddr,
    reason: &str,
    connected_at: Instant,
) {
    let duration_ms = connected_at.elapsed().as_millis();
    state.logger().info(
        "relay.control",
        "host_disconnected",
        &[
            ("host_id", host_id),
            ("peer", &peer),
            ("reason", &reason),
            ("duration_ms", &duration_ms),
        ],
    );
}

fn log_register_rejected(
    state: &RelayState,
    peer: IpAddr,
    host_id: &str,
    code: ErrorCode,
    reason: &str,
) {
    state.logger().warn(
        "relay.control",
        "register_rejected",
        &[
            ("peer", &peer),
            ("host_id", &host_id),
            ("code", &code),
            ("reason", &reason),
        ],
    );
}

async fn send_control_json(ws: &mut WsStream, msg: &ServerControlMsg, timeout: Duration) -> bool {
    tokio::time::timeout(timeout, send_json(ws, msg))
        .await
        .is_ok_and(|res| res.is_ok())
}

async fn send_control_frame(ws: &mut WsStream, msg: Message, timeout: Duration) -> bool {
    tokio::time::timeout(timeout, ws.send(msg))
        .await
        .is_ok_and(|res| res.is_ok())
}

async fn send_control_error(
    ws: &mut WsStream,
    code: ErrorCode,
    message: &str,
    client_id: Option<ClientId>,
    write_timeout: Duration,
) -> bool {
    let msg = ServerControlMsg::Error {
        code,
        message: message.to_owned(),
        client_id,
    };
    send_control_json(ws, &msg, write_timeout).await
}

async fn authenticate_host(
    ws: &mut WsStream,
    state: &RelayState,
    client_ip: IpAddr,
    write_timeout: Duration,
) -> Option<HostId> {
    let Ok(nonce_bytes) = random_bytes::<32>() else {
        return None;
    };
    let challenge = ServerControlMsg::Challenge {
        nonce: b64url_encode(&nonce_bytes),
    };
    if !send_control_json(ws, &challenge, write_timeout).await {
        return None;
    }

    let timeout = state.config().stream_timeout;
    let Ok(msg) = recv_json::<WsStream, HostControlMsg>(ws, timeout).await else {
        log_register_rejected(
            state,
            client_ip,
            "unknown",
            ErrorCode::AuthFailed,
            "invalid_or_missing_register",
        );
        return None;
    };
    if !state.check_register_allowed(client_ip) {
        state.logger().warn(
            "relay.control",
            "register_rate_limited",
            &[("peer", &client_ip)],
        );
        let _ = send_control_error(
            ws,
            ErrorCode::RateLimited,
            "too many failed registrations",
            None,
            write_timeout,
        )
        .await;
        return None;
    }

    complete_host_registration(ws, state, client_ip, &nonce_bytes, msg).await
}

async fn complete_host_registration(
    ws: &mut WsStream,
    state: &RelayState,
    client_ip: IpAddr,
    nonce_bytes: &[u8; 32],
    msg: HostControlMsg,
) -> Option<HostId> {
    let write_timeout = state.config().heartbeat.pong_timeout;
    let HostControlMsg::Register {
        access_token,
        host_id,
        host_auth_pk,
        sig,
        host_name,
    } = msg
    else {
        state.record_register_failure(client_ip);
        log_register_rejected(
            state,
            client_ip,
            "unknown",
            ErrorCode::AuthFailed,
            "expected register message",
        );
        let _ = send_control_error(
            ws,
            ErrorCode::AuthFailed,
            "expected register message",
            None,
            write_timeout,
        )
        .await;
        return None;
    };

    if let Err(reason) = verify_register_credentials(
        state,
        &access_token,
        &host_id,
        &host_auth_pk,
        nonce_bytes,
        &sig,
    ) {
        state.record_register_failure(client_ip);
        log_register_rejected(
            state,
            client_ip,
            host_id.as_str(),
            ErrorCode::AuthFailed,
            reason,
        );
        let _ = send_control_error(ws, ErrorCode::AuthFailed, reason, None, write_timeout).await;
        return None;
    }

    let sanitized_name = host_name
        .as_deref()
        .filter(|name| is_valid_wire_host_name(name));
    record_and_persist_host(ws, state, client_ip, host_id, &host_auth_pk, sanitized_name).await
}

async fn record_and_persist_host(
    ws: &mut WsStream,
    state: &RelayState,
    client_ip: IpAddr,
    host_id: HostId,
    host_auth_pk: &KeyBytes32,
    host_name: Option<&str>,
) -> Option<HostId> {
    let write_timeout = state.config().heartbeat.pong_timeout;
    let needs_persist = match state.verify_and_record_host(&host_id, host_auth_pk, host_name) {
        Ok(changed) => changed,
        Err(code) => {
            state.record_register_failure(client_ip);
            log_register_rejected(
                state,
                client_ip,
                host_id.as_str(),
                code,
                "host_auth_pk mismatch for host_id",
            );
            let _ = send_control_error(
                ws,
                code,
                "host_auth_pk mismatch for host_id",
                None,
                write_timeout,
            )
            .await;
            return None;
        }
    };
    if needs_persist && state.persist_state().await.is_err() {
        log_register_rejected(
            state,
            client_ip,
            host_id.as_str(),
            ErrorCode::AuthFailed,
            "failed to persist host state",
        );
        let _ = send_control_error(
            ws,
            ErrorCode::AuthFailed,
            "failed to persist host state",
            None,
            write_timeout,
        )
        .await;
        return None;
    }
    Some(host_id)
}

fn verify_register_credentials(
    state: &RelayState,
    access_token: &SecretString,
    host_id: &HostId,
    host_auth_pk: &KeyBytes32,
    nonce_bytes: &[u8; 32],
    sig_b64: &str,
) -> Result<(), &'static str> {
    if !ct_eq_secret_str(state.access_token(), access_token.expose()) {
        return Err("invalid access token");
    }
    if derive_host_id(host_auth_pk) != *host_id {
        return Err("host_id does not match host_auth_pk");
    }
    let sig_bytes = b64url_decode_64(sig_b64).map_err(|_| "invalid signature encoding")?;
    verify_host_challenge(host_auth_pk, nonce_bytes, host_id, &sig_bytes)
        .map_err(|_| "invalid challenge signature")?;
    Ok(())
}

async fn run_control_loop(
    ws: &mut WsStream,
    state: &RelayState,
    host_id: &HostId,
    cmd_rx: &mut mpsc::Receiver<HostControlCommand>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> &'static str {
    let hb_cfg = state.config().heartbeat;
    let mut heartbeat = HeartbeatState::new(hb_cfg);

    loop {
        if *shutdown_rx.borrow() {
            return "shutdown";
        }
        let sleep = tokio::time::sleep_until(heartbeat.next_deadline());
        tokio::pin!(sleep);

        tokio::select! {
            _ = shutdown_rx.changed() => return "shutdown",
            () = &mut sleep => {
                if let Some(reason) = handle_control_heartbeat(ws, state, host_id, &mut heartbeat).await {
                    return reason;
                }
            }
            cmd = cmd_rx.recv() => {
                if let Some(reason) = handle_outbound_cmd(ws, state, host_id, cmd, &mut heartbeat).await {
                    return reason;
                }
            }
            frame = ws.next() => {
                if let Some(reason) = handle_inbound_frame(ws, state, host_id, frame, &mut heartbeat).await {
                    return reason;
                }
            }
        }
    }
}

async fn handle_control_heartbeat(
    ws: &mut WsStream,
    state: &RelayState,
    host_id: &HostId,
    heartbeat: &mut HeartbeatState,
) -> Option<&'static str> {
    let write_timeout = state.config().heartbeat.pong_timeout;
    match heartbeat.on_deadline() {
        HeartbeatAction::SendPing => {
            if send_control_frame(ws, Message::Ping(Bytes::new()), write_timeout).await {
                None
            } else {
                Some("heartbeat_send_failed")
            }
        }
        HeartbeatAction::TimedOut => {
            state.logger().warn(
                "relay.control",
                "heartbeat_timeout",
                &[("host_id", host_id)],
            );
            Some("heartbeat_timeout")
        }
    }
}

fn stream_kind_label(kind: StreamKind) -> &'static str {
    match kind {
        StreamKind::Pair => "pair",
        StreamKind::Data => "data",
    }
}

async fn handle_outbound_cmd(
    ws: &mut WsStream,
    state: &RelayState,
    host_id: &HostId,
    cmd: Option<HostControlCommand>,
    heartbeat: &mut HeartbeatState,
) -> Option<&'static str> {
    let cmd = cmd?;
    let write_timeout = state.config().heartbeat.pong_timeout;
    match cmd {
        HostControlCommand::Replaced => Some("replaced"),
        HostControlCommand::ProbeLiveness => {
            let probe_timeout = write_timeout.min(Duration::from_secs(5));
            if heartbeat.trigger_probe(probe_timeout)
                && !send_control_frame(ws, Message::Ping(Bytes::new()), probe_timeout).await
            {
                return Some("heartbeat_send_failed");
            }
            None
        }
        HostControlCommand::OpenStream {
            stream_id,
            host_stream_token,
            kind,
            client_id,
            code_hash,
        } => {
            let kind_str = stream_kind_label(kind);
            state.logger().info(
                "relay.control",
                "open_stream_dispatched",
                &[
                    ("host_id", host_id),
                    ("client_id", &client_id),
                    ("stream_id", &stream_id),
                    ("kind", &kind_str),
                ],
            );
            let msg = ServerControlMsg::OpenStream {
                stream_id,
                host_stream_token,
                kind,
                client_id,
                code_hash,
            };
            if send_control_json(ws, &msg, write_timeout).await {
                None
            } else {
                Some("outbound_send_failed")
            }
        }
    }
}

async fn handle_inbound_frame(
    ws: &mut WsStream,
    state: &RelayState,
    host_id: &HostId,
    frame: Option<Result<Message, tokio_tungstenite::tungstenite::Error>>,
    heartbeat: &mut HeartbeatState,
) -> Option<&'static str> {
    let write_timeout = state.config().heartbeat.pong_timeout;
    let message = match frame {
        Some(Ok(msg)) => msg,
        Some(Err(_)) => return Some("ws_error"),
        None => return Some("peer_closed"),
    };
    match message {
        Message::Text(text) => handle_host_text_msg(ws, state, host_id, text.as_str()).await,
        Message::Ping(data) => {
            if send_control_frame(ws, Message::Pong(data), write_timeout).await {
                None
            } else {
                Some("pong_send_failed")
            }
        }
        Message::Pong(_) => {
            heartbeat.on_pong();
            None
        }
        Message::Close(_) => Some("peer_closed"),
        Message::Binary(_) | Message::Frame(_) => Some("protocol_error"),
    }
}

async fn handle_host_text_msg(
    ws: &mut WsStream,
    state: &RelayState,
    host_id: &HostId,
    raw: &str,
) -> Option<&'static str> {
    let write_timeout = state.config().heartbeat.pong_timeout;
    let Ok(msg) = serde_json::from_str::<HostControlMsg>(raw) else {
        let _ = send_control_error(
            ws,
            ErrorCode::AuthFailed,
            "invalid control message",
            None,
            write_timeout,
        )
        .await;
        return Some("protocol_error");
    };
    dispatch_host_control_msg(ws, state, host_id, msg).await
}

async fn dispatch_host_control_msg(
    ws: &mut WsStream,
    state: &RelayState,
    host_id: &HostId,
    msg: HostControlMsg,
) -> Option<&'static str> {
    let write_timeout = state.config().heartbeat.pong_timeout;
    match msg {
        HostControlMsg::Register { .. } => {
            let _ = send_control_error(
                ws,
                ErrorCode::AuthFailed,
                "already registered",
                None,
                write_timeout,
            )
            .await;
            Some("protocol_error")
        }
        HostControlMsg::RenameHost { host_name } => {
            handle_rename_host(ws, state, host_id, &host_name, write_timeout).await
        }
        HostControlMsg::Reconcile { active_client_ids } => {
            handle_reconcile(ws, state, host_id, &active_client_ids, write_timeout).await
        }
        HostControlMsg::IssueCode => handle_issue_code(ws, state, host_id, write_timeout).await,
        HostControlMsg::PairCommit { client_id } => {
            handle_pair_commit(ws, state, host_id, &client_id, write_timeout).await
        }
        HostControlMsg::RevokeClient { client_id } => {
            handle_revoke_client(state, host_id, &client_id).await;
            None
        }
        HostControlMsg::RevokeAllCodes => {
            let count = state.revoke_all_codes(host_id);
            state.logger().info(
                "relay.control",
                "codes_revoked_all",
                &[("host_id", host_id), ("count", &count)],
            );
            None
        }
    }
}

async fn handle_rename_host(
    ws: &mut WsStream,
    state: &RelayState,
    host_id: &HostId,
    host_name: &str,
    write_timeout: Duration,
) -> Option<&'static str> {
    if !is_valid_wire_host_name(host_name) {
        state.logger().warn(
            "relay.control",
            "host_rename_rejected",
            &[("host_id", host_id), ("reason", &"invalid_host_name")],
        );
        let sent = send_control_error(
            ws,
            ErrorCode::AuthFailed,
            "invalid host_name",
            None,
            write_timeout,
        )
        .await;
        return (!sent).then_some("outbound_send_failed");
    }
    if state.rename_host(host_id, host_name) {
        if let Err(err) = state.persist_state().await {
            state.logger().error(
                "relay.control",
                "host_rename_persist_failed",
                &[("host_id", host_id), ("err", &err)],
            );
            let _ = send_control_error(
                ws,
                ErrorCode::AuthFailed,
                "failed to persist host_name",
                None,
                write_timeout,
            )
            .await;
            return Some("persist_failed");
        }
        state.logger().info(
            "relay.control",
            "host_renamed",
            &[("host_id", host_id), ("host_name", &host_name)],
        );
    }
    let reply = ServerControlMsg::HostRenamed {
        host_name: host_name.to_owned(),
    };
    let sent = send_control_json(ws, &reply, write_timeout).await;
    (!sent).then_some("outbound_send_failed")
}

async fn handle_reconcile(
    ws: &mut WsStream,
    state: &RelayState,
    host_id: &HostId,
    active_client_ids: &[ClientId],
    write_timeout: Duration,
) -> Option<&'static str> {
    let outcome = state.reconcile_host(host_id, active_client_ids);
    if outcome.persisted_changed {
        drop(state.persist_state().await);
    }
    let active_count = active_client_ids.len();
    let missing_count = outcome.missing_client_ids.len();
    state.logger().info(
        "relay.control",
        "reconcile",
        &[
            ("host_id", host_id),
            ("active_count", &active_count),
            ("revoked_count", &outcome.revoked_count),
            ("missing_count", &missing_count),
            ("cancelled_streams", &outcome.cancelled_streams),
        ],
    );
    let reply = ServerControlMsg::Reconciled {
        missing_client_ids: outcome.missing_client_ids,
    };
    let sent = send_control_json(ws, &reply, write_timeout).await;
    (!sent).then_some("outbound_send_failed")
}

async fn handle_revoke_client(state: &RelayState, host_id: &HostId, client_id: &ClientId) {
    let outcome = state.revoke_client(host_id, client_id);
    if outcome.persisted_removed {
        drop(state.persist_state().await);
    }
    state.logger().info(
        "relay.control",
        "client_revoked",
        &[
            ("host_id", host_id),
            ("client_id", client_id),
            ("persisted_removed", &outcome.persisted_removed),
            ("cancelled_streams", &outcome.cancelled_streams),
        ],
    );
}

async fn handle_issue_code(
    ws: &mut WsStream,
    state: &RelayState,
    host_id: &HostId,
    write_timeout: Duration,
) -> Option<&'static str> {
    match state.issue_code(host_id) {
        Ok((code, code_hash, exp)) => {
            let short_hash = code_hash.get(..12).unwrap_or(&code_hash);
            state.logger().info(
                "relay.control",
                "code_issued",
                &[
                    ("host_id", host_id),
                    ("code_hash", &short_hash),
                    ("exp", &exp),
                ],
            );
            let reply = ServerControlMsg::CodeIssued {
                code,
                code_hash,
                exp,
            };
            if send_control_json(ws, &reply, write_timeout).await {
                None
            } else {
                Some("outbound_send_failed")
            }
        }
        Err(code) => {
            state.logger().warn(
                "relay.control",
                "code_issue_rejected",
                &[("host_id", host_id), ("code", &code)],
            );
            if send_control_error(
                ws,
                code,
                "maximum pending pairing codes reached",
                None,
                write_timeout,
            )
            .await
            {
                None
            } else {
                Some("outbound_send_failed")
            }
        }
    }
}

async fn handle_pair_commit(
    ws: &mut WsStream,
    state: &RelayState,
    host_id: &HostId,
    client_id: &ClientId,
    write_timeout: Duration,
) -> Option<&'static str> {
    let changed = match state.commit_pair(host_id, client_id) {
        Ok(changed) => changed,
        Err(code) => {
            state.logger().warn(
                "relay.control",
                "pair_commit_rejected",
                &[
                    ("host_id", host_id),
                    ("client_id", client_id),
                    ("code", &code),
                ],
            );
            let sent = send_control_error(
                ws,
                code,
                "uncommitted pair not found or expired",
                Some(client_id.clone()),
                write_timeout,
            )
            .await;
            return (!sent).then_some("outbound_send_failed");
        }
    };
    if changed && state.persist_state().await.is_err() {
        state.logger().error(
            "relay.control",
            "pair_commit_rejected",
            &[
                ("host_id", host_id),
                ("client_id", client_id),
                ("code", &ErrorCode::AuthFailed),
            ],
        );
        let _ = send_control_error(
            ws,
            ErrorCode::AuthFailed,
            "failed to persist pair commit",
            Some(client_id.clone()),
            write_timeout,
        )
        .await;
        return Some("persist_failed");
    }
    state.logger().info(
        "relay.control",
        "pair_committed",
        &[
            ("host_id", host_id),
            ("client_id", client_id),
            ("changed", &changed),
        ],
    );
    let reply = ServerControlMsg::PairCommitted {
        client_id: client_id.clone(),
    };
    let sent = send_control_json(ws, &reply, write_timeout).await;
    (!sent).then_some("outbound_send_failed")
}
