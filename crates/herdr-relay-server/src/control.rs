use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_util::{SinkExt as _, StreamExt as _};
use herdr_relay_core::crypto::{
    b64url_decode_64, b64url_encode, ct_eq_secret_str, derive_host_id, random_bytes,
    verify_host_challenge,
};
use herdr_relay_core::error::ErrorCode;
use herdr_relay_core::protocol::{HostControlMsg, ServerControlMsg};
use herdr_relay_core::types::{HostId, KeyBytes32, SecretString};
use herdr_relay_core::ws::{HeartbeatAction, HeartbeatState, WsStream, recv_json, send_json};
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

    let (_guard, mut cmd_rx) = state.install_host_session(host_id.clone());
    if !send_control_json(&mut ws, &ServerControlMsg::Registered, write_timeout).await {
        return;
    }

    run_control_loop(&mut ws, &state, &host_id, &mut cmd_rx, &mut shutdown_rx).await;
    let _ = send_control_frame(&mut ws, Message::Close(None), write_timeout).await;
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
    write_timeout: Duration,
) -> bool {
    let msg = ServerControlMsg::Error {
        code,
        message: message.to_owned(),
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
        return None;
    };
    if !state.check_register_allowed(client_ip) {
        let _ = send_control_error(
            ws,
            ErrorCode::RateLimited,
            "too many failed registrations",
            write_timeout,
        )
        .await;
        return None;
    }

    complete_host_registration(ws, state, client_ip, &nonce_bytes, msg, write_timeout).await
}

async fn complete_host_registration(
    ws: &mut WsStream,
    state: &RelayState,
    client_ip: IpAddr,
    nonce_bytes: &[u8; 32],
    msg: HostControlMsg,
    write_timeout: Duration,
) -> Option<HostId> {
    let HostControlMsg::Register {
        access_token,
        host_id,
        host_auth_pk,
        sig,
    } = msg
    else {
        state.record_register_failure(client_ip);
        let _ = send_control_error(
            ws,
            ErrorCode::AuthFailed,
            "expected register message",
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
        let _ = send_control_error(ws, ErrorCode::AuthFailed, reason, write_timeout).await;
        return None;
    }

    let needs_persist = match state.verify_and_record_host(&host_id, &host_auth_pk) {
        Ok(changed) => changed,
        Err(code) => {
            state.record_register_failure(client_ip);
            let _ =
                send_control_error(ws, code, "host_auth_pk mismatch for host_id", write_timeout)
                    .await;
            return None;
        }
    };
    if needs_persist && state.persist_state().await.is_err() {
        let _ = send_control_error(
            ws,
            ErrorCode::AuthFailed,
            "failed to persist host state",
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
) {
    let hb_cfg = state.config().heartbeat;
    let mut heartbeat = HeartbeatState::new(hb_cfg);
    let write_timeout = hb_cfg.pong_timeout;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let sleep = tokio::time::sleep_until(heartbeat.next_deadline());
        tokio::pin!(sleep);

        tokio::select! {
            _ = shutdown_rx.changed() => break,
            () = &mut sleep => {
                if !handle_control_heartbeat(ws, &mut heartbeat, write_timeout).await {
                    break;
                }
            }
            cmd = cmd_rx.recv() => {
                if !handle_outbound_cmd(ws, cmd, write_timeout).await {
                    break;
                }
            }
            frame = ws.next() => {
                if !handle_inbound_frame(ws, state, host_id, frame, &mut heartbeat, write_timeout).await {
                    break;
                }
            }
        }
    }
}

async fn handle_control_heartbeat(
    ws: &mut WsStream,
    heartbeat: &mut HeartbeatState,
    write_timeout: Duration,
) -> bool {
    match heartbeat.on_deadline() {
        HeartbeatAction::SendPing => {
            send_control_frame(ws, Message::Ping(Bytes::new()), write_timeout).await
        }
        HeartbeatAction::TimedOut => false,
    }
}

async fn handle_outbound_cmd(
    ws: &mut WsStream,
    cmd: Option<HostControlCommand>,
    write_timeout: Duration,
) -> bool {
    let Some(HostControlCommand::OpenStream {
        stream_id,
        host_stream_token,
        kind,
        client_id,
        code_hash,
    }) = cmd
    else {
        return false;
    };
    let msg = ServerControlMsg::OpenStream {
        stream_id,
        host_stream_token,
        kind,
        client_id,
        code_hash,
    };
    send_control_json(ws, &msg, write_timeout).await
}

async fn handle_inbound_frame(
    ws: &mut WsStream,
    state: &RelayState,
    host_id: &HostId,
    frame: Option<Result<Message, tokio_tungstenite::tungstenite::Error>>,
    heartbeat: &mut HeartbeatState,
    write_timeout: Duration,
) -> bool {
    let Some(Ok(message)) = frame else {
        return false;
    };
    match message {
        Message::Text(text) => {
            handle_host_text_msg(ws, state, host_id, text.as_str(), write_timeout).await
        }
        Message::Ping(data) => send_control_frame(ws, Message::Pong(data), write_timeout).await,
        Message::Pong(_) => {
            heartbeat.on_pong();
            true
        }
        Message::Close(_) | Message::Binary(_) | Message::Frame(_) => false,
    }
}

async fn handle_host_text_msg(
    ws: &mut WsStream,
    state: &RelayState,
    host_id: &HostId,
    raw: &str,
    write_timeout: Duration,
) -> bool {
    let Ok(msg) = serde_json::from_str::<HostControlMsg>(raw) else {
        let _ = send_control_error(
            ws,
            ErrorCode::AuthFailed,
            "invalid control message",
            write_timeout,
        )
        .await;
        return false;
    };
    match msg {
        HostControlMsg::Register { .. } => {
            let _ = send_control_error(
                ws,
                ErrorCode::AuthFailed,
                "already registered",
                write_timeout,
            )
            .await;
            false
        }
        HostControlMsg::Reconcile { active_client_ids } => {
            if state.reconcile_host(host_id, &active_client_ids) {
                drop(state.persist_state().await);
            }
            true
        }
        HostControlMsg::IssueCode => handle_issue_code(ws, state, host_id, write_timeout).await,
        HostControlMsg::PairCommit { client_id } => {
            handle_pair_commit(ws, state, host_id, &client_id, write_timeout).await
        }
        HostControlMsg::RevokeClient { client_id } => {
            if state.revoke_client(host_id, &client_id) {
                drop(state.persist_state().await);
            }
            true
        }
        HostControlMsg::RevokeAllCodes => {
            state.revoke_all_codes(host_id);
            true
        }
    }
}

async fn handle_issue_code(
    ws: &mut WsStream,
    state: &RelayState,
    host_id: &HostId,
    write_timeout: Duration,
) -> bool {
    match state.issue_code(host_id) {
        Ok((code, code_hash, exp)) => {
            let reply = ServerControlMsg::CodeIssued {
                code,
                code_hash,
                exp,
            };
            send_control_json(ws, &reply, write_timeout).await
        }
        Err(code) => {
            send_control_error(
                ws,
                code,
                "maximum pending pairing codes reached",
                write_timeout,
            )
            .await
        }
    }
}

async fn handle_pair_commit(
    ws: &mut WsStream,
    state: &RelayState,
    host_id: &HostId,
    client_id: &herdr_relay_core::types::ClientId,
    write_timeout: Duration,
) -> bool {
    match state.commit_pair(host_id, client_id) {
        Ok(changed) => {
            if changed && state.persist_state().await.is_err() {
                let _ = send_control_error(
                    ws,
                    ErrorCode::AuthFailed,
                    "failed to persist pair commit",
                    write_timeout,
                )
                .await;
                return false;
            }
            let reply = ServerControlMsg::PairCommitted {
                client_id: client_id.clone(),
            };
            send_control_json(ws, &reply, write_timeout).await
        }
        Err(code) => {
            send_control_error(
                ws,
                code,
                "uncommitted pair not found or expired",
                write_timeout,
            )
            .await
        }
    }
}
