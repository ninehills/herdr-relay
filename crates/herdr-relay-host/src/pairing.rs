use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use herdr_relay_core::crypto::{NoiseSession, PairMsg1, PairMsg2, PairResponder};
use herdr_relay_core::logging::Logger;
use herdr_relay_core::protocol::{HostControlMsg, SubFrame};
use herdr_relay_core::storage::{AuthorizedClient, now_unix};
use herdr_relay_core::types::{ClientId, KeyBytes32, SecretBytes32, SecretString, StreamId};
use herdr_relay_core::ws::{WsStream, recv_binary, send_binary_timeout};

use crate::config::HostDaemonConfig;
use crate::error::HostError;
use crate::pool::{HostIdentityStore, PendingCode, RelayHandle, RelayStore, connect_host_stream};

const MAX_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug)]
pub(crate) struct PairStreamArgs {
    pub(crate) relay_handle: Arc<RelayHandle>,
    pub(crate) store: Arc<RelayStore>,
    pub(crate) identity: Arc<HostIdentityStore>,
    pub(crate) logger: Logger,
    pub(crate) config: HostDaemonConfig,
    pub(crate) host_name: String,
    pub(crate) stream_id: StreamId,
    pub(crate) host_stream_token: SecretString,
    pub(crate) client_id: ClientId,
    pub(crate) code_hash: Option<String>,
}

pub(crate) async fn handle_pair_stream(args: PairStreamArgs) {
    let Some(pending) = consume_valid_pending_code(&args.relay_handle, args.code_hash.as_deref())
    else {
        log_pair_rejected(&args, &"invalid_or_expired_code");
        revoke_unpaired_client(&args);
        return;
    };

    let outcome = execute_pair_exchange(&args, &pending.psk).await;
    drop(pending);

    let (mut ws, mut noise, remote_pk, msg1) = match outcome {
        Ok(parts) => parts,
        Err(err) => {
            log_pair_rejected(&args, &err);
            revoke_unpaired_client(&args);
            return;
        }
    };

    let close_timeout = args.config.heartbeat.pong_timeout.min(MAX_CLOSE_TIMEOUT);
    let client_name = msg1.client_name;
    let now = now_unix();
    let authorized = AuthorizedClient {
        client_id: args.client_id.clone(),
        client_name: client_name.clone(),
        cpk: remote_pk,
        paired_at: now,
        last_seen: Some(now),
    };
    let stored = args
        .store
        .insert_client(args.relay_handle.relay_url(), authorized)
        .unwrap_or(false);
    if !stored {
        log_pair_rejected(&args, &"relay_not_found");
        revoke_unpaired_client(&args);
        close_pair_ws(&mut ws, close_timeout).await;
        return;
    }

    commit_paired_client(&args, &client_name, &mut ws, &mut noise, close_timeout).await;
    close_pair_ws(&mut ws, close_timeout).await;
}

async fn commit_paired_client(
    args: &PairStreamArgs,
    client_name: &str,
    ws: &mut WsStream,
    noise: &mut NoiseSession,
    close_timeout: Duration,
) {
    if let Err(err) = args
        .relay_handle
        .request_pair_commit(args.client_id.clone(), args.config.pair_commit_timeout)
        .await
    {
        drop(
            args.store
                .remove_client_from_relay(args.relay_handle.relay_url(), &args.client_id),
        );
        log_pair_rejected(args, &err);
        send_pair_error(ws, noise, &err, close_timeout).await;
        return;
    }
    args.logger.info(
        "host.pair",
        "pair_completed",
        &[
            ("relay", args.relay_handle.relay_url()),
            ("client_id", &args.client_id),
            ("client_name", &client_name),
            ("stream_id", &args.stream_id),
        ],
    );
    send_pair_committed(ws, noise, close_timeout).await;
}

async fn send_pair_committed(ws: &mut WsStream, noise: &mut NoiseSession, timeout: Duration) {
    let Ok(plain) = SubFrame::PairCommitted.encode() else {
        return;
    };
    let Ok(cipher) = noise.encrypt(&plain) else {
        return;
    };
    drop(send_binary_timeout(ws, cipher, timeout).await);
}

fn revoke_unpaired_client(args: &PairStreamArgs) {
    args.relay_handle
        .send_control_nowait(HostControlMsg::RevokeClient {
            client_id: args.client_id.clone(),
        });
}

fn log_pair_rejected(args: &PairStreamArgs, reason: &dyn fmt::Display) {
    args.logger.warn(
        "host.pair",
        "pair_rejected",
        &[
            ("relay", args.relay_handle.relay_url()),
            ("client_id", &args.client_id),
            ("stream_id", &args.stream_id),
            ("reason", reason),
        ],
    );
}

fn consume_valid_pending_code(
    relay_handle: &RelayHandle,
    code_hash: Option<&str>,
) -> Option<PendingCode> {
    let hash = code_hash?;
    // Atomically remove so the one-time PSK is always destroyed on the first attempt.
    let pending = relay_handle.take_pending_code(hash)?;
    if now_unix() > pending.exp {
        return None;
    }
    Some(pending)
}

async fn execute_pair_exchange(
    args: &PairStreamArgs,
    psk: &SecretBytes32,
) -> Result<(WsStream, NoiseSession, KeyBytes32, PairMsg1), HostError> {
    let close_timeout = args.config.heartbeat.pong_timeout.min(MAX_CLOSE_TIMEOUT);
    let host_noise_sk = args.identity.host_noise_sk()?;
    let fp = args.relay_handle.relay_fp();
    let mut ws = connect_host_stream(
        args.relay_handle.relay_url(),
        fp.as_ref(),
        &args.stream_id,
        args.host_stream_token.clone(),
        args.config.ws_limits,
        args.config.connect_timeout,
    )
    .await?;

    let handshake_fut = run_pair_noise(
        &mut ws,
        &host_noise_sk,
        psk,
        &args.client_id,
        &args.host_name,
        args.config.pair_handshake_timeout,
    );
    match tokio::time::timeout(args.config.pair_handshake_timeout, handshake_fut).await {
        Ok(Ok((noise, remote_pk, msg1))) => Ok((ws, noise, remote_pk, msg1)),
        Ok(Err(err)) => {
            close_pair_ws(&mut ws, close_timeout).await;
            Err(err)
        }
        Err(_) => {
            close_pair_ws(&mut ws, close_timeout).await;
            Err(HostError::PairingFailed(
                "pairing handshake timed out".to_owned(),
            ))
        }
    }
}

async fn run_pair_noise(
    ws: &mut WsStream,
    host_noise_sk: &SecretBytes32,
    psk: &SecretBytes32,
    expected_client_id: &ClientId,
    host_name: &str,
    step_timeout: Duration,
) -> Result<(NoiseSession, KeyBytes32, PairMsg1), HostError> {
    let msg1_bytes = recv_binary(ws, step_timeout).await?;
    let (responder, remote_pk, msg1) = PairResponder::read_msg1(host_noise_sk, psk, &msg1_bytes)?;
    if msg1.client_id != *expected_client_id {
        return Err(HostError::PairingFailed(
            "client_id in Noise msg1 does not match open_stream".to_owned(),
        ));
    }

    let msg2 = PairMsg2 {
        host_name: host_name.to_owned(),
    };
    let (mut noise, msg2_bytes) = responder.write_msg2(&msg2)?;
    send_binary_timeout(ws, msg2_bytes, step_timeout).await?;

    let ack_cipher = recv_binary(ws, step_timeout).await?;
    let ack_plain = noise.decrypt(&ack_cipher)?;
    let ack_frame = SubFrame::decode(&ack_plain)?;
    if ack_frame != SubFrame::PairAck {
        return Err(HostError::PairingFailed(
            "expected PAIR_ACK frame after Noise handshake".to_owned(),
        ));
    }
    Ok((noise, remote_pk, msg1))
}

async fn send_pair_error(
    ws: &mut WsStream,
    noise: &mut NoiseSession,
    err: &HostError,
    timeout: Duration,
) {
    let frame = SubFrame::Error {
        code: err.error_code(),
        message: err.to_string(),
    };
    let Ok(plain) = frame.encode() else {
        return;
    };
    let Ok(cipher) = noise.encrypt(&plain) else {
        return;
    };
    drop(send_binary_timeout(ws, cipher, timeout).await);
}

async fn close_pair_ws(ws: &mut WsStream, timeout: Duration) {
    drop(tokio::time::timeout(timeout, ws.close(None)).await);
}
