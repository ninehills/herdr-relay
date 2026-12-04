use std::time::Duration;

use futures_util::{SinkExt as _, StreamExt as _};
use herdr_relay_core::base62::decode_pairing;
use herdr_relay_core::crypto::{NoiseSession, PairInitiator, PairMsg1, generate_noise_keypair};
use herdr_relay_core::error::{CoreError, ErrorCode};
use herdr_relay_core::protocol::{PATH_PAIR, PairClientMsg, PairServerMsg, SubFrame};
use herdr_relay_core::storage::{
    BindingFile, STORAGE_VERSION, binding_path, ensure_dir_0700, find_binding_by_name, now_unix,
};
use herdr_relay_core::tls::install_crypto_provider;
use herdr_relay_core::types::{
    BindingId, ClientId, HostId, PairingPayload, RelayUrl, SecretBytes32, SecretString,
    SpkiFingerprint, is_valid_machine_name, normalize_machine_name, opt_spki_fingerprint,
};
use herdr_relay_core::ws::{WsStream, connect_wss, recv_binary, recv_json, send_binary, send_json};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::Message;

use crate::config::{ConnectConfig, log_info, log_warn};
use crate::error::{ConnectError, parse_error_code};
use crate::hc::{
    build_via_target, extract_binding_id_from_via_target, hc_machine_add, hc_machine_login,
    hc_machine_ls, hc_machine_rm,
};

const MAX_PAIR_COMMIT_WAIT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct PairOptions {
    pub name: Option<String>,
    pub replace: bool,
    pub is_tty: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairResult {
    pub binding_id: BindingId,
    pub machine_name: String,
    pub host_name: String,
    pub host_id: HostId,
    pub client_id: ClientId,
    pub relay_url: RelayUrl,
    #[serde(with = "opt_spki_fingerprint")]
    pub relay_fp: Option<SpkiFingerprint>,
}

struct PairExchange {
    host_id: HostId,
    client_id: ClientId,
    reconnect_token: SecretString,
    csk: SecretBytes32,
    host_name: String,
}

fn local_hostname() -> String {
    hostname::get()
        .ok()
        .and_then(|name| name.into_string().ok())
        .map(|name| name.trim().to_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "controller".to_owned())
}

fn resolve_machine_name(
    payload_host: &str,
    name_override: Option<&str>,
) -> Result<String, ConnectError> {
    if let Some(custom) = name_override {
        if !is_valid_machine_name(custom) {
            return Err(ConnectError::InvalidMachineName(custom.to_owned()));
        }
        return Ok(custom.to_owned());
    }
    Ok(normalize_machine_name(payload_host))
}

async fn find_binding_id_via_hc(config: &ConnectConfig, machine_name: &str) -> Option<BindingId> {
    let machines = hc_machine_ls(&config.hc_bin).await.ok()?;
    let machine = machines
        .into_iter()
        .find(|item| item.via && item.name == machine_name)?;
    let binding_id = extract_binding_id_from_via_target(&machine.target)?;
    binding_path(&config.config_dir, &binding_id)
        .exists()
        .then_some(binding_id)
}

async fn resolve_binding_id(
    config: &ConnectConfig,
    machine_name: &str,
    replace: bool,
) -> Result<(BindingId, bool), ConnectError> {
    let existing_id = match find_binding_by_name(&config.config_dir, machine_name)? {
        Some(binding) => Some(binding.binding_id),
        None => find_binding_id_via_hc(config, machine_name).await,
    };
    if let Some(binding_id) = existing_id {
        if !replace {
            return Err(ConnectError::MachineAlreadyBound {
                name: machine_name.to_owned(),
                binding_id,
            });
        }
        return Ok((binding_id, true));
    }
    Ok((BindingId::generate()?, false))
}

fn decode_remote_subframe_error(code: &str, message: String) -> ConnectError {
    if let Some(parsed) = parse_error_code(code) {
        return ConnectError::remote(parsed, message);
    }
    ConnectError::Core(CoreError::InvalidFrame(format!(
        "remote error ({code}): {message}"
    )))
}

fn check_pair_commit_binary(
    noise: &mut NoiseSession,
    ciphertext: &[u8],
) -> Result<(), ConnectError> {
    let plain = noise.decrypt(ciphertext)?;
    if let SubFrame::Error { code, message } = SubFrame::decode(&plain)? {
        return Err(decode_remote_subframe_error(&code, message));
    }
    Ok(())
}

async fn wait_for_pair_commit(
    ws: &mut WsStream,
    noise: &mut NoiseSession,
    wait_timeout: Duration,
) -> Result<(), ConnectError> {
    let deadline = Instant::now() + wait_timeout;
    while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
        let Ok(Some(Ok(frame))) = tokio::time::timeout(remaining, ws.next()).await else {
            break;
        };
        match frame {
            Message::Ping(data) => {
                drop(tokio::time::timeout(remaining, ws.send(Message::Pong(data))).await);
            }
            Message::Binary(ciphertext) => check_pair_commit_binary(noise, &ciphertext)?,
            Message::Close(_) => break,
            Message::Text(_) | Message::Pong(_) | Message::Frame(_) => {}
        }
    }
    drop(tokio::time::timeout(Duration::from_secs(1), ws.close(None)).await);
    Ok(())
}

async fn complete_pair_exchange(
    config: &ConnectConfig,
    payload: &PairingPayload,
) -> Result<PairExchange, ConnectError> {
    let mut ws = connect_wss(
        &payload.url,
        PATH_PAIR,
        payload.fp.as_ref(),
        config.ws_limits,
        config.connect_timeout,
    )
    .await?;

    let req = PairClientMsg::Pair {
        code: payload.code.clone(),
    };
    send_json(&mut ws, &req).await?;

    let reply: PairServerMsg = recv_json(&mut ws, config.pair_timeout).await?;
    let (host_id, client_id, reconnect_token) = match reply {
        PairServerMsg::PairReady {
            host_id,
            client_id,
            reconnect_token,
        } => (host_id, client_id, reconnect_token),
        PairServerMsg::Error { code, message } => {
            return Err(ConnectError::remote(code, message));
        }
    };

    let (csk, _) = generate_noise_keypair()?;
    let msg1 = PairMsg1 {
        client_id: client_id.clone(),
        client_name: local_hostname(),
    };
    let (initiator, msg1_bytes) = PairInitiator::start(&csk, &payload.hpk, &payload.psk, &msg1)?;
    send_binary(&mut ws, msg1_bytes).await?;

    let msg2_bytes = recv_binary(&mut ws, config.pair_timeout).await?;
    let (mut noise, msg2) = initiator.finish(&msg2_bytes)?;

    let ack_plain = SubFrame::PairAck.encode()?;
    let ack_ct = noise.encrypt(&ack_plain)?;
    send_binary(&mut ws, ack_ct).await?;
    drop(tokio::time::timeout(config.pair_timeout.min(Duration::from_secs(1)), ws.flush()).await);

    // Wait briefly for Host pair_commit -> pair_committed before hc immediately dials.
    let commit_wait = config.pair_timeout.min(MAX_PAIR_COMMIT_WAIT);
    wait_for_pair_commit(&mut ws, &mut noise, commit_wait).await?;

    Ok(PairExchange {
        host_id,
        client_id,
        reconnect_token,
        csk,
        host_name: msg2.host_name,
    })
}

async fn sync_hc_machine(
    config: &ConnectConfig,
    machine_name: &str,
    binding_id: &BindingId,
    reused_existing: bool,
    options: &PairOptions,
) -> Result<(), ConnectError> {
    let via_target = build_via_target(&config.self_exe, binding_id);
    if !options.replace {
        return hc_machine_add(&config.hc_bin, machine_name, &via_target).await;
    }

    let exists_in_hc = hc_machine_ls(&config.hc_bin)
        .await
        .is_ok_and(|machines| machines.iter().any(|item| item.name == machine_name));
    if !exists_in_hc {
        return hc_machine_add(&config.hc_bin, machine_name, &via_target).await;
    }
    if reused_existing
        && options.is_tty
        && hc_machine_login(&config.hc_bin, machine_name).await.is_ok()
    {
        return Ok(());
    }
    let _removed = hc_machine_rm(&config.hc_bin, machine_name).await?;
    hc_machine_add(&config.hc_bin, machine_name, &via_target).await
}

async fn execute_pair(
    config: &ConnectConfig,
    payload: &PairingPayload,
    machine_name: &str,
    options: &PairOptions,
) -> Result<PairResult, ConnectError> {
    let (binding_id, reused_existing) =
        resolve_binding_id(config, machine_name, options.replace).await?;

    let exchange = complete_pair_exchange(config, payload).await?;

    ensure_dir_0700(&config.config_dir)?;
    let binding = BindingFile {
        v: STORAGE_VERSION,
        binding_id: binding_id.clone(),
        machine_name: machine_name.to_owned(),
        host_name: exchange.host_name.clone(),
        relay_url: payload.url.clone(),
        relay_fp: payload.fp,
        host_id: exchange.host_id.clone(),
        hpk: payload.hpk,
        client_id: exchange.client_id.clone(),
        csk: exchange.csk,
        reconnect_token: exchange.reconnect_token,
        created_at: now_unix(),
    };
    binding.save(&config.config_dir)?;

    sync_hc_machine(config, machine_name, &binding_id, reused_existing, options).await?;

    Ok(PairResult {
        binding_id,
        machine_name: machine_name.to_owned(),
        host_name: exchange.host_name,
        host_id: exchange.host_id,
        client_id: exchange.client_id,
        relay_url: payload.url.clone(),
        relay_fp: payload.fp,
    })
}

fn decode_and_validate_payload(
    pairing_string: &str,
    options: &PairOptions,
) -> Result<(PairingPayload, String), (String, String, ConnectError)> {
    let fallback_name = options.name.as_deref().unwrap_or("unknown").to_owned();
    let payload = decode_pairing(pairing_string)
        .map_err(|err| ("unknown".to_owned(), fallback_name.clone(), err.into()))?;
    let relay = payload.url.as_str().to_owned();
    if now_unix() > payload.exp {
        let err = ConnectError::remote(ErrorCode::CodeExpired, "pairing string has expired");
        let name = options
            .name
            .clone()
            .unwrap_or_else(|| normalize_machine_name(&payload.host));
        return Err((relay, name, err));
    }
    let machine_name = resolve_machine_name(&payload.host, options.name.as_deref())
        .map_err(|err| (relay, fallback_name, err))?;
    Ok((payload, machine_name))
}

pub async fn pair_machine(
    config: &ConnectConfig,
    pairing_string: &str,
    options: &PairOptions,
) -> Result<PairResult, ConnectError> {
    install_crypto_provider();
    let logger = config.open_logger();
    let (payload, machine_name) = match decode_and_validate_payload(pairing_string, options) {
        Ok(validated) => validated,
        Err((relay, name, err)) => {
            log_warn(
                logger.as_ref(),
                "connect.pair",
                "pair_failed",
                &[("relay", &relay), ("machine_name", &name), ("err", &err)],
            );
            return Err(err);
        }
    };

    log_info(
        logger.as_ref(),
        "connect.pair",
        "pair_started",
        &[
            ("relay", &payload.url),
            ("machine_name", &machine_name),
            ("replace", &options.replace),
        ],
    );

    match execute_pair(config, &payload, &machine_name, options).await {
        Ok(result) => {
            log_info(
                logger.as_ref(),
                "connect.pair",
                "pair_succeeded",
                &[
                    ("relay", &result.relay_url),
                    ("machine_name", &result.machine_name),
                    ("binding_id", &result.binding_id),
                    ("host_id", &result.host_id),
                    ("client_id", &result.client_id),
                ],
            );
            Ok(result)
        }
        Err(err) => {
            log_warn(
                logger.as_ref(),
                "connect.pair",
                "pair_failed",
                &[
                    ("relay", &payload.url),
                    ("machine_name", &machine_name),
                    ("err", &err),
                ],
            );
            Err(err)
        }
    }
}
