use std::collections::HashMap;
use std::time::Duration;

use futures_util::{SinkExt as _, StreamExt as _};
use herdr_relay_core::base62::decode_pairing;
use herdr_relay_core::crypto::{NoiseSession, PairInitiator, PairMsg1, generate_noise_keypair};
use herdr_relay_core::error::{CoreError, ErrorCode};
use herdr_relay_core::protocol::{PATH_PAIR, PairClientMsg, PairServerMsg, SubFrame};
use herdr_relay_core::storage::{
    BindingFile, STORAGE_VERSION, ensure_dir_0700, list_bindings, now_unix,
};
use herdr_relay_core::tls::install_crypto_provider;
use herdr_relay_core::types::{
    BindingId, ClientId, HostId, PairingPayload, RelayUrl, SecretBytes32, SecretString,
    SpkiFingerprint, is_valid_machine_name, normalize_machine_name, opt_spki_fingerprint,
};
use herdr_relay_core::ws::{
    WsStream, connect_wss, recv_binary, recv_json, send_binary_timeout, send_json_timeout,
};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::Message;

use crate::config::{ConnectConfig, log_info, log_warn};
use crate::dial::best_effort_unbind;
use crate::error::{ConnectError, parse_error_code};
use crate::hc::{
    HcMachineView, build_via_target, extract_binding_id_from_via_target, hc_machine_add,
    hc_machine_login, hc_machine_ls, hc_machine_rename, hc_machine_rm,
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

struct ResolvedPairTarget {
    binding_id: BindingId,
    effective_name: String,
    previous_hc_name: Option<String>,
    previous_binding: Option<BindingFile>,
    reused_existing: bool,
}

struct LiveHcMaps {
    by_binding: HashMap<BindingId, HcMachineView>,
    by_name: HashMap<String, HcMachineView>,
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

fn build_live_hc_maps(machines: Vec<HcMachineView>) -> LiveHcMaps {
    let mut by_binding = HashMap::new();
    let mut by_name = HashMap::new();
    for machine in machines {
        if machine.via
            && let Some(binding_id) = extract_binding_id_from_via_target(&machine.target)
        {
            by_binding.insert(binding_id, machine.clone());
        }
        by_name.insert(machine.name.clone(), machine);
    }
    LiveHcMaps {
        by_binding,
        by_name,
    }
}

fn resolve_live_hc_collision(
    config: &ConnectConfig,
    machine_name: &str,
    live: &HcMachineView,
    replace: bool,
) -> Result<ResolvedPairTarget, ConnectError> {
    if !live.via {
        return Err(ConnectError::HcCommand {
            command: "machine ls".to_owned(),
            message: format!(
                "hc machine '{machine_name}' already exists and is not managed by herdr-relay; use --name to pick another name"
            ),
        });
    }
    let existing_bid = extract_binding_id_from_via_target(&live.target);
    if !replace {
        if let Some(binding_id) = existing_bid {
            return Err(ConnectError::MachineAlreadyBound {
                name: machine_name.to_owned(),
                binding_id,
            });
        }
        return Err(ConnectError::HcCommand {
            command: "machine ls".to_owned(),
            message: format!(
                "hc machine '{machine_name}' already exists; pass --replace or --name"
            ),
        });
    }
    let previous_binding = existing_bid
        .as_ref()
        .and_then(|bid| BindingFile::load(&config.config_dir, bid).ok());
    let binding_id = match existing_bid {
        Some(bid) => bid,
        None => BindingId::generate()?,
    };
    let reused_existing = previous_binding.is_some();
    Ok(ResolvedPairTarget {
        binding_id,
        effective_name: machine_name.to_owned(),
        previous_hc_name: Some(live.name.clone()),
        previous_binding,
        reused_existing,
    })
}

fn matches_host_binding(binding: &BindingFile, payload: &PairingPayload) -> bool {
    if binding.hpk != payload.hpk {
        return false;
    }
    binding.relay_url == payload.url
}

fn resolve_same_hpk_binding(
    payload: &PairingPayload,
    machine_name: &str,
    options: &PairOptions,
    all_bindings: &[BindingFile],
    live_by_binding: &HashMap<BindingId, HcMachineView>,
) -> Result<Option<ResolvedPairTarget>, ConnectError> {
    let found = all_bindings.iter().find_map(|binding| {
        matches_host_binding(binding, payload)
            .then(|| {
                live_by_binding
                    .get(&binding.binding_id)
                    .map(|hc| (binding, hc))
            })
            .flatten()
    });
    let Some((binding, live_hc)) = found else {
        return Ok(None);
    };
    if !options.replace && options.name.is_none() {
        return Err(ConnectError::MachineAlreadyBound {
            name: live_hc.name.clone(),
            binding_id: binding.binding_id.clone(),
        });
    }
    if !options.replace {
        return Ok(None);
    }
    let effective_name = if options.name.is_some() {
        machine_name.to_owned()
    } else {
        live_hc.name.clone()
    };
    Ok(Some(ResolvedPairTarget {
        binding_id: binding.binding_id.clone(),
        effective_name,
        previous_hc_name: Some(live_hc.name.clone()),
        previous_binding: Some(binding.clone()),
        reused_existing: true,
    }))
}

fn find_other_live_same_hpk_binding(
    payload: &PairingPayload,
    live: &HcMachineView,
    all_bindings: &[BindingFile],
    live_by_binding: &HashMap<BindingId, HcMachineView>,
) -> Option<ConnectError> {
    if !live.via {
        return None;
    }
    let excluded_binding = extract_binding_id_from_via_target(&live.target);
    all_bindings.iter().find_map(|binding| {
        if Some(&binding.binding_id) == excluded_binding.as_ref()
            || !matches_host_binding(binding, payload)
        {
            return None;
        }
        let other_live = live_by_binding.get(&binding.binding_id)?;
        Some(ConnectError::MachineAlreadyBound {
            name: other_live.name.clone(),
            binding_id: binding.binding_id.clone(),
        })
    })
}

async fn resolve_pair_target(
    config: &ConnectConfig,
    payload: &PairingPayload,
    machine_name: &str,
    options: &PairOptions,
) -> Result<ResolvedPairTarget, ConnectError> {
    let hc_machines = hc_machine_ls(&config.hc_bin).await?;
    let maps = build_live_hc_maps(hc_machines);
    let all_bindings = list_bindings(&config.config_dir)?;

    if let Some(live) = maps.by_name.get(machine_name) {
        if let Some(conflict) =
            find_other_live_same_hpk_binding(payload, live, &all_bindings, &maps.by_binding)
        {
            return Err(conflict);
        }
        return resolve_live_hc_collision(config, machine_name, live, options.replace);
    }
    if let Some(target) = resolve_same_hpk_binding(
        payload,
        machine_name,
        options,
        &all_bindings,
        &maps.by_binding,
    )? {
        return Ok(target);
    }
    let detached_match = all_bindings.into_iter().find(|binding| {
        binding.machine_name == machine_name && !maps.by_binding.contains_key(&binding.binding_id)
    });
    if let Some(binding) = detached_match {
        if !options.replace {
            return Err(ConnectError::MachineAlreadyBound {
                name: machine_name.to_owned(),
                binding_id: binding.binding_id,
            });
        }
        return Ok(ResolvedPairTarget {
            binding_id: binding.binding_id.clone(),
            effective_name: machine_name.to_owned(),
            previous_hc_name: None,
            previous_binding: Some(binding),
            reused_existing: true,
        });
    }
    Ok(ResolvedPairTarget {
        binding_id: BindingId::generate()?,
        effective_name: machine_name.to_owned(),
        previous_hc_name: None,
        previous_binding: None,
        reused_existing: false,
    })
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
) -> Result<bool, ConnectError> {
    let plain = noise.decrypt(ciphertext)?;
    match SubFrame::decode(&plain)? {
        SubFrame::PairCommitted => Ok(true),
        SubFrame::Error { code, message } => Err(decode_remote_subframe_error(&code, message)),
        _ => Err(ConnectError::Core(CoreError::InvalidFrame(
            "unexpected subframe while awaiting pair_committed".to_owned(),
        ))),
    }
}

async fn wait_for_pair_commit(
    ws: &mut WsStream,
    noise: &mut NoiseSession,
    wait_timeout: Duration,
) -> Result<(), ConnectError> {
    let deadline = Instant::now() + wait_timeout;
    while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
        let Ok(next_item) = tokio::time::timeout(remaining, ws.next()).await else {
            break;
        };
        if process_pair_commit_item(ws, noise, next_item, remaining).await? {
            drop(tokio::time::timeout(Duration::from_secs(1), ws.close(None)).await);
            return Ok(());
        }
    }
    Err(ConnectError::Core(CoreError::Timeout(
        "waiting for host pair_committed",
    )))
}

async fn process_pair_commit_item(
    ws: &mut WsStream,
    noise: &mut NoiseSession,
    next_item: Option<Result<Message, tokio_tungstenite::tungstenite::Error>>,
    remaining: Duration,
) -> Result<bool, ConnectError> {
    let frame = match next_item {
        Some(Ok(frame)) => frame,
        Some(Err(_)) => {
            return Err(ConnectError::Core(CoreError::Closed(
                "pair websocket error",
            )));
        }
        None => {
            return Err(ConnectError::Core(CoreError::Closed(
                "peer closed pair stream before pair_committed",
            )));
        }
    };
    match frame {
        Message::Ping(data) => {
            drop(tokio::time::timeout(remaining, ws.send(Message::Pong(data))).await);
            Ok(false)
        }
        Message::Binary(ciphertext) => check_pair_commit_binary(noise, &ciphertext),
        Message::Close(_) => Err(ConnectError::Core(CoreError::Closed(
            "peer closed pair stream before pair_committed",
        ))),
        Message::Text(_) | Message::Pong(_) | Message::Frame(_) => Ok(false),
    }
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
    send_json_timeout(&mut ws, &req, config.pair_timeout).await?;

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
    send_binary_timeout(&mut ws, msg1_bytes, config.pair_timeout).await?;

    let msg2_bytes = recv_binary(&mut ws, config.pair_timeout).await?;
    let (mut noise, msg2) = initiator.finish(&msg2_bytes)?;

    let ack_plain = SubFrame::PairAck.encode()?;
    let ack_ct = noise.encrypt(&ack_plain)?;
    send_binary_timeout(&mut ws, ack_ct, config.pair_timeout).await?;
    drop(tokio::time::timeout(config.pair_timeout.min(Duration::from_secs(1)), ws.flush()).await);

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
    target: &ResolvedPairTarget,
    options: &PairOptions,
) -> Result<(), (ConnectError, bool)> {
    let via_target = build_via_target(&config.self_exe, &target.binding_id);
    let Some(prev_hc_name) = target.previous_hc_name.as_deref() else {
        return hc_machine_add(&config.hc_bin, &target.effective_name, &via_target)
            .await
            .map_err(|err| (err, false));
    };
    let renamed = prev_hc_name != target.effective_name;
    if renamed {
        hc_machine_rename(&config.hc_bin, prev_hc_name, &target.effective_name)
            .await
            .map_err(|err| (err, false))?;
    }
    if target.reused_existing
        && options.is_tty
        && hc_machine_login(&config.hc_bin, &target.effective_name)
            .await
            .is_ok()
    {
        return Ok(());
    }
    if let Err(err) = hc_machine_rm(&config.hc_bin, &target.effective_name).await {
        if renamed {
            drop(hc_machine_rename(&config.hc_bin, &target.effective_name, prev_hc_name).await);
        }
        return Err((err, false));
    }
    hc_machine_add(&config.hc_bin, &target.effective_name, &via_target)
        .await
        .map_err(|err| (err, true))
}

async fn rollback_failed_pair(
    config: &ConnectConfig,
    new_binding: &BindingFile,
    previous_binding: Option<BindingFile>,
    prev_hc_name: Option<&str>,
    restore_hc: bool,
) {
    let _notified = best_effort_unbind(config, new_binding).await;
    if let Some(prev) = previous_binding {
        drop(prev.save(&config.config_dir));
        if restore_hc && let Some(prev_name) = prev_hc_name {
            let old_via = build_via_target(&config.self_exe, &prev.binding_id);
            drop(hc_machine_add(&config.hc_bin, prev_name, &old_via).await);
        }
    } else {
        drop(BindingFile::delete(
            &config.config_dir,
            &new_binding.binding_id,
        ));
    }
}

async fn execute_pair(
    config: &ConnectConfig,
    payload: &PairingPayload,
    machine_name: &str,
    options: &PairOptions,
) -> Result<PairResult, ConnectError> {
    let target = resolve_pair_target(config, payload, machine_name, options).await?;
    let exchange = complete_pair_exchange(config, payload).await?;

    ensure_dir_0700(&config.config_dir)?;
    let binding = BindingFile {
        v: STORAGE_VERSION,
        binding_id: target.binding_id.clone(),
        machine_name: target.effective_name.clone(),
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

    if let Err((err, removed_prev_hc)) = sync_hc_machine(config, &target, options).await {
        rollback_failed_pair(
            config,
            &binding,
            target.previous_binding,
            target.previous_hc_name.as_deref(),
            removed_prev_hc,
        )
        .await;
        return Err(err);
    }

    Ok(PairResult {
        binding_id: binding.binding_id,
        machine_name: binding.machine_name,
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
