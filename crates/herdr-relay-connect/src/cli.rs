use std::collections::HashMap;
use std::io::IsTerminal as _;
use std::path::PathBuf;

use herdr_relay_core::storage::{BindingFile, find_binding_by_name, list_bindings};
use herdr_relay_core::types::{
    BindingId, ClientId, HostId, RelayUrl, SpkiFingerprint, opt_spki_fingerprint,
};
use serde::{Deserialize, Serialize};

use crate::config::{ConnectConfig, log_info};
use crate::dial::best_effort_unbind;
use crate::error::ConnectError;
use crate::hc::{HcMachineView, extract_binding_id_from_via_target, hc_machine_ls, hc_machine_rm};
use crate::pair::{PairOptions, PairResult, pair_machine};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectStatusEntry {
    pub name: String,
    pub state: String,
    pub relay_url: RelayUrl,
    #[serde(with = "opt_spki_fingerprint")]
    pub relay_fp: Option<SpkiFingerprint>,
    pub client_id: ClientId,
    pub binding_id: BindingId,
    pub host_id: HostId,
    pub host_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectStatusReport {
    pub machines: Vec<ConnectStatusEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_file: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveResult {
    pub name: String,
    pub removed_binding: Option<BindingId>,
    pub removed_hc_machine: bool,
    pub remote_notified: bool,
}

struct HcIndex {
    by_binding: HashMap<BindingId, (String, String)>,
    by_name: HashMap<String, String>,
}

struct ResolvedRmTarget {
    binding: Option<BindingFile>,
    hc_name: String,
}

fn build_hc_index(machines: Vec<HcMachineView>) -> HcIndex {
    let mut by_binding = HashMap::new();
    let mut by_name = HashMap::new();
    for machine in machines {
        if !machine.via {
            continue;
        }
        if let Some(binding_id) = extract_binding_id_from_via_target(&machine.target) {
            by_binding.insert(binding_id, (machine.name, machine.state));
        } else {
            by_name.insert(machine.name, machine.state);
        }
    }
    HcIndex {
        by_binding,
        by_name,
    }
}

fn resolve_status_identity(binding: &BindingFile, index: &HcIndex) -> (String, String) {
    if let Some((live_name, live_state)) = index.by_binding.get(&binding.binding_id) {
        return (live_name.clone(), live_state.clone());
    }
    let state = index
        .by_name
        .get(&binding.machine_name)
        .cloned()
        .unwrap_or_else(|| "detached".to_owned());
    (binding.machine_name.clone(), state)
}

fn format_tls_pin_short(fp: Option<&SpkiFingerprint>) -> String {
    fp.map_or_else(|| "webpki".to_owned(), SpkiFingerprint::abbreviated)
}

pub fn format_pair_result(result: &PairResult, json: bool) -> Result<String, ConnectError> {
    if json {
        return Ok(serde_json::to_string_pretty(result)?);
    }
    let pin = format_tls_pin_short(result.relay_fp.as_ref());
    Ok(format!(
        "Added machine '{}' (host '{}') via {} (pin {}, client {}, binding {})",
        result.machine_name,
        result.host_name,
        result.relay_url,
        pin,
        result.client_id,
        result.binding_id
    ))
}

pub fn format_status_report(
    report: &ConnectStatusReport,
    json: bool,
) -> Result<String, ConnectError> {
    if json {
        return Ok(serde_json::to_string_pretty(report)?);
    }
    let headers = ["NAME", "STATE", "RELAY", "TLS PIN", "CLIENT ID", "BINDING"];
    let rows: Vec<[String; 6]> = report
        .machines
        .iter()
        .map(|entry| {
            [
                entry.name.clone(),
                entry.state.clone(),
                entry.relay_url.as_str().to_owned(),
                format_tls_pin_short(entry.relay_fp.as_ref()),
                entry.client_id.as_str().to_owned(),
                entry.binding_id.as_str().to_owned(),
            ]
        })
        .collect();

    let mut widths = headers.map(str::len);
    for row in &rows {
        for (width, cell) in widths.iter_mut().zip(row.iter()) {
            *width = (*width).max(cell.len());
        }
    }

    let mut out = String::new();
    write_table_row(&mut out, &headers, &widths);
    for row in &rows {
        let cells = row.each_ref().map(String::as_str);
        write_table_row(&mut out, &cells, &widths);
    }
    if let Some(log_file) = &report.log_file {
        out.push_str("\nLog file: ");
        out.push_str(&log_file.to_string_lossy());
    }
    Ok(out.trim_end_matches('\n').to_owned())
}

fn write_table_row(out: &mut String, cells: &[&str; 6], widths: &[usize; 6]) {
    for (idx, (&cell, &width)) in cells.iter().zip(widths.iter()).enumerate() {
        out.push_str(cell);
        if idx == 5 {
            out.push('\n');
            continue;
        }
        let pad = width.saturating_sub(cell.len()) + 2;
        out.extend(std::iter::repeat_n(' ', pad));
    }
}

pub async fn collect_connect_status(
    config: &ConnectConfig,
) -> Result<ConnectStatusReport, ConnectError> {
    let bindings = list_bindings(&config.config_dir)?;
    let hc_machines = hc_machine_ls(&config.hc_bin).await.unwrap_or_default();
    let index = build_hc_index(hc_machines);

    let machines = bindings
        .into_iter()
        .map(|binding| {
            let (name, state) = resolve_status_identity(&binding, &index);
            ConnectStatusEntry {
                name,
                state,
                relay_url: binding.relay_url,
                relay_fp: binding.relay_fp,
                client_id: binding.client_id,
                binding_id: binding.binding_id,
                host_id: binding.host_id,
                host_name: binding.host_name,
            }
        })
        .collect();
    Ok(ConnectStatusReport {
        machines,
        log_file: Some(config.log.path.clone()),
    })
}

pub async fn run_connect_add(
    config: &ConnectConfig,
    pairing_string: &str,
    name: Option<String>,
    replace: bool,
    json: bool,
) -> Result<String, ConnectError> {
    let options = PairOptions {
        name,
        replace,
        is_tty: std::io::stdin().is_terminal() && std::io::stdout().is_terminal(),
    };
    let result = pair_machine(config, pairing_string, &options).await?;
    format_pair_result(&result, json)
}

pub async fn run_connect_status(
    config: &ConnectConfig,
    json: bool,
) -> Result<String, ConnectError> {
    let report = collect_connect_status(config).await?;
    format_status_report(&report, json)
}

async fn resolve_rm_target(
    config: &ConnectConfig,
    name: &str,
) -> Result<ResolvedRmTarget, ConnectError> {
    let by_name = find_binding_by_name(&config.config_dir, name)?;
    let hc_machines = hc_machine_ls(&config.hc_bin).await.unwrap_or_default();

    if let Some(binding) = by_name {
        let hc_name = hc_machines
            .into_iter()
            .find(|machine| {
                machine.via
                    && extract_binding_id_from_via_target(&machine.target).as_ref()
                        == Some(&binding.binding_id)
            })
            .map_or_else(|| name.to_owned(), |machine| machine.name);
        return Ok(ResolvedRmTarget {
            binding: Some(binding),
            hc_name,
        });
    }

    let binding = hc_machines
        .into_iter()
        .find(|machine| machine.via && machine.name == name)
        .and_then(|machine| extract_binding_id_from_via_target(&machine.target))
        .and_then(|binding_id| BindingFile::load(&config.config_dir, &binding_id).ok());

    Ok(ResolvedRmTarget {
        binding,
        hc_name: name.to_owned(),
    })
}

pub async fn run_connect_rm(
    config: &ConnectConfig,
    name: &str,
) -> Result<RemoveResult, ConnectError> {
    let target = resolve_rm_target(config, name).await?;
    let logger = config.open_logger();

    if let Some(binding) = target.binding {
        let remote_notified = best_effort_unbind(config, &binding).await;
        let _deleted = BindingFile::delete(&config.config_dir, &binding.binding_id)?;
        let removed_hc_machine = hc_machine_rm(&config.hc_bin, &target.hc_name).await?;
        log_info(
            logger.as_ref(),
            "connect.rm",
            "machine_removed",
            &[
                ("name", &name),
                ("binding_id", &binding.binding_id),
                ("hc_removed", &removed_hc_machine),
                ("remote_notified", &remote_notified),
            ],
        );
        return Ok(RemoveResult {
            name: name.to_owned(),
            removed_binding: Some(binding.binding_id),
            removed_hc_machine,
            remote_notified,
        });
    }

    let removed_hc_machine = hc_machine_rm(&config.hc_bin, &target.hc_name).await?;
    if !removed_hc_machine {
        return Err(ConnectError::BindingNotFound(name.to_owned()));
    }
    log_info(
        logger.as_ref(),
        "connect.rm",
        "machine_removed",
        &[
            ("name", &name),
            ("binding_id", &"none"),
            ("hc_removed", &removed_hc_machine),
            ("remote_notified", &false),
        ],
    );
    Ok(RemoveResult {
        name: name.to_owned(),
        removed_binding: None,
        removed_hc_machine,
        remote_notified: false,
    })
}
