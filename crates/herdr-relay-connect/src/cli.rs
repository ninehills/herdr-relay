use std::collections::HashMap;
use std::io::IsTerminal as _;

use herdr_relay_core::storage::{BindingFile, find_binding_by_name, list_bindings};
use herdr_relay_core::types::{
    BindingId, ClientId, HostId, RelayUrl, SpkiFingerprint, opt_spki_fingerprint,
};
use serde::{Deserialize, Serialize};

use crate::config::ConnectConfig;
use crate::dial::best_effort_unbind;
use crate::error::ConnectError;
use crate::hc::{hc_machine_ls, hc_machine_rm};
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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveResult {
    pub name: String,
    pub removed_binding: Option<BindingId>,
    pub removed_hc_machine: bool,
    pub remote_notified: bool,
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
    let hc_states: HashMap<String, String> = hc_machine_ls(&config.hc_bin)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|machine| (machine.name, machine.state))
        .collect();

    let machines = bindings
        .into_iter()
        .map(|binding| {
            let state = hc_states
                .get(&binding.machine_name)
                .cloned()
                .unwrap_or_else(|| "detached".to_owned());
            ConnectStatusEntry {
                name: binding.machine_name,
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
    Ok(ConnectStatusReport { machines })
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

pub async fn run_connect_rm(
    config: &ConnectConfig,
    name: &str,
) -> Result<RemoveResult, ConnectError> {
    let binding = find_binding_by_name(&config.config_dir, name)?;
    if let Some(binding) = binding {
        let remote_notified = best_effort_unbind(config, &binding).await;
        let _deleted = BindingFile::delete(&config.config_dir, &binding.binding_id)?;
        let removed_hc_machine = hc_machine_rm(&config.hc_bin, name).await?;
        return Ok(RemoveResult {
            name: name.to_owned(),
            removed_binding: Some(binding.binding_id),
            removed_hc_machine,
            remote_notified,
        });
    }

    let removed_hc_machine = hc_machine_rm(&config.hc_bin, name).await?;
    if !removed_hc_machine {
        return Err(ConnectError::BindingNotFound(name.to_owned()));
    }
    Ok(RemoveResult {
        name: name.to_owned(),
        removed_binding: None,
        removed_hc_machine,
        remote_notified: false,
    })
}
