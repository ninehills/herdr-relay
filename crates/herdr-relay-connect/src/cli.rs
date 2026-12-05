use std::collections::HashMap;
use std::io::IsTerminal as _;
use std::path::PathBuf;

use herdr_relay_core::storage::{BindingFile, list_bindings};
use herdr_relay_core::types::{
    BindingId, ClientId, HostId, RelayUrl, SpkiFingerprint, is_valid_machine_name,
    opt_spki_fingerprint,
};
use serde::{Deserialize, Serialize};

use crate::config::{ConnectConfig, log_info};
use crate::dial::best_effort_unbind;
use crate::error::ConnectError;
use crate::hc::{
    HcMachineView, extract_binding_id_from_via_target, hc_machine_ls, hc_machine_rename,
    hc_machine_rm,
};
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectStatusReport {
    pub machines: Vec<ConnectStatusEntry>,
    #[serde(default = "default_true")]
    pub hc_available: bool,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenameResult {
    pub old_name: String,
    pub new_name: String,
    pub binding_id: Option<BindingId>,
    pub renamed_hc_machine: bool,
}

struct HcIndex {
    by_binding: HashMap<BindingId, (String, String)>,
    by_name: HashMap<String, String>,
}

impl HcIndex {
    fn empty() -> Self {
        Self {
            by_binding: HashMap::new(),
            by_name: HashMap::new(),
        }
    }
}

struct ResolvedRmTarget {
    binding: Option<BindingFile>,
    hc_name: Option<String>,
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

fn resolve_status_identity(
    binding: &BindingFile,
    hc_available: bool,
    hc_err: Option<&str>,
    index: &HcIndex,
) -> (String, String, Option<String>) {
    if !hc_available {
        let detail = hc_err.map(str::to_owned);
        return (
            binding.machine_name.clone(),
            "hc_unavailable".to_owned(),
            detail,
        );
    }
    if let Some((live_name, live_state)) = index.by_binding.get(&binding.binding_id) {
        return (live_name.clone(), live_state.clone(), None);
    }
    if let Some(live_state) = index.by_name.get(&binding.machine_name) {
        return (binding.machine_name.clone(), live_state.clone(), None);
    }
    (
        binding.machine_name.clone(),
        "detached".to_owned(),
        Some("not registered in hc".to_owned()),
    )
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

pub fn format_rename_result(result: &RenameResult, json: bool) -> Result<String, ConnectError> {
    if json {
        return Ok(serde_json::to_string_pretty(result)?);
    }
    Ok(format!(
        "Renamed machine '{}' -> '{}'",
        result.old_name, result.new_name
    ))
}

pub fn format_status_report(
    report: &ConnectStatusReport,
    json: bool,
) -> Result<String, ConnectError> {
    if json {
        return Ok(serde_json::to_string_pretty(report)?);
    }
    let show_detail = report.machines.iter().any(|entry| entry.detail.is_some());
    let headers: Vec<&str> = if show_detail {
        vec![
            "NAME",
            "HOST",
            "STATE",
            "RELAY",
            "TLS PIN",
            "CLIENT ID",
            "BINDING",
            "DETAIL",
        ]
    } else {
        vec![
            "NAME",
            "HOST",
            "STATE",
            "RELAY",
            "TLS PIN",
            "CLIENT ID",
            "BINDING",
        ]
    };
    let rows: Vec<Vec<String>> = report
        .machines
        .iter()
        .map(|entry| status_entry_row(entry, show_detail))
        .collect();
    let mut out = render_table(&headers, &rows);
    if !report.hc_available {
        out.push_str("\nWarning: hc unavailable; machine states could not be queried");
    }
    if let Some(log_file) = &report.log_file {
        out.push_str("\nLog file: ");
        out.push_str(&log_file.to_string_lossy());
    }
    Ok(out.trim_end_matches('\n').to_owned())
}

fn status_entry_row(entry: &ConnectStatusEntry, show_detail: bool) -> Vec<String> {
    let mut row = vec![
        entry.name.clone(),
        entry.host_name.clone(),
        entry.state.clone(),
        entry.relay_url.as_str().to_owned(),
        format_tls_pin_short(entry.relay_fp.as_ref()),
        entry.client_id.as_str().to_owned(),
        entry.binding_id.as_str().to_owned(),
    ];
    if show_detail {
        row.push(entry.detail.as_deref().unwrap_or("-").to_owned());
    }
    row
}

fn render_table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut widths: Vec<usize> = headers.iter().map(|h| h.len()).collect();
    for row in rows {
        for (width, cell) in widths.iter_mut().zip(row.iter()) {
            *width = (*width).max(cell.len());
        }
    }
    let mut out = String::new();
    let header_cells: Vec<String> = headers.iter().map(|h| (*h).to_owned()).collect();
    write_table_row(&mut out, &header_cells, &widths);
    for row in rows {
        write_table_row(&mut out, row, &widths);
    }
    out
}

fn write_table_row(out: &mut String, cells: &[String], widths: &[usize]) {
    let last = cells.len().saturating_sub(1);
    for (idx, (cell, &width)) in cells.iter().zip(widths.iter()).enumerate() {
        out.push_str(cell);
        if idx == last {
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
    let (hc_available, index, hc_err) = match hc_machine_ls(&config.hc_bin).await {
        Ok(list) => (true, build_hc_index(list), None),
        Err(err) => (false, HcIndex::empty(), Some(err.to_string())),
    };

    let machines = bindings
        .into_iter()
        .map(|binding| {
            let (name, state, detail) =
                resolve_status_identity(&binding, hc_available, hc_err.as_deref(), &index);
            ConnectStatusEntry {
                name,
                state,
                relay_url: binding.relay_url,
                relay_fp: binding.relay_fp,
                client_id: binding.client_id,
                binding_id: binding.binding_id,
                host_id: binding.host_id,
                host_name: binding.host_name,
                detail,
            }
        })
        .collect();
    Ok(ConnectStatusReport {
        machines,
        hc_available,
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

async fn resolve_target_machine(
    config: &ConnectConfig,
    name: &str,
    op: &'static str,
) -> Result<ResolvedRmTarget, ConnectError> {
    let hc_machines = hc_machine_ls(&config.hc_bin).await?;
    let mut live_by_binding = HashMap::new();
    let mut live_match: Option<HcMachineView> = None;

    for machine in hc_machines {
        if machine.via
            && let Some(binding_id) = extract_binding_id_from_via_target(&machine.target)
        {
            live_by_binding.insert(binding_id, machine.name.clone());
        }
        if machine.name == name {
            live_match = Some(machine);
        }
    }

    if let Some(machine) = live_match {
        if !machine.via {
            return Err(ConnectError::HcCommand {
                command: format!("{op} {name}"),
                message: format!("hc machine '{name}' is not managed by herdr-relay"),
            });
        }
        let binding = extract_binding_id_from_via_target(&machine.target)
            .and_then(|binding_id| BindingFile::load(&config.config_dir, &binding_id).ok());
        return Ok(ResolvedRmTarget {
            binding,
            hc_name: Some(machine.name),
        });
    }

    resolve_detached_target(config, name, &live_by_binding)
}

fn resolve_detached_target(
    config: &ConnectConfig,
    name: &str,
    live_by_binding: &HashMap<BindingId, String>,
) -> Result<ResolvedRmTarget, ConnectError> {
    let bindings = list_bindings(&config.config_dir)?;
    let mut renamed_live: Option<String> = None;
    for binding in bindings {
        if binding.machine_name != name {
            continue;
        }
        if let Some(live_name) = live_by_binding.get(&binding.binding_id) {
            renamed_live = Some(live_name.clone());
            continue;
        }
        return Ok(ResolvedRmTarget {
            binding: Some(binding),
            hc_name: None,
        });
    }
    if let Some(live_name) = renamed_live {
        return Err(ConnectError::BindingNotFound(format!(
            "{name} (renamed in hc to '{live_name}'; target '{live_name}' instead)"
        )));
    }
    Err(ConnectError::BindingNotFound(name.to_owned()))
}

pub async fn run_connect_rm(
    config: &ConnectConfig,
    name: &str,
) -> Result<RemoveResult, ConnectError> {
    let target = resolve_target_machine(config, name, "machine rm").await?;
    let logger = config.open_logger();
    let hc_target = target.hc_name.as_deref();

    if let Some(binding) = target.binding {
        let remote_notified = best_effort_unbind(config, &binding).await;
        let _deleted = BindingFile::delete(&config.config_dir, &binding.binding_id)?;
        let removed_hc_machine = match hc_target {
            Some(hc_name) => hc_machine_rm(&config.hc_bin, hc_name).await?,
            None => false,
        };
        log_rm(
            logger.as_ref(),
            name,
            &binding.binding_id,
            removed_hc_machine,
            remote_notified,
        );
        return Ok(RemoveResult {
            name: name.to_owned(),
            removed_binding: Some(binding.binding_id),
            removed_hc_machine,
            remote_notified,
        });
    }

    let removed_hc_machine = match hc_target {
        Some(hc_name) => hc_machine_rm(&config.hc_bin, hc_name).await?,
        None => false,
    };
    if !removed_hc_machine {
        return Err(ConnectError::BindingNotFound(name.to_owned()));
    }
    log_rm(logger.as_ref(), name, &"none", removed_hc_machine, false);
    Ok(RemoveResult {
        name: name.to_owned(),
        removed_binding: None,
        removed_hc_machine,
        remote_notified: false,
    })
}

fn log_rm(
    logger: Option<&herdr_relay_core::logging::Logger>,
    name: &str,
    binding_id: &dyn std::fmt::Display,
    removed_hc: bool,
    remote_notified: bool,
) {
    log_info(
        logger,
        "connect.rm",
        "machine_removed",
        &[
            ("name", &name),
            ("binding_id", binding_id),
            ("hc_removed", &removed_hc),
            ("remote_notified", &remote_notified),
        ],
    );
}

pub async fn run_connect_rename(
    config: &ConnectConfig,
    old_name: &str,
    new_name: &str,
    json: bool,
) -> Result<String, ConnectError> {
    let result = rename_machine(config, old_name, new_name).await?;
    format_rename_result(&result, json)
}

pub async fn rename_machine(
    config: &ConnectConfig,
    old_name: &str,
    new_name: &str,
) -> Result<RenameResult, ConnectError> {
    if !is_valid_machine_name(new_name) {
        return Err(ConnectError::InvalidMachineName(new_name.to_owned()));
    }
    let target = resolve_target_machine(config, old_name, "machine rename").await?;
    if old_name != new_name {
        ensure_rename_target_free(config, new_name).await?;
    }

    let renamed_hc_machine = if let Some(hc_name) = target.hc_name.as_deref()
        && hc_name != new_name
    {
        hc_machine_rename(&config.hc_bin, hc_name, new_name).await?;
        true
    } else {
        false
    };

    let binding_id = match target.binding {
        Some(mut binding) => {
            if binding.machine_name != new_name {
                new_name.clone_into(&mut binding.machine_name);
                binding.save(&config.config_dir)?;
            }
            Some(binding.binding_id)
        }
        None => None,
    };

    let logger = config.open_logger();
    let bid_display = binding_id
        .as_ref()
        .map_or_else(|| "none".to_owned(), ToString::to_string);
    log_info(
        logger.as_ref(),
        "connect.rename",
        "machine_renamed",
        &[
            ("old_name", &old_name),
            ("new_name", &new_name),
            ("binding_id", &bid_display),
            ("hc_renamed", &renamed_hc_machine),
        ],
    );
    Ok(RenameResult {
        old_name: old_name.to_owned(),
        new_name: new_name.to_owned(),
        binding_id,
        renamed_hc_machine,
    })
}

fn check_existing_hc_target(existing: &HcMachineView, new_name: &str) -> Result<(), ConnectError> {
    if existing.name != new_name {
        return Ok(());
    }
    if existing.via
        && let Some(binding_id) = extract_binding_id_from_via_target(&existing.target)
    {
        return Err(ConnectError::MachineAlreadyBound {
            name: new_name.to_owned(),
            binding_id,
        });
    }
    Err(ConnectError::HcCommand {
        command: format!("machine rename to {new_name}"),
        message: format!("hc machine '{new_name}' already exists"),
    })
}

async fn ensure_rename_target_free(
    config: &ConnectConfig,
    new_name: &str,
) -> Result<(), ConnectError> {
    let machines = hc_machine_ls(&config.hc_bin).await?;
    let mut live_by_binding = std::collections::HashSet::new();
    for existing in machines {
        if existing.via
            && let Some(bid) = extract_binding_id_from_via_target(&existing.target)
        {
            live_by_binding.insert(bid);
        }
        check_existing_hc_target(&existing, new_name)?;
    }
    for binding in list_bindings(&config.config_dir)? {
        if !live_by_binding.contains(&binding.binding_id) && binding.machine_name == new_name {
            return Err(ConnectError::MachineAlreadyBound {
                name: new_name.to_owned(),
                binding_id: binding.binding_id,
            });
        }
    }
    Ok(())
}
