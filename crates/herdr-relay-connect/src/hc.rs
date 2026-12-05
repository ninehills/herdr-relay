use std::path::Path;
use std::process::{Output, Stdio};

use herdr_relay_core::types::BindingId;
use serde::{Deserialize, Serialize};
use tokio::process::Command;

use crate::error::ConnectError;

const HC_EXIT_MACHINE_UNKNOWN: i32 = 4;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HcMachineView {
    pub name: String,
    pub state: String,
    #[serde(default)]
    pub via: bool,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub since_ms: Option<u64>,
    #[serde(default)]
    pub why: Option<String>,
}

#[derive(Debug, Deserialize)]
struct HcMachineList {
    machines: Vec<HcMachineView>,
}

#[derive(Debug, Deserialize)]
struct HcErrorEnvelope {
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

#[cfg(unix)]
pub fn build_via_target(self_exe: &Path, binding_id: &BindingId) -> String {
    let raw = self_exe.to_string_lossy();
    let escaped = raw.replace('\'', "'\\''");
    format!("'{escaped}' connect dial {binding_id}")
}

#[cfg(windows)]
pub fn build_via_target(self_exe: &Path, binding_id: &BindingId) -> String {
    format!("\"{}\" connect dial {binding_id}", self_exe.display())
}

pub fn extract_binding_id_from_via_target(target: &str) -> Option<BindingId> {
    let (_, tail) = target.rsplit_once(" connect dial ")?;
    BindingId::parse(tail.trim()).ok()
}

fn parse_error_envelope(bytes: &[u8]) -> Option<HcErrorEnvelope> {
    let text = std::str::from_utf8(bytes).ok()?.trim();
    if text.is_empty() {
        return None;
    }
    serde_json::from_str::<HcErrorEnvelope>(text).ok()
}

fn format_hc_failure(output: &Output) -> String {
    if let Some(env) =
        parse_error_envelope(&output.stderr).or_else(|| parse_error_envelope(&output.stdout))
    {
        if let Some(msg) = env.message.or(env.error) {
            return match env.kind {
                Some(kind) => format!("{kind}: {msg}"),
                None => msg,
            };
        }
        if let Some(kind) = env.kind {
            return kind;
        }
    }
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    if !stderr.is_empty() {
        return stderr;
    }
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if !stdout.is_empty() {
        return stdout;
    }
    format!("exit status {}", output.status)
}

fn is_machine_unknown(output: &Output) -> bool {
    if output.status.code() == Some(HC_EXIT_MACHINE_UNKNOWN) {
        return true;
    }
    let env = parse_error_envelope(&output.stderr).or_else(|| parse_error_envelope(&output.stdout));
    env.and_then(|item| item.kind).as_deref() == Some("machine_unknown")
}

pub async fn hc_machine_ls(hc_bin: &Path) -> Result<Vec<HcMachineView>, ConnectError> {
    let output = Command::new(hc_bin)
        .args(["machine", "ls", "--json"])
        .stdin(Stdio::null())
        .output()
        .await?;
    if !output.status.success() {
        return Err(ConnectError::HcCommand {
            command: "machine ls".to_owned(),
            message: format_hc_failure(&output),
        });
    }
    let parsed: HcMachineList = serde_json::from_slice(&output.stdout)?;
    Ok(parsed.machines)
}

pub async fn hc_machine_add(
    hc_bin: &Path,
    name: &str,
    via_target: &str,
) -> Result<(), ConnectError> {
    // Null stdin avoids hc prompting interactively when remote hc is missing.
    let output = Command::new(hc_bin)
        .args([
            "machine", "add", "--name", name, "--via", via_target, "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .await?;
    if !output.status.success() {
        return Err(ConnectError::HcCommand {
            command: format!("machine add --name {name}"),
            message: format_hc_failure(&output),
        });
    }
    Ok(())
}

pub async fn hc_machine_rm(hc_bin: &Path, name: &str) -> Result<bool, ConnectError> {
    let output = Command::new(hc_bin)
        .args(["machine", "rm", name, "--json"])
        .stdin(Stdio::null())
        .output()
        .await?;
    if output.status.success() {
        return Ok(true);
    }
    if is_machine_unknown(&output) {
        return Ok(false);
    }
    Err(ConnectError::HcCommand {
        command: format!("machine rm {name}"),
        message: format_hc_failure(&output),
    })
}

pub async fn hc_machine_rename(
    hc_bin: &Path,
    old_name: &str,
    new_name: &str,
) -> Result<(), ConnectError> {
    let output = Command::new(hc_bin)
        .args(["machine", "rename", old_name, new_name, "--json"])
        .stdin(Stdio::null())
        .output()
        .await?;
    if !output.status.success() {
        return Err(ConnectError::HcCommand {
            command: format!("machine rename {old_name} {new_name}"),
            message: format_hc_failure(&output),
        });
    }
    Ok(())
}

pub async fn hc_machine_login(hc_bin: &Path, name: &str) -> Result<HcMachineView, ConnectError> {
    // Inherit stdin so hc sees the controlling terminal while stdout JSON is captured.
    let output = Command::new(hc_bin)
        .args(["machine", "login", name, "--json"])
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await?;
    if !output.status.success() {
        return Err(ConnectError::HcCommand {
            command: format!("machine login {name}"),
            message: format_hc_failure(&output),
        });
    }
    let view: HcMachineView = serde_json::from_slice(&output.stdout)?;
    if view.state != "connected" {
        return Err(ConnectError::HcCommand {
            command: format!("machine login {name}"),
            message: format!(
                "machine '{}' remained in state '{}' instead of 'connected'",
                view.name, view.state
            ),
        });
    }
    Ok(view)
}
