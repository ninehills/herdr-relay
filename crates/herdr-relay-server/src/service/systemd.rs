use std::path::{Path, PathBuf};

use crate::error::ServerError;
use crate::service::{
    PreparedRelayService, RelayServiceConfig, ServiceScope, build_serve_args, path_to_utf8,
    validate_service_label,
};

#[cfg(target_os = "linux")]
use crate::service::{
    RelayServiceStatus, RelayServiceTarget, SYSTEMD_SERVICE_NAME, prepare_relay_service_state,
    read_uid_via_id,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemctlShowStatus {
    pub load_state: String,
    pub active_state: String,
    pub sub_state: String,
    pub unit_file_state: String,
    pub main_pid: Option<u32>,
    pub exec_main_status: Option<i32>,
}

impl SystemctlShowStatus {
    pub fn is_loaded(&self) -> bool {
        self.load_state == "loaded"
    }

    pub fn is_running(&self) -> bool {
        self.active_state == "active"
    }

    pub fn is_enabled(&self) -> bool {
        matches!(
            self.unit_file_state.as_str(),
            "enabled" | "enabled-runtime" | "static"
        )
    }
}

pub fn unit_file_path(unit_dir: &Path, label: &str) -> PathBuf {
    let file_name = if label.ends_with(".service") {
        label.to_owned()
    } else {
        format!("{label}.service")
    };
    unit_dir.join(file_name)
}

pub fn render_systemd_unit(
    config: &RelayServiceConfig,
    prepared: &PreparedRelayService,
) -> Result<String, ServerError> {
    validate_service_label(&config.label)?;
    let exe = path_to_utf8(&prepared.exe_path, "executable path")?;
    let state_dir = path_to_utf8(&prepared.state_dir, "state directory")?;
    let serve_args = build_serve_args(config.listen_addr, &prepared.tls_mode)?;

    let mut exec_tokens = Vec::with_capacity(1 + serve_args.len());
    exec_tokens.push(escape_systemd_exec_arg(&exe)?);
    for arg in &serve_args {
        exec_tokens.push(escape_systemd_exec_arg(arg)?);
    }
    let exec_start = exec_tokens.join(" ");
    let env_state_dir = escape_systemd_quoted_value(&state_dir)?;

    let (after_line, wants_line, wanted_by) = match config.scope {
        ServiceScope::System => (
            "After=network-online.target",
            Some("Wants=network-online.target"),
            "multi-user.target",
        ),
        ServiceScope::User => ("After=network.target", None, "default.target"),
    };

    let mut lines = Vec::with_capacity(14);
    lines.push("[Unit]".to_owned());
    lines.push("Description=herdr-relay WSS relay server".to_owned());
    lines.push(after_line.to_owned());
    if let Some(wants) = wants_line {
        lines.push(wants.to_owned());
    }
    lines.push(String::new());
    lines.push("[Service]".to_owned());
    lines.push("Type=simple".to_owned());
    lines.push(format!("ExecStart={exec_start}"));
    lines.push(format!(
        "Environment=\"HERDR_RELAY_STATE_DIR={env_state_dir}\""
    ));
    lines.push("Environment=\"HERDR_RELAY_LOG_NO_STDERR=1\"".to_owned());
    lines.push("Restart=on-failure".to_owned());
    lines.push("RestartSec=3".to_owned());
    lines.push("NoNewPrivileges=true".to_owned());
    lines.push(String::new());
    lines.push("[Install]".to_owned());
    lines.push(format!("WantedBy={wanted_by}"));
    lines.push(String::new());

    Ok(lines.join("\n"))
}

pub fn parse_systemctl_show(stdout: &str) -> SystemctlShowStatus {
    let mut status = SystemctlShowStatus {
        load_state: String::new(),
        active_state: String::new(),
        sub_state: String::new(),
        unit_file_state: String::new(),
        main_pid: None,
        exec_main_status: None,
    };
    for raw_line in stdout.lines() {
        let line = raw_line.trim_end_matches('\r');
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match key {
            "LoadState" => value.clone_into(&mut status.load_state),
            "ActiveState" => value.clone_into(&mut status.active_state),
            "SubState" => value.clone_into(&mut status.sub_state),
            "UnitFileState" => value.clone_into(&mut status.unit_file_state),
            "MainPID" => {
                status.main_pid = value.parse::<u32>().ok().filter(|&pid| pid > 0);
            }
            "ExecMainStatus" => {
                status.exec_main_status = value.parse::<i32>().ok();
            }
            _ => {}
        }
    }
    status
}

fn validate_systemd_chars(raw: &str) -> Result<(), ServerError> {
    if raw.chars().any(|ch| matches!(ch, '\n' | '\r' | '\0')) {
        return Err(ServerError::InvalidConfig(
            "systemd unit values must not contain newline or NUL bytes".to_owned(),
        ));
    }
    Ok(())
}

fn escape_systemd_quoted_value(raw: &str) -> Result<String, ServerError> {
    validate_systemd_chars(raw)?;
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str(r"\\"),
            '"' => out.push_str(r#"\""#),
            '%' => out.push_str("%%"),
            other => out.push(other),
        }
    }
    Ok(out)
}

fn needs_systemd_quoting(raw: &str) -> bool {
    raw.is_empty()
        || raw
            .chars()
            .any(|ch| ch.is_whitespace() || matches!(ch, '"' | '\'' | '\\' | ';' | '$'))
}

fn escape_systemd_exec_arg(raw: &str) -> Result<String, ServerError> {
    validate_systemd_chars(raw)?;
    if !needs_systemd_quoting(raw) {
        return Ok(raw.replace('%', "%%"));
    }
    let escaped = escape_systemd_quoted_value(raw)?;
    Ok(format!("\"{escaped}\""))
}

#[cfg(target_os = "linux")]
pub(super) fn default_target(state_dir: PathBuf) -> Result<RelayServiceTarget, ServerError> {
    let uid = current_linux_uid()?;
    if uid == 0 {
        return Ok(RelayServiceTarget {
            scope: ServiceScope::System,
            label: SYSTEMD_SERVICE_NAME.to_owned(),
            unit_dir: PathBuf::from("/etc/systemd/system"),
            state_dir,
            launchd_domain: None,
        });
    }
    let unit_dir = user_systemd_dir()?;
    Ok(RelayServiceTarget {
        scope: ServiceScope::User,
        label: SYSTEMD_SERVICE_NAME.to_owned(),
        unit_dir,
        state_dir,
        launchd_domain: None,
    })
}

#[cfg(target_os = "linux")]
fn current_linux_uid() -> Result<u32, ServerError> {
    use std::os::unix::fs::MetadataExt as _;

    if let Ok(meta) = std::fs::metadata("/proc/self") {
        return Ok(meta.uid());
    }
    read_uid_via_id()
}

#[cfg(target_os = "linux")]
fn user_systemd_dir() -> Result<PathBuf, ServerError> {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return Ok(PathBuf::from(xdg).join("systemd").join("user"));
    }
    let home = std::env::var("HOME").map_err(|_| {
        ServerError::Service(
            "HOME environment variable is not set for user systemd unit".to_owned(),
        )
    })?;
    if home.is_empty() {
        return Err(ServerError::Service(
            "HOME environment variable is empty".to_owned(),
        ));
    }
    Ok(PathBuf::from(home)
        .join(".config")
        .join("systemd")
        .join("user"))
}

#[cfg(target_os = "linux")]
fn ensure_systemd_available() -> Result<(), ServerError> {
    if !Path::new("/run/systemd/system").is_dir() {
        return Err(ServerError::Service(
            "systemd does not appear to be running (/run/systemd/system not found)".to_owned(),
        ));
    }
    let output = std::process::Command::new("systemctl")
        .arg("--version")
        .output()
        .map_err(|err| ServerError::Service(format!("systemctl not available: {err}")))?;
    if !output.status.success() {
        return Err(ServerError::Service(
            "systemctl --version returned non-zero status".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_systemctl(scope: ServiceScope, args: &[&str]) -> Result<std::process::Output, ServerError> {
    let mut cmd = std::process::Command::new("systemctl");
    if scope == ServiceScope::User {
        cmd.arg("--user");
    }
    cmd.args(args);
    cmd.output()
        .map_err(|err| ServerError::Service(format!("failed to invoke systemctl: {err}")))
}

#[cfg(target_os = "linux")]
fn require_systemctl_ok(scope: ServiceScope, args: &[&str]) -> Result<String, ServerError> {
    let output = run_systemctl(scope, args)?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(ServerError::Service(format!(
            "systemctl {} failed: {stderr}",
            args.join(" ")
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(target_os = "linux")]
fn linger_hint(scope: ServiceScope) -> Option<String> {
    if scope != ServiceScope::User {
        return None;
    }
    let user = std::env::var("USER").ok()?;
    if user.is_empty() {
        return None;
    }
    let linger_path = Path::new("/var/lib/systemd/linger").join(&user);
    if linger_path.exists() {
        None
    } else {
        Some(format!("sudo loginctl enable-linger {user}"))
    }
}

#[cfg(target_os = "linux")]
fn normalized_unit_name(label: &str) -> String {
    if label.ends_with(".service") {
        label.to_owned()
    } else {
        format!("{label}.service")
    }
}

#[cfg(target_os = "linux")]
pub(super) fn enable(config: &RelayServiceConfig) -> Result<RelayServiceStatus, ServerError> {
    ensure_systemd_available()?;
    let prepared = prepare_relay_service_state(config)?;
    let unit_text = render_systemd_unit(config, &prepared)?;
    let unit_path = unit_file_path(&config.unit_dir, &config.label);
    herdr_relay_core::storage::write_atomic_0644(&unit_path, unit_text.as_bytes())?;

    let unit_name = normalized_unit_name(&config.label);
    require_systemctl_ok(config.scope, &["daemon-reload"])?;
    require_systemctl_ok(config.scope, &["enable", &unit_name])?;
    require_systemctl_ok(config.scope, &["restart", &unit_name])?;

    let target = RelayServiceTarget {
        scope: config.scope,
        label: config.label.clone(),
        unit_dir: config.unit_dir.clone(),
        state_dir: prepared.state_dir,
        launchd_domain: None,
    };
    let mut current = status(&target)?;
    if current.spki_fp.is_none() {
        current.spki_fp = prepared.spki_fp;
    }
    Ok(current)
}

#[cfg(target_os = "linux")]
pub(super) fn disable(target: &RelayServiceTarget) -> Result<RelayServiceStatus, ServerError> {
    validate_service_label(&target.label)?;
    ensure_systemd_available()?;
    let unit_path = unit_file_path(&target.unit_dir, &target.label);
    let unit_name = normalized_unit_name(&target.label);
    let had_file = unit_path.exists();
    let show_out = run_systemctl(
        target.scope,
        &["show", &unit_name, "--no-pager", "--property=LoadState"],
    )?;
    let parsed = parse_systemctl_show(&String::from_utf8_lossy(&show_out.stdout));
    let was_present = had_file || parsed.is_loaded();

    if was_present {
        drop(run_systemctl(
            target.scope,
            &["disable", "--now", &unit_name],
        ));
        if let Err(err) = std::fs::remove_file(&unit_path)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            return Err(ServerError::Io(err));
        }
        require_systemctl_ok(target.scope, &["daemon-reload"])?;
        drop(run_systemctl(target.scope, &["reset-failed", &unit_name]));
    }

    let state = if was_present {
        "disabled"
    } else {
        "not_installed"
    };
    Ok(RelayServiceStatus {
        platform: "systemd".to_owned(),
        scope: target.scope,
        service_name: unit_name,
        unit_path,
        installed: false,
        enabled: false,
        running: false,
        state: state.to_owned(),
        pid: None,
        log_file: herdr_relay_core::storage::relay_log_path(&target.state_dir),
        access_token_file: herdr_relay_core::storage::relay_access_token_path(&target.state_dir),
        spki_fp: crate::tls_mgr::read_saved_cert_spki(&target.state_dir),
        state_dir: target.state_dir.clone(),
        linger_hint: None,
    })
}

#[cfg(target_os = "linux")]
pub(super) fn status(target: &RelayServiceTarget) -> Result<RelayServiceStatus, ServerError> {
    validate_service_label(&target.label)?;
    ensure_systemd_available()?;
    let unit_path = unit_file_path(&target.unit_dir, &target.label);
    let unit_name = normalized_unit_name(&target.label);
    let installed = unit_path.exists();

    let output = run_systemctl(
        target.scope,
        &[
            "show",
            &unit_name,
            "--no-pager",
            "--property=LoadState,ActiveState,SubState,UnitFileState,MainPID,ExecMainStatus",
        ],
    )?;
    let parsed = parse_systemctl_show(&String::from_utf8_lossy(&output.stdout));
    let running = parsed.is_running();
    let enabled = parsed.is_enabled();
    let state = if !installed && !parsed.is_loaded() {
        "not_installed".to_owned()
    } else if parsed.sub_state.is_empty() {
        parsed.active_state
    } else {
        format!("{} ({})", parsed.active_state, parsed.sub_state)
    };

    Ok(RelayServiceStatus {
        platform: "systemd".to_owned(),
        scope: target.scope,
        service_name: unit_name,
        unit_path,
        installed,
        enabled,
        running,
        state,
        pid: parsed.main_pid,
        log_file: herdr_relay_core::storage::relay_log_path(&target.state_dir),
        access_token_file: herdr_relay_core::storage::relay_access_token_path(&target.state_dir),
        spki_fp: crate::tls_mgr::read_saved_cert_spki(&target.state_dir),
        state_dir: target.state_dir.clone(),
        linger_hint: linger_hint(target.scope),
    })
}
