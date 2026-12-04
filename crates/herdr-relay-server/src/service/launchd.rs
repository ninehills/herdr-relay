use std::path::{Path, PathBuf};

use crate::error::ServerError;
use crate::service::{
    PreparedRelayService, RelayServiceConfig, build_serve_args, path_to_utf8,
    validate_service_label,
};

#[cfg(target_os = "macos")]
use std::time::{Duration, Instant};

#[cfg(target_os = "macos")]
use crate::service::{
    LAUNCHD_DEFAULT_LABEL, RelayServiceStatus, RelayServiceTarget, ServiceScope,
    prepare_relay_service_state, read_uid_via_id,
};

#[cfg(target_os = "macos")]
const BOOTOUT_POLL_TIMEOUT: Duration = Duration::from_secs(2);
#[cfg(target_os = "macos")]
const BOOTOUT_POLL_INTERVAL: Duration = Duration::from_millis(50);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchctlPrintStatus {
    pub state: Option<String>,
    pub pid: Option<u32>,
    pub last_exit_code: Option<String>,
}

impl LaunchctlPrintStatus {
    pub fn is_running(&self) -> bool {
        self.state.as_deref() == Some("running")
    }
}

pub fn plist_file_path(unit_dir: &Path, label: &str) -> PathBuf {
    unit_dir.join(format!("{label}.plist"))
}

pub fn render_launchd_plist(
    config: &RelayServiceConfig,
    prepared: &PreparedRelayService,
) -> Result<String, ServerError> {
    validate_service_label(&config.label)?;
    let exe = path_to_utf8(&prepared.exe_path, "executable path")?;
    let state_dir = path_to_utf8(&prepared.state_dir, "state directory")?;
    let serve_args = build_serve_args(config.listen_addr, &prepared.tls_mode)?;

    let escaped_label = escape_xml_text(&config.label)?;
    let escaped_state_dir = escape_xml_text(&state_dir)?;

    let mut prog_args = Vec::with_capacity(1 + serve_args.len());
    prog_args.push(escape_xml_text(&exe)?);
    for arg in &serve_args {
        prog_args.push(escape_xml_text(arg)?);
    }

    let mut lines = Vec::with_capacity(32 + prog_args.len());
    lines.push(r#"<?xml version="1.0" encoding="UTF-8"?>"#.to_owned());
    lines.push(
        r#"<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">"#
            .to_owned(),
    );
    lines.push(r#"<plist version="1.0">"#.to_owned());
    lines.push("<dict>".to_owned());
    lines.push("  <key>Label</key>".to_owned());
    lines.push(format!("  <string>{escaped_label}</string>"));
    lines.push("  <key>ProgramArguments</key>".to_owned());
    lines.push("  <array>".to_owned());
    for arg in prog_args {
        lines.push(format!("    <string>{arg}</string>"));
    }
    lines.push("  </array>".to_owned());
    lines.push("  <key>EnvironmentVariables</key>".to_owned());
    lines.push("  <dict>".to_owned());
    lines.push("    <key>HERDR_RELAY_STATE_DIR</key>".to_owned());
    lines.push(format!("    <string>{escaped_state_dir}</string>"));
    lines.push("    <key>HERDR_RELAY_LOG_NO_STDERR</key>".to_owned());
    lines.push("    <string>1</string>".to_owned());
    lines.push("  </dict>".to_owned());
    lines.push("  <key>RunAtLoad</key>".to_owned());
    lines.push("  <true/>".to_owned());
    lines.push("  <key>KeepAlive</key>".to_owned());
    lines.push("  <true/>".to_owned());
    lines.push("  <key>ProcessType</key>".to_owned());
    lines.push("  <string>Background</string>".to_owned());
    lines.push("  <key>StandardOutPath</key>".to_owned());
    lines.push("  <string>/dev/null</string>".to_owned());
    lines.push("  <key>StandardErrorPath</key>".to_owned());
    lines.push("  <string>/dev/null</string>".to_owned());
    lines.push("</dict>".to_owned());
    lines.push("</plist>".to_owned());
    lines.push(String::new());

    Ok(lines.join("\n"))
}

pub fn parse_launchctl_print(stdout: &str) -> LaunchctlPrintStatus {
    let mut status = LaunchctlPrintStatus {
        state: None,
        pid: None,
        last_exit_code: None,
    };
    let mut depth: usize = 0;

    for raw_line in stdout.lines() {
        let trimmed = raw_line.trim();
        if trimmed == "}" {
            depth = depth.saturating_sub(1);
            continue;
        }
        if trimmed.ends_with('{') {
            depth = depth.saturating_add(1);
            continue;
        }
        if depth > 1 {
            continue;
        }
        let Some((key, value)) = trimmed.split_once(" = ") else {
            continue;
        };
        match key {
            "state" if status.state.is_none() => {
                status.state = Some(value.trim().to_owned());
            }
            "pid" if status.pid.is_none() => {
                status.pid = value.trim().parse::<u32>().ok().filter(|&p| p > 0);
            }
            "last exit code" if status.last_exit_code.is_none() => {
                status.last_exit_code = Some(value.trim().to_owned());
            }
            _ => {}
        }
    }
    status
}

fn is_illegal_xml_char(ch: char) -> bool {
    let code = u32::from(ch);
    code == 0 || (code < 0x20 && !matches!(ch, '\t' | '\n' | '\r'))
}

fn escape_xml_text(raw: &str) -> Result<String, ServerError> {
    if raw.chars().any(is_illegal_xml_char) {
        return Err(ServerError::InvalidConfig(
            "launchd plist value contains illegal XML control character".to_owned(),
        ));
    }
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    Ok(out)
}

#[cfg(target_os = "macos")]
pub(super) fn default_target(state_dir: PathBuf) -> Result<RelayServiceTarget, ServerError> {
    let uid = read_uid_via_id()?;
    if uid == 0 {
        return Ok(RelayServiceTarget {
            scope: ServiceScope::System,
            label: LAUNCHD_DEFAULT_LABEL.to_owned(),
            unit_dir: PathBuf::from("/Library/LaunchDaemons"),
            state_dir,
            launchd_domain: Some("system".to_owned()),
        });
    }
    let home = std::env::var("HOME").map_err(|_| {
        ServerError::Service("HOME environment variable is not set for LaunchAgent".to_owned())
    })?;
    if home.is_empty() {
        return Err(ServerError::Service(
            "HOME environment variable is empty".to_owned(),
        ));
    }
    let domain = detect_user_domain(uid)?;
    Ok(RelayServiceTarget {
        scope: ServiceScope::User,
        label: LAUNCHD_DEFAULT_LABEL.to_owned(),
        unit_dir: PathBuf::from(home).join("Library").join("LaunchAgents"),
        state_dir,
        launchd_domain: Some(domain),
    })
}

#[cfg(target_os = "macos")]
fn detect_user_domain(uid: u32) -> Result<String, ServerError> {
    let gui_domain = format!("gui/{uid}");
    let gui_probe = run_launchctl(&["print", &gui_domain])?;
    if gui_probe.status.success() {
        return Ok(gui_domain);
    }
    Ok(format!("user/{uid}"))
}

#[cfg(target_os = "macos")]
fn resolve_domain(explicit: Option<&str>, scope: ServiceScope) -> Result<String, ServerError> {
    if let Some(domain) = explicit
        && !domain.is_empty()
    {
        return Ok(domain.to_owned());
    }
    match scope {
        ServiceScope::System => Ok("system".to_owned()),
        ServiceScope::User => {
            let uid = read_uid_via_id()?;
            detect_user_domain(uid)
        }
    }
}

#[cfg(target_os = "macos")]
fn run_launchctl(args: &[&str]) -> Result<std::process::Output, ServerError> {
    std::process::Command::new("/bin/launchctl")
        .args(args)
        .output()
        .map_err(|err| ServerError::Service(format!("failed to invoke /bin/launchctl: {err}")))
}

#[cfg(target_os = "macos")]
fn launchctl_print(service_spec: &str) -> Result<Option<LaunchctlPrintStatus>, ServerError> {
    let output = run_launchctl(&["print", service_spec])?;
    if !output.status.success() {
        return Ok(None);
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(Some(parse_launchctl_print(&stdout)))
}

#[cfg(target_os = "macos")]
fn bootout_and_wait(service_spec: &str) -> Result<(), ServerError> {
    drop(run_launchctl(&["bootout", service_spec])?);
    let deadline = Instant::now() + BOOTOUT_POLL_TIMEOUT;
    loop {
        if launchctl_print(service_spec)?.is_none() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(ServerError::Service(format!(
                "timed out waiting for launchd service '{service_spec}' to unload"
            )));
        }
        std::thread::sleep(BOOTOUT_POLL_INTERVAL);
    }
}

#[cfg(target_os = "macos")]
pub(super) fn enable(config: &RelayServiceConfig) -> Result<RelayServiceStatus, ServerError> {
    let prepared = prepare_relay_service_state(config)?;
    let domain = resolve_domain(config.launchd_domain.as_deref(), config.scope)?;
    let service_spec = format!("{domain}/{}", config.label);
    let plist_path = plist_file_path(&config.unit_dir, &config.label);
    let plist_text = render_launchd_plist(config, &prepared)?;

    if launchctl_print(&service_spec)?.is_some() {
        bootout_and_wait(&service_spec)?;
    }

    herdr_relay_core::storage::write_atomic_0644(&plist_path, plist_text.as_bytes())?;

    let enable_out = run_launchctl(&["enable", &service_spec])?;
    if !enable_out.status.success() {
        let stderr = String::from_utf8_lossy(&enable_out.stderr)
            .trim()
            .to_owned();
        return Err(ServerError::Service(format!(
            "launchctl enable {service_spec} failed: {stderr}"
        )));
    }

    let plist_str = path_to_utf8(&plist_path, "plist path")?;
    let boot_out = run_launchctl(&["bootstrap", &domain, &plist_str])?;
    if !boot_out.status.success() {
        let stderr = String::from_utf8_lossy(&boot_out.stderr).trim().to_owned();
        return Err(ServerError::Service(format!(
            "launchctl bootstrap {domain} {plist_str} failed: {stderr}"
        )));
    }

    let printed = launchctl_print(&service_spec)?.ok_or_else(|| {
        ServerError::Service(format!(
            "launchctl print {service_spec} did not report service after bootstrap"
        ))
    })?;

    let target = RelayServiceTarget {
        scope: config.scope,
        label: config.label.clone(),
        unit_dir: config.unit_dir.clone(),
        state_dir: prepared.state_dir.clone(),
        launchd_domain: Some(domain),
    };
    Ok(build_macos_status(
        &target,
        plist_path,
        true,
        Some(printed),
        prepared.spki_fp,
    ))
}

#[cfg(target_os = "macos")]
pub(super) fn disable(target: &RelayServiceTarget) -> Result<RelayServiceStatus, ServerError> {
    validate_service_label(&target.label)?;
    let domain = resolve_domain(target.launchd_domain.as_deref(), target.scope)?;
    let service_spec = format!("{domain}/{}", target.label);
    let plist_path = plist_file_path(&target.unit_dir, &target.label);

    let was_loaded = launchctl_print(&service_spec)?.is_some();
    let had_file = plist_path.exists();

    if was_loaded {
        bootout_and_wait(&service_spec)?;
    }
    if let Err(err) = std::fs::remove_file(&plist_path)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        return Err(ServerError::Io(err));
    }

    let state = if was_loaded || had_file {
        "disabled"
    } else {
        "not_installed"
    };
    Ok(RelayServiceStatus {
        platform: "launchd".to_owned(),
        scope: target.scope,
        service_name: target.label.clone(),
        unit_path: plist_path,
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

#[cfg(target_os = "macos")]
pub(super) fn status(target: &RelayServiceTarget) -> Result<RelayServiceStatus, ServerError> {
    validate_service_label(&target.label)?;
    let domain = resolve_domain(target.launchd_domain.as_deref(), target.scope)?;
    let service_spec = format!("{domain}/{}", target.label);
    let plist_path = plist_file_path(&target.unit_dir, &target.label);
    let installed = plist_path.exists();
    let printed = launchctl_print(&service_spec)?;
    let spki_fp = crate::tls_mgr::read_saved_cert_spki(&target.state_dir);

    Ok(build_macos_status(
        target, plist_path, installed, printed, spki_fp,
    ))
}

#[cfg(target_os = "macos")]
fn build_macos_status(
    target: &RelayServiceTarget,
    plist_path: PathBuf,
    installed: bool,
    printed: Option<LaunchctlPrintStatus>,
    spki_fp: Option<herdr_relay_core::types::SpkiFingerprint>,
) -> RelayServiceStatus {
    let (enabled, running, state, pid) = match printed {
        Some(info) => {
            let is_running = info.is_running();
            let state_str = info
                .state
                .unwrap_or_else(|| if is_running { "running" } else { "loaded" }.to_owned());
            (true, is_running, state_str, info.pid)
        }
        None => (
            false,
            false,
            if installed {
                "stopped".to_owned()
            } else {
                "not_installed".to_owned()
            },
            None,
        ),
    };

    RelayServiceStatus {
        platform: "launchd".to_owned(),
        scope: target.scope,
        service_name: target.label.clone(),
        unit_path: plist_path,
        installed,
        enabled,
        running,
        state,
        pid,
        log_file: herdr_relay_core::storage::relay_log_path(&target.state_dir),
        access_token_file: herdr_relay_core::storage::relay_access_token_path(&target.state_dir),
        spki_fp,
        state_dir: target.state_dir.clone(),
        linger_hint: None,
    }
}
