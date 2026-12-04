use std::env;
use std::ffi::OsString;
use std::fmt::{self, Write as _};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use time::OffsetDateTime;

use crate::error::CoreError;
use crate::storage::ensure_dir_0700;

const STALE_ROTATE_LOCK_AGE: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Info,
    Warn,
    Error,
}

impl LogLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }
}

impl fmt::Display for LogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogConfig {
    pub path: PathBuf,
    pub max_bytes: u64,
    pub max_files: usize,
    pub mirror_stderr: bool,
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    dev: u64,
    ino: u64,
}

#[cfg(unix)]
fn metadata_identity(meta: &fs::Metadata) -> FileIdentity {
    use std::os::unix::fs::MetadataExt as _;
    FileIdentity {
        dev: meta.dev(),
        ino: meta.ino(),
    }
}

#[cfg(not(unix))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileIdentity;

#[cfg(not(unix))]
fn metadata_identity(_meta: &fs::Metadata) -> FileIdentity {
    FileIdentity
}

#[derive(Debug)]
struct RotatingFile {
    file: Option<File>,
    identity: Option<FileIdentity>,
}

#[derive(Debug)]
struct LoggerInner {
    config: LogConfig,
    file: Mutex<RotatingFile>,
}

#[derive(Debug, Clone)]
pub struct Logger {
    inner: Arc<LoggerInner>,
}

pub fn env_flag_true(name: &str) -> bool {
    let Ok(raw) = env::var(name) else {
        return false;
    };
    let trimmed = raw.trim();
    trimmed == "1" || trimmed.eq_ignore_ascii_case("true") || trimmed.eq_ignore_ascii_case("yes")
}

impl Logger {
    pub fn open(config: LogConfig) -> Result<Self, CoreError> {
        if config.max_bytes == 0 {
            return Err(CoreError::InvalidInput(
                "log max_bytes must be greater than zero".to_owned(),
            ));
        }
        if let Some(parent) = config.path.parent()
            && !parent.as_os_str().is_empty()
        {
            ensure_dir_0700(parent)?;
        }
        let (file, identity) = open_active_file(&config.path)?;
        Ok(Self {
            inner: Arc::new(LoggerInner {
                config,
                file: Mutex::new(RotatingFile {
                    file: Some(file),
                    identity: Some(identity),
                }),
            }),
        })
    }

    pub fn path(&self) -> &Path {
        &self.inner.config.path
    }

    pub fn log(
        &self,
        level: LogLevel,
        target: &str,
        event: &str,
        fields: &[(&str, &dyn fmt::Display)],
    ) {
        let line = format_log_line(level, target, event, fields);
        {
            let mut state = self
                .inner
                .file
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            state.write_line(&self.inner.config, line.as_bytes());
        }
        if self.inner.config.mirror_stderr {
            let mut stderr = io::stderr().lock();
            drop(stderr.write_all(line.as_bytes()));
        }
    }

    pub fn info(&self, target: &str, event: &str, fields: &[(&str, &dyn fmt::Display)]) {
        self.log(LogLevel::Info, target, event, fields);
    }

    pub fn warn(&self, target: &str, event: &str, fields: &[(&str, &dyn fmt::Display)]) {
        self.log(LogLevel::Warn, target, event, fields);
    }

    pub fn error(&self, target: &str, event: &str, fields: &[(&str, &dyn fmt::Display)]) {
        self.log(LogLevel::Error, target, event, fields);
    }

    pub fn env_flag_true(name: &str) -> bool {
        env_flag_true(name)
    }
}

fn open_append_0600(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

fn open_active_file(path: &Path) -> io::Result<(File, FileIdentity)> {
    let file = open_append_0600(path)?;
    let meta = file.metadata()?;
    Ok((file, metadata_identity(&meta)))
}

fn rotated_path(base: &Path, index: usize) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(format!(".{index}"));
    PathBuf::from(os)
}

fn rotate_lock_path(path: &Path) -> PathBuf {
    let mut name = OsString::from(".");
    if let Some(file_name) = path.file_name() {
        name.push(file_name);
    } else {
        name.push("log");
    }
    name.push(".rotate.lock");
    path.parent()
        .map_or_else(|| PathBuf::from(&name), |parent| parent.join(&name))
}

struct RotateLockGuard {
    path: PathBuf,
}

impl Drop for RotateLockGuard {
    fn drop(&mut self) {
        drop(fs::remove_file(&self.path));
    }
}

fn create_lock_file(lock_path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    opts.open(lock_path)
}

fn is_stale_lock(lock_path: &Path) -> bool {
    let Ok(meta) = fs::metadata(lock_path) else {
        return false;
    };
    let Ok(modified) = meta.modified() else {
        return false;
    };
    let Ok(age) = SystemTime::now().duration_since(modified) else {
        return false;
    };
    age > STALE_ROTATE_LOCK_AGE
}

fn acquire_rotate_lock(path: &Path) -> Option<RotateLockGuard> {
    let lock_path = rotate_lock_path(path);
    match create_lock_file(&lock_path) {
        Ok(_) => Some(RotateLockGuard { path: lock_path }),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            if !is_stale_lock(&lock_path) {
                return None;
            }
            drop(fs::remove_file(&lock_path));
            create_lock_file(&lock_path)
                .ok()
                .map(|_| RotateLockGuard { path: lock_path })
        }
        Err(_) => None,
    }
}

fn should_rotate(current_size: u64, line_len: u64, max_bytes: u64) -> bool {
    current_size > 0 && current_size.saturating_add(line_len) > max_bytes
}

fn truncate_active_0600(path: &Path) -> io::Result<()> {
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    drop(file);
    Ok(())
}

fn shift_rotated_files(base: &Path, max_files: usize) {
    drop(fs::remove_file(rotated_path(base, max_files)));
    for idx in (2..=max_files).rev() {
        let src = rotated_path(base, idx - 1);
        let dst = rotated_path(base, idx);
        drop(fs::rename(src, dst));
    }
    drop(fs::rename(base, rotated_path(base, 1)));
}

impl RotatingFile {
    fn reopen(&mut self, path: &Path) {
        self.file = None;
        self.identity = None;
        if let Ok((file, identity)) = open_active_file(path) {
            self.file = Some(file);
            self.identity = Some(identity);
        }
    }

    fn current_open_len(&self) -> Option<u64> {
        self.file
            .as_ref()
            .and_then(|file| file.metadata().ok())
            .map(|meta| meta.len())
    }

    fn sync_active_file(&mut self, path: &Path) -> u64 {
        let Ok(meta) = fs::metadata(path) else {
            self.reopen(path);
            return self.current_open_len().unwrap_or(0);
        };
        let disk_id = metadata_identity(&meta);
        if self.file.is_none() || self.identity != Some(disk_id) {
            self.reopen(path);
        }
        self.current_open_len().unwrap_or(meta.len())
    }

    fn rotate(&mut self, config: &LogConfig, line_len: u64) {
        let Some(_guard) = acquire_rotate_lock(&config.path) else {
            self.reopen(&config.path);
            return;
        };

        if let Ok(meta) = fs::metadata(&config.path)
            && !should_rotate(meta.len(), line_len, config.max_bytes)
        {
            self.reopen(&config.path);
            return;
        }

        self.file = None;
        self.identity = None;

        if config.max_files == 0 {
            drop(truncate_active_0600(&config.path));
        } else {
            shift_rotated_files(&config.path, config.max_files);
        }

        self.reopen(&config.path);
    }

    fn write_line(&mut self, config: &LogConfig, line: &[u8]) {
        let line_len = u64::try_from(line.len()).unwrap_or(u64::MAX);
        let current_size = self.sync_active_file(&config.path);
        if should_rotate(current_size, line_len, config.max_bytes) {
            self.rotate(config, line_len);
        }
        if let Some(file) = self.file.as_mut() {
            drop(file.write_all(line));
            drop(file.flush());
        }
    }
}

fn needs_quoting(value: &str) -> bool {
    value.is_empty()
        || value
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || matches!(ch, '"' | '=' | '\\'))
}

fn fmt_push(out: &mut String, args: fmt::Arguments<'_>) {
    if out.write_fmt(args).is_err() {
        out.push_str("<fmt_err>");
    }
}

fn append_escaped_char(out: &mut String, ch: char) {
    match ch {
        '\\' => out.push_str(r"\\"),
        '"' => out.push_str(r#"\""#),
        '\n' => out.push_str(r"\n"),
        '\r' => out.push_str(r"\r"),
        '\t' => out.push_str(r"\t"),
        c if c.is_ascii_control() => {
            fmt_push(out, format_args!("\\x{:02x}", u32::from(c)));
        }
        c if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') => {
            fmt_push(out, format_args!("\\u{{{:x}}}", u32::from(c)));
        }
        c => out.push(c),
    }
}

fn append_log_value(out: &mut String, value: &str) {
    if !needs_quoting(value) {
        out.push_str(value);
        return;
    }
    out.push('"');
    for ch in value.chars() {
        append_escaped_char(out, ch);
    }
    out.push('"');
}

fn format_log_line(
    level: LogLevel,
    target: &str,
    event: &str,
    fields: &[(&str, &dyn fmt::Display)],
) -> String {
    let now = OffsetDateTime::now_utc();
    let year = now.year();
    let month = u8::from(now.month());
    let day = now.day();
    let hour = now.hour();
    let minute = now.minute();
    let second = now.second();
    let millis = now.millisecond();

    let mut out = String::with_capacity(128);
    fmt_push(
        &mut out,
        format_args!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z {} ",
            level.as_str()
        ),
    );
    append_log_value(&mut out, target);
    out.push_str(" event=");
    append_log_value(&mut out, event);

    let mut val_buf = String::new();
    for (key, value) in fields {
        out.push(' ');
        append_log_value(&mut out, key);
        out.push('=');
        val_buf.clear();
        fmt_push(&mut val_buf, format_args!("{value}"));
        append_log_value(&mut out, &val_buf);
    }
    out.push('\n');
    out
}
