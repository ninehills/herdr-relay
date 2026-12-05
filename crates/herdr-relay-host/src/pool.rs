use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::{SinkExt as _, StreamExt as _};
use herdr_relay_core::base62::encode_pairing;
use herdr_relay_core::crypto::{
    b64url_decode_32, b64url_encode, ct_eq_secret_str, random_u64, sign_host_challenge,
};
use herdr_relay_core::error::{CoreError, ErrorCode};
use herdr_relay_core::ipc::{ClientStatusView, RelayStatusView};
use herdr_relay_core::logging::Logger;
use herdr_relay_core::protocol::{
    HostControlMsg, HostStreamMsg, HostStreamServerMsg, PATH_HOST_CONTROL, ServerControlMsg,
    StreamKind, WS_CLOSE_SESSION_REPLACED, host_stream_path,
};
use herdr_relay_core::storage::{
    AuthorizedClient, HostIdentityFile, RelayEntry, RelaysFile, now_unix,
};
use herdr_relay_core::types::{
    ClientId, HostId, KeyBytes32, PAIRING_VERSION, PairingPayload, RelayUrl, SecretBytes32,
    SecretString, SpkiFingerprint, StreamId,
};
use herdr_relay_core::ws::{
    HeartbeatAction, HeartbeatState, WsLimits, WsStream, connect_wss, recv_json, send_json_timeout,
};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

use crate::config::{HostDaemonConfig, local_hostname, validate_host_name};
use crate::error::HostError;
use crate::pairing::{PairStreamArgs, handle_pair_stream};
use crate::session::{DataStreamArgs, handle_data_stream};

const CONTROL_CHANNEL_CAPACITY: usize = 64;
const SHUTDOWN_NOTIFY_TIMEOUT: Duration = Duration::from_millis(500);
const MIN_STABLE_CAP: Duration = Duration::from_secs(5);
const PROBE_PING_CAP: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RelayConnState {
    Connected,
    Reconnecting,
    Disconnected,
}

impl RelayConnState {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Connected => "connected",
            Self::Reconnecting => "reconnecting",
            Self::Disconnected => "disconnected",
        }
    }
}

#[derive(Debug)]
pub(crate) struct PendingCode {
    pub(crate) psk: SecretBytes32,
    pub(crate) exp: i64,
}

#[derive(Debug)]
pub(crate) struct IssuedCode {
    pub(crate) code: SecretString,
    pub(crate) code_hash: String,
    pub(crate) exp: i64,
}

#[derive(Debug)]
pub(crate) struct LoginOutput {
    pub(crate) pairing_string: SecretString,
    pub(crate) exp: i64,
    pub(crate) host_id: HostId,
    pub(crate) host_name: String,
    pub(crate) fingerprint_saved: bool,
}

#[derive(Debug)]
pub(crate) struct RenameOutput {
    pub(crate) host_name: String,
    pub(crate) previous_name: String,
    pub(crate) synced_relays: usize,
}

#[derive(Debug)]
pub(crate) struct RevokeSummary {
    pub(crate) clients: usize,
    pub(crate) relays: usize,
    pub(crate) codes: usize,
}

#[derive(Debug)]
pub(crate) struct StatusSnapshot {
    pub(crate) host_id: HostId,
    pub(crate) host_name: String,
    pub(crate) log_file: PathBuf,
    pub(crate) relays: Vec<RelayStatusView>,
    pub(crate) clients: Vec<ClientStatusView>,
}

#[derive(Debug)]
pub(crate) struct HostIdentityStore {
    config_dir: PathBuf,
    host_id: HostId,
    host_noise_pk: KeyBytes32,
    identity: Mutex<HostIdentityFile>,
    host_name_tx: watch::Sender<String>,
}

impl HostIdentityStore {
    pub(crate) fn new(config_dir: PathBuf, identity: HostIdentityFile) -> Self {
        let host_id = identity.host_id.clone();
        let host_noise_pk = identity.host_noise_pk;
        let initial_name = identity.host_name.clone().unwrap_or_else(local_hostname);
        let (host_name_tx, _) = watch::channel(initial_name);
        Self {
            config_dir,
            host_id,
            host_noise_pk,
            identity: Mutex::new(identity),
            host_name_tx,
        }
    }

    fn lock_identity(&self) -> Result<std::sync::MutexGuard<'_, HostIdentityFile>, HostError> {
        self.identity
            .lock()
            .map_err(|_| HostError::Daemon("host identity mutex poisoned".to_owned()))
    }

    pub(crate) fn host_id(&self) -> HostId {
        self.host_id.clone()
    }

    pub(crate) fn host_noise_pk(&self) -> KeyBytes32 {
        self.host_noise_pk
    }

    pub(crate) fn host_noise_sk(&self) -> Result<SecretBytes32, HostError> {
        Ok(self.lock_identity()?.host_noise_sk.clone())
    }

    pub(crate) fn snapshot(&self) -> Result<HostIdentityFile, HostError> {
        Ok(self.lock_identity()?.clone())
    }

    pub(crate) fn current_host_name(&self) -> String {
        self.identity
            .lock()
            .ok()
            .and_then(|guard| guard.host_name.clone())
            .unwrap_or_else(local_hostname)
    }

    pub(crate) fn subscribe_host_name(&self) -> watch::Receiver<String> {
        self.host_name_tx.subscribe()
    }

    pub(crate) fn set_host_name(&self, new_name: String) -> Result<String, HostError> {
        validate_host_name(&new_name)?;
        let mut guard = self.lock_identity()?;
        let previous_name = guard.host_name.clone().unwrap_or_else(local_hostname);
        if guard.host_name.as_deref() == Some(new_name.as_str()) {
            return Ok(previous_name);
        }
        let prev_opt = guard.host_name.replace(new_name.clone());
        if let Err(err) = guard.save(&self.config_dir) {
            guard.host_name = prev_opt;
            return Err(HostError::Core(err));
        }
        let _ = self.host_name_tx.send_replace(new_name);
        Ok(previous_name)
    }
}

#[derive(Debug)]
pub(crate) struct RelayStore {
    config_dir: PathBuf,
    relays: Mutex<RelaysFile>,
}

impl RelayStore {
    pub(crate) fn new(config_dir: PathBuf, relays: RelaysFile) -> Self {
        Self {
            config_dir,
            relays: Mutex::new(relays),
        }
    }

    fn lock_relays(&self) -> Result<std::sync::MutexGuard<'_, RelaysFile>, HostError> {
        self.relays
            .lock()
            .map_err(|_| HostError::Daemon("relay store mutex poisoned".to_owned()))
    }

    pub(crate) fn snapshot(&self) -> Result<RelaysFile, HostError> {
        Ok(self.lock_relays()?.clone())
    }

    pub(crate) fn get_relay(&self, relay_url: &RelayUrl) -> Result<Option<RelayEntry>, HostError> {
        Ok(self.lock_relays()?.relays.get(relay_url).cloned())
    }

    pub(crate) fn get_client(
        &self,
        relay_url: &RelayUrl,
        client_id: &ClientId,
    ) -> Result<Option<AuthorizedClient>, HostError> {
        Ok(self
            .lock_relays()?
            .relays
            .get(relay_url)
            .and_then(|entry| entry.clients.get(client_id))
            .cloned())
    }

    pub(crate) fn active_client_ids(
        &self,
        relay_url: &RelayUrl,
    ) -> Result<Vec<ClientId>, HostError> {
        let guard = self.lock_relays()?;
        let ids = guard
            .relays
            .get(relay_url)
            .map(|entry| entry.clients.keys().cloned().collect())
            .unwrap_or_default();
        Ok(ids)
    }

    pub(crate) fn insert_new_relay(&self, entry: RelayEntry) -> Result<bool, HostError> {
        let mut guard = self.lock_relays()?;
        if guard.relays.contains_key(&entry.relay_url) {
            return Ok(false);
        }
        guard.relays.insert(entry.relay_url.clone(), entry);
        guard.save(&self.config_dir)?;
        Ok(true)
    }

    pub(crate) fn update_relay_token(
        &self,
        relay_url: &RelayUrl,
        token: SecretString,
    ) -> Result<(), HostError> {
        let mut guard = self.lock_relays()?;
        if let Some(entry) = guard.relays.get_mut(relay_url) {
            entry.access_token = token;
            guard.save(&self.config_dir)?;
        }
        Ok(())
    }

    pub(crate) fn insert_client(
        &self,
        relay_url: &RelayUrl,
        client: AuthorizedClient,
    ) -> Result<bool, HostError> {
        let mut guard = self.lock_relays()?;
        let Some(entry) = guard.relays.get_mut(relay_url) else {
            return Ok(false);
        };
        entry.clients.insert(client.client_id.clone(), client);
        guard.save(&self.config_dir)?;
        Ok(true)
    }

    pub(crate) fn update_client_last_seen(
        &self,
        relay_url: &RelayUrl,
        client_id: &ClientId,
        ts: i64,
    ) {
        let Ok(mut guard) = self.relays.lock() else {
            return;
        };
        let Some(entry) = guard.relays.get_mut(relay_url) else {
            return;
        };
        let Some(client) = entry.clients.get_mut(client_id) else {
            return;
        };
        client.last_seen = Some(ts);
        drop(guard.save(&self.config_dir));
    }

    pub(crate) fn remove_client_from_relay(
        &self,
        relay_url: &RelayUrl,
        client_id: &ClientId,
    ) -> Result<bool, HostError> {
        let mut guard = self.lock_relays()?;
        let removed = guard
            .relays
            .get_mut(relay_url)
            .and_then(|entry| entry.clients.remove(client_id))
            .is_some();
        if removed {
            guard.save(&self.config_dir)?;
        }
        Ok(removed)
    }

    pub(crate) fn remove_client_everywhere(
        &self,
        client_id: &ClientId,
    ) -> Result<Vec<RelayUrl>, HostError> {
        let mut guard = self.lock_relays()?;
        let affected: Vec<RelayUrl> = guard
            .relays
            .iter_mut()
            .filter_map(|(url, entry)| entry.clients.remove(client_id).map(|_| url.clone()))
            .collect();
        if !affected.is_empty() {
            guard.save(&self.config_dir)?;
        }
        Ok(affected)
    }

    pub(crate) fn remove_relay(
        &self,
        relay_url: &RelayUrl,
    ) -> Result<Option<RelayEntry>, HostError> {
        let mut guard = self.lock_relays()?;
        let removed = guard.relays.remove(relay_url);
        if removed.is_some() {
            guard.save(&self.config_dir)?;
        }
        Ok(removed)
    }

    pub(crate) fn clear_all_relays(&self) -> Result<Vec<RelayEntry>, HostError> {
        let mut guard = self.lock_relays()?;
        let removed: Vec<RelayEntry> = std::mem::take(&mut guard.relays).into_values().collect();
        if !removed.is_empty() {
            guard.save(&self.config_dir)?;
        }
        Ok(removed)
    }
}

#[derive(Debug)]
struct ActiveStreamEntry {
    relay_url: RelayUrl,
    client_id: ClientId,
    started_at: i64,
    cancel_tx: watch::Sender<bool>,
}

#[derive(Debug)]
pub(crate) struct ActiveStreams {
    next_id: AtomicU64,
    entries: Mutex<BTreeMap<u64, ActiveStreamEntry>>,
}

impl ActiveStreams {
    pub(crate) fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            entries: Mutex::new(BTreeMap::new()),
        }
    }

    pub(crate) fn register(
        self: &Arc<Self>,
        relay_url: RelayUrl,
        client_id: ClientId,
    ) -> (StreamGuard, watch::Receiver<bool>) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let entry = ActiveStreamEntry {
            relay_url,
            client_id,
            started_at: now_unix(),
            cancel_tx,
        };
        if let Ok(mut guard) = self.entries.lock() {
            guard.insert(id, entry);
        }
        (
            StreamGuard {
                registry: Arc::clone(self),
                id,
            },
            cancel_rx,
        )
    }

    fn unregister(&self, id: u64) {
        if let Ok(mut guard) = self.entries.lock() {
            guard.remove(&id);
        }
    }

    pub(crate) fn cancel_client(&self, client_id: &ClientId) {
        self.cancel_matching(|entry| entry.client_id == *client_id);
    }

    pub(crate) fn cancel_relay(&self, relay_url: &RelayUrl) {
        self.cancel_matching(|entry| entry.relay_url == *relay_url);
    }

    pub(crate) fn cancel_all(&self) {
        self.cancel_matching(|_| true);
    }

    fn cancel_matching(&self, predicate: impl Fn(&ActiveStreamEntry) -> bool) {
        let Ok(guard) = self.entries.lock() else {
            return;
        };
        for entry in guard.values().filter(|entry| predicate(entry)) {
            let _sent = entry.cancel_tx.send(true);
        }
    }

    pub(crate) fn stats_for(
        &self,
        relay_url: &RelayUrl,
        client_id: &ClientId,
    ) -> (usize, Option<i64>) {
        let Ok(guard) = self.entries.lock() else {
            return (0, None);
        };
        let mut count = 0_usize;
        let mut earliest: Option<i64> = None;
        let matching = guard
            .values()
            .filter(|entry| entry.relay_url == *relay_url && entry.client_id == *client_id);
        for entry in matching {
            count += 1;
            earliest = Some(earliest.map_or(entry.started_at, |cur| cur.min(entry.started_at)));
        }
        (count, earliest)
    }
}

#[derive(Debug)]
pub(crate) struct StreamGuard {
    registry: Arc<ActiveStreams>,
    id: u64,
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        self.registry.unregister(self.id);
    }
}

enum PoolCommand {
    IssueCode {
        reply: oneshot::Sender<Result<IssuedCode, HostError>>,
    },
    PairCommit {
        client_id: ClientId,
        reply: oneshot::Sender<Result<(), HostError>>,
    },
    RenameHost {
        host_name: String,
        reply: oneshot::Sender<Result<(), HostError>>,
    },
    ReconnectWithToken {
        token: SecretString,
        reply: oneshot::Sender<Result<(), HostError>>,
    },
    ProbeOrReconnect,
    SendControl(HostControlMsg),
    Shutdown {
        notify_clients: Vec<ClientId>,
        revoke_codes: bool,
        done: oneshot::Sender<()>,
    },
}

pub(crate) struct RelayHandle {
    relay_url: RelayUrl,
    relay_fp: Option<SpkiFingerprint>,
    access_token: Mutex<SecretString>,
    conn_state: Mutex<RelayConnState>,
    last_error: Mutex<Option<String>>,
    reconnect_attempts: AtomicU32,
    pending_revoke_codes: AtomicBool,
    unregistered_clients: Mutex<BTreeSet<ClientId>>,
    pending_codes: Mutex<BTreeMap<String, PendingCode>>,
    cmd_tx: mpsc::Sender<PoolCommand>,
    shutdown_tx: watch::Sender<bool>,
    task: tokio::sync::Mutex<Option<JoinHandle<()>>>,
}

impl fmt::Debug for RelayHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayHandle")
            .field("relay_url", &self.relay_url)
            .field("relay_fp", &self.relay_fp)
            .field("conn_state", &self.conn_state())
            .finish_non_exhaustive()
    }
}

impl RelayHandle {
    fn new(
        relay_url: RelayUrl,
        relay_fp: Option<SpkiFingerprint>,
        access_token: SecretString,
        initial_state: RelayConnState,
    ) -> (Self, mpsc::Receiver<PoolCommand>, watch::Receiver<bool>) {
        let (cmd_tx, cmd_rx) = mpsc::channel(CONTROL_CHANNEL_CAPACITY);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let handle = Self {
            relay_url,
            relay_fp,
            access_token: Mutex::new(access_token),
            conn_state: Mutex::new(initial_state),
            last_error: Mutex::new(None),
            reconnect_attempts: AtomicU32::new(0),
            pending_revoke_codes: AtomicBool::new(false),
            unregistered_clients: Mutex::new(BTreeSet::new()),
            pending_codes: Mutex::new(BTreeMap::new()),
            cmd_tx,
            shutdown_tx,
            task: tokio::sync::Mutex::new(None),
        };
        (handle, cmd_rx, shutdown_rx)
    }

    pub(crate) fn relay_url(&self) -> &RelayUrl {
        &self.relay_url
    }

    pub(crate) fn relay_fp(&self) -> Option<SpkiFingerprint> {
        self.relay_fp
    }

    pub(crate) fn access_token(&self) -> SecretString {
        self.access_token
            .lock()
            .map_or_else(|_| SecretString::new(String::new()), |guard| guard.clone())
    }

    pub(crate) fn set_access_token(&self, token: SecretString) {
        if let Ok(mut guard) = self.access_token.lock() {
            *guard = token;
        }
    }

    pub(crate) fn conn_state(&self) -> RelayConnState {
        self.conn_state
            .lock()
            .map_or(RelayConnState::Disconnected, |guard| *guard)
    }

    pub(crate) fn set_conn_state(&self, state: RelayConnState) {
        if let Ok(mut guard) = self.conn_state.lock() {
            *guard = state;
        }
    }

    pub(crate) fn last_error(&self) -> Option<String> {
        self.last_error.lock().ok().and_then(|guard| guard.clone())
    }

    pub(crate) fn set_last_error(&self, err: Option<String>) {
        if let Ok(mut guard) = self.last_error.lock() {
            *guard = err;
        }
    }

    pub(crate) fn reconnect_attempts(&self) -> u32 {
        self.reconnect_attempts.load(Ordering::Relaxed)
    }

    pub(crate) fn inc_reconnect_attempts(&self) {
        self.reconnect_attempts.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn reset_reconnect_attempts(&self) {
        self.reconnect_attempts.store(0, Ordering::Relaxed);
    }

    pub(crate) fn mark_pending_revoke_codes(&self) {
        self.pending_revoke_codes.store(true, Ordering::Release);
    }

    pub(crate) fn take_pending_revoke_codes(&self) -> bool {
        self.pending_revoke_codes.swap(false, Ordering::AcqRel)
    }

    pub(crate) fn set_unregistered_clients(&self, missing: Vec<ClientId>) {
        if let Ok(mut guard) = self.unregistered_clients.lock() {
            *guard = missing.into_iter().collect();
        }
    }

    pub(crate) fn is_client_unregistered(&self, client_id: &ClientId) -> bool {
        self.unregistered_clients
            .lock()
            .is_ok_and(|guard| guard.contains(client_id))
    }

    pub(crate) fn clear_client_unregistered(&self, client_id: &ClientId) {
        if let Ok(mut guard) = self.unregistered_clients.lock() {
            guard.remove(client_id);
        }
    }

    pub(crate) fn store_pending_code(&self, code_hash: String, pending: PendingCode) {
        if let Ok(mut guard) = self.pending_codes.lock() {
            let now = now_unix();
            guard.retain(|_, item| item.exp >= now);
            guard.insert(code_hash, pending);
        }
    }

    pub(crate) fn take_pending_code(&self, code_hash: &str) -> Option<PendingCode> {
        self.pending_codes
            .lock()
            .ok()
            .and_then(|mut guard| guard.remove(code_hash))
    }

    pub(crate) fn clear_pending_codes(&self) -> usize {
        self.pending_codes.lock().map_or(0, |mut guard| {
            let count = guard.len();
            guard.clear();
            count
        })
    }

    pub(crate) fn pending_code_stats(&self, now: i64) -> (usize, Option<i64>) {
        let Ok(mut guard) = self.pending_codes.lock() else {
            return (0, None);
        };
        guard.retain(|_, item| item.exp >= now);
        let count = guard.len();
        let next_exp = guard.values().map(|item| item.exp).min();
        (count, next_exp)
    }

    pub(crate) fn try_send_control(&self, msg: HostControlMsg) -> bool {
        self.cmd_tx.try_send(PoolCommand::SendControl(msg)).is_ok()
    }

    pub(crate) fn send_control_nowait(&self, msg: HostControlMsg) {
        let _sent = self.try_send_control(msg);
    }

    pub(crate) async fn request_issue_code(
        &self,
        timeout: Duration,
    ) -> Result<IssuedCode, HostError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(PoolCommand::IssueCode { reply: tx })
            .await
            .map_err(|_| HostError::RelayNotConnected(self.relay_url.to_string()))?;
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(HostError::RelayNotConnected(self.relay_url.to_string())),
            Err(_) => {
                drop(self.cmd_tx.try_send(PoolCommand::ProbeOrReconnect));
                Err(HostError::Core(CoreError::Timeout(
                    "waiting for relay code_issued",
                )))
            }
        }
    }

    pub(crate) async fn request_pair_commit(
        &self,
        client_id: ClientId,
        timeout: Duration,
    ) -> Result<(), HostError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(PoolCommand::PairCommit {
                client_id: client_id.clone(),
                reply: tx,
            })
            .await
            .map_err(|_| HostError::RelayNotConnected(self.relay_url.to_string()))?;
        let res = tokio::time::timeout(timeout, rx)
            .await
            .map_err(|_| HostError::Core(CoreError::Timeout("waiting for relay pair_committed")))?
            .map_err(|_| HostError::RelayNotConnected(self.relay_url.to_string()))?;
        if res.is_ok() {
            self.clear_client_unregistered(&client_id);
        }
        res
    }

    pub(crate) async fn request_rename(
        &self,
        host_name: String,
        timeout: Duration,
    ) -> Result<(), HostError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(PoolCommand::RenameHost {
                host_name,
                reply: tx,
            })
            .await
            .map_err(|_| HostError::RelayNotConnected(self.relay_url.to_string()))?;
        tokio::time::timeout(timeout, rx)
            .await
            .map_err(|_| HostError::Core(CoreError::Timeout("waiting for relay host_renamed")))?
            .map_err(|_| HostError::RelayNotConnected(self.relay_url.to_string()))?
    }

    pub(crate) async fn request_reconnect_with_token(
        &self,
        token: SecretString,
        timeout: Duration,
    ) -> Result<(), HostError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(PoolCommand::ReconnectWithToken { token, reply: tx })
            .await
            .map_err(|_| HostError::RelayNotConnected(self.relay_url.to_string()))?;
        tokio::time::timeout(timeout, rx)
            .await
            .map_err(|_| {
                HostError::Core(CoreError::Timeout("waiting for relay token verification"))
            })?
            .map_err(|_| HostError::RelayNotConnected(self.relay_url.to_string()))?
    }

    pub(crate) async fn shutdown(&self, notify_clients: Vec<ClientId>, revoke_codes: bool) {
        let (done_tx, done_rx) = oneshot::channel();
        if self
            .cmd_tx
            .try_send(PoolCommand::Shutdown {
                notify_clients,
                revoke_codes,
                done: done_tx,
            })
            .is_ok()
        {
            drop(tokio::time::timeout(SHUTDOWN_NOTIFY_TIMEOUT, done_rx).await);
        }
        let _sent = self.shutdown_tx.send(true);
        self.set_conn_state(RelayConnState::Disconnected);
        let handle = self.task.lock().await.take();
        if let Some(join) = handle {
            drop(tokio::time::timeout(SHUTDOWN_NOTIFY_TIMEOUT, join).await);
        }
    }
}

#[derive(Debug)]
pub(crate) struct RelayPool {
    config: HostDaemonConfig,
    identity: Arc<HostIdentityStore>,
    store: Arc<RelayStore>,
    active_streams: Arc<ActiveStreams>,
    logger: Logger,
    handles: Mutex<BTreeMap<RelayUrl, Arc<RelayHandle>>>,
}

impl RelayPool {
    pub(crate) fn new(
        config: HostDaemonConfig,
        identity: Arc<HostIdentityStore>,
        store: Arc<RelayStore>,
        active_streams: Arc<ActiveStreams>,
        logger: Logger,
    ) -> Self {
        Self {
            config,
            identity,
            store,
            active_streams,
            logger,
            handles: Mutex::new(BTreeMap::new()),
        }
    }

    pub(crate) fn config(&self) -> &HostDaemonConfig {
        &self.config
    }

    pub(crate) fn identity(&self) -> &Arc<HostIdentityStore> {
        &self.identity
    }

    pub(crate) fn host_name(&self) -> String {
        self.identity.current_host_name()
    }

    pub(crate) fn store(&self) -> &Arc<RelayStore> {
        &self.store
    }

    pub(crate) fn active_streams(&self) -> &Arc<ActiveStreams> {
        &self.active_streams
    }

    pub(crate) fn logger(&self) -> &Logger {
        &self.logger
    }

    fn get_handle(&self, relay_url: &RelayUrl) -> Option<Arc<RelayHandle>> {
        self.handles
            .lock()
            .ok()
            .and_then(|guard| guard.get(relay_url).cloned())
    }

    fn insert_handle(&self, relay_url: RelayUrl, handle: Arc<RelayHandle>) {
        if let Ok(mut guard) = self.handles.lock() {
            guard.insert(relay_url, handle);
        }
    }

    fn remove_handle(&self, relay_url: &RelayUrl) -> Option<Arc<RelayHandle>> {
        self.handles
            .lock()
            .ok()
            .and_then(|mut guard| guard.remove(relay_url))
    }

    fn all_handles(&self) -> Vec<Arc<RelayHandle>> {
        self.handles
            .lock()
            .map_or_else(|_| Vec::new(), |guard| guard.values().cloned().collect())
    }

    fn take_all_handles(&self) -> Vec<Arc<RelayHandle>> {
        self.handles.lock().map_or_else(
            |_| Vec::new(),
            |mut guard| std::mem::take(&mut *guard).into_values().collect(),
        )
    }

    pub(crate) async fn restore_from_store(self: &Arc<Self>) -> Result<usize, HostError> {
        let snapshot = self.store.snapshot()?;
        let count = snapshot.relays.len();
        for entry in snapshot.relays.into_values() {
            self.spawn_relay_handle(
                entry.relay_url,
                entry.relay_fp,
                entry.access_token,
                None,
                RelayConnState::Reconnecting,
            )
            .await;
        }
        Ok(count)
    }

    async fn spawn_relay_handle(
        self: &Arc<Self>,
        relay_url: RelayUrl,
        relay_fp: Option<SpkiFingerprint>,
        access_token: SecretString,
        initial_ws: Option<Box<WsStream>>,
        initial_state: RelayConnState,
    ) -> Arc<RelayHandle> {
        let (raw_handle, cmd_rx, shutdown_rx) =
            RelayHandle::new(relay_url.clone(), relay_fp, access_token, initial_state);
        let handle = Arc::new(raw_handle);
        let pool_clone = Arc::clone(self);
        let handle_clone = Arc::clone(&handle);
        let join = tokio::spawn(async move {
            run_relay_loop(pool_clone, handle_clone, initial_ws, cmd_rx, shutdown_rx).await;
        });
        *handle.task.lock().await = Some(join);
        self.insert_handle(relay_url, Arc::clone(&handle));
        handle
    }

    pub(crate) async fn login(
        self: &Arc<Self>,
        relay_url: RelayUrl,
        relay_fp: Option<SpkiFingerprint>,
        access_token: Option<SecretString>,
        host_name: Option<String>,
    ) -> Result<LoginOutput, HostError> {
        if let Some(ref name) = host_name {
            validate_host_name(name)?;
        }
        if let Some(existing) = self.get_handle(&relay_url) {
            return self
                .login_existing_relay(&existing, access_token, host_name)
                .await;
        }
        self.login_new_relay(relay_url, relay_fp, access_token, host_name)
            .await
    }

    async fn login_existing_relay(
        self: &Arc<Self>,
        existing: &Arc<RelayHandle>,
        access_token: Option<SecretString>,
        host_name: Option<String>,
    ) -> Result<LoginOutput, HostError> {
        let new_token = access_token
            .filter(|tok| !tok.is_empty())
            .filter(|tok| !ct_eq_secret_str(tok.expose(), existing.access_token().expose()));
        if let Some(token) = new_token {
            existing
                .request_reconnect_with_token(token, self.config.connect_timeout)
                .await?;
        }
        if let Some(name) = host_name {
            let _ = self.rename(name).await?;
        }
        self.issue_pairing_for_handle(existing, false).await
    }

    async fn login_new_relay(
        self: &Arc<Self>,
        relay_url: RelayUrl,
        relay_fp: Option<SpkiFingerprint>,
        access_token: Option<SecretString>,
        host_name: Option<String>,
    ) -> Result<LoginOutput, HostError> {
        let token = access_token.filter(|tok| !tok.is_empty()).ok_or_else(|| {
            HostError::MissingToken(format!(
                "access token is required for first login to {relay_url}"
            ))
        })?;

        let mut identity = self.identity.snapshot()?;
        if let Some(ref name) = host_name {
            identity.host_name = Some(name.clone());
        }
        let mut ws = self
            .open_and_reconcile_new_relay(&relay_url, relay_fp.as_ref(), &token, &identity)
            .await?;

        if let Some(name) = host_name {
            let _ = self.rename(name).await?;
        }

        let entry = RelayEntry {
            relay_url: relay_url.clone(),
            relay_fp,
            access_token: token.clone(),
            added_at: now_unix(),
            clients: BTreeMap::new(),
        };
        let inserted = self.store.insert_new_relay(entry)?;
        let handle = if inserted {
            self.spawn_relay_handle(
                relay_url,
                relay_fp,
                token,
                Some(Box::new(ws)),
                RelayConnState::Connected,
            )
            .await
        } else {
            drop(tokio::time::timeout(self.config.heartbeat.pong_timeout, ws.close(None)).await);
            self.get_handle(&relay_url)
                .ok_or_else(|| HostError::RelayNotConnected(relay_url.to_string()))?
        };
        self.issue_pairing_for_handle(&handle, inserted && relay_fp.is_some())
            .await
    }

    async fn open_and_reconcile_new_relay(
        &self,
        relay_url: &RelayUrl,
        relay_fp: Option<&SpkiFingerprint>,
        token: &SecretString,
        identity: &HostIdentityFile,
    ) -> Result<WsStream, HostError> {
        let host_name = identity.host_name.clone().unwrap_or_else(local_hostname);
        let timeout = self.config.connect_timeout;
        let mut ws = match connect_and_register(
            relay_url,
            relay_fp,
            token,
            identity,
            self.config.ws_limits,
            timeout,
        )
        .await
        {
            Ok(ws) => ws,
            Err(err) => {
                self.log_connect_failed(relay_url, 0, &err);
                return Err(err);
            }
        };
        if let Err(err) = send_reconcile(&mut ws, Vec::new(), timeout).await {
            self.log_connect_failed(relay_url, 0, &err);
            return Err(err);
        }
        self.log_connected(relay_url, &identity.host_id, &host_name, 0);
        Ok(ws)
    }

    pub(crate) async fn rename(&self, host_name: String) -> Result<RenameOutput, HostError> {
        let previous_name = self.identity.set_host_name(host_name.clone())?;
        let synced_relays = self.broadcast_rename(&host_name).await;
        self.logger.info(
            "host.control",
            "host_renamed",
            &[("host_name", &host_name), ("synced_relays", &synced_relays)],
        );
        Ok(RenameOutput {
            host_name,
            previous_name,
            synced_relays,
        })
    }

    async fn broadcast_rename(&self, host_name: &str) -> usize {
        let joins = self.spawn_rename_tasks(host_name);
        let mut synced = 0_usize;
        for join in joins {
            synced += usize::from(matches!(join.await, Ok(true)));
        }
        synced
    }

    fn spawn_rename_tasks(&self, host_name: &str) -> Vec<JoinHandle<bool>> {
        let timeout = self.config.connect_timeout;
        let connected: Vec<_> = self
            .all_handles()
            .into_iter()
            .filter(|handle| handle.conn_state() == RelayConnState::Connected)
            .collect();
        let mut joins = Vec::with_capacity(connected.len());
        for handle in connected {
            let name = host_name.to_owned();
            joins.push(tokio::spawn(spawn_single_rename(handle, name, timeout)));
        }
        joins
    }

    async fn issue_pairing_for_handle(
        &self,
        handle: &Arc<RelayHandle>,
        fingerprint_saved: bool,
    ) -> Result<LoginOutput, HostError> {
        let issued = issue_code_with_retry(handle, self.config.connect_timeout).await?;
        let code_hash_prefix = short_code_hash(&issued.code_hash);
        self.logger.info(
            "host.control",
            "code_issued",
            &[
                ("relay", handle.relay_url()),
                ("code_hash", &code_hash_prefix),
                ("exp", &issued.exp),
            ],
        );
        let host_name = self.identity.current_host_name();
        let psk = SecretBytes32::generate()?;
        handle.store_pending_code(
            issued.code_hash,
            PendingCode {
                psk: psk.clone(),
                exp: issued.exp,
            },
        );
        let payload = PairingPayload {
            v: PAIRING_VERSION,
            url: handle.relay_url().clone(),
            fp: handle.relay_fp(),
            code: issued.code,
            hpk: self.identity.host_noise_pk(),
            psk,
            host: host_name.clone(),
            exp: issued.exp,
        };
        let encoded = encode_pairing(&payload)?;
        Ok(LoginOutput {
            pairing_string: SecretString::new(encoded),
            exp: issued.exp,
            host_id: self.identity.host_id(),
            host_name,
            fingerprint_saved,
        })
    }

    fn log_connected(
        &self,
        relay_url: &RelayUrl,
        host_id: &HostId,
        host_name: &str,
        reconciled_clients: usize,
    ) {
        self.logger.info(
            "host.control",
            "connected",
            &[
                ("relay", relay_url),
                ("host_id", host_id),
                ("host_name", &host_name),
                ("reconciled_clients", &reconciled_clients),
            ],
        );
    }

    fn log_connect_failed(&self, relay_url: &RelayUrl, backoff_ms: u128, err: &HostError) {
        self.logger.warn(
            "host.control",
            "connect_failed",
            &[
                ("relay", relay_url),
                ("backoff_ms", &backoff_ms),
                ("err", err),
            ],
        );
    }

    fn log_revoked(&self, scope: &'static str, summary: &RevokeSummary) {
        self.logger.info(
            "host.control",
            "revoked",
            &[
                ("scope", &scope),
                ("clients", &summary.clients),
                ("relays", &summary.relays),
                ("codes", &summary.codes),
            ],
        );
    }

    fn relay_live_status(&self, url: &RelayUrl, now: i64) -> RelayLiveInfo {
        let Some(handle) = self.get_handle(url) else {
            return RelayLiveInfo {
                state: RelayConnState::Disconnected.as_str().to_owned(),
                pending_codes: 0,
                next_code_exp: None,
                last_error: None,
                reconnect_attempts: 0,
            };
        };
        let (pending_codes, next_code_exp) = handle.pending_code_stats(now);
        RelayLiveInfo {
            state: handle.conn_state().as_str().to_owned(),
            pending_codes,
            next_code_exp,
            last_error: handle.last_error(),
            reconnect_attempts: handle.reconnect_attempts(),
        }
    }

    fn append_client_statuses(
        &self,
        url: &RelayUrl,
        handle: Option<&Arc<RelayHandle>>,
        entry_clients: BTreeMap<ClientId, AuthorizedClient>,
        out: &mut Vec<ClientStatusView>,
    ) {
        for client in entry_clients.into_values() {
            let (active_streams, connected_since) =
                self.active_streams.stats_for(url, &client.client_id);
            let is_unregistered =
                handle.is_some_and(|h| h.is_client_unregistered(&client.client_id));
            let state = client_state_str(active_streams, is_unregistered).to_owned();
            out.push(ClientStatusView {
                client_id: client.client_id,
                client_name: client.client_name,
                relay_url: url.clone(),
                state,
                active_streams,
                connected_since,
                last_seen: client.last_seen,
            });
        }
    }

    pub(crate) fn status(&self) -> Result<StatusSnapshot, HostError> {
        let snapshot = self.store.snapshot()?;
        let now = now_unix();
        let mut relays = Vec::with_capacity(snapshot.relays.len());
        let mut clients = Vec::new();

        for (url, entry) in snapshot.relays {
            let live = self.relay_live_status(&url, now);
            let handle = self.get_handle(&url);
            relays.push(RelayStatusView {
                relay_url: url.clone(),
                state: live.state,
                relay_fp: entry.relay_fp,
                pending_codes: live.pending_codes,
                next_code_exp: live.next_code_exp,
                last_error: live.last_error,
                reconnect_attempts: live.reconnect_attempts,
            });
            self.append_client_statuses(&url, handle.as_ref(), entry.clients, &mut clients);
        }
        Ok(StatusSnapshot {
            host_id: self.identity.host_id(),
            host_name: self.identity.current_host_name(),
            log_file: self.logger.path().to_path_buf(),
            relays,
            clients,
        })
    }

    pub(crate) fn revoke_client_fast(
        &self,
        client_id: &ClientId,
    ) -> Result<RevokeSummary, HostError> {
        self.active_streams.cancel_client(client_id);
        let affected_relays = self.store.remove_client_everywhere(client_id)?;
        for handle in affected_relays
            .iter()
            .filter_map(|url| self.get_handle(url))
        {
            handle.clear_client_unregistered(client_id);
            handle.send_control_nowait(HostControlMsg::RevokeClient {
                client_id: client_id.clone(),
            });
        }
        let summary = RevokeSummary {
            clients: affected_relays.len(),
            relays: 0,
            codes: 0,
        };
        self.log_revoked("client", &summary);
        Ok(summary)
    }

    pub(crate) async fn revoke_relay(
        &self,
        relay_url: &RelayUrl,
    ) -> Result<RevokeSummary, HostError> {
        self.active_streams.cancel_relay(relay_url);
        let removed = self.store.remove_relay(relay_url)?;
        let handle = self.remove_handle(relay_url);
        let notify_clients: Vec<ClientId> = removed
            .as_ref()
            .map(|entry| entry.clients.keys().cloned().collect())
            .unwrap_or_default();
        let clients = notify_clients.len();
        let relays = usize::from(removed.is_some());
        let codes = match handle {
            Some(ref h) => {
                let dropped_codes = h.clear_pending_codes();
                h.shutdown(notify_clients, true).await;
                dropped_codes
            }
            None => 0,
        };
        let summary = RevokeSummary {
            clients,
            relays,
            codes,
        };
        self.log_revoked("relay", &summary);
        Ok(summary)
    }

    pub(crate) fn revoke_codes(
        &self,
        relay_url: Option<&RelayUrl>,
    ) -> Result<RevokeSummary, HostError> {
        let targets = match relay_url {
            Some(url) => match self.get_handle(url) {
                Some(handle) => vec![handle],
                None => return Err(HostError::NotFound(format!("relay not found: {url}"))),
            },
            None => self.all_handles(),
        };
        let mut codes = 0_usize;
        for handle in targets {
            codes += revoke_handle_codes(&handle);
        }
        let summary = RevokeSummary {
            clients: 0,
            relays: 0,
            codes,
        };
        self.log_revoked("codes", &summary);
        Ok(summary)
    }

    pub(crate) async fn revoke_all(&self) -> Result<RevokeSummary, HostError> {
        self.active_streams.cancel_all();
        let removed_entries = self.store.clear_all_relays()?;
        let handles = self.take_all_handles();
        let mut clients_by_url: BTreeMap<RelayUrl, Vec<ClientId>> = BTreeMap::new();
        let mut clients = 0_usize;
        for entry in &removed_entries {
            let ids: Vec<ClientId> = entry.clients.keys().cloned().collect();
            clients += ids.len();
            clients_by_url.insert(entry.relay_url.clone(), ids);
        }
        let mut codes = 0_usize;
        for handle in handles {
            codes += handle.clear_pending_codes();
            let notify_clients = clients_by_url
                .remove(handle.relay_url())
                .unwrap_or_default();
            handle.shutdown(notify_clients, true).await;
        }
        let summary = RevokeSummary {
            clients,
            relays: removed_entries.len(),
            codes,
        };
        self.log_revoked("all", &summary);
        Ok(summary)
    }

    pub(crate) async fn shutdown_all(&self) {
        self.active_streams.cancel_all();
        let handles = self.take_all_handles();
        for handle in handles {
            handle.shutdown(Vec::new(), false).await;
        }
    }
}

struct RelayLiveInfo {
    state: String,
    pending_codes: usize,
    next_code_exp: Option<i64>,
    last_error: Option<String>,
    reconnect_attempts: u32,
}

async fn send_reconcile(
    ws: &mut WsStream,
    active_client_ids: Vec<ClientId>,
    timeout: Duration,
) -> Result<(), HostError> {
    send_json_timeout(
        ws,
        &HostControlMsg::Reconcile { active_client_ids },
        timeout,
    )
    .await?;
    Ok(())
}

pub(crate) async fn connect_and_register(
    relay_url: &RelayUrl,
    relay_fp: Option<&SpkiFingerprint>,
    access_token: &SecretString,
    identity: &HostIdentityFile,
    limits: WsLimits,
    timeout: Duration,
) -> Result<WsStream, HostError> {
    let mut ws = connect_wss(relay_url, PATH_HOST_CONTROL, relay_fp, limits, timeout).await?;
    let challenge: ServerControlMsg = recv_json(&mut ws, timeout).await?;
    let nonce_raw = match challenge {
        ServerControlMsg::Challenge { nonce } => nonce,
        ServerControlMsg::Error { code, message, .. } => {
            return Err(HostError::Core(CoreError::protocol(code, message)));
        }
        _ => {
            return Err(HostError::Core(CoreError::InvalidFrame(
                "expected challenge message on host control stream".to_owned(),
            )));
        }
    };
    let nonce = b64url_decode_32(&nonce_raw)?;
    let sig_bytes = sign_host_challenge(&identity.host_auth_sk, &nonce, &identity.host_id);
    let host_name = identity.host_name.clone().unwrap_or_else(local_hostname);
    let register = HostControlMsg::Register {
        access_token: access_token.clone(),
        host_id: identity.host_id.clone(),
        host_auth_pk: identity.host_auth_pk,
        sig: b64url_encode(&sig_bytes),
        host_name: Some(host_name),
    };
    send_json_timeout(&mut ws, &register, timeout).await?;
    let response: ServerControlMsg = recv_json(&mut ws, timeout).await?;
    match response {
        ServerControlMsg::Registered => Ok(ws),
        ServerControlMsg::Error { code, message, .. } => {
            Err(HostError::Core(CoreError::protocol(code, message)))
        }
        _ => Err(HostError::Core(CoreError::InvalidFrame(
            "expected registered response on host control stream".to_owned(),
        ))),
    }
}

pub(crate) async fn connect_host_stream(
    relay_url: &RelayUrl,
    relay_fp: Option<&SpkiFingerprint>,
    stream_id: &StreamId,
    host_stream_token: SecretString,
    limits: WsLimits,
    timeout: Duration,
) -> Result<WsStream, HostError> {
    let path = host_stream_path(stream_id);
    let mut ws = connect_wss(relay_url, &path, relay_fp, limits, timeout).await?;
    send_json_timeout(
        &mut ws,
        &HostStreamMsg::HostStreamAuth { host_stream_token },
        timeout,
    )
    .await?;
    let reply: HostStreamServerMsg = recv_json(&mut ws, timeout).await?;
    match reply {
        HostStreamServerMsg::Ready => Ok(ws),
        HostStreamServerMsg::Error { code, message } => {
            Err(HostError::Core(CoreError::protocol(code, message)))
        }
    }
}

enum SessionOutcome {
    Reconnect(&'static str),
    ReconnectWithBackoff(&'static str),
    ReplacedWs(Box<WsStream>),
    Shutdown(&'static str),
}

async fn run_relay_loop(
    pool: Arc<RelayPool>,
    handle: Arc<RelayHandle>,
    mut current_ws: Option<Box<WsStream>>,
    mut cmd_rx: mpsc::Receiver<PoolCommand>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut backoff = pool.config.reconnect_initial;
    let min_stable = pool
        .config
        .reconnect_initial
        .saturating_mul(5)
        .min(MIN_STABLE_CAP);
    let mut pending_issue: Option<oneshot::Sender<Result<IssuedCode, HostError>>> = None;

    while !*shutdown_rx.borrow() {
        let Some(skip_immediate) = run_current_ws_chain(
            &pool,
            &handle,
            &mut current_ws,
            &mut cmd_rx,
            &mut shutdown_rx,
            &mut pending_issue,
            min_stable,
            &mut backoff,
        )
        .await
        else {
            break;
        };
        if *shutdown_rx.borrow() {
            break;
        }
        match Box::pin(wait_and_reconnect(
            &pool,
            &handle,
            &mut backoff,
            skip_immediate,
            &mut cmd_rx,
            &mut shutdown_rx,
        ))
        .await
        {
            ReconnectOutcome::Connected(ws, issue_waiter) => {
                current_ws = Some(ws);
                pending_issue = issue_waiter;
            }
            ReconnectOutcome::Shutdown => break,
        }
    }
    handle.set_conn_state(RelayConnState::Disconnected);
}

#[expect(
    clippy::too_many_arguments,
    reason = "Coordinates active WS replacement chain"
)]
async fn run_current_ws_chain(
    pool: &Arc<RelayPool>,
    handle: &Arc<RelayHandle>,
    current_ws: &mut Option<Box<WsStream>>,
    cmd_rx: &mut mpsc::Receiver<PoolCommand>,
    shutdown_rx: &mut watch::Receiver<bool>,
    pending_issue: &mut Option<oneshot::Sender<Result<IssuedCode, HostError>>>,
    min_stable: Duration,
    backoff: &mut Duration,
) -> Option<bool> {
    while let Some(ws) = current_ws.take() {
        match run_loop_session(
            pool,
            handle,
            *ws,
            cmd_rx,
            shutdown_rx,
            pending_issue.take(),
            min_stable,
            backoff,
        )
        .await
        {
            LoopStep::Shutdown => return None,
            LoopStep::ReplacedWs(new_ws) => *current_ws = Some(new_ws),
            LoopStep::NeedReconnect(skip) => return Some(skip),
        }
    }
    Some(false)
}

enum LoopStep {
    Shutdown,
    ReplacedWs(Box<WsStream>),
    NeedReconnect(bool),
}

#[expect(
    clippy::too_many_arguments,
    reason = "Relay session step coordinates loop state"
)]
async fn run_loop_session(
    pool: &Arc<RelayPool>,
    handle: &Arc<RelayHandle>,
    ws: WsStream,
    cmd_rx: &mut mpsc::Receiver<PoolCommand>,
    shutdown_rx: &mut watch::Receiver<bool>,
    pending_issue: Option<oneshot::Sender<Result<IssuedCode, HostError>>>,
    min_stable: Duration,
    backoff: &mut Duration,
) -> LoopStep {
    handle.set_conn_state(RelayConnState::Connected);
    handle.set_last_error(None);
    handle.reset_reconnect_attempts();
    let started = Instant::now();
    let outcome = Box::pin(run_connected_session(
        pool,
        handle,
        ws,
        cmd_rx,
        shutdown_rx,
        pending_issue,
    ))
    .await;
    if started.elapsed() >= min_stable {
        *backoff = pool.config.reconnect_initial;
    }
    match outcome {
        SessionOutcome::Shutdown(_) => LoopStep::Shutdown,
        SessionOutcome::ReplacedWs(new_ws) => {
            *backoff = pool.config.reconnect_initial;
            LoopStep::ReplacedWs(new_ws)
        }
        SessionOutcome::Reconnect(_) => {
            handle.set_conn_state(RelayConnState::Reconnecting);
            LoopStep::NeedReconnect(false)
        }
        SessionOutcome::ReconnectWithBackoff(_) => {
            handle.set_conn_state(RelayConnState::Reconnecting);
            LoopStep::NeedReconnect(true)
        }
    }
}

enum ReconnectOutcome {
    Connected(
        Box<WsStream>,
        Option<oneshot::Sender<Result<IssuedCode, HostError>>>,
    ),
    Shutdown,
}

async fn attempt_connect_and_reconcile_with_token(
    pool: &Arc<RelayPool>,
    handle: &Arc<RelayHandle>,
    token: &SecretString,
) -> Result<Box<WsStream>, HostError> {
    let fp = handle.relay_fp();
    let identity = pool.identity.snapshot()?;
    let host_name = identity.host_name.clone().unwrap_or_else(local_hostname);
    let timeout = pool.config.connect_timeout;
    let mut ws = connect_and_register(
        handle.relay_url(),
        fp.as_ref(),
        token,
        &identity,
        pool.config.ws_limits,
        timeout,
    )
    .await?;
    let active_client_ids = pool.store.active_client_ids(handle.relay_url())?;
    let reconciled_clients = active_client_ids.len();
    send_reconcile(&mut ws, active_client_ids, timeout).await?;
    if handle.take_pending_revoke_codes() {
        drop(send_json_timeout(&mut ws, &HostControlMsg::RevokeAllCodes, timeout).await);
    }
    pool.log_connected(
        handle.relay_url(),
        &identity.host_id,
        &host_name,
        reconciled_clients,
    );
    Ok(Box::new(ws))
}

async fn attempt_connect_and_reconcile(
    pool: &Arc<RelayPool>,
    handle: &Arc<RelayHandle>,
) -> Result<Box<WsStream>, HostError> {
    let token = handle.access_token();
    attempt_connect_and_reconcile_with_token(pool, handle, &token).await
}

fn record_missing_clients(pool: &RelayPool, handle: &RelayHandle, missing: Vec<ClientId>) {
    if !missing.is_empty() {
        let count = missing.len();
        pool.logger().warn(
            "host.control",
            "reconcile_missing_clients",
            &[("relay", handle.relay_url()), ("count", &count)],
        );
    }
    handle.set_unregistered_clients(missing);
}

enum CancellableConnect {
    Connected(Box<WsStream>),
    Failed(HostError),
    Shutdown,
}

async fn cancellable_connect(
    pool: &Arc<RelayPool>,
    handle: &Arc<RelayHandle>,
    cmd_rx: &mut mpsc::Receiver<PoolCommand>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> CancellableConnect {
    let fut = attempt_connect_and_reconcile(pool, handle);
    tokio::pin!(fut);
    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    return CancellableConnect::Shutdown;
                }
            }
            cmd = cmd_rx.recv() => {
                if handle_cmd_during_connect(cmd) {
                    return CancellableConnect::Shutdown;
                }
            }
            res = &mut fut => {
                return match res {
                    Ok(ws) => CancellableConnect::Connected(ws),
                    Err(err) => CancellableConnect::Failed(err),
                };
            }
        }
    }
}

fn handle_cmd_during_connect(cmd: Option<PoolCommand>) -> bool {
    match cmd {
        None => true,
        Some(PoolCommand::Shutdown { done, .. }) => {
            let _sent = done.send(());
            true
        }
        Some(PoolCommand::IssueCode { reply }) => {
            drop(reply.send(Err(HostError::Daemon(
                "relay reconnect in progress".to_owned(),
            ))));
            false
        }
        Some(
            PoolCommand::PairCommit { reply, .. }
            | PoolCommand::RenameHost { reply, .. }
            | PoolCommand::ReconnectWithToken { reply, .. },
        ) => {
            drop(reply.send(Err(HostError::Daemon(
                "relay reconnect in progress".to_owned(),
            ))));
            false
        }
        Some(PoolCommand::ProbeOrReconnect | PoolCommand::SendControl(_)) => false,
    }
}

async fn wait_and_reconnect(
    pool: &Arc<RelayPool>,
    handle: &Arc<RelayHandle>,
    backoff: &mut Duration,
    skip_immediate: bool,
    cmd_rx: &mut mpsc::Receiver<PoolCommand>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> ReconnectOutcome {
    handle.set_conn_state(RelayConnState::Reconnecting);
    let mut first_attempt = !skip_immediate;
    loop {
        let delay = if first_attempt {
            first_attempt = false;
            Duration::ZERO
        } else {
            jittered_delay(*backoff, pool.config.reconnect_max)
        };
        match wait_backoff_delay(pool, handle, delay, cmd_rx, shutdown_rx).await {
            BackoffWait::TimerFired => {}
            BackoffWait::Outcome(outcome) => return outcome,
        }
        match cancellable_connect(pool, handle, cmd_rx, shutdown_rx).await {
            CancellableConnect::Connected(ws) => return ReconnectOutcome::Connected(ws, None),
            CancellableConnect::Shutdown => return ReconnectOutcome::Shutdown,
            CancellableConnect::Failed(err) => record_connect_failure(pool, handle, backoff, &err),
        }
    }
}

enum BackoffWait {
    TimerFired,
    Outcome(ReconnectOutcome),
}

async fn wait_backoff_delay(
    pool: &Arc<RelayPool>,
    handle: &Arc<RelayHandle>,
    delay: Duration,
    cmd_rx: &mut mpsc::Receiver<PoolCommand>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> BackoffWait {
    let sleep = tokio::time::sleep(delay);
    tokio::pin!(sleep);
    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    return BackoffWait::Outcome(ReconnectOutcome::Shutdown);
                }
            }
            cmd = cmd_rx.recv() => {
                match handle_disconnected_cmd(pool, handle, cmd).await {
                    DisconnectedCmdAction::Continue => {}
                    DisconnectedCmdAction::Connected(ws, reply) => {
                        return BackoffWait::Outcome(ReconnectOutcome::Connected(ws, reply));
                    }
                    DisconnectedCmdAction::Shutdown => {
                        return BackoffWait::Outcome(ReconnectOutcome::Shutdown);
                    }
                }
            }
            () = &mut sleep => return BackoffWait::TimerFired,
        }
    }
}

fn record_connect_failure(
    pool: &Arc<RelayPool>,
    handle: &RelayHandle,
    backoff: &mut Duration,
    err: &HostError,
) {
    let next_backoff = backoff.saturating_mul(2).min(pool.config.reconnect_max);
    handle.inc_reconnect_attempts();
    handle.set_last_error(Some(err.to_string()));
    pool.log_connect_failed(handle.relay_url(), next_backoff.as_millis(), err);
    *backoff = next_backoff;
}

enum DisconnectedCmdAction {
    Continue,
    Connected(
        Box<WsStream>,
        Option<oneshot::Sender<Result<IssuedCode, HostError>>>,
    ),
    Shutdown,
}

async fn handle_disconnected_cmd(
    pool: &Arc<RelayPool>,
    handle: &Arc<RelayHandle>,
    cmd: Option<PoolCommand>,
) -> DisconnectedCmdAction {
    match cmd {
        None => DisconnectedCmdAction::Shutdown,
        Some(PoolCommand::Shutdown { done, .. }) => {
            let _sent = done.send(());
            DisconnectedCmdAction::Shutdown
        }
        Some(PoolCommand::IssueCode { reply }) => {
            match attempt_connect_and_reconcile(pool, handle).await {
                Ok(ws) => DisconnectedCmdAction::Connected(ws, Some(reply)),
                Err(err) => {
                    handle.set_last_error(Some(err.to_string()));
                    pool.log_connect_failed(handle.relay_url(), 0, &err);
                    drop(reply.send(Err(err)));
                    DisconnectedCmdAction::Continue
                }
            }
        }
        Some(PoolCommand::ReconnectWithToken { token, reply }) => {
            handle_disconnected_token_reconnect(pool, handle, token, reply).await
        }
        Some(PoolCommand::PairCommit { reply, .. } | PoolCommand::RenameHost { reply, .. }) => {
            drop(reply.send(Err(HostError::RelayNotConnected(
                handle.relay_url().to_string(),
            ))));
            DisconnectedCmdAction::Continue
        }
        Some(PoolCommand::ProbeOrReconnect | PoolCommand::SendControl(_)) => {
            DisconnectedCmdAction::Continue
        }
    }
}

async fn handle_disconnected_token_reconnect(
    pool: &Arc<RelayPool>,
    handle: &Arc<RelayHandle>,
    token: SecretString,
    reply: oneshot::Sender<Result<(), HostError>>,
) -> DisconnectedCmdAction {
    match attempt_connect_and_reconcile_with_token(pool, handle, &token).await {
        Ok(ws) => {
            if let Err(err) = pool
                .store
                .update_relay_token(handle.relay_url(), token.clone())
            {
                drop(reply.send(Err(err)));
                return DisconnectedCmdAction::Continue;
            }
            handle.set_access_token(token);
            drop(reply.send(Ok(())));
            DisconnectedCmdAction::Connected(ws, None)
        }
        Err(err) => {
            handle.set_last_error(Some(err.to_string()));
            drop(reply.send(Err(err)));
            DisconnectedCmdAction::Continue
        }
    }
}

struct SessionWaiters {
    issue: VecDeque<oneshot::Sender<Result<IssuedCode, HostError>>>,
    commit: BTreeMap<ClientId, oneshot::Sender<Result<(), HostError>>>,
    rename: VecDeque<oneshot::Sender<Result<(), HostError>>>,
}

impl SessionWaiters {
    fn new() -> Self {
        Self {
            issue: VecDeque::new(),
            commit: BTreeMap::new(),
            rename: VecDeque::new(),
        }
    }

    fn fail_all(self, relay_url: &RelayUrl) {
        for tx in self.issue {
            drop(tx.send(Err(HostError::RelayNotConnected(relay_url.to_string()))));
        }
        for tx in self.commit.into_values() {
            drop(tx.send(Err(HostError::RelayNotConnected(relay_url.to_string()))));
        }
        for tx in self.rename {
            drop(tx.send(Err(HostError::RelayNotConnected(relay_url.to_string()))));
        }
    }
}

async fn run_connected_session(
    pool: &Arc<RelayPool>,
    handle: &Arc<RelayHandle>,
    mut ws: WsStream,
    cmd_rx: &mut mpsc::Receiver<PoolCommand>,
    shutdown_rx: &mut watch::Receiver<bool>,
    initial_issue: Option<oneshot::Sender<Result<IssuedCode, HostError>>>,
) -> SessionOutcome {
    let write_timeout = pool.config.heartbeat.pong_timeout;
    let mut waiters = SessionWaiters::new();
    if !enqueue_initial_issue(&mut ws, handle, &mut waiters, initial_issue, write_timeout).await {
        log_control_disconnected(pool, handle, "initial_issue_send_failed", false);
        return SessionOutcome::Reconnect("initial_issue_send_failed");
    }

    let mut heartbeat = HeartbeatState::new(pool.config.heartbeat);
    let mut ctx = ConnectedStepCtx {
        pool,
        handle,
        ws: &mut ws,
        waiters: &mut waiters,
        heartbeat: &mut heartbeat,
        write_timeout,
    };
    let outcome = loop {
        match connected_step_select(&mut ctx, cmd_rx, shutdown_rx).await {
            ConnectedCmdAction::Continue => {}
            ConnectedCmdAction::Reconnect(reason) => break SessionOutcome::Reconnect(reason),
            ConnectedCmdAction::ReconnectWithBackoff(reason) => {
                break SessionOutcome::ReconnectWithBackoff(reason);
            }
            ConnectedCmdAction::ReplacedWs(new_ws) => {
                break SessionOutcome::ReplacedWs(new_ws);
            }
            ConnectedCmdAction::Shutdown(reason) => break SessionOutcome::Shutdown(reason),
        }
    };

    waiters.fail_all(handle.relay_url());
    log_session_outcome(pool, handle, &outcome);
    outcome
}

fn log_session_outcome(pool: &RelayPool, handle: &RelayHandle, outcome: &SessionOutcome) {
    match outcome {
        SessionOutcome::Reconnect(reason) | SessionOutcome::ReconnectWithBackoff(reason) => {
            log_control_disconnected(pool, handle, reason, false);
        }
        SessionOutcome::Shutdown(reason) => log_control_disconnected(pool, handle, reason, true),
        SessionOutcome::ReplacedWs(_) => {}
    }
}

fn log_control_disconnected(
    pool: &RelayPool,
    handle: &RelayHandle,
    reason: &'static str,
    planned: bool,
) {
    let fields: &[(&str, &dyn fmt::Display)] =
        &[("relay", handle.relay_url()), ("reason", &reason)];
    if planned {
        pool.logger().info("host.control", "disconnected", fields);
    } else {
        pool.logger().warn("host.control", "disconnected", fields);
    }
}

async fn enqueue_initial_issue(
    ws: &mut WsStream,
    handle: &RelayHandle,
    waiters: &mut SessionWaiters,
    initial_issue: Option<oneshot::Sender<Result<IssuedCode, HostError>>>,
    write_timeout: Duration,
) -> bool {
    let Some(reply) = initial_issue else {
        return true;
    };
    if !send_json_bounded(ws, &HostControlMsg::IssueCode, write_timeout).await {
        drop(reply.send(Err(HostError::RelayNotConnected(
            handle.relay_url().to_string(),
        ))));
        return false;
    }
    waiters.issue.push_back(reply);
    true
}

struct ConnectedStepCtx<'a> {
    pool: &'a Arc<RelayPool>,
    handle: &'a Arc<RelayHandle>,
    ws: &'a mut WsStream,
    waiters: &'a mut SessionWaiters,
    heartbeat: &'a mut HeartbeatState,
    write_timeout: Duration,
}

async fn connected_step_select(
    ctx: &mut ConnectedStepCtx<'_>,
    cmd_rx: &mut mpsc::Receiver<PoolCommand>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> ConnectedCmdAction {
    let sleep = tokio::time::sleep_until(ctx.heartbeat.next_deadline());
    tokio::pin!(sleep);

    tokio::select! {
        changed = shutdown_rx.changed() => {
            if changed.is_err() || *shutdown_rx.borrow() {
                close_ws_bounded(ctx.ws, ctx.write_timeout).await;
                return ConnectedCmdAction::Shutdown("shutdown");
            }
            ConnectedCmdAction::Continue
        }
        () = &mut sleep => {
            handle_control_heartbeat(ctx.ws, ctx.heartbeat, ctx.write_timeout).await
        }
        frame = ctx.ws.next() => handle_ws_frame(ctx, frame).await,
        cmd = cmd_rx.recv() => {
            handle_connected_cmd(ctx, cmd).await
        }
    }
}

async fn handle_control_heartbeat(
    ws: &mut WsStream,
    heartbeat: &mut HeartbeatState,
    write_timeout: Duration,
) -> ConnectedCmdAction {
    match heartbeat.on_deadline() {
        HeartbeatAction::SendPing => {
            if send_ws_bounded(ws, Message::Ping(Bytes::new()), write_timeout).await {
                ConnectedCmdAction::Continue
            } else {
                ConnectedCmdAction::Reconnect("ping_send_failed")
            }
        }
        HeartbeatAction::TimedOut => ConnectedCmdAction::Reconnect("heartbeat_timeout"),
    }
}

enum ConnectedCmdAction {
    Continue,
    Reconnect(&'static str),
    ReconnectWithBackoff(&'static str),
    ReplacedWs(Box<WsStream>),
    Shutdown(&'static str),
}

async fn handle_connected_cmd(
    ctx: &mut ConnectedStepCtx<'_>,
    cmd: Option<PoolCommand>,
) -> ConnectedCmdAction {
    let write_timeout = ctx.write_timeout;
    let Some(command) = cmd else {
        close_ws_bounded(ctx.ws, write_timeout).await;
        return ConnectedCmdAction::Shutdown("shutdown");
    };
    match command {
        PoolCommand::IssueCode { reply } => send_issue_code_cmd(ctx, reply).await,
        PoolCommand::PairCommit { client_id, reply } => {
            send_pair_commit_cmd(ctx, client_id, reply).await
        }
        PoolCommand::RenameHost { host_name, reply } => {
            send_rename_host_cmd(ctx, host_name, reply).await
        }
        PoolCommand::ReconnectWithToken { token, reply } => {
            handle_connected_token_reconnect(ctx, token, reply).await
        }
        PoolCommand::ProbeOrReconnect => trigger_control_probe(ctx).await,
        PoolCommand::SendControl(msg) => {
            if send_json_bounded(ctx.ws, &msg, write_timeout).await {
                ConnectedCmdAction::Continue
            } else {
                ConnectedCmdAction::Reconnect("control_send_failed")
            }
        }
        PoolCommand::Shutdown {
            notify_clients,
            revoke_codes,
            done,
        } => {
            send_shutdown_notifications(ctx.ws, notify_clients, revoke_codes, write_timeout).await;
            close_ws_bounded(ctx.ws, write_timeout).await;
            let _sent = done.send(());
            ConnectedCmdAction::Shutdown("shutdown")
        }
    }
}

async fn send_issue_code_cmd(
    ctx: &mut ConnectedStepCtx<'_>,
    reply: oneshot::Sender<Result<IssuedCode, HostError>>,
) -> ConnectedCmdAction {
    if !send_json_bounded(ctx.ws, &HostControlMsg::IssueCode, ctx.write_timeout).await {
        drop(reply.send(Err(HostError::Daemon(
            "failed to send issue_code on control websocket".to_owned(),
        ))));
        return ConnectedCmdAction::Reconnect("control_send_failed");
    }
    ctx.waiters.issue.push_back(reply);
    ConnectedCmdAction::Continue
}

async fn send_pair_commit_cmd(
    ctx: &mut ConnectedStepCtx<'_>,
    client_id: ClientId,
    reply: oneshot::Sender<Result<(), HostError>>,
) -> ConnectedCmdAction {
    let msg = HostControlMsg::PairCommit {
        client_id: client_id.clone(),
    };
    if !send_json_bounded(ctx.ws, &msg, ctx.write_timeout).await {
        drop(reply.send(Err(HostError::Daemon(
            "failed to send pair_commit on control websocket".to_owned(),
        ))));
        return ConnectedCmdAction::Reconnect("control_send_failed");
    }
    ctx.waiters.commit.insert(client_id, reply);
    ConnectedCmdAction::Continue
}

async fn send_rename_host_cmd(
    ctx: &mut ConnectedStepCtx<'_>,
    host_name: String,
    reply: oneshot::Sender<Result<(), HostError>>,
) -> ConnectedCmdAction {
    let msg = HostControlMsg::RenameHost { host_name };
    if !send_json_bounded(ctx.ws, &msg, ctx.write_timeout).await {
        drop(reply.send(Err(HostError::Daemon(
            "failed to send rename_host on control websocket".to_owned(),
        ))));
        return ConnectedCmdAction::Reconnect("control_send_failed");
    }
    ctx.waiters.rename.push_back(reply);
    ConnectedCmdAction::Continue
}

async fn trigger_control_probe(ctx: &mut ConnectedStepCtx<'_>) -> ConnectedCmdAction {
    let probe_timeout = ctx.write_timeout.min(PROBE_PING_CAP);
    if ctx.heartbeat.trigger_probe(probe_timeout)
        && !send_ws_bounded(ctx.ws, Message::Ping(Bytes::new()), probe_timeout).await
    {
        return ConnectedCmdAction::Reconnect("probe_send_failed");
    }
    ConnectedCmdAction::Continue
}

async fn handle_connected_token_reconnect(
    ctx: &mut ConnectedStepCtx<'_>,
    token: SecretString,
    reply: oneshot::Sender<Result<(), HostError>>,
) -> ConnectedCmdAction {
    match attempt_connect_and_reconcile_with_token(ctx.pool, ctx.handle, &token).await {
        Ok(new_ws) => {
            if let Err(err) = ctx
                .pool
                .store
                .update_relay_token(ctx.handle.relay_url(), token.clone())
            {
                drop(reply.send(Err(err)));
                return ConnectedCmdAction::Continue;
            }
            ctx.handle.set_access_token(token);
            close_ws_bounded(ctx.ws, ctx.write_timeout).await;
            drop(reply.send(Ok(())));
            ConnectedCmdAction::ReplacedWs(new_ws)
        }
        Err(err) => {
            drop(reply.send(Err(err)));
            ConnectedCmdAction::Continue
        }
    }
}

async fn send_shutdown_notifications(
    ws: &mut WsStream,
    notify_clients: Vec<ClientId>,
    revoke_codes: bool,
    write_timeout: Duration,
) {
    let bound = write_timeout.min(SHUTDOWN_NOTIFY_TIMEOUT);
    for client_id in notify_clients {
        if !send_json_bounded(ws, &HostControlMsg::RevokeClient { client_id }, bound).await {
            return;
        }
    }
    if revoke_codes {
        let _sent = send_json_bounded(ws, &HostControlMsg::RevokeAllCodes, bound).await;
    }
}

async fn handle_ws_frame(
    ctx: &mut ConnectedStepCtx<'_>,
    frame: Option<Result<Message, tokio_tungstenite::tungstenite::Error>>,
) -> ConnectedCmdAction {
    let message = match frame {
        Some(Ok(message)) => message,
        Some(Err(_)) => return ConnectedCmdAction::Reconnect("ws_read_error"),
        None => return ConnectedCmdAction::Reconnect("ws_closed"),
    };
    match message {
        Message::Text(text) => {
            if handle_control_text(ctx.pool, ctx.handle, ctx.waiters, text.as_str()) {
                ConnectedCmdAction::Continue
            } else {
                ConnectedCmdAction::Reconnect("invalid_control_frame")
            }
        }
        Message::Ping(data) => {
            if send_ws_bounded(ctx.ws, Message::Pong(data), ctx.write_timeout).await {
                ConnectedCmdAction::Continue
            } else {
                ConnectedCmdAction::Reconnect("pong_send_failed")
            }
        }
        Message::Pong(_) => {
            ctx.heartbeat.on_pong();
            ConnectedCmdAction::Continue
        }
        Message::Close(Some(cf)) if cf.code == CloseCode::Library(WS_CLOSE_SESSION_REPLACED) => {
            ctx.handle.set_last_error(Some(
                "control session replaced by another daemon".to_owned(),
            ));
            ConnectedCmdAction::ReconnectWithBackoff("session_replaced")
        }
        Message::Close(_) => ConnectedCmdAction::Reconnect("ws_closed"),
        Message::Binary(_) | Message::Frame(_) => {
            ConnectedCmdAction::Reconnect("unexpected_ws_frame")
        }
    }
}

async fn send_json_bounded(
    ws: &mut WsStream,
    msg: &HostControlMsg,
    write_timeout: Duration,
) -> bool {
    send_json_timeout(ws, msg, write_timeout).await.is_ok()
}

async fn send_ws_bounded(ws: &mut WsStream, msg: Message, write_timeout: Duration) -> bool {
    matches!(
        tokio::time::timeout(write_timeout, ws.send(msg)).await,
        Ok(Ok(()))
    )
}

async fn close_ws_bounded(ws: &mut WsStream, write_timeout: Duration) {
    drop(tokio::time::timeout(write_timeout, ws.close(None)).await);
}

fn deliver_live_issue(
    waiters: &mut SessionWaiters,
    code: SecretString,
    code_hash: String,
    exp: i64,
) {
    while let Some(tx) = waiters.issue.pop_front() {
        if !tx.is_closed() {
            drop(tx.send(Ok(IssuedCode {
                code,
                code_hash,
                exp,
            })));
            return;
        }
    }
}

fn deliver_live_rename(waiters: &mut SessionWaiters, res: Result<(), HostError>) {
    while let Some(tx) = waiters.rename.pop_front() {
        if !tx.is_closed() {
            drop(tx.send(res));
            return;
        }
    }
}

fn handle_control_text(
    pool: &Arc<RelayPool>,
    handle: &Arc<RelayHandle>,
    waiters: &mut SessionWaiters,
    raw: &str,
) -> bool {
    let Ok(msg) = serde_json::from_str::<ServerControlMsg>(raw) else {
        return false;
    };
    match msg {
        ServerControlMsg::CodeIssued {
            code,
            code_hash,
            exp,
        } => deliver_live_issue(waiters, code, code_hash, exp),
        ServerControlMsg::PairCommitted { client_id } => {
            if let Some(tx) = waiters.commit.remove(&client_id) {
                drop(tx.send(Ok(())));
            }
        }
        ServerControlMsg::HostRenamed { .. } => deliver_live_rename(waiters, Ok(())),
        ServerControlMsg::Reconciled { missing_client_ids } => {
            record_missing_clients(pool, handle, missing_client_ids);
        }
        ServerControlMsg::OpenStream {
            stream_id,
            host_stream_token,
            kind,
            client_id,
            code_hash,
        } => {
            dispatch_open_stream(
                pool,
                handle,
                OpenStreamEvent {
                    stream_id,
                    host_stream_token,
                    kind,
                    client_id,
                    code_hash,
                },
            );
        }
        ServerControlMsg::Error {
            code,
            message,
            client_id,
        } => {
            route_control_error(waiters, code, message, client_id.as_ref());
        }
        ServerControlMsg::Challenge { .. } | ServerControlMsg::Registered => {}
    }
    true
}

fn deliver_live_issue_err(
    queue: &mut VecDeque<oneshot::Sender<Result<IssuedCode, HostError>>>,
    err: HostError,
) {
    while let Some(tx) = queue.pop_front() {
        if !tx.is_closed() {
            drop(tx.send(Err(err)));
            return;
        }
    }
}

fn route_control_error(
    waiters: &mut SessionWaiters,
    code: ErrorCode,
    message: String,
    client_id: Option<&ClientId>,
) {
    let err = HostError::Core(CoreError::protocol(code, message));
    if let Some(cid) = client_id
        && let Some(tx) = waiters.commit.remove(cid)
    {
        drop(tx.send(Err(err)));
        return;
    }
    if code == ErrorCode::AuthFailed && waiters.rename.iter().any(|tx| !tx.is_closed()) {
        deliver_live_rename(waiters, Err(err));
        return;
    }
    let prefer_commit = matches!(
        code,
        ErrorCode::ClientRevoked | ErrorCode::CodeInvalid | ErrorCode::CodeExpired
    );
    if prefer_commit {
        if let Some((_, tx)) = waiters.commit.pop_first() {
            drop(tx.send(Err(err)));
            return;
        }
        deliver_live_issue_err(&mut waiters.issue, err);
        return;
    }
    deliver_live_issue_err(&mut waiters.issue, err);
}

struct OpenStreamEvent {
    stream_id: StreamId,
    host_stream_token: SecretString,
    kind: StreamKind,
    client_id: ClientId,
    code_hash: Option<String>,
}

fn dispatch_open_stream(pool: &Arc<RelayPool>, handle: &Arc<RelayHandle>, event: OpenStreamEvent) {
    let kind_str = stream_kind_str(event.kind);
    pool.logger().info(
        "host.control",
        "open_stream_received",
        &[
            ("relay", handle.relay_url()),
            ("stream_id", &event.stream_id),
            ("kind", &kind_str),
            ("client_id", &event.client_id),
        ],
    );
    match event.kind {
        StreamKind::Pair => {
            let args = PairStreamArgs {
                relay_handle: Arc::clone(handle),
                store: Arc::clone(pool.store()),
                identity: Arc::clone(pool.identity()),
                logger: pool.logger().clone(),
                config: pool.config().clone(),
                host_name: pool.host_name(),
                stream_id: event.stream_id,
                host_stream_token: event.host_stream_token,
                client_id: event.client_id,
                code_hash: event.code_hash,
            };
            tokio::spawn(async move {
                handle_pair_stream(args).await;
            });
        }
        StreamKind::Data => {
            let args = DataStreamArgs {
                pool: Arc::clone(pool),
                relay_handle: Arc::clone(handle),
                stream_id: event.stream_id,
                host_stream_token: event.host_stream_token,
                client_id: event.client_id,
            };
            tokio::spawn(async move {
                handle_data_stream(args).await;
            });
        }
    }
}

fn stream_kind_str(kind: StreamKind) -> &'static str {
    match kind {
        StreamKind::Pair => "pair",
        StreamKind::Data => "data",
    }
}

fn revoke_handle_codes(handle: &RelayHandle) -> usize {
    let codes = handle.clear_pending_codes();
    let disconnected = handle.conn_state() != RelayConnState::Connected;
    if disconnected || !handle.try_send_control(HostControlMsg::RevokeAllCodes) {
        handle.mark_pending_revoke_codes();
    }
    codes
}

async fn spawn_single_rename(handle: Arc<RelayHandle>, name: String, timeout: Duration) -> bool {
    handle.request_rename(name, timeout).await.is_ok()
}

async fn issue_code_with_retry(
    handle: &RelayHandle,
    timeout: Duration,
) -> Result<IssuedCode, HostError> {
    let deadline = Instant::now() + timeout;
    while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
        let err = match handle.request_issue_code(remaining).await {
            Ok(issued) => return Ok(issued),
            Err(err) => err,
        };
        if !can_retry_issue_code(handle, &err) {
            return Err(err);
        }
        tokio::time::sleep(Duration::from_millis(100).min(remaining)).await;
    }
    Err(HostError::RelayNotConnected(handle.relay_url().to_string()))
}

fn can_retry_issue_code(handle: &RelayHandle, err: &HostError) -> bool {
    handle.conn_state() != RelayConnState::Disconnected
        && matches!(err, HostError::RelayNotConnected(_) | HostError::Daemon(_))
}

fn short_code_hash(code_hash: &str) -> &str {
    code_hash.get(..12).unwrap_or(code_hash)
}

fn client_state_str(active_streams: usize, is_unregistered: bool) -> &'static str {
    if active_streams > 0 {
        "connected"
    } else if is_unregistered {
        "unregistered"
    } else {
        "offline"
    }
}

fn jittered_delay(base: Duration, max: Duration) -> Duration {
    let capped = base.min(max);
    let cap_ms = u64::try_from(capped.as_millis()).unwrap_or(u64::MAX);
    if cap_ms <= 4 {
        return capped;
    }
    let min_ms = cap_ms.saturating_mul(3) / 4;
    let span = cap_ms.saturating_sub(min_ms).max(1);
    let offset = random_u64().unwrap_or(0) % span;
    Duration::from_millis(min_ms.saturating_add(offset))
}
