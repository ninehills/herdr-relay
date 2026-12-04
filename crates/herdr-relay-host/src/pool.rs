use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use futures_util::{SinkExt as _, StreamExt as _};
use herdr_relay_core::base62::encode_pairing;
use herdr_relay_core::crypto::{b64url_decode_32, b64url_encode, random_u64, sign_host_challenge};
use herdr_relay_core::error::{CoreError, ErrorCode};
use herdr_relay_core::ipc::{ClientStatusView, RelayStatusView};
use herdr_relay_core::protocol::{
    HostControlMsg, HostStreamMsg, HostStreamServerMsg, PATH_HOST_CONTROL, ServerControlMsg,
    StreamKind, host_stream_path,
};
use herdr_relay_core::storage::{
    AuthorizedClient, HostIdentityFile, RelayEntry, RelaysFile, now_unix,
};
use herdr_relay_core::types::{
    ClientId, HostId, PAIRING_VERSION, PairingPayload, RelayUrl, SecretBytes32, SecretString,
    SpkiFingerprint, StreamId,
};
use herdr_relay_core::ws::{
    HeartbeatAction, HeartbeatState, WsLimits, WsStream, connect_wss, recv_json, send_json,
};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;

use crate::config::{HostDaemonConfig, local_hostname};
use crate::error::HostError;
use crate::pairing::{PairStreamArgs, handle_pair_stream};
use crate::session::{DataStreamArgs, handle_data_stream};

const CONTROL_CHANNEL_CAPACITY: usize = 64;
const SHUTDOWN_NOTIFY_TIMEOUT: Duration = Duration::from_millis(500);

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
    pub(crate) fingerprint_saved: bool,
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
    pub(crate) relays: Vec<RelayStatusView>,
    pub(crate) clients: Vec<ClientStatusView>,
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

    pub(crate) fn send_control_nowait(&self, msg: HostControlMsg) {
        drop(self.cmd_tx.try_send(PoolCommand::SendControl(msg)));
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
        tokio::time::timeout(timeout, rx)
            .await
            .map_err(|_| HostError::Core(CoreError::Timeout("waiting for relay code_issued")))?
            .map_err(|_| HostError::RelayNotConnected(self.relay_url.to_string()))?
    }

    pub(crate) async fn request_pair_commit(
        &self,
        client_id: ClientId,
        timeout: Duration,
    ) -> Result<(), HostError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(PoolCommand::PairCommit {
                client_id,
                reply: tx,
            })
            .await
            .map_err(|_| HostError::RelayNotConnected(self.relay_url.to_string()))?;
        tokio::time::timeout(timeout, rx)
            .await
            .map_err(|_| HostError::Core(CoreError::Timeout("waiting for relay pair_committed")))?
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
    identity: Arc<HostIdentityFile>,
    host_name: String,
    store: Arc<RelayStore>,
    active_streams: Arc<ActiveStreams>,
    handles: Mutex<BTreeMap<RelayUrl, Arc<RelayHandle>>>,
}

impl RelayPool {
    pub(crate) fn new(
        config: HostDaemonConfig,
        identity: Arc<HostIdentityFile>,
        store: Arc<RelayStore>,
        active_streams: Arc<ActiveStreams>,
    ) -> Self {
        Self {
            config,
            identity,
            host_name: local_hostname(),
            store,
            active_streams,
            handles: Mutex::new(BTreeMap::new()),
        }
    }

    pub(crate) fn config(&self) -> &HostDaemonConfig {
        &self.config
    }

    pub(crate) fn identity(&self) -> &Arc<HostIdentityFile> {
        &self.identity
    }

    pub(crate) fn host_name(&self) -> &str {
        &self.host_name
    }

    pub(crate) fn store(&self) -> &Arc<RelayStore> {
        &self.store
    }

    pub(crate) fn active_streams(&self) -> &Arc<ActiveStreams> {
        &self.active_streams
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

    pub(crate) async fn restore_from_store(self: &Arc<Self>) -> Result<(), HostError> {
        let snapshot = self.store.snapshot()?;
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
        Ok(())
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
    ) -> Result<LoginOutput, HostError> {
        if let Some(existing) = self.get_handle(&relay_url) {
            self.maybe_update_token(&relay_url, &existing, access_token)?;
            return self.issue_pairing_for_handle(&existing, false).await;
        }

        let token = access_token.filter(|tok| !tok.is_empty()).ok_or_else(|| {
            HostError::MissingToken(format!(
                "access token is required for first login to {relay_url}"
            ))
        })?;

        let mut ws = connect_and_register(
            &relay_url,
            relay_fp.as_ref(),
            &token,
            &self.identity,
            self.config.ws_limits,
            self.config.connect_timeout,
        )
        .await?;
        send_json(
            &mut ws,
            &HostControlMsg::Reconcile {
                active_client_ids: Vec::new(),
            },
        )
        .await?;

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
            drop(ws.close(None).await);
            self.get_handle(&relay_url)
                .ok_or_else(|| HostError::RelayNotConnected(relay_url.to_string()))?
        };
        self.issue_pairing_for_handle(&handle, inserted && relay_fp.is_some())
            .await
    }

    async fn issue_pairing_for_handle(
        &self,
        handle: &Arc<RelayHandle>,
        fingerprint_saved: bool,
    ) -> Result<LoginOutput, HostError> {
        let issued = handle
            .request_issue_code(self.config.connect_timeout)
            .await?;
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
            hpk: self.identity.host_noise_pk,
            psk,
            host: self.host_name.clone(),
            exp: issued.exp,
        };
        let encoded = encode_pairing(&payload)?;
        Ok(LoginOutput {
            pairing_string: SecretString::new(encoded),
            exp: issued.exp,
            host_id: self.identity.host_id.clone(),
            fingerprint_saved,
        })
    }

    fn maybe_update_token(
        &self,
        relay_url: &RelayUrl,
        handle: &RelayHandle,
        access_token: Option<SecretString>,
    ) -> Result<(), HostError> {
        let Some(token) = access_token.filter(|tok| !tok.is_empty()) else {
            return Ok(());
        };
        handle.set_access_token(token.clone());
        self.store.update_relay_token(relay_url, token)
    }

    fn relay_live_status(&self, url: &RelayUrl, now: i64) -> (String, usize, Option<i64>) {
        let Some(handle) = self.get_handle(url) else {
            return (RelayConnState::Disconnected.as_str().to_owned(), 0, None);
        };
        let (count, next_exp) = handle.pending_code_stats(now);
        (handle.conn_state().as_str().to_owned(), count, next_exp)
    }

    fn append_client_statuses(
        &self,
        url: &RelayUrl,
        entry_clients: BTreeMap<ClientId, AuthorizedClient>,
        out: &mut Vec<ClientStatusView>,
    ) {
        for client in entry_clients.into_values() {
            let (active_streams, connected_since) =
                self.active_streams.stats_for(url, &client.client_id);
            let state = client_state_str(active_streams).to_owned();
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
            let (state, pending_codes, next_code_exp) = self.relay_live_status(&url, now);
            relays.push(RelayStatusView {
                relay_url: url.clone(),
                state,
                relay_fp: entry.relay_fp,
                pending_codes,
                next_code_exp,
            });
            self.append_client_statuses(&url, entry.clients, &mut clients);
        }
        Ok(StatusSnapshot {
            host_id: self.identity.host_id.clone(),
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
            handle.send_control_nowait(HostControlMsg::RevokeClient {
                client_id: client_id.clone(),
            });
        }
        Ok(RevokeSummary {
            clients: affected_relays.len(),
            relays: 0,
            codes: 0,
        })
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
        Ok(RevokeSummary {
            clients,
            relays,
            codes,
        })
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
            codes += handle.clear_pending_codes();
            handle.send_control_nowait(HostControlMsg::RevokeAllCodes);
        }
        Ok(RevokeSummary {
            clients: 0,
            relays: 0,
            codes,
        })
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
        Ok(RevokeSummary {
            clients,
            relays: removed_entries.len(),
            codes,
        })
    }

    pub(crate) async fn shutdown_all(&self) {
        self.active_streams.cancel_all();
        let handles = self.take_all_handles();
        for handle in handles {
            handle.shutdown(Vec::new(), false).await;
        }
    }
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
        ServerControlMsg::Error { code, message } => {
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
    let register = HostControlMsg::Register {
        access_token: access_token.clone(),
        host_id: identity.host_id.clone(),
        host_auth_pk: identity.host_auth_pk,
        sig: b64url_encode(&sig_bytes),
    };
    send_json(&mut ws, &register).await?;
    let response: ServerControlMsg = recv_json(&mut ws, timeout).await?;
    match response {
        ServerControlMsg::Registered => Ok(ws),
        ServerControlMsg::Error { code, message } => {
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
    send_json(
        &mut ws,
        &HostStreamMsg::HostStreamAuth { host_stream_token },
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
    Reconnect,
    Shutdown,
}

async fn run_relay_loop(
    pool: Arc<RelayPool>,
    handle: Arc<RelayHandle>,
    mut current_ws: Option<Box<WsStream>>,
    mut cmd_rx: mpsc::Receiver<PoolCommand>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut backoff = pool.config.reconnect_initial;
    let mut pending_issue: Option<oneshot::Sender<Result<IssuedCode, HostError>>> = None;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        if let Some(ws) = current_ws.take() {
            handle.set_conn_state(RelayConnState::Connected);
            backoff = pool.config.reconnect_initial;
            let outcome = Box::pin(run_connected_session(
                &pool,
                &handle,
                *ws,
                &mut cmd_rx,
                &mut shutdown_rx,
                pending_issue.take(),
            ))
            .await;
            match outcome {
                SessionOutcome::Shutdown => break,
                SessionOutcome::Reconnect => handle.set_conn_state(RelayConnState::Reconnecting),
            }
        }
        if *shutdown_rx.borrow() {
            break;
        }
        match Box::pin(wait_and_reconnect(
            &pool,
            &handle,
            &mut backoff,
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

enum ReconnectOutcome {
    Connected(
        Box<WsStream>,
        Option<oneshot::Sender<Result<IssuedCode, HostError>>>,
    ),
    Shutdown,
}

async fn attempt_connect_and_reconcile(
    pool: &Arc<RelayPool>,
    handle: &Arc<RelayHandle>,
) -> Result<Box<WsStream>, HostError> {
    let token = handle.access_token();
    let fp = handle.relay_fp();
    let mut ws = connect_and_register(
        handle.relay_url(),
        fp.as_ref(),
        &token,
        &pool.identity,
        pool.config.ws_limits,
        pool.config.connect_timeout,
    )
    .await?;
    let active_client_ids = pool.store.active_client_ids(handle.relay_url())?;
    send_json(&mut ws, &HostControlMsg::Reconcile { active_client_ids }).await?;
    Ok(Box::new(ws))
}

async fn wait_and_reconnect(
    pool: &Arc<RelayPool>,
    handle: &Arc<RelayHandle>,
    backoff: &mut Duration,
    cmd_rx: &mut mpsc::Receiver<PoolCommand>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> ReconnectOutcome {
    handle.set_conn_state(RelayConnState::Reconnecting);
    let mut first_attempt = true;
    loop {
        let delay = if first_attempt {
            first_attempt = false;
            Duration::ZERO
        } else {
            jittered_delay(*backoff, pool.config.reconnect_max)
        };
        let sleep = tokio::time::sleep(delay);
        tokio::pin!(sleep);

        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    return ReconnectOutcome::Shutdown;
                }
            }
            cmd = cmd_rx.recv() => {
                match handle_disconnected_cmd(pool, handle, cmd).await {
                    DisconnectedCmdAction::Continue => {}
                    DisconnectedCmdAction::Connected(ws, reply) => {
                        return ReconnectOutcome::Connected(ws, Some(reply));
                    }
                    DisconnectedCmdAction::Shutdown => return ReconnectOutcome::Shutdown,
                }
            }
            () = &mut sleep => {
                match attempt_connect_and_reconcile(pool, handle).await {
                    Ok(ws) => return ReconnectOutcome::Connected(ws, None),
                    Err(_) => {
                        *backoff = backoff.saturating_mul(2).min(pool.config.reconnect_max);
                    }
                }
            }
        }
    }
}

enum DisconnectedCmdAction {
    Continue,
    Connected(
        Box<WsStream>,
        oneshot::Sender<Result<IssuedCode, HostError>>,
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
                Ok(ws) => DisconnectedCmdAction::Connected(ws, reply),
                Err(err) => {
                    drop(reply.send(Err(err)));
                    DisconnectedCmdAction::Continue
                }
            }
        }
        Some(PoolCommand::PairCommit { reply, .. }) => {
            drop(reply.send(Err(HostError::RelayNotConnected(
                handle.relay_url().to_string(),
            ))));
            DisconnectedCmdAction::Continue
        }
        Some(PoolCommand::SendControl(_)) => DisconnectedCmdAction::Continue,
    }
}

struct SessionWaiters {
    issue: VecDeque<oneshot::Sender<Result<IssuedCode, HostError>>>,
    commit: BTreeMap<ClientId, oneshot::Sender<Result<(), HostError>>>,
}

impl SessionWaiters {
    fn new() -> Self {
        Self {
            issue: VecDeque::new(),
            commit: BTreeMap::new(),
        }
    }

    fn fail_all(self, relay_url: &RelayUrl) {
        for tx in self.issue {
            drop(tx.send(Err(HostError::RelayNotConnected(relay_url.to_string()))));
        }
        for tx in self.commit.into_values() {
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
        return SessionOutcome::Reconnect;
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
            ConnectedCmdAction::Reconnect => break SessionOutcome::Reconnect,
            ConnectedCmdAction::Shutdown => break SessionOutcome::Shutdown,
        }
    };

    waiters.fail_all(handle.relay_url());
    outcome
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
                return ConnectedCmdAction::Shutdown;
            }
            ConnectedCmdAction::Continue
        }
        () = &mut sleep => {
            handle_control_heartbeat(ctx.ws, ctx.heartbeat, ctx.write_timeout).await
        }
        frame = ctx.ws.next() => {
            if handle_ws_frame(ctx, frame).await {
                ConnectedCmdAction::Continue
            } else {
                ConnectedCmdAction::Reconnect
            }
        }
        cmd = cmd_rx.recv() => {
            handle_connected_cmd(ctx.ws, ctx.waiters, cmd, ctx.write_timeout).await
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
                ConnectedCmdAction::Reconnect
            }
        }
        HeartbeatAction::TimedOut => ConnectedCmdAction::Reconnect,
    }
}

enum ConnectedCmdAction {
    Continue,
    Reconnect,
    Shutdown,
}

async fn handle_connected_cmd(
    ws: &mut WsStream,
    waiters: &mut SessionWaiters,
    cmd: Option<PoolCommand>,
    write_timeout: Duration,
) -> ConnectedCmdAction {
    match cmd {
        None => {
            close_ws_bounded(ws, write_timeout).await;
            ConnectedCmdAction::Shutdown
        }
        Some(PoolCommand::IssueCode { reply }) => {
            if !send_json_bounded(ws, &HostControlMsg::IssueCode, write_timeout).await {
                drop(reply.send(Err(HostError::Daemon(
                    "failed to send issue_code on control websocket".to_owned(),
                ))));
                return ConnectedCmdAction::Reconnect;
            }
            waiters.issue.push_back(reply);
            ConnectedCmdAction::Continue
        }
        Some(PoolCommand::PairCommit { client_id, reply }) => {
            let msg = HostControlMsg::PairCommit {
                client_id: client_id.clone(),
            };
            if !send_json_bounded(ws, &msg, write_timeout).await {
                drop(reply.send(Err(HostError::Daemon(
                    "failed to send pair_commit on control websocket".to_owned(),
                ))));
                return ConnectedCmdAction::Reconnect;
            }
            waiters.commit.insert(client_id, reply);
            ConnectedCmdAction::Continue
        }
        Some(PoolCommand::SendControl(msg)) => {
            if !send_json_bounded(ws, &msg, write_timeout).await {
                return ConnectedCmdAction::Reconnect;
            }
            ConnectedCmdAction::Continue
        }
        Some(PoolCommand::Shutdown {
            notify_clients,
            revoke_codes,
            done,
        }) => {
            send_shutdown_notifications(ws, notify_clients, revoke_codes, write_timeout).await;
            close_ws_bounded(ws, write_timeout).await;
            let _sent = done.send(());
            ConnectedCmdAction::Shutdown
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
) -> bool {
    let Some(Ok(message)) = frame else {
        return false;
    };
    match message {
        Message::Text(text) => {
            handle_control_text(ctx.pool, ctx.handle, ctx.waiters, text.as_str())
        }
        Message::Ping(data) => {
            send_ws_bounded(ctx.ws, Message::Pong(data), ctx.write_timeout).await
        }
        Message::Pong(_) => {
            ctx.heartbeat.on_pong();
            true
        }
        Message::Close(_) | Message::Binary(_) | Message::Frame(_) => false,
    }
}

async fn send_json_bounded(
    ws: &mut WsStream,
    msg: &HostControlMsg,
    write_timeout: Duration,
) -> bool {
    matches!(
        tokio::time::timeout(write_timeout, send_json(ws, msg)).await,
        Ok(Ok(()))
    )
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
        } => {
            if let Some(tx) = waiters.issue.pop_front() {
                drop(tx.send(Ok(IssuedCode {
                    code,
                    code_hash,
                    exp,
                })));
            }
        }
        ServerControlMsg::PairCommitted { client_id } => {
            if let Some(tx) = waiters.commit.remove(&client_id) {
                drop(tx.send(Ok(())));
            }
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
        ServerControlMsg::Error { code, message } => {
            route_control_error(waiters, code, message);
        }
        ServerControlMsg::Challenge { .. } | ServerControlMsg::Registered => {}
    }
    true
}

fn route_control_error(waiters: &mut SessionWaiters, code: ErrorCode, message: String) {
    let err = HostError::Core(CoreError::protocol(code, message));
    let prefer_commit = matches!(
        code,
        ErrorCode::ClientRevoked | ErrorCode::CodeInvalid | ErrorCode::CodeExpired
    );
    if prefer_commit {
        if let Some((_, tx)) = waiters.commit.pop_first() {
            drop(tx.send(Err(err)));
            return;
        }
        if let Some(tx) = waiters.issue.pop_front() {
            drop(tx.send(Err(err)));
        }
        return;
    }
    if let Some(tx) = waiters.issue.pop_front() {
        drop(tx.send(Err(err)));
        return;
    }
    if let Some((_, tx)) = waiters.commit.pop_first() {
        drop(tx.send(Err(err)));
    }
}

struct OpenStreamEvent {
    stream_id: StreamId,
    host_stream_token: SecretString,
    kind: StreamKind,
    client_id: ClientId,
    code_hash: Option<String>,
}

fn dispatch_open_stream(pool: &Arc<RelayPool>, handle: &Arc<RelayHandle>, event: OpenStreamEvent) {
    match event.kind {
        StreamKind::Pair => {
            let args = PairStreamArgs {
                relay_handle: Arc::clone(handle),
                store: Arc::clone(pool.store()),
                identity: Arc::clone(pool.identity()),
                config: pool.config().clone(),
                host_name: pool.host_name().to_owned(),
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

fn client_state_str(active_streams: usize) -> &'static str {
    if active_streams > 0 {
        "connected"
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
