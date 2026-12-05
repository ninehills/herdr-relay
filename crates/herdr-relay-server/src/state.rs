use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use herdr_relay_core::crypto::{ct_eq_bytes, ct_eq_secret_str, random_b64url, sha256_hex};
use herdr_relay_core::error::ErrorCode;
use herdr_relay_core::logging::Logger;
use herdr_relay_core::protocol::StreamKind;
use herdr_relay_core::storage::{RelayClientRecord, RelayHostRecord, RelayStateFile, now_unix};
use herdr_relay_core::types::{ClientId, HostId, KeyBytes32, SecretString, StreamId};
use herdr_relay_core::ws::WsStream;
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot, watch};

use crate::config::RelayConfig;
use crate::error::ServerError;
use crate::rate_limit::RateLimiter;

const HOST_CONTROL_CHANNEL_CAP: usize = 128;

#[derive(Debug)]
pub(super) enum HostControlCommand {
    OpenStream {
        stream_id: StreamId,
        host_stream_token: SecretString,
        kind: StreamKind,
        client_id: ClientId,
        code_hash: Option<String>,
    },
    ProbeLiveness,
    Replaced,
}

#[derive(Debug)]
pub(super) enum ConsumeCodeResult {
    Valid { host_id: HostId, code_hash: String },
    Expired { host_id: HostId },
    Invalid,
}

#[derive(Debug)]
struct ActiveHostSession {
    generation: u64,
    tx: mpsc::Sender<HostControlCommand>,
}

#[derive(Debug, Clone)]
struct PendingCodeEntry {
    host_id: HostId,
    code_hash: String,
    expires_at: Instant,
}

#[derive(Debug, Clone)]
struct UncommittedPair {
    token_hash: String,
    created_at: i64,
    expires_at: Instant,
}

#[derive(Debug)]
struct PendingStream {
    host_stream_token: SecretString,
    responder: oneshot::Sender<WsStream>,
}

#[derive(Debug)]
struct ActiveStreamEntry {
    id: u64,
    cancel_tx: watch::Sender<bool>,
}

#[derive(Debug)]
struct RelayStateInner {
    persisted: RelayStateFile,
    rate_limiter: RateLimiter,
    active_hosts: HashMap<HostId, ActiveHostSession>,
    next_generation: u64,
    pending_codes: HashMap<String, PendingCodeEntry>,
    uncommitted_pairs: HashMap<(HostId, ClientId), UncommittedPair>,
    pending_streams: HashMap<StreamId, PendingStream>,
    active_streams: HashMap<(HostId, ClientId), Vec<ActiveStreamEntry>>,
    next_stream_entry_id: u64,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct RevokeClientOutcome {
    pub(super) persisted_removed: bool,
    pub(super) cancelled_streams: usize,
}

#[derive(Debug, Clone)]
pub(super) struct ReconcileOutcome {
    pub(super) persisted_changed: bool,
    pub(super) revoked_count: usize,
    pub(super) cancelled_streams: usize,
    pub(super) missing_client_ids: Vec<ClientId>,
}

#[derive(Debug)]
pub(super) struct RelayState {
    config: RelayConfig,
    access_token: SecretString,
    logger: Logger,
    inner: Mutex<RelayStateInner>,
    persist_lock: AsyncMutex<()>,
}

#[derive(Debug)]
pub(super) struct HostSessionGuard {
    state: Arc<RelayState>,
    host_id: HostId,
    generation: u64,
}

impl Drop for HostSessionGuard {
    fn drop(&mut self) {
        self.state
            .remove_host_session(&self.host_id, self.generation);
    }
}

#[derive(Debug)]
pub(super) struct ActiveStreamGuard {
    state: Arc<RelayState>,
    host_id: HostId,
    client_id: ClientId,
    entry_id: u64,
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        self.state
            .unregister_active_stream(&self.host_id, &self.client_id, self.entry_id);
    }
}

fn cancel_stream_entries(entries: Vec<ActiveStreamEntry>) {
    for entry in entries {
        let _ = entry.cancel_tx.send_replace(true);
    }
}

fn check_already_committed(
    inner: &RelayStateInner,
    host_id: &HostId,
    client_id: &ClientId,
) -> Result<bool, ErrorCode> {
    let already_committed = inner
        .persisted
        .hosts
        .get(host_id)
        .is_some_and(|host| host.clients.contains_key(client_id));
    if already_committed {
        return Ok(false);
    }
    Err(ErrorCode::ClientRevoked)
}

impl RelayState {
    pub(crate) fn load(
        config: RelayConfig,
        access_token: SecretString,
        logger: Logger,
    ) -> Result<Arc<Self>, ServerError> {
        let persisted = RelayStateFile::load_or_empty(&config.state_dir)?;
        let rate_limiter = RateLimiter::new(config.rate_limits);
        let inner = RelayStateInner {
            persisted,
            rate_limiter,
            active_hosts: HashMap::new(),
            next_generation: 0,
            pending_codes: HashMap::new(),
            uncommitted_pairs: HashMap::new(),
            pending_streams: HashMap::new(),
            active_streams: HashMap::new(),
            next_stream_entry_id: 0,
        };
        Ok(Arc::new(Self {
            config,
            access_token,
            logger,
            inner: Mutex::new(inner),
            persist_lock: AsyncMutex::new(()),
        }))
    }

    pub(crate) fn config(&self) -> &RelayConfig {
        &self.config
    }

    pub(crate) fn access_token(&self) -> &str {
        self.access_token.expose()
    }

    pub(crate) fn logger(&self) -> &Logger {
        &self.logger
    }

    fn lock_inner(&self) -> MutexGuard<'_, RelayStateInner> {
        match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    pub(crate) async fn persist_state(&self) -> Result<(), ServerError> {
        // Serialize disk writes and re-snapshot latest state so older snapshots cannot overwrite newer ones.
        let _guard = self.persist_lock.lock().await;
        let snapshot = self.lock_inner().persisted.clone();
        let state_dir = self.config.state_dir.clone();
        tokio::task::spawn_blocking(move || snapshot.save(&state_dir))
            .await
            .map_err(|_| ServerError::StatePoisoned)?
            .map_err(ServerError::Core)
    }

    pub(crate) fn check_pair_attempt(&self, ip: IpAddr) -> bool {
        self.lock_inner()
            .rate_limiter
            .check_pair_attempt(ip, Instant::now())
    }

    pub(crate) fn check_pair_host_allowed(&self, host_id: &HostId) -> bool {
        self.lock_inner()
            .rate_limiter
            .check_pair_host_allowed(host_id, Instant::now())
    }

    pub(crate) fn record_pair_failure(&self, host_id: Option<&HostId>) {
        self.lock_inner()
            .rate_limiter
            .record_pair_failure(host_id, Instant::now());
    }

    pub(crate) fn check_register_allowed(&self, ip: IpAddr) -> bool {
        self.lock_inner()
            .rate_limiter
            .check_register_allowed(ip, Instant::now())
    }

    pub(crate) fn record_register_failure(&self, ip: IpAddr) {
        self.lock_inner()
            .rate_limiter
            .record_register_failure(ip, Instant::now());
    }

    pub(crate) fn verify_and_record_host(
        &self,
        host_id: &HostId,
        host_auth_pk: &KeyBytes32,
        host_name: Option<&str>,
    ) -> Result<bool, ErrorCode> {
        let mut inner = self.lock_inner();
        let Some(existing) = inner.persisted.hosts.get_mut(host_id) else {
            inner.persisted.hosts.insert(
                host_id.clone(),
                RelayHostRecord {
                    host_auth_pk: *host_auth_pk,
                    host_name: host_name.map(str::to_owned),
                    clients: BTreeMap::new(),
                },
            );
            return Ok(true);
        };
        if !ct_eq_bytes(existing.host_auth_pk.as_bytes(), host_auth_pk.as_bytes()) {
            return Err(ErrorCode::AuthFailed);
        }
        if let Some(name) = host_name
            && existing.host_name.as_deref() != Some(name)
        {
            existing.host_name = Some(name.to_owned());
            return Ok(true);
        }
        Ok(false)
    }

    pub(crate) fn host_name(&self, host_id: &HostId) -> Option<String> {
        self.lock_inner()
            .persisted
            .hosts
            .get(host_id)
            .and_then(|record| record.host_name.clone())
    }

    pub(crate) fn rename_host(&self, host_id: &HostId, host_name: &str) -> bool {
        let mut inner = self.lock_inner();
        let Some(record) = inner.persisted.hosts.get_mut(host_id) else {
            return false;
        };
        if record.host_name.as_deref() == Some(host_name) {
            return false;
        }
        record.host_name = Some(host_name.to_owned());
        true
    }

    pub(crate) fn install_host_session(
        self: &Arc<Self>,
        host_id: HostId,
    ) -> (HostSessionGuard, mpsc::Receiver<HostControlCommand>, bool) {
        let (tx, rx) = mpsc::channel(HOST_CONTROL_CHANNEL_CAP);
        let (generation, replaced) = {
            let mut inner = self.lock_inner();
            inner.next_generation = inner.next_generation.wrapping_add(1);
            let generation = inner.next_generation;
            let replaced = inner
                .active_hosts
                .insert(host_id.clone(), ActiveHostSession { generation, tx });
            (generation, replaced)
        };
        let was_replaced = if let Some(old) = replaced {
            self.logger.info(
                "relay.control",
                "host_replaced",
                &[
                    ("host_id", &host_id),
                    ("old_gen", &old.generation),
                    ("new_gen", &generation),
                ],
            );
            drop(old.tx.try_send(HostControlCommand::Replaced));
            true
        } else {
            false
        };
        let guard = HostSessionGuard {
            state: Arc::clone(self),
            host_id,
            generation,
        };
        (guard, rx, was_replaced)
    }

    fn remove_host_session(&self, host_id: &HostId, generation: u64) {
        let mut inner = self.lock_inner();
        let should_remove = inner
            .active_hosts
            .get(host_id)
            .is_some_and(|session| session.generation == generation);
        if should_remove {
            inner.active_hosts.remove(host_id);
        }
    }

    pub(crate) fn host_control_sender(
        &self,
        host_id: &HostId,
    ) -> Option<mpsc::Sender<HostControlCommand>> {
        self.lock_inner()
            .active_hosts
            .get(host_id)
            .map(|session| session.tx.clone())
    }

    pub(crate) fn issue_code(
        &self,
        host_id: &HostId,
    ) -> Result<(SecretString, String, i64), ErrorCode> {
        let now_inst = Instant::now();
        let mut inner = self.lock_inner();
        inner
            .pending_codes
            .retain(|_, entry| entry.expires_at > now_inst);

        let host_pending = inner
            .pending_codes
            .values()
            .filter(|entry| &entry.host_id == host_id)
            .count();
        if host_pending >= self.config.max_pending_codes_per_host {
            return Err(ErrorCode::LimitExceeded);
        }

        let code_raw = random_b64url(16).map_err(|_| ErrorCode::LimitExceeded)?;
        let code_hash = sha256_hex(code_raw.as_bytes());
        let ttl_secs = i64::try_from(self.config.code_ttl.as_secs().max(1)).unwrap_or(600);
        let exp = now_unix().saturating_add(ttl_secs);
        let expires_at = now_inst + self.config.code_ttl;

        inner.pending_codes.insert(
            code_hash.clone(),
            PendingCodeEntry {
                host_id: host_id.clone(),
                code_hash: code_hash.clone(),
                expires_at,
            },
        );
        Ok((SecretString::new(code_raw), code_hash, exp))
    }

    pub(crate) fn consume_code(&self, raw_code: &str) -> ConsumeCodeResult {
        let code_hash = sha256_hex(raw_code.as_bytes());
        let now_inst = Instant::now();
        let entry = self.lock_inner().pending_codes.remove(&code_hash);
        let Some(entry) = entry else {
            return ConsumeCodeResult::Invalid;
        };
        if entry.expires_at <= now_inst {
            return ConsumeCodeResult::Expired {
                host_id: entry.host_id,
            };
        }
        ConsumeCodeResult::Valid {
            host_id: entry.host_id,
            code_hash: entry.code_hash,
        }
    }

    pub(crate) fn revoke_all_codes(&self, host_id: &HostId) -> usize {
        let mut inner = self.lock_inner();
        let before = inner.pending_codes.len();
        inner
            .pending_codes
            .retain(|_, entry| &entry.host_id != host_id);
        before.saturating_sub(inner.pending_codes.len())
    }

    pub(crate) fn insert_uncommitted_pair(
        &self,
        host_id: HostId,
        client_id: ClientId,
        token_hash: String,
    ) {
        let entry = UncommittedPair {
            token_hash,
            created_at: now_unix(),
            expires_at: Instant::now() + self.config.uncommitted_pair_ttl,
        };
        self.lock_inner()
            .uncommitted_pairs
            .insert((host_id, client_id), entry);
    }

    pub(crate) fn remove_uncommitted_pair(&self, host_id: &HostId, client_id: &ClientId) {
        self.lock_inner()
            .uncommitted_pairs
            .remove(&(host_id.clone(), client_id.clone()));
    }

    pub(crate) fn commit_pair(
        &self,
        host_id: &HostId,
        client_id: &ClientId,
    ) -> Result<bool, ErrorCode> {
        let now_inst = Instant::now();
        let mut inner = self.lock_inner();
        let key = (host_id.clone(), client_id.clone());
        let Some(uncommitted) = inner.uncommitted_pairs.remove(&key) else {
            return check_already_committed(&inner, host_id, client_id);
        };
        if uncommitted.expires_at <= now_inst {
            return Err(ErrorCode::ClientRevoked);
        }
        let Some(host_record) = inner.persisted.hosts.get_mut(host_id) else {
            return Err(ErrorCode::AuthFailed);
        };
        host_record.clients.insert(
            client_id.clone(),
            RelayClientRecord {
                token_hash: uncommitted.token_hash,
                created_at: uncommitted.created_at,
            },
        );
        Ok(true)
    }

    pub(crate) fn verify_committed_client(
        &self,
        host_id: &HostId,
        client_id: &ClientId,
        reconnect_token: &SecretString,
    ) -> Result<(), ErrorCode> {
        let inner = self.lock_inner();
        let Some(client_record) = inner
            .persisted
            .hosts
            .get(host_id)
            .and_then(|host| host.clients.get(client_id))
        else {
            return Err(ErrorCode::ClientRevoked);
        };
        let incoming_hash = sha256_hex(reconnect_token.expose().as_bytes());
        if !ct_eq_bytes(
            client_record.token_hash.as_bytes(),
            incoming_hash.as_bytes(),
        ) {
            return Err(ErrorCode::AuthFailed);
        }
        Ok(())
    }

    pub(crate) fn revoke_client(
        &self,
        host_id: &HostId,
        client_id: &ClientId,
    ) -> RevokeClientOutcome {
        let (persisted_removed, cancelled) = self.revoke_client_inner(host_id, client_id);
        let cancelled_streams = cancelled.len();
        cancel_stream_entries(cancelled);
        RevokeClientOutcome {
            persisted_removed,
            cancelled_streams,
        }
    }

    fn revoke_client_inner(
        &self,
        host_id: &HostId,
        client_id: &ClientId,
    ) -> (bool, Vec<ActiveStreamEntry>) {
        let key = (host_id.clone(), client_id.clone());
        let mut inner = self.lock_inner();
        let persisted_changed = inner
            .persisted
            .hosts
            .get_mut(host_id)
            .and_then(|host| host.clients.remove(client_id))
            .is_some();
        let was_uncommitted = inner.uncommitted_pairs.remove(&key).is_some();
        if was_uncommitted {
            inner
                .rate_limiter
                .record_pair_failure(Some(host_id), Instant::now());
        }
        let cancelled = inner.active_streams.remove(&key).unwrap_or_default();
        (persisted_changed, cancelled)
    }

    pub(crate) fn revoke_self(
        &self,
        host_id: &HostId,
        client_id: &ClientId,
        reconnect_token: &SecretString,
    ) -> Result<(), ErrorCode> {
        let cancelled = self.revoke_self_inner(host_id, client_id, reconnect_token)?;
        cancel_stream_entries(cancelled);
        Ok(())
    }

    fn revoke_self_inner(
        &self,
        host_id: &HostId,
        client_id: &ClientId,
        reconnect_token: &SecretString,
    ) -> Result<Vec<ActiveStreamEntry>, ErrorCode> {
        let key = (host_id.clone(), client_id.clone());
        let mut inner = self.lock_inner();
        let Some(client_record) = inner
            .persisted
            .hosts
            .get(host_id)
            .and_then(|host| host.clients.get(client_id))
        else {
            return Err(ErrorCode::ClientRevoked);
        };
        let incoming_hash = sha256_hex(reconnect_token.expose().as_bytes());
        if !ct_eq_bytes(
            client_record.token_hash.as_bytes(),
            incoming_hash.as_bytes(),
        ) {
            return Err(ErrorCode::AuthFailed);
        }
        if let Some(host) = inner.persisted.hosts.get_mut(host_id) {
            host.clients.remove(client_id);
        }
        inner.uncommitted_pairs.remove(&key);
        Ok(inner.active_streams.remove(&key).unwrap_or_default())
    }

    pub(crate) fn reconcile_host(
        &self,
        host_id: &HostId,
        active_client_ids: &[ClientId],
    ) -> ReconcileOutcome {
        let (persisted_changed, revoked_count, missing_client_ids, to_cancel) =
            self.reconcile_host_inner(host_id, active_client_ids);
        let cancelled_streams = to_cancel.len();
        cancel_stream_entries(to_cancel);
        ReconcileOutcome {
            persisted_changed,
            revoked_count,
            cancelled_streams,
            missing_client_ids,
        }
    }

    fn reconcile_host_inner(
        &self,
        host_id: &HostId,
        active_client_ids: &[ClientId],
    ) -> (bool, usize, Vec<ClientId>, Vec<ActiveStreamEntry>) {
        let active_set: HashSet<&ClientId> = active_client_ids.iter().collect();
        let mut inner = self.lock_inner();
        let mut revoked_ids = Vec::new();
        let mut missing_client_ids = Vec::new();
        if let Some(host) = inner.persisted.hosts.get_mut(host_id) {
            revoked_ids.extend(
                host.clients
                    .keys()
                    .filter(|cid| !active_set.contains(*cid))
                    .cloned(),
            );
            missing_client_ids.extend(
                active_client_ids
                    .iter()
                    .filter(|cid| !host.clients.contains_key(*cid))
                    .cloned(),
            );
            host.clients.retain(|cid, _| active_set.contains(cid));
        } else {
            missing_client_ids.extend(active_client_ids.iter().cloned());
        }
        let persisted_changed = !revoked_ids.is_empty();
        let stale_uncommitted: Vec<ClientId> = inner
            .uncommitted_pairs
            .keys()
            .filter(|(hid, cid)| hid == host_id && !active_set.contains(cid))
            .map(|(_, cid)| cid.clone())
            .collect();
        for cid in stale_uncommitted {
            inner
                .uncommitted_pairs
                .remove(&(host_id.clone(), cid.clone()));
            revoked_ids.push(cid);
        }
        let revoked_count = revoked_ids.len();
        let mut cancelled = Vec::new();
        for cid in revoked_ids {
            let entries = inner
                .active_streams
                .remove(&(host_id.clone(), cid))
                .unwrap_or_default();
            cancelled.extend(entries);
        }
        (
            persisted_changed,
            revoked_count,
            missing_client_ids,
            cancelled,
        )
    }

    pub(crate) fn register_pending_stream(
        &self,
        stream_id: StreamId,
        host_stream_token: SecretString,
    ) -> oneshot::Receiver<WsStream> {
        let (tx, rx) = oneshot::channel();
        self.lock_inner().pending_streams.insert(
            stream_id,
            PendingStream {
                host_stream_token,
                responder: tx,
            },
        );
        rx
    }

    pub(crate) fn cancel_pending_stream(&self, stream_id: &StreamId) {
        self.lock_inner().pending_streams.remove(stream_id);
    }

    pub(crate) fn claim_pending_stream(
        &self,
        stream_id: &StreamId,
        host_stream_token: &SecretString,
    ) -> Option<oneshot::Sender<WsStream>> {
        let mut inner = self.lock_inner();
        let matches = inner.pending_streams.get(stream_id).is_some_and(|pending| {
            ct_eq_secret_str(
                pending.host_stream_token.expose(),
                host_stream_token.expose(),
            )
        });
        if !matches {
            return None;
        }
        inner
            .pending_streams
            .remove(stream_id)
            .map(|pending| pending.responder)
    }

    pub(crate) fn register_active_stream(
        self: &Arc<Self>,
        host_id: HostId,
        client_id: ClientId,
    ) -> (ActiveStreamGuard, watch::Receiver<bool>) {
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let entry_id = {
            let mut inner = self.lock_inner();
            inner.next_stream_entry_id = inner.next_stream_entry_id.wrapping_add(1);
            let id = inner.next_stream_entry_id;
            inner
                .active_streams
                .entry((host_id.clone(), client_id.clone()))
                .or_default()
                .push(ActiveStreamEntry { id, cancel_tx });
            id
        };
        let guard = ActiveStreamGuard {
            state: Arc::clone(self),
            host_id,
            client_id,
            entry_id,
        };
        (guard, cancel_rx)
    }

    fn unregister_active_stream(&self, host_id: &HostId, client_id: &ClientId, entry_id: u64) {
        let key = (host_id.clone(), client_id.clone());
        let mut inner = self.lock_inner();
        let Some(entries) = inner.active_streams.get_mut(&key) else {
            return;
        };
        entries.retain(|entry| entry.id != entry_id);
        if entries.is_empty() {
            inner.active_streams.remove(&key);
        }
    }

    pub(crate) fn gc_expired(&self) {
        let now_inst = Instant::now();
        let mut inner = self.lock_inner();
        inner
            .pending_codes
            .retain(|_, entry| entry.expires_at > now_inst);
        inner
            .uncommitted_pairs
            .retain(|_, entry| entry.expires_at > now_inst);
    }
}
