use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use herdr_relay_core::types::HostId;

use crate::config::RateLimitConfig;

const MAX_TRACKED_KEYS_BEFORE_PRUNE: usize = 4096;

#[derive(Debug)]
pub(super) struct RateLimiter {
    config: RateLimitConfig,
    pair_attempts_by_ip: HashMap<IpAddr, VecDeque<Instant>>,
    pair_failures_by_host: HashMap<HostId, VecDeque<Instant>>,
    pair_failures_global: VecDeque<Instant>,
    register_failures_by_ip: HashMap<IpAddr, VecDeque<Instant>>,
}

fn prune_deque(queue: &mut VecDeque<Instant>, cutoff: Instant) {
    while let Some(&ts) = queue.front() {
        if ts <= cutoff {
            queue.pop_front();
        } else {
            break;
        }
    }
}

fn prune_map<K: Eq + Hash>(map: &mut HashMap<K, VecDeque<Instant>>, cutoff: Instant) {
    if map.len() < MAX_TRACKED_KEYS_BEFORE_PRUNE {
        return;
    }
    map.retain(|_, queue| {
        prune_deque(queue, cutoff);
        !queue.is_empty()
    });
}

fn cutoff_for(now: Instant, window: Duration) -> Option<Instant> {
    now.checked_sub(window)
}

impl RateLimiter {
    pub(crate) fn new(config: RateLimitConfig) -> Self {
        Self {
            config,
            pair_attempts_by_ip: HashMap::new(),
            pair_failures_by_host: HashMap::new(),
            pair_failures_global: VecDeque::new(),
            register_failures_by_ip: HashMap::new(),
        }
    }

    pub(crate) fn check_pair_attempt(&mut self, ip: IpAddr, now: Instant) -> bool {
        if let Some(cutoff) = cutoff_for(now, self.config.window) {
            prune_deque(&mut self.pair_failures_global, cutoff);
            prune_map(&mut self.pair_attempts_by_ip, cutoff);
        }
        if self.pair_failures_global.len() >= self.config.pair_failures_global_per_min as usize {
            return false;
        }

        let bucket = self.pair_attempts_by_ip.entry(ip).or_default();
        if let Some(cutoff) = cutoff_for(now, self.config.window) {
            prune_deque(bucket, cutoff);
        }
        if bucket.len() >= self.config.pair_per_ip_per_min as usize {
            return false;
        }
        bucket.push_back(now);
        true
    }

    pub(crate) fn check_pair_host_allowed(&mut self, host_id: &HostId, now: Instant) -> bool {
        let Some(bucket) = self.pair_failures_by_host.get_mut(host_id) else {
            return true;
        };
        if let Some(cutoff) = cutoff_for(now, self.config.window) {
            prune_deque(bucket, cutoff);
        }
        bucket.len() < self.config.pair_failures_per_host_per_min as usize
    }

    pub(crate) fn record_pair_failure(&mut self, host_id: Option<&HostId>, now: Instant) {
        let cutoff = cutoff_for(now, self.config.window);
        if let Some(ts) = cutoff {
            prune_deque(&mut self.pair_failures_global, ts);
            prune_map(&mut self.pair_failures_by_host, ts);
        }
        self.pair_failures_global.push_back(now);
        let Some(hid) = host_id else {
            return;
        };
        let bucket = self.pair_failures_by_host.entry(hid.clone()).or_default();
        if let Some(ts) = cutoff {
            prune_deque(bucket, ts);
        }
        bucket.push_back(now);
    }

    pub(crate) fn check_register_allowed(&mut self, ip: IpAddr, now: Instant) -> bool {
        let Some(bucket) = self.register_failures_by_ip.get_mut(&ip) else {
            return true;
        };
        if let Some(cutoff) = cutoff_for(now, self.config.window) {
            prune_deque(bucket, cutoff);
        }
        bucket.len() < self.config.register_failures_per_ip_per_min as usize
    }

    pub(crate) fn record_register_failure(&mut self, ip: IpAddr, now: Instant) {
        if let Some(cutoff) = cutoff_for(now, self.config.window) {
            prune_map(&mut self.register_failures_by_ip, cutoff);
        }
        let bucket = self.register_failures_by_ip.entry(ip).or_default();
        if let Some(cutoff) = cutoff_for(now, self.config.window) {
            prune_deque(bucket, cutoff);
        }
        bucket.push_back(now);
    }
}
