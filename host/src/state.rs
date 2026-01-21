//! Stateful Firewall State Management
//!
//! This module manages all state that the WASM filter evaluates:
//! - Per-IP rate limiting with sliding windows
//! - Temporary bans with expiry
//! - Request counters
//!
//! STATE OWNERSHIP MODEL:
//! - State lives in Rust (host), NOT in WASM
//! - WASM only READS state via shared memory
//! - Host UPDATES state AFTER filter() returns
//! - This ensures deterministic, reproducible WASM execution

use common::{IPState, SharedState};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Configuration for the firewall state manager
#[derive(Clone, Debug)]
pub struct StateConfig {
    /// Maximum requests per IP per window
    pub rate_limit_threshold: u32,
    
    /// Rate limit window duration
    pub rate_limit_window: Duration,
    
    /// Duration of temporary bans
    pub ban_duration: Duration,
    
    /// Number of sliding window buckets
    pub sliding_window_buckets: usize,
    
    /// Maximum number of IPs to track (LRU eviction after this)
    pub max_tracked_ips: usize,
}

impl Default for StateConfig {
    fn default() -> Self {
        Self {
            rate_limit_threshold: 100,
            rate_limit_window: Duration::from_secs(60),
            ban_duration: Duration::from_secs(300),
            sliding_window_buckets: 4,
            max_tracked_ips: 100_000,
        }
    }
}

/// Per-IP tracking entry (host-side, richer than IPState)
#[derive(Clone, Debug)]
struct IPEntry {
    /// Current window request count
    request_count: u32,
    
    /// Window start timestamp (ms)
    window_start_ms: u64,
    
    /// Ban expiry timestamp (ms), 0 = not banned
    ban_until_ms: u64,
    
    /// Lifetime request count
    total_requests: u64,
    
    /// Lifetime blocked count
    total_blocked: u64,
    
    /// Sliding window buckets: (count, bucket_start_ms)
    sliding_window: Vec<(u32, u64)>,
    
    /// Last access time for LRU eviction
    last_access_ms: u64,
    
    /// Flags
    flags: u32,
}

impl IPEntry {
    fn new(now_ms: u64, bucket_count: usize) -> Self {
        Self {
            request_count: 0,
            window_start_ms: now_ms,
            ban_until_ms: 0,
            total_requests: 0,
            total_blocked: 0,
            sliding_window: vec![(0, now_ms); bucket_count],
            last_access_ms: now_ms,
            flags: 0,
        }
    }
    
    /// Convert to IPState for WASM consumption
    fn to_ip_state(&self) -> IPState {
        let mut state = IPState::new();
        state.request_count = self.request_count;
        state.window_start_ms = (self.window_start_ms & 0xFFFF_FFFF) as u32;
        state.window_start_ms_high = (self.window_start_ms >> 32) as u32;
        state.ban_until_ms = (self.ban_until_ms & 0xFFFF_FFFF) as u32;
        state.ban_until_ms_high = (self.ban_until_ms >> 32) as u32;
        state.total_requests = self.total_requests as u32;
        state.total_blocked = self.total_blocked as u32;
        state.flags = self.flags;
        
        // Pack sliding window buckets
        for (i, (count, _ts)) in self.sliding_window.iter().enumerate().take(4) {
            state.sliding_window[i] = *count as u64;
        }
        
        state
    }
}

/// Firewall state manager.
///
/// Maintains per-IP state for rate limiting and bans.
/// Thread-safe via internal locking (or can be sharded for performance).
pub struct FirewallState {
    /// Per-IP state entries
    ip_state: parking_lot::RwLock<HashMap<Ipv4Addr, IPEntry>>,
    
    /// Configuration
    config: StateConfig,
    
    /// Global shared state
    shared_state: parking_lot::RwLock<SharedState>,
    
    /// Rule version (atomic for lock-free reads)
    rule_version: AtomicU32,
}

impl FirewallState {
    /// Create new firewall state manager
    pub fn new(config: StateConfig) -> Self {
        let mut shared = SharedState::new();
        shared.rate_limit_threshold = config.rate_limit_threshold;
        shared.rate_limit_window_ms = config.rate_limit_window.as_millis() as u32;
        shared.ban_duration_ms = config.ban_duration.as_millis() as u32;
        
        Self {
            ip_state: parking_lot::RwLock::new(HashMap::with_capacity(10_000)),
            config,
            shared_state: parking_lot::RwLock::new(shared),
            rule_version: AtomicU32::new(1),
        }
    }
    
    /// Get current timestamp in milliseconds
    #[inline(always)]
    fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64
    }
    
    /// Get shared state for WASM (updates timestamp)
    pub fn get_shared_state(&self) -> SharedState {
        let mut state = *self.shared_state.read();
        state.current_timestamp_ms = Self::now_ms();
        state.rule_version = self.rule_version.load(Ordering::Relaxed);
        state
    }
    
    /// Get or create IP state for a request
    ///
    /// This is called BEFORE the WASM filter runs.
    /// It increments counters and returns state for WASM to evaluate.
    pub fn get_ip_state(&self, ip: Ipv4Addr) -> IPState {
        let now_ms = Self::now_ms();
        let window_ms = self.config.rate_limit_window.as_millis() as u64;
        let bucket_duration_ms = window_ms / self.config.sliding_window_buckets as u64;
        
        // Fast path: read-only check
        {
            let state = self.ip_state.read();
            if let Some(entry) = state.get(&ip) {
                // Existing entry - check if window is still valid
                if now_ms - entry.window_start_ms < window_ms {
                    return entry.to_ip_state();
                }
            }
        }
        
        // Slow path: write to update/create entry
        let mut state = self.ip_state.write();
        
        // Double-check after acquiring write lock
        let entry = state.entry(ip).or_insert_with(|| {
            IPEntry::new(now_ms, self.config.sliding_window_buckets)
        });
        
        // Update sliding window
        let current_bucket = ((now_ms / bucket_duration_ms) % self.config.sliding_window_buckets as u64) as usize;
        let bucket_start = (now_ms / bucket_duration_ms) * bucket_duration_ms;
        
        // Check if we need to reset the bucket
        if entry.sliding_window[current_bucket].1 != bucket_start {
            entry.sliding_window[current_bucket] = (0, bucket_start);
        }
        
        // Increment counter (we're seeing this request)
        entry.sliding_window[current_bucket].0 += 1;
        entry.request_count = entry.sliding_window.iter().map(|(c, _)| c).sum();
        entry.total_requests += 1;
        entry.last_access_ms = now_ms;
        
        // Reset window if expired
        if now_ms - entry.window_start_ms >= window_ms {
            entry.window_start_ms = now_ms;
        }
        
        entry.to_ip_state()
    }
    
    /// Update IP state after filter decision
    ///
    /// Called AFTER the WASM filter returns.
    pub fn update_after_decision(&self, ip: Ipv4Addr, blocked: bool, should_ban: bool) {
        let now_ms = Self::now_ms();
        
        let mut state = self.ip_state.write();
        if let Some(entry) = state.get_mut(&ip) {
            if blocked {
                entry.total_blocked += 1;
            }
            
            if should_ban && entry.ban_until_ms == 0 {
                entry.ban_until_ms = now_ms + self.config.ban_duration.as_millis() as u64;
            }
        }
    }
    
    /// Manually ban an IP
    pub fn ban_ip(&self, ip: Ipv4Addr, duration: Duration) {
        let now_ms = Self::now_ms();
        let ban_until = now_ms + duration.as_millis() as u64;
        
        let mut state = self.ip_state.write();
        let entry = state.entry(ip).or_insert_with(|| {
            IPEntry::new(now_ms, self.config.sliding_window_buckets)
        });
        entry.ban_until_ms = ban_until;
    }
    
    /// Unban an IP
    pub fn unban_ip(&self, ip: Ipv4Addr) {
        let mut state = self.ip_state.write();
        if let Some(entry) = state.get_mut(&ip) {
            entry.ban_until_ms = 0;
        }
    }
    
    /// Increment rule version (called on hot-reload)
    pub fn increment_rule_version(&self) {
        self.rule_version.fetch_add(1, Ordering::Relaxed);
    }
    
    /// Get current rule version
    pub fn rule_version(&self) -> u32 {
        self.rule_version.load(Ordering::Relaxed)
    }
    
    /// Evict expired entries (call periodically)
    pub fn evict_expired(&self) {
        let now_ms = Self::now_ms();
        let max_age_ms = self.config.rate_limit_window.as_millis() as u64 * 10; // Keep 10x window
        
        let mut state = self.ip_state.write();
        state.retain(|_, entry| {
            now_ms - entry.last_access_ms < max_age_ms
        });
    }
    
    /// Get stats for monitoring
    pub fn stats(&self) -> StateStats {
        let state = self.ip_state.read();
        let now_ms = Self::now_ms();
        
        let mut banned_count = 0;
        for entry in state.values() {
            if entry.ban_until_ms > now_ms {
                banned_count += 1;
            }
        }
        
        StateStats {
            tracked_ips: state.len(),
            banned_ips: banned_count,
            rule_version: self.rule_version.load(Ordering::Relaxed),
        }
    }
}

/// Statistics for monitoring
#[derive(Clone, Debug)]
pub struct StateStats {
    pub tracked_ips: usize,
    pub banned_ips: usize,
    pub rule_version: u32,
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_rate_limiting() {
        let config = StateConfig {
            rate_limit_threshold: 5,
            rate_limit_window: Duration::from_secs(1),
            ..Default::default()
        };
        
        let state = FirewallState::new(config);
        let ip = Ipv4Addr::new(192, 168, 1, 1);
        
        // First request
        let ip_state = state.get_ip_state(ip);
        assert_eq!(ip_state.request_count, 1);
        
        // More requests
        for _ in 0..4 {
            state.get_ip_state(ip);
        }
        
        let ip_state = state.get_ip_state(ip);
        assert!(ip_state.request_count >= 5);
    }
}
