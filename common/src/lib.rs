//! Common types shared between host proxy and WASM filter.
//!
//! CRITICAL: All types here are used across the WASM boundary.
//! They MUST be:
//! - `#[repr(C)]` for predictable memory layout
//! - Fixed-size (no pointers, no heap allocations)
//! - Cache-line friendly (≤64 bytes)
//!
//! NOTE: This crate uses only `core` types (no std library types)
//! to ensure compatibility with both std and no_std environments.

// When std feature is disabled (WASM), use no_std
#![cfg_attr(not(feature = "std"), no_std)]

/// Verdict returned by the WASM filter.
///
/// Using u32 for WASM ABI compatibility (wasm32 native word size).
/// This avoids any ABI translation overhead.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Allow the request to proceed
    Allow = 0,
    /// Block the request immediately
    Block = 1,
}

impl From<u32> for Verdict {
    #[inline(always)]
    fn from(v: u32) -> Self {
        match v {
            0 => Verdict::Allow,
            _ => Verdict::Block,
        }
    }
}

impl From<Verdict> for u32 {
    #[inline(always)]
    fn from(v: Verdict) -> u32 {
        v as u32
    }
}

/// HTTP method encoded as single byte for minimal memory footprint.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpMethod {
    Get = 0,
    Post = 1,
    Put = 2,
    Delete = 3,
    Patch = 4,
    Head = 5,
    Options = 6,
    Unknown = 255,
}

impl From<u8> for HttpMethod {
    #[inline(always)]
    fn from(v: u8) -> Self {
        match v {
            0 => HttpMethod::Get,
            1 => HttpMethod::Post,
            2 => HttpMethod::Put,
            3 => HttpMethod::Delete,
            4 => HttpMethod::Patch,
            5 => HttpMethod::Head,
            6 => HttpMethod::Options,
            _ => HttpMethod::Unknown,
        }
    }
}

// =============================================================================
// SHARED MEMORY LAYOUT
// =============================================================================
//
// The WASM linear memory is structured as follows:
//
// ┌─────────────────────────────────────────────────────────────────────┐
// │ Offset 0-127: SharedState (128 bytes)                               │
// │   - Global config, timestamps, rule version                         │
// ├─────────────────────────────────────────────────────────────────────┤
// │ Offset 128-151: RequestMeta (24 bytes)                              │
// │   - Per-request metadata written by host before filter() call       │
// ├─────────────────────────────────────────────────────────────────────┤
// │ Offset 152-215: IPState (64 bytes)                                  │
// │   - Per-IP state: rate counters, ban status, sliding window         │
// ├─────────────────────────────────────────────────────────────────────┤
// │ Offset 216+: Reserved for future use                                │
// └─────────────────────────────────────────────────────────────────────┘
//
// OWNERSHIP MODEL:
// - Host WRITES to all regions before calling filter()
// - WASM only READS from shared memory
// - WASM never mutates state (pure evaluation)
// - Host updates state AFTER filter() returns
//

/// Memory offsets for shared regions
pub const SHARED_STATE_OFFSET: u32 = 0;
pub const SHARED_STATE_SIZE: u32 = 128;

pub const REQUEST_META_OFFSET: u32 = 128;
pub const REQUEST_META_SIZE: u32 = 24;

pub const IP_STATE_OFFSET: u32 = 152;
pub const IP_STATE_SIZE: u32 = 64;

/// Legacy alias for backward compatibility
pub const META_OFFSET: u32 = REQUEST_META_OFFSET;

/// Global shared state between host and WASM.
///
/// This contains configuration and timestamps that the WASM filter
/// can read but never write. The host updates this before each call.
///
/// MEMORY LAYOUT (128 bytes):
/// ```text
/// Offset  Size  Field
/// 0       8     current_timestamp_ms (epoch millis)
/// 8       4     rule_version (incremented on hot-reload)
/// 12      4     rate_limit_threshold (requests per window)
/// 16      4     rate_limit_window_ms (window duration)
/// 20      4     ban_duration_ms (temporary ban duration)
/// 24      4     flags (global flags)
/// 28      100   _reserved
/// ```
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug)]
pub struct SharedState {
    /// Current timestamp in milliseconds since epoch
    /// Updated by host before each filter() call
    pub current_timestamp_ms: u64,
    
    /// Rule version - incremented when WASM is hot-reloaded
    /// WASM can use this to detect config changes
    pub rule_version: u32,
    
    /// Rate limit: max requests per window
    pub rate_limit_threshold: u32,
    
    /// Rate limit: window duration in milliseconds
    pub rate_limit_window_ms: u32,
    
    /// Temporary ban duration in milliseconds
    pub ban_duration_ms: u32,
    
    /// Global flags bitfield
    pub flags: u32,
    
    /// Reserved for future use
    pub _reserved: [u8; 100],
}

impl SharedState {
    const _SIZE_CHECK: () = assert!(core::mem::size_of::<Self>() == 128);
    
    pub const fn new() -> Self {
        Self {
            current_timestamp_ms: 0,
            rule_version: 1,
            rate_limit_threshold: 100,
            rate_limit_window_ms: 60_000, // 1 minute
            ban_duration_ms: 300_000,     // 5 minutes
            flags: 0,
            _reserved: [0; 100],
        }
    }
}

impl Default for SharedState {
    fn default() -> Self {
        Self::new()
    }
}

/// Request metadata passed to the WASM filter.
///
/// MEMORY LAYOUT (24 bytes, aligned to 8 bytes):
/// ```text
/// Offset  Size  Field
/// 0       4     src_ip (IPv4 packed)
/// 4       4     dst_ip (IPv4 packed)  
/// 8       2     src_port
/// 10      2     dst_port
/// 12      1     method (HttpMethod)
/// 13      1     flags (bitfield)
/// 14      2     _padding
/// 16      4     path_hash (FNV-1a)
/// 20      4     content_length
/// ```
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug)]
pub struct RequestMeta {
    /// Source IPv4 address (network byte order)
    pub src_ip: [u8; 4],
    
    /// Destination IPv4 address (network byte order)
    pub dst_ip: [u8; 4],
    
    /// Source port
    pub src_port: u16,
    
    /// Destination port (typically 80 or 443)
    pub dst_port: u16,
    
    /// HTTP method (encoded as u8)
    pub method: u8,
    
    /// Flags bitfield:
    /// - bit 0: suspicious User-Agent
    /// - bit 1: missing Host header
    /// - bit 2: oversized headers
    /// - bit 3: known bad path pattern
    /// - bit 4: TLS client cert invalid
    /// - bit 5-7: reserved
    pub flags: u8,
    
    /// Padding for alignment
    pub _padding: u16,
    
    /// Pre-computed hash of request path (FNV-1a)
    pub path_hash: u32,
    
    /// Content-Length header value (0 if not present)
    pub content_length: u32,
}

impl RequestMeta {
    const _SIZE_CHECK: () = assert!(core::mem::size_of::<Self>() == 24);
    const _ALIGN_CHECK: () = assert!(core::mem::align_of::<Self>() == 8);
    
    #[inline(always)]
    pub const fn new() -> Self {
        Self {
            src_ip: [0; 4],
            dst_ip: [0; 4],
            src_port: 0,
            dst_port: 0,
            method: 0,
            flags: 0,
            _padding: 0,
            path_hash: 0,
            content_length: 0,
        }
    }
    
    #[inline(always)]
    pub const fn has_flag(&self, bit: u8) -> bool {
        (self.flags & (1 << bit)) != 0
    }
}

impl Default for RequestMeta {
    fn default() -> Self {
        Self::new()
    }
}

/// Per-IP state maintained by the host.
///
/// This is written to WASM memory before each filter() call.
/// WASM reads this to make stateful decisions but never writes.
///
/// MEMORY LAYOUT (64 bytes):
/// ```text
/// Offset  Size  Field
/// 0       4     request_count (in current window)
/// 4       4     window_start_ms (lower 32 bits)
/// 8       4     window_start_ms_high (upper 32 bits)
/// 12      4     ban_until_ms (lower 32 bits)
/// 16      4     ban_until_ms_high (upper 32 bits)
/// 20      4     total_requests (lifetime)
/// 24      4     total_blocked (lifetime)
/// 28      4     flags (per-IP flags)
/// 32      8     sliding_window[0] (bucket 0: count + timestamp)
/// 40      8     sliding_window[1] (bucket 1)
/// 48      8     sliding_window[2] (bucket 2)
/// 56      8     sliding_window[3] (bucket 3)
/// ```
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug)]
pub struct IPState {
    /// Requests in current time window
    pub request_count: u32,
    
    /// Window start timestamp (lower 32 bits)
    pub window_start_ms: u32,
    
    /// Window start timestamp (upper 32 bits)
    pub window_start_ms_high: u32,
    
    /// Ban expiry timestamp (lower 32 bits), 0 = not banned
    pub ban_until_ms: u32,
    
    /// Ban expiry timestamp (upper 32 bits)
    pub ban_until_ms_high: u32,
    
    /// Total lifetime requests from this IP
    pub total_requests: u32,
    
    /// Total lifetime blocked requests from this IP
    pub total_blocked: u32,
    
    /// Per-IP flags
    pub flags: u32,
    
    /// Sliding window buckets (4 buckets for finer granularity)
    /// Each bucket: lower 32 bits = count, upper 32 bits = bucket timestamp
    pub sliding_window: [u64; 4],
}

impl IPState {
    const _SIZE_CHECK: () = assert!(core::mem::size_of::<Self>() == 64);
    
    pub const fn new() -> Self {
        Self {
            request_count: 0,
            window_start_ms: 0,
            window_start_ms_high: 0,
            ban_until_ms: 0,
            ban_until_ms_high: 0,
            total_requests: 0,
            total_blocked: 0,
            flags: 0,
            sliding_window: [0; 4],
        }
    }
    
    /// Reconstruct 64-bit window start timestamp
    #[inline(always)]
    pub const fn window_start(&self) -> u64 {
        ((self.window_start_ms_high as u64) << 32) | (self.window_start_ms as u64)
    }
    
    /// Reconstruct 64-bit ban expiry timestamp
    #[inline(always)]
    pub const fn ban_until(&self) -> u64 {
        ((self.ban_until_ms_high as u64) << 32) | (self.ban_until_ms as u64)
    }
    
    /// Check if IP is currently banned
    #[inline(always)]
    pub fn is_banned(&self, current_timestamp_ms: u64) -> bool {
        let ban_until = self.ban_until();
        ban_until > 0 && current_timestamp_ms < ban_until
    }
    
    /// Get total count from sliding window buckets
    #[inline(always)]
    pub fn sliding_window_count(&self) -> u32 {
        let mut total = 0u32;
        let mut i = 0;
        while i < 4 {
            total += (self.sliding_window[i] & 0xFFFF_FFFF) as u32;
            i += 1;
        }
        total
    }
}

impl Default for IPState {
    fn default() -> Self {
        Self::new()
    }
}

/// Flag bit constants for RequestMeta.flags
pub mod flags {
    pub const SUSPICIOUS_UA: u8 = 0;
    pub const MISSING_HOST: u8 = 1;
    pub const OVERSIZED_HEADERS: u8 = 2;
    pub const BAD_PATH: u8 = 3;
    pub const INVALID_CERT: u8 = 4;
}

/// Flag bit constants for IPState.flags
pub mod ip_flags {
    /// IP is on a permanent allowlist
    pub const ALLOWLISTED: u8 = 0;
    /// IP is on a permanent blocklist
    pub const BLOCKLISTED: u8 = 1;
    /// IP has been manually flagged for review
    pub const FLAGGED: u8 = 2;
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_struct_sizes() {
        assert_eq!(core::mem::size_of::<SharedState>(), 128);
        assert_eq!(core::mem::size_of::<RequestMeta>(), 24);
        assert_eq!(core::mem::size_of::<IPState>(), 64);
    }
    
    #[test]
    fn test_memory_layout() {
        // Ensure no overlap
        assert!(SHARED_STATE_OFFSET + SHARED_STATE_SIZE <= REQUEST_META_OFFSET);
        assert!(REQUEST_META_OFFSET + REQUEST_META_SIZE <= IP_STATE_OFFSET);
    }
}
