//! WASM Firewall Filter Module - Stateful Edition
//!
//! Reads shared state from host memory to make decisions.
//! Pure evaluation - never mutates state.
//!
//! MEMORY LAYOUT (read by filter):
//! - Offset 0:   SharedState (128 bytes) - global config, timestamps
//! - Offset 128: RequestMeta (24 bytes)  - per-request data
//! - Offset 152: IPState (64 bytes)      - per-IP rate/ban state

#![no_std]
#![no_main]

use common::{
    flags, ip_flags, HttpMethod, IPState, RequestMeta, SharedState, Verdict,
    IP_STATE_OFFSET, REQUEST_META_OFFSET, SHARED_STATE_OFFSET,
};

// WASM memory is provided by the runtime
// Host writes data before calling filter()

/// Main filter entry point.
///
/// Reads state from linear memory and returns verdict.
/// No arguments - all data comes from shared memory.
///
/// # Returns
/// * `0` (ALLOW) - Request should proceed
/// * `1` (BLOCK) - Request should be rejected
#[no_mangle]
#[inline(never)]
pub extern "C" fn filter() -> u32 {
    // Read structures from linear memory
    // SAFETY: Host guarantees valid data at these offsets
    let shared: &SharedState = unsafe { 
        &*(SHARED_STATE_OFFSET as *const SharedState) 
    };
    let meta: &RequestMeta = unsafe { 
        &*(REQUEST_META_OFFSET as *const RequestMeta) 
    };
    let ip_state: &IPState = unsafe { 
        &*(IP_STATE_OFFSET as *const IPState) 
    };
    
    // =========================================================================
    // RULE EVALUATION ORDER (ordered by likelihood and cost)
    // =========================================================================
    
    // -------------------------------------------------------------------------
    // RULE 0: Check permanent blocklist/allowlist (O(1))
    // -------------------------------------------------------------------------
    if (ip_state.flags & (1 << ip_flags::BLOCKLISTED)) != 0 {
        return Verdict::Block as u32;
    }
    
    if (ip_state.flags & (1 << ip_flags::ALLOWLISTED)) != 0 {
        return Verdict::Allow as u32;
    }
    
    // -------------------------------------------------------------------------
    // RULE 1: Check if IP is currently banned (time-based)
    // -------------------------------------------------------------------------
    if ip_state.is_banned(shared.current_timestamp_ms) {
        return Verdict::Block as u32;
    }
    
    // -------------------------------------------------------------------------
    // RULE 2: Rate limiting with sliding window
    // Uses sliding window count for more accurate rate limiting
    // -------------------------------------------------------------------------
    let rate_count = ip_state.sliding_window_count();
    if rate_count > shared.rate_limit_threshold {
        return Verdict::Block as u32;
    }
    
    // -------------------------------------------------------------------------
    // RULE 3: IP blocklist (known bad ranges)
    // -------------------------------------------------------------------------
    if is_blocked_ip(&meta.src_ip) {
        return Verdict::Block as u32;
    }
    
    // -------------------------------------------------------------------------
    // RULE 4: Request flags (pre-computed by host)
    // -------------------------------------------------------------------------
    if meta.has_flag(flags::SUSPICIOUS_UA) {
        return Verdict::Block as u32;
    }
    
    if meta.has_flag(flags::MISSING_HOST) {
        return Verdict::Block as u32;
    }
    
    if meta.has_flag(flags::OVERSIZED_HEADERS) {
        return Verdict::Block as u32;
    }
    
    if meta.has_flag(flags::BAD_PATH) {
        return Verdict::Block as u32;
    }
    
    // -------------------------------------------------------------------------
    // RULE 5: Path hash blocklist
    // -------------------------------------------------------------------------
    if is_blocked_path_hash(meta.path_hash) {
        return Verdict::Block as u32;
    }
    
    // -------------------------------------------------------------------------
    // RULE 6: Method-based restrictions
    // -------------------------------------------------------------------------
    let method = HttpMethod::from(meta.method);
    if matches!(method, HttpMethod::Delete | HttpMethod::Put | HttpMethod::Patch) {
        // Only allow mutating methods on API port
        if meta.dst_port != 8443 && meta.dst_port != 3001 {
            return Verdict::Block as u32;
        }
    }
    
    // -------------------------------------------------------------------------
    // RULE 7: Private IP ranges (security check)
    // -------------------------------------------------------------------------
    if is_private_ip(&meta.src_ip) {
        // Allow private IPs only if flagged as internal
        if (ip_state.flags & (1 << ip_flags::ALLOWLISTED)) == 0 {
            return Verdict::Block as u32;
        }
    }
    
    // -------------------------------------------------------------------------
    // RULE 8: Large request body check (DoS protection)
    // -------------------------------------------------------------------------
    if meta.content_length > 10 * 1024 * 1024 {
        // Block requests > 10MB
        return Verdict::Block as u32;
    }
    
    // =========================================================================
    // DEFAULT: ALLOW
    // =========================================================================
    Verdict::Allow as u32
}

// =============================================================================
// HELPER FUNCTIONS
// =============================================================================

#[inline(always)]
fn is_blocked_ip(ip: &[u8; 4]) -> bool {
    // Invalid source
    if ip == &[0, 0, 0, 0] {
        return true;
    }
    
    // TEST-NET-1 (documentation range)
    if ip == &[192, 0, 2, 1] {
        return true;
    }
    
    false
}

#[inline(always)]
fn is_blocked_path_hash(hash: u32) -> bool {
    // Pre-computed FNV-1a hashes of known bad paths
    const BLOCKED_HASHES: [u32; 12] = [
        0x6b89_5d25,  // /etc/passwd
        0x9e37_79b9,  // /../../../
        0x1c2d_8a3f,  // /wp-admin
        0x3a45_bc12,  // /.env
        0x5f6e_2d91,  // /phpmyadmin
        0x8b2c_4e73,  // /admin
        0xa1d3_9f84,  // /config.php
        0xc4e5_1b26,  // /.git/config
        0xd5f8_2a47,  // /wp-login.php
        0xe6a9_3b58,  // /xmlrpc.php
        0xf7ba_4c69,  // /wp-content
        0x0acb_5d7a,  // /.aws/credentials
    ];
    
    let mut i = 0;
    while i < BLOCKED_HASHES.len() {
        if BLOCKED_HASHES[i] == hash {
            return true;
        }
        i += 1;
    }
    
    false
}

#[inline(always)]
fn is_private_ip(ip: &[u8; 4]) -> bool {
    match ip[0] {
        10 => true,
        172 => (ip[1] >= 16) && (ip[1] <= 31),
        192 => ip[1] == 168,
        169 => ip[1] == 254,
        224..=255 => true,
        _ => false,
    }
}

// =============================================================================
// PANIC HANDLER (required for no_std)
// =============================================================================

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}
