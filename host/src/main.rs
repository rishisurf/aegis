//! Aegis Edge Firewall - Production Proxy with Hot-Reload
//!
//! Features:
//! - Reverse proxy to upstream (Express, etc.)
//! - Stateful rate limiting
//! - Hot-reloadable WASM rules
//! - Microsecond-level decisions
//! - Fail-closed security

mod bench;
mod engine;
mod state;

use clap::Parser;
use common::{flags, HttpMethod, RequestMeta};
use engine::{EngineConfig, FilterEngine};
use state::{FirewallState, StateConfig};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::signal::unix::{signal, SignalKind};
use tracing::{debug, error, info, warn};

/// Aegis Edge Firewall
#[derive(Parser, Debug)]
#[command(name = "aegis")]
#[command(about = "Cloudflare-style edge firewall with WASM policy engine")]
#[command(version)]
struct Args {
    /// Path to the WASM filter module
    #[arg(short, long, default_value = "filter.wasm")]
    filter: PathBuf,
    
    /// Address to bind the proxy
    #[arg(short, long, default_value = "127.0.0.1:8080")]
    bind: SocketAddr,
    
    /// Upstream server to proxy to (e.g., 127.0.0.1:3001)
    #[arg(short, long)]
    upstream: Option<SocketAddr>,
    
    /// Run in benchmark mode
    #[arg(short = 'B', long)]
    benchmark: bool,
    
    /// Number of benchmark iterations
    #[arg(long, default_value = "100000")]
    iterations: usize,
    
    /// Rate limit threshold (requests per minute)
    #[arg(long, default_value = "100")]
    rate_limit: u32,
    
    /// Enable verbose logging
    #[arg(short, long)]
    verbose: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    
    // Initialize logging
    let log_level = if args.verbose { "debug" } else { "info" };
    tracing_subscriber::fmt()
        .with_env_filter(log_level)
        .with_target(false)
        .init();
    
    info!("╔══════════════════════════════════════════════════════════════════╗");
    info!("║                    Aegis Edge Firewall                           ║");
    info!("╚══════════════════════════════════════════════════════════════════╝");
    
    // Initialize firewall state
    let state_config = StateConfig {
        rate_limit_threshold: args.rate_limit,
        rate_limit_window: Duration::from_secs(60),
        ban_duration: Duration::from_secs(300),
        ..Default::default()
    };
    let firewall_state = Arc::new(FirewallState::new(state_config));
    
    // Initialize filter engine
    info!("Loading WASM filter from: {:?}", args.filter);
    let compile_start = Instant::now();
    
    let engine_config = EngineConfig::default();
    let engine = Arc::new(FilterEngine::new(&args.filter, engine_config)?);
    
    info!("WASM filter compiled in {:.2}ms", compile_start.elapsed().as_secs_f64() * 1000.0);
    
    // Benchmark mode
    if args.benchmark {
        info!("Running benchmark with {} iterations...", args.iterations);
        let result = bench::run_stateful_benchmark(&engine, &firewall_state, args.iterations);
        bench::print_results(&result);
        return Ok(());
    }
    
    // Spawn hot-reload signal handler
    let engine_reload = engine.clone();
    let filter_path = args.filter.clone();
    let state_reload = firewall_state.clone();
    tokio::spawn(async move {
        let mut sighup = signal(SignalKind::hangup()).expect("Failed to listen for SIGHUP");
        loop {
            sighup.recv().await;
            info!("SIGHUP received - hot-reloading WASM filter...");
            match engine_reload.hot_reload(&filter_path) {
                Ok(()) => {
                    state_reload.increment_rule_version();
                    info!("Hot-reload complete! Rule version: {}", state_reload.rule_version());
                }
                Err(e) => {
                    error!("Hot-reload failed: {} - continuing with old rules", e);
                }
            }
        }
    });
    
    // Spawn state cleanup task
    let state_cleanup = firewall_state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        loop {
            interval.tick().await;
            state_cleanup.evict_expired();
        }
    });
    
    // Start server
    let upstream = args.upstream;
    info!("Starting proxy on {}", args.bind);
    if let Some(up) = upstream {
        info!("Proxying to upstream: {}", up);
    } else {
        info!("No upstream configured - running in demo mode");
    }
    info!("Send SIGHUP to hot-reload WASM filter");
    
    let listener = TcpListener::bind(args.bind).await?;
    info!("Ready to accept connections");
    
    loop {
        match listener.accept().await {
            Ok((stream, addr)) => {
                let engine = engine.clone();
                let state = firewall_state.clone();
                
                tokio::spawn(async move {
                    if let Err(e) = handle_connection(stream, addr, &engine, &state, upstream).await {
                        debug!("Connection error: {}", e);
                    }
                });
            }
            Err(e) => {
                error!("Accept error: {}", e);
            }
        }
    }
}

/// Handle a single connection with proxy support
async fn handle_connection(
    mut client: TcpStream,
    addr: SocketAddr,
    engine: &FilterEngine,
    state: &FirewallState,
    upstream: Option<SocketAddr>,
) -> anyhow::Result<()> {
    let start = Instant::now();
    
    // Extract source IP
    let src_ip = match addr.ip() {
        std::net::IpAddr::V4(ip) => ip,
        std::net::IpAddr::V6(_) => Ipv4Addr::new(0, 0, 0, 0),
    };
    
    // Read request
    let mut reader = BufReader::new(&mut client);
    let mut request_line = String::with_capacity(256);
    reader.read_line(&mut request_line).await?;
    
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return send_error(&mut client, 400, "Bad Request").await;
    }
    
    let method_str = parts[0];
    let path = parts[1];
    
    // Read headers
    let mut headers = Vec::new();
    let mut has_host = false;
    let mut suspicious_ua = false;
    let mut content_length = 0u32;
    
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 || line.trim().is_empty() {
            break;
        }
        
        let lower = line.to_lowercase();
        if lower.starts_with("host:") {
            has_host = true;
        }
        if lower.starts_with("user-agent:") {
            let ua = &lower[11..];
            if ua.trim().is_empty() {
                suspicious_ua = true;
            }
        }
        if lower.starts_with("content-length:") {
            content_length = lower[15..].trim().parse().unwrap_or(0);
        }
        
        headers.push(line);
        
        if headers.len() > 100 {
            return send_error(&mut client, 431, "Too Many Headers").await;
        }
    }
    
    // Build request metadata
    let method = match method_str {
        "GET" => HttpMethod::Get,
        "POST" => HttpMethod::Post,
        "PUT" => HttpMethod::Put,
        "DELETE" => HttpMethod::Delete,
        "PATCH" => HttpMethod::Patch,
        "HEAD" => HttpMethod::Head,
        "OPTIONS" => HttpMethod::Options,
        _ => HttpMethod::Unknown,
    };
    
    let path_hash = fnv1a_hash(path.as_bytes());
    
    let mut flags_byte: u8 = 0;
    if suspicious_ua {
        flags_byte |= 1 << flags::SUSPICIOUS_UA;
    }
    if !has_host {
        flags_byte |= 1 << flags::MISSING_HOST;
    }
    
    let meta = RequestMeta {
        src_ip: src_ip.octets(),
        dst_ip: [127, 0, 0, 1],
        src_port: addr.port(),
        dst_port: 8080,
        method: method as u8,
        flags: flags_byte,
        _padding: 0,
        path_hash,
        content_length,
    };
    
    // Get state for this IP
    let shared_state = state.get_shared_state();
    let ip_state = state.get_ip_state(src_ip);
    
    // Invoke WASM filter
    let filter_start = Instant::now();
    let verdict = engine.filter(&shared_state, &meta, &ip_state);
    let filter_time = filter_start.elapsed();
    
    let total_time = start.elapsed();
    
    debug!(
        "{}:{} {} {} → {:?} in {:?}",
        src_ip, addr.port(), method_str, path, verdict, filter_time
    );
    
    // Update state based on decision
    let blocked = verdict == common::Verdict::Block;
    let should_ban = blocked && ip_state.request_count > shared_state.rate_limit_threshold;
    state.update_after_decision(src_ip, blocked, should_ban);
    
    // Enforce verdict
    match verdict {
        common::Verdict::Allow => {
            if let Some(upstream_addr) = upstream {
                // Proxy to upstream
                proxy_request(&mut client, upstream_addr, &request_line, &headers, src_ip).await
            } else {
                // Demo mode - return timing info
                let body = format!(
                    "✓ Request ALLOWED\n\nTiming:\n  WASM filter: {:?}\n  Total: {:?}\n",
                    filter_time, total_time
                );
                send_response(&mut client, 200, "OK", &body).await
            }
        }
        common::Verdict::Block => {
            let body = format!(
                "✗ Request BLOCKED by firewall\n\nReason: Policy violation\nIP: {}\n",
                src_ip
            );
            send_response(&mut client, 403, "Forbidden", &body).await
        }
    }
}

/// Proxy request to upstream server
async fn proxy_request(
    client: &mut TcpStream,
    upstream_addr: SocketAddr,
    request_line: &str,
    headers: &[String],
    client_ip: Ipv4Addr,
) -> anyhow::Result<()> {
    // Connect to upstream with timeout
    let upstream = match tokio::time::timeout(
        Duration::from_secs(5),
        TcpStream::connect(upstream_addr),
    ).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            error!("Failed to connect to upstream {}: {}", upstream_addr, e);
            return send_error(client, 502, "Bad Gateway").await;
        }
        Err(_) => {
            error!("Timeout connecting to upstream {}", upstream_addr);
            return send_error(client, 504, "Gateway Timeout").await;
        }
    };
    
    let (mut upstream_read, mut upstream_write) = upstream.into_split();
    
    // Forward request line and headers to upstream
    upstream_write.write_all(request_line.as_bytes()).await?;
    
    // Add X-Forwarded-For header with the real client IP
    upstream_write.write_all(format!("X-Forwarded-For: {}\r\n", client_ip).as_bytes()).await?;
    upstream_write.write_all(format!("X-Real-IP: {}\r\n", client_ip).as_bytes()).await?;
    
    for header in headers {
        upstream_write.write_all(header.as_bytes()).await?;
    }
    upstream_write.write_all(b"\r\n").await?;
    
    // Split client for bidirectional copy
    let (mut client_read, mut client_write) = client.split();
    
    // Copy response from upstream to client
    // Use a timeout to prevent hanging forever
    let copy_result = tokio::time::timeout(
        Duration::from_secs(30),
        tokio::io::copy(&mut upstream_read, &mut client_write),
    ).await;
    
    match copy_result {
        Ok(Ok(bytes)) => {
            debug!("Proxied {} bytes from upstream", bytes);
        }
        Ok(Err(e)) => {
            debug!("Proxy copy error: {}", e);
        }
        Err(_) => {
            debug!("Proxy timeout");
        }
    }
    
    Ok(())
}

async fn send_error(stream: &mut TcpStream, code: u16, reason: &str) -> anyhow::Result<()> {
    let response = format!(
        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        code, reason, reason.len(), reason
    );
    stream.write_all(response.as_bytes()).await?;
    Ok(())
}

async fn send_response(stream: &mut TcpStream, code: u16, reason: &str, body: &str) -> anyhow::Result<()> {
    let response = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        code, reason, body.len(), body
    );
    stream.write_all(response.as_bytes()).await?;
    Ok(())
}

#[inline]
fn fnv1a_hash(data: &[u8]) -> u32 {
    const FNV_OFFSET: u32 = 2166136261;
    const FNV_PRIME: u32 = 16777619;
    
    let mut hash = FNV_OFFSET;
    for byte in data {
        hash ^= *byte as u32;
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

// =============================================================================
// XDP/eBPF INTEGRATION POINTS (ARCHITECTURE NOTES)
// =============================================================================
//
// This implementation is user-space only. Future kernel fast-path:
//
// 1. XDP ATTACHMENT:
//    - Attach XDP program to ingress interface
//    - Check IP against shared blocklist (BPF_MAP_TYPE_HASH)
//    - XDP_DROP for blocked IPs (kernel bypass)
//    - XDP_PASS for complex decisions (user-space WASM)
//
// 2. BPF MAP SHARING:
//    - /sys/fs/bpf/aegis/blocked_ips (pinned map)
//    - User-space writes IPs after WASM decision
//    - XDP reads and drops at line rate
//
// 3. RATE LIMITING IN XDP:
//    - Per-CPU token bucket (BPF_MAP_TYPE_PERCPU_HASH)
//    - Coarse-grained rate limiting in kernel
//    - Fine-grained sliding window in user-space
//
// 4. TC INTEGRATION:
//    - TC ingress for connection tracking
//    - TC egress for response modification
//
// This layered approach:
// - XDP: Simple rules at line rate (1Gbps+)
// - User-space: Complex WASM policy engine
// - Best of both worlds
