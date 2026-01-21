# Aegis Edge Firewall

A minimal Cloudflare-style edge firewall using Rust and WASM that makes ALLOW/BLOCK decisions in microseconds.

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        Edge Proxy (Rust)                        │
├─────────────────────────────────────────────────────────────────┤
│  TCP/HTTP Listener (tokio) → Metadata Extraction → WASM Call    │
│                                    ↓                            │
│                    ┌────────────────────────┐                   │
│                    │  WASM Filter Module    │                   │
│                    │  filter(ptr) → u32     │                   │
│                    │  0=ALLOW, 1=BLOCK      │                   │
│                    └────────────────────────┘                   │
└─────────────────────────────────────────────────────────────────┘
```

### Key Design Decisions

1. **tokio** for async runtime - mature ecosystem, excellent for network I/O
2. **Pre-compiled WASM** module loaded once at startup
3. **Zero-copy metadata** via WASM linear memory with `#[repr(C)]` structs
4. **Instance caching** to avoid per-request instantiation overhead

## Project Structure

```
aegis/
├── Cargo.toml              # Workspace manifest
├── common/                 # Shared types (host + WASM)
│   ├── Cargo.toml
│   └── src/lib.rs          # #[repr(C)] RequestMeta
├── filter/                 # WASM filter module
│   ├── Cargo.toml
│   └── src/lib.rs          # filter() export
├── host/                   # Edge proxy
│   ├── Cargo.toml
│   ├── src/
│   │   ├── main.rs         # Entry point, TCP listener
│   │   ├── engine.rs       # Wasmtime integration
│   │   └── bench.rs        # Benchmarking utilities
│   └── benches/
│       └── filter_bench.rs # Criterion benchmarks
└── README.md
```

## Prerequisites

```bash
# Install Rust
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

# Add WASM target
rustup target add wasm32-wasip1

# Verify
rustc --version
rustup target list --installed | grep wasip1
```

## Build

```bash
# Build the WASM filter
cargo build -p filter --target wasm32-wasip1 --release

# Copy to expected location
cp target/wasm32-wasip1/release/filter.wasm .

# Build the host proxy
cargo build -p host --release
```

## Run Benchmarks

```bash
# Quick benchmark (100k iterations)
./target/release/aegis --benchmark

# Comprehensive benchmark (multiple patterns)
./target/release/aegis --benchmark --comprehensive

# More iterations
./target/release/aegis --benchmark --iterations 1000000

# Criterion benchmarks (more detailed)
cargo bench -p host
```

## Run Server

```bash
# Start the server
./target/release/aegis --filter filter.wasm --bind 127.0.0.1:8080

# With verbose logging
./target/release/aegis -v

# Test with curl
curl http://localhost:8080/test
```

## Expected Benchmark Results

```
╔══════════════════════════════════════════════════════════════════╗
║           WASM Filter Benchmark Results                          ║
╠══════════════════════════════════════════════════════════════════╣
║  Iterations:        100000                                       
║  Total Time:          45.23 ms                                   
║                                                                  
║  Latency Percentiles:                                            
║    p50:                0.35 µs                                   
║    p95:                0.52 µs                                   
║    p99:                0.89 µs                                   
║    p99.9:              2.31 µs                                   
║                                                                  
║  Target: WASM ≤10µs   ✓ PASS                                     
║  Target: E2E  ≤20µs   ✓ PASS                                     
╚══════════════════════════════════════════════════════════════════╝
```

## Performance Optimization Details

### Zero-Copy Metadata Passing

The `RequestMeta` struct is exactly 24 bytes with explicit `#[repr(C)]` layout:

```rust
#[repr(C, align(8))]
pub struct RequestMeta {
    pub src_ip: [u8; 4],      // Offset 0
    pub dst_ip: [u8; 4],      // Offset 4
    pub src_port: u16,        // Offset 8
    pub dst_port: u16,        // Offset 10
    pub method: u8,           // Offset 12
    pub flags: u8,            // Offset 13
    pub _padding: u16,        // Offset 14
    pub path_hash: u32,       // Offset 16
    pub rate_count: u32,      // Offset 20
}                             // Total: 24 bytes
```

### WASM Module Optimization

- Compiled with `opt-level = 3` and LTO
- `#![no_std]` to eliminate runtime overhead
- No heap allocations in hot path
- Rules ordered by likelihood (common rejects first)

### Wasmtime Configuration

- Cranelift with `OptLevel::Speed`
- Epoch interruption for timeout protection
- Pre-compilation at startup
- Instance caching for reuse

## XDP/eBPF Integration Points

This implementation is user-space only. Future kernel fast-path would attach:

```
      NIC
       │
       ▼
┌─────────────────┐
│   XDP Program   │ ← eBPF: IP blocklist, rate limit
│   (kernel)      │    Before packets reach user space
└────────┬────────┘
         │ XDP_PASS
         ▼
┌─────────────────┐
│  User Space     │ ← This implementation (WASM policy)
│  (aegis)        │    Complex rules, ML inference
└────────┬────────┘
         │ (updates blocklist)
         ▼
┌─────────────────┐
│  BPF Maps       │ ← Shared state
│  - blocked_ips  │
│  - rate_bucket  │
└─────────────────┘
```

### Files to add for XDP:

- `/bpf/xdp_filter.c` - XDP program (C, compiled to BPF)
- `/host/src/bpf.rs` - BPF map management
- `/host/src/sync.rs` - User ↔ kernel synchronization

## Verdict Contract

| Return | Meaning |
|--------|---------|
| 0      | ALLOW   |
| 1      | BLOCK   |

## Filter Rules

The WASM filter implements these rules (in order of evaluation):

1. **Rate Limiting**: Block if `rate_count > 100`
2. **IP Blocklist**: Block loopback, 0.0.0.0, known-bad IPs
3. **Suspicious Flags**: Block bad User-Agent, missing Host header
4. **Path Hash Blocklist**: Block known malicious paths
5. **Method Restrictions**: Block PUT/DELETE/PATCH on non-API ports
6. **Private IPs**: Block RFC1918 source addresses

## Hot-Reload Support

The WASM module can be hot-reloaded without restarting the proxy:

1. Compile new filter: `cargo build -p filter --target wasm32-wasi --release`
2. Replace `filter.wasm` file
3. Send SIGHUP to the process (not implemented yet)

## License

MIT
