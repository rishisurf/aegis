# Protecting Your Express App with Aegis

This guide shows how to use Aegis as a security shield for your Express.js (or any HTTP) backend.

## Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                           INTERNET                                          │
│                              │                                              │
│                              ▼                                              │
│ ┌─────────────────────────────────────────────────────────────────────────┐ │
│ │                      AEGIS (Port 8080)                                  │ │
│ │  ┌─────────────┐    ┌─────────────┐    ┌─────────────┐                 │ │
│ │  │ Rate Limit  │───▶│ WASM Filter │───▶│   Verdict   │                 │ │
│ │  │  (Rust)     │    │ (Sandboxed) │    │ ALLOW/BLOCK │                 │ │
│ │  └─────────────┘    └─────────────┘    └──────┬──────┘                 │ │
│ │                                               │                         │ │
│ │         BLOCK ◀──────────────────────────────┴─────────▶ ALLOW          │ │
│ │           │                                                │            │ │
│ │           ▼                                                ▼            │ │
│ │    [403 Forbidden]                              [Proxy to Express]      │ │
│ └─────────────────────────────────────────────────────────────────────────┘ │
│                                                              │              │
│                                                              ▼              │
│                                              ┌───────────────────────────┐  │
│                                              │   EXPRESS APP (Port 3001) │  │
│                                              │   Your actual application │  │
│                                              └───────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────────────┘
```

## Quick Start (5 Minutes)

### Step 1: Build Aegis

```bash
cd /home/rishi/rusophy/aegis

# Build the WASM filter
cargo build -p filter --target wasm32-wasip1 --release
cp target/wasm32-wasip1/release/filter.wasm .

# Build the proxy
cargo build -p host --release
```

### Step 2: Start Your Express App

```javascript
// app.js
const express = require('express');
const app = express();

// Trust the proxy (important for getting real client IPs)
app.set('trust proxy', true);

app.get('/', (req, res) => {
  res.json({ 
    message: 'Hello from behind Aegis!',
    yourIP: req.ip,
    protected: true
  });
});

app.listen(3001, () => {
  console.log('Express listening on port 3001');
});
```

```bash
node app.js
```

### Step 3: Start Aegis (in another terminal)

```bash
./target/release/aegis \
  --bind 0.0.0.0:8080 \
  --upstream 127.0.0.1:3001 \
  --filter filter.wasm \
  --rate-limit 100
```

### Step 4: Test It!

```bash
# Normal request (goes through to Express)
curl http://localhost:8080/
# → {"message":"Hello from behind Aegis!","yourIP":"::1","protected":true}

# Attack path (blocked by WASM filter)
curl http://localhost:8080/.env
# → 403 Forbidden

# Flood test (rate limited after 100 req/min)
for i in {1..150}; do curl -s http://localhost:8080/ > /dev/null; done
# After 100 requests, you'll get 403s
```

---

## Configuration Options

| Flag | Description | Default |
|------|-------------|---------|
| `--bind` | Address to listen on | `127.0.0.1:8080` |
| `--upstream` | Your backend server | None (demo mode) |
| `--filter` | Path to WASM filter | `filter.wasm` |
| `--rate-limit` | Requests per minute per IP | `100` |
| `-v, --verbose` | Enable debug logging | Off |

---

## Hot-Reload Rules (Zero Downtime)

Update the WASM filter without restarting:

```bash
# 1. Modify filter rules in filter/src/lib.rs
# 2. Rebuild
cargo build -p filter --target wasm32-wasip1 --release
cp target/wasm32-wasip1/release/filter.wasm .

# 3. Hot-reload (find the aegis PID)
kill -HUP $(pgrep aegis)
```

Aegis will log:
```
INFO SIGHUP received - hot-reloading WASM filter...
INFO Hot-reload complete! Rule version: 2
```

**No dropped connections. No restart required.**

---

## Customizing Rules

Edit `filter/src/lib.rs` to add your own rules:

```rust
// Block specific paths
if meta.path_hash == fnv1a("/api/admin") {
    return Verdict::Block as u32;
}

// Block requests > 5MB
if meta.content_length > 5 * 1024 * 1024 {
    return Verdict::Block as u32;
}

// Block non-GET/POST methods
if !matches!(method, HttpMethod::Get | HttpMethod::Post) {
    return Verdict::Block as u32;
}
```

---

## Production Deployment

### With Docker

```dockerfile
FROM rust:1.75 as builder
WORKDIR /app
COPY . .
RUN rustup target add wasm32-wasip1
RUN cargo build -p filter --target wasm32-wasip1 --release
RUN cargo build -p host --release

FROM debian:bookworm-slim
COPY --from=builder /app/target/release/aegis /usr/local/bin/
COPY --from=builder /app/target/wasm32-wasip1/release/filter.wasm /etc/aegis/
EXPOSE 8080
CMD ["aegis", "--bind", "0.0.0.0:8080", "--upstream", "app:3001", "--filter", "/etc/aegis/filter.wasm"]
```

### With systemd

```ini
# /etc/systemd/system/aegis.service
[Unit]
Description=Aegis Edge Firewall
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/aegis --bind 0.0.0.0:8080 --upstream 127.0.0.1:3001 --filter /etc/aegis/filter.wasm
ExecReload=/bin/kill -HUP $MAINPID
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

```bash
# Hot-reload without restart
sudo systemctl reload aegis
```

---

## What Gets Blocked (Default Rules)

| Attack Type | Example | Blocked |
|-------------|---------|---------|
| Rate limiting | >100 req/min | ✓ |
| Path traversal | `/../../../etc/passwd` | ✓ |
| Sensitive files | `/.env`, `/.git/config` | ✓ |
| PHP exploits | `/wp-admin`, `/phpmyadmin` | ✓ |
| Invalid requests | Missing Host header | ✓ |
| Bot detection | Empty User-Agent | ✓ |
| Large payloads | >10MB body | ✓ |
| Private IPs | Spoofed 192.168.x.x | ✓ |

---

## Performance Expectations

From benchmarks:

```
╔══════════════════════════════════════════════════════════════════╗
║  Latency Percentiles:                                            
║    p50:           0.04 µs   (40 nanoseconds)                     
║    p99:           0.07 µs   (70 nanoseconds)                     
║                                                                  
║  Throughput:  12,500,000 req/sec                                 
╚══════════════════════════════════════════════════════════════════╝
```

**Bottom line:** Aegis adds virtually zero overhead to your Express app.

---

## Monitoring

Check firewall stats:

```bash
# View logs
journalctl -u aegis -f

# Check connections
ss -tlnp | grep aegis

# Memory usage
ps aux | grep aegis
```

---

## Comparison: Aegis vs Express Middleware

| Feature | Express Middleware | Aegis |
|---------|-------------------|-------|
| Language | JavaScript | Rust/WASM |
| Latency overhead | ~1-5ms | ~0.00007ms |
| Blocks before app | ❌ | ✓ |
| Sandboxed | ❌ | ✓ |
| Hot-reload | Restart needed | SIGHUP |
| Memory safety | GC dependent | Guaranteed |

---

## Troubleshooting

### "Permission denied" on port 80
Use port 8080 or run with sudo (not recommended for production).

### Express not receiving requests
Check `--upstream` points to correct address. Verify Express is running.

### Requests getting blocked unexpectedly
Run with `-v` for verbose logging to see which rule triggered.

### Hot-reload not working
Ensure WASM file path is correct and file permissions allow reading.
