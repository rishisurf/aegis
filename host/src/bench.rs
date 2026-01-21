//! Benchmarking utilities for the stateful firewall.

use crate::engine::FilterEngine;
use crate::state::FirewallState;
use common::{IPState, RequestMeta, SharedState};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

/// Benchmark results
#[derive(Clone, Debug)]
pub struct BenchmarkResult {
    pub iterations: usize,
    pub total_time: Duration,
    pub p50_ns: u64,
    pub p95_ns: u64,
    pub p99_ns: u64,
    pub p999_ns: u64,
    pub min_ns: u64,
    pub max_ns: u64,
    pub mean_ns: u64,
}

impl BenchmarkResult {
    pub fn to_string_pretty(&self) -> String {
        format!(
            r#"
╔══════════════════════════════════════════════════════════════════╗
║           WASM Filter Benchmark Results                          ║
╠══════════════════════════════════════════════════════════════════╣
║  Iterations:     {:>12}                                          
║  Total Time:     {:>12.2} ms                                      
║                                                                  
║  Latency Percentiles:                                            
║    p50:          {:>12.2} µs                                      
║    p95:          {:>12.2} µs                                      
║    p99:          {:>12.2} µs                                      
║    p99.9:        {:>12.2} µs                                      
║                                                                  
║  Min:            {:>12.2} µs                                      
║  Max:            {:>12.2} µs                                      
║  Mean:           {:>12.2} µs                                      
║                                                                  
║  Throughput:     {:>12.0} req/sec                                 
╠══════════════════════════════════════════════════════════════════╣
║  Target: WASM ≤10µs   {}                                         
║  Target: E2E  ≤20µs   {}                                         
╚══════════════════════════════════════════════════════════════════╝
"#,
            self.iterations,
            self.total_time.as_secs_f64() * 1000.0,
            self.p50_ns as f64 / 1000.0,
            self.p95_ns as f64 / 1000.0,
            self.p99_ns as f64 / 1000.0,
            self.p999_ns as f64 / 1000.0,
            self.min_ns as f64 / 1000.0,
            self.max_ns as f64 / 1000.0,
            self.mean_ns as f64 / 1000.0,
            self.iterations as f64 / self.total_time.as_secs_f64(),
            if self.p99_ns <= 10_000 { "✓ PASS" } else { "✗ FAIL" },
            if self.p99_ns <= 20_000 { "✓ PASS" } else { "✗ FAIL" },
        )
    }
}

/// Run stateful benchmark
pub fn run_stateful_benchmark(
    engine: &FilterEngine,
    state: &FirewallState,
    iterations: usize,
) -> BenchmarkResult {
    let mut latencies: Vec<u64> = Vec::with_capacity(iterations);
    
    // Create test data
    let test_ip = Ipv4Addr::new(203, 0, 113, 1); // TEST-NET-3
    
    let test_meta = RequestMeta {
        src_ip: test_ip.octets(),
        dst_ip: [127, 0, 0, 1],
        src_port: 54321,
        dst_port: 8080,
        method: 0, // GET
        flags: 0,
        _padding: 0,
        path_hash: 0x1234_5678,
        content_length: 0,
    };
    
    // Warmup
    let warmup_count = iterations / 10;
    for _ in 0..warmup_count {
        let shared = state.get_shared_state();
        let ip_state = state.get_ip_state(test_ip);
        let _ = engine.filter(&shared, &test_meta, &ip_state);
    }
    
    // Measurement
    let total_start = Instant::now();
    
    for _ in 0..iterations {
        let shared = state.get_shared_state();
        let ip_state = state.get_ip_state(test_ip);
        
        let start = Instant::now();
        let _ = engine.filter(&shared, &test_meta, &ip_state);
        latencies.push(start.elapsed().as_nanos() as u64);
    }
    
    let total_time = total_start.elapsed();
    
    // Calculate stats
    latencies.sort_unstable();
    
    let min_ns = latencies[0];
    let max_ns = latencies[iterations - 1];
    let mean_ns = latencies.iter().sum::<u64>() / iterations as u64;
    
    let p50_idx = iterations / 2;
    let p95_idx = iterations * 95 / 100;
    let p99_idx = iterations * 99 / 100;
    let p999_idx = iterations * 999 / 1000;
    
    BenchmarkResult {
        iterations,
        total_time,
        p50_ns: latencies[p50_idx],
        p95_ns: latencies[p95_idx],
        p99_ns: latencies[p99_idx],
        p999_ns: latencies[p999_idx],
        min_ns,
        max_ns,
        mean_ns,
    }
}

pub fn print_results(result: &BenchmarkResult) {
    println!("{}", result.to_string_pretty());
}
