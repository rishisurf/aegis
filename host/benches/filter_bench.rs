//! Criterion benchmarks for the WASM filter.
//!
//! Run with: cargo bench -p host

use common::RequestMeta;
use criterion::{black_box, criterion_group, criterion_main, Criterion, BenchmarkId};
use host::engine::{EngineConfig, FilterEngine};
use std::path::PathBuf;

/// Path to the compiled WASM filter
fn wasm_path() -> PathBuf {
    // Look for the filter in target directory
    let paths = [
        "target/wasm32-wasip1/release/filter.wasm",
        "../target/wasm32-wasip1/release/filter.wasm",
        "filter.wasm",
    ];
    
    for path in paths {
        let p = PathBuf::from(path);
        if p.exists() {
            return p;
        }
    }
    
    panic!("Could not find filter.wasm. Build with: cargo build -p filter --target wasm32-wasi --release");
}

/// Benchmark the WASM filter invocation
fn filter_benchmark(c: &mut Criterion) {
    let engine = FilterEngine::new(&wasm_path(), EngineConfig::default())
        .expect("Failed to load filter engine");
    
    let normal_meta = RequestMeta {
        src_ip: [8, 8, 8, 8],
        dst_ip: [10, 0, 0, 1],
        src_port: 54321,
        dst_port: 80,
        method: 0,
        flags: 0,
        _padding: 0,
        path_hash: 0x1234_5678,
        rate_count: 5,
    };
    
    let blocked_meta = RequestMeta {
        src_ip: [127, 0, 0, 1], // Blocked IP
        dst_ip: [10, 0, 0, 1],
        src_port: 54321,
        dst_port: 80,
        method: 0,
        flags: 0,
        _padding: 0,
        path_hash: 0x1234_5678,
        rate_count: 5,
    };
    
    let mut group = c.benchmark_group("wasm_filter");
    
    group.bench_function("allow_path", |b| {
        b.iter(|| {
            engine.filter(black_box(&normal_meta))
        })
    });
    
    group.bench_function("block_path", |b| {
        b.iter(|| {
            engine.filter(black_box(&blocked_meta))
        })
    });
    
    group.finish();
}

/// Benchmark with varying rate counts
fn rate_limit_benchmark(c: &mut Criterion) {
    let engine = FilterEngine::new(&wasm_path(), EngineConfig::default())
        .expect("Failed to load filter engine");
    
    let mut group = c.benchmark_group("rate_limit");
    
    for rate in [1, 50, 100, 150, 500].iter() {
        let meta = RequestMeta {
            src_ip: [8, 8, 8, 8],
            dst_ip: [10, 0, 0, 1],
            src_port: 54321,
            dst_port: 80,
            method: 0,
            flags: 0,
            _padding: 0,
            path_hash: 0x1234_5678,
            rate_count: *rate,
        };
        
        group.bench_with_input(
            BenchmarkId::from_parameter(rate),
            rate,
            |b, _| {
                b.iter(|| engine.filter(black_box(&meta)))
            },
        );
    }
    
    group.finish();
}

criterion_group!(benches, filter_benchmark, rate_limit_benchmark);
criterion_main!(benches);
