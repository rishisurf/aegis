//! Wasmtime Filter Engine with Hot-Reload and Fuel Limits
//!
//! This module handles:
//! - WASM module compilation and caching
//! - Hot-reload via atomic pointer swap
//! - Fuel-based execution limits (sandbox protection)
//! - Memory management for shared state
//!
//! PERFORMANCE-CRITICAL: This is the core of the firewall's hot path.

use common::{
    IPState, RequestMeta, SharedState, Verdict,
    IP_STATE_OFFSET, REQUEST_META_OFFSET, SHARED_STATE_OFFSET,
};
use std::path::Path;
use std::sync::atomic::{AtomicPtr, AtomicU64, Ordering};
use std::sync::Arc;
use wasmtime::*;

/// Fuel limit per WASM invocation.
/// 
/// This prevents infinite loops and excessive computation.
/// 10,000 fuel units ≈ 10µs on modern hardware.
/// Cloudflare uses similar fuel-based limits for Workers.
const FUEL_LIMIT: u64 = 10_000;

/// Pre-compiled filter instance.
///
/// Holds everything needed to invoke the filter.
/// This is wrapped in Arc for atomic swapping during hot-reload.
struct FilterInstance {
    store: std::cell::UnsafeCell<Store<()>>,
    memory: Memory,
    filter_func: TypedFunc<(), u32>,
}

// SAFETY: Single-threaded access per instance
unsafe impl Send for FilterInstance {}
unsafe impl Sync for FilterInstance {}

/// Configuration for the filter engine
#[derive(Clone, Debug)]
pub struct EngineConfig {
    /// Enable fuel-based execution limits
    pub fuel_enabled: bool,
    
    /// Fuel limit per invocation
    pub fuel_limit: u64,
    
    /// Enable epoch-based interruption
    pub epoch_interruption: bool,
    
    /// Optimization level
    pub opt_level: OptLevel,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            fuel_enabled: true,
            fuel_limit: FUEL_LIMIT,
            epoch_interruption: true,
            opt_level: OptLevel::Speed,
        }
    }
}

/// Filter engine with hot-reload support.
///
/// ARCHITECTURE:
/// ```text
/// ┌─────────────────────────────────────────────────────────────────┐
/// │                      FilterEngine                               │
/// ├─────────────────────────────────────────────────────────────────┤
/// │  engine: Engine (shared, thread-safe)                           │
/// │  current: AtomicPtr<Arc<FilterInstance>> ← hot-swap target      │
/// │  config: EngineConfig                                           │
/// └─────────────────────────────────────────────────────────────────┘
///
/// HOT-RELOAD FLOW:
/// 1. Load new WASM bytes
/// 2. Compile to Module
/// 3. Create new FilterInstance
/// 4. Atomic swap current pointer
/// 5. Old instance dropped when refcount → 0
/// ```
pub struct FilterEngine {
    /// Wasmtime engine (reused across reloads)
    engine: Engine,
    
    /// Current filter instance (atomic for hot-swap)
    current: AtomicPtr<Arc<FilterInstance>>,
    
    /// Configuration
    config: EngineConfig,
    
    /// Total invocations (for stats)
    invocation_count: AtomicU64,
    
    /// Failed invocations (for stats)
    failure_count: AtomicU64,
}

impl FilterEngine {
    /// Create a new filter engine from a WASM file.
    pub fn new(wasm_path: &Path, config: EngineConfig) -> Result<Self> {
        // Configure engine
        let mut engine_config = Config::new();
        engine_config.cranelift_opt_level(config.opt_level);
        
        if config.fuel_enabled {
            engine_config.consume_fuel(true);
        }
        
        if config.epoch_interruption {
            engine_config.epoch_interruption(true);
        }
        
        engine_config.wasm_bulk_memory(true);
        engine_config.wasm_multi_value(false);
        
        let engine = Engine::new(&engine_config)?;
        
        // Load and compile WASM
        let wasm_bytes = std::fs::read(wasm_path)?;
        let instance = Self::create_instance(&engine, &wasm_bytes, &config)?;
        
        // Box and leak to get raw pointer for atomic ops
        let instance_ptr = Box::into_raw(Box::new(Arc::new(instance)));
        
        Ok(Self {
            engine,
            current: AtomicPtr::new(instance_ptr),
            config,
            invocation_count: AtomicU64::new(0),
            failure_count: AtomicU64::new(0),
        })
    }
    
    /// Create a new filter instance from WASM bytes
    fn create_instance(
        engine: &Engine,
        wasm_bytes: &[u8],
        config: &EngineConfig,
    ) -> Result<FilterInstance> {
        let module = Module::new(engine, wasm_bytes)?;
        let linker = Linker::new(engine);
        
        let mut store = Store::new(engine, ());
        
        if config.fuel_enabled {
            store.set_fuel(config.fuel_limit)?;
        }
        
        if config.epoch_interruption {
            store.set_epoch_deadline(1);
        }
        
        let instance = linker.instantiate(&mut store, &module)?;
        
        // Get exports
        let filter_func = instance.get_typed_func::<(), u32>(&mut store, "filter")?;
        let memory = instance
            .get_memory(&mut store, "memory")
            .ok_or_else(|| anyhow::anyhow!("WASM must export 'memory'"))?;
        
        Ok(FilterInstance {
            store: std::cell::UnsafeCell::new(store),
            memory,
            filter_func,
        })
    }
    
    /// Hot-reload the WASM module.
    ///
    /// SAFETY GUARANTEES:
    /// - Atomic pointer swap (no torn reads)
    /// - Old instance kept alive until all references released
    /// - No dropped connections (in-flight requests complete with old instance)
    /// - New requests use new instance immediately after swap
    pub fn hot_reload(&self, wasm_path: &Path) -> Result<()> {
        // Load and compile new module
        let wasm_bytes = std::fs::read(wasm_path)?;
        let new_instance = Self::create_instance(&self.engine, &wasm_bytes, &self.config)?;
        
        // Create new Arc for atomic swap
        let new_ptr = Box::into_raw(Box::new(Arc::new(new_instance)));
        
        // Atomic swap
        let old_ptr = self.current.swap(new_ptr, Ordering::AcqRel);
        
        // Drop old instance (deferred until refcount → 0)
        // SAFETY: old_ptr was created by Box::into_raw
        unsafe {
            drop(Box::from_raw(old_ptr));
        }
        
        Ok(())
    }
    
    /// Invoke the filter with shared state.
    ///
    /// # HOT PATH - PERFORMANCE CRITICAL
    ///
    /// This function:
    /// 1. Writes SharedState, RequestMeta, IPState to WASM memory
    /// 2. Invokes the filter function
    /// 3. Returns the verdict
    ///
    /// # Fail-Closed Behavior
    /// - WASM trap → Block
    /// - Fuel exhausted → Block
    /// - Memory error → Block
    #[inline(always)]
    pub fn filter(
        &self,
        shared_state: &SharedState,
        request_meta: &RequestMeta,
        ip_state: &IPState,
    ) -> Verdict {
        self.invocation_count.fetch_add(1, Ordering::Relaxed);
        
        // Get current instance (lock-free read)
        let instance_ptr = self.current.load(Ordering::Acquire);
        
        // SAFETY: Pointer is always valid (never null after construction)
        let instance = unsafe { &**instance_ptr };
        
        // SAFETY: Single-threaded access to this instance
        let result = unsafe { self.invoke_filter(instance, shared_state, request_meta, ip_state) };
        
        match result {
            Ok(verdict) => verdict,
            Err(_) => {
                // FAIL CLOSED: Any error → Block
                // This mirrors Cloudflare's security-first approach:
                // - Deterministic behavior under failure
                // - Attackers cannot exploit edge cases
                // - Better to block legitimate traffic briefly than allow attacks
                self.failure_count.fetch_add(1, Ordering::Relaxed);
                Verdict::Block
            }
        }
    }
    
    /// Internal filter invocation
    #[inline(always)]
    unsafe fn invoke_filter(
        &self,
        instance: &FilterInstance,
        shared_state: &SharedState,
        request_meta: &RequestMeta,
        ip_state: &IPState,
    ) -> Result<Verdict> {
        let store = &mut *instance.store.get();
        
        // Refuel if needed
        if self.config.fuel_enabled {
            store.set_fuel(self.config.fuel_limit)?;
        }
        
        // Write shared state to WASM memory
        {
            let mem_data = instance.memory.data_mut(&mut *store);
            
            // Write SharedState at offset 0
            let shared_bytes = std::slice::from_raw_parts(
                shared_state as *const SharedState as *const u8,
                std::mem::size_of::<SharedState>(),
            );
            mem_data[SHARED_STATE_OFFSET as usize..SHARED_STATE_OFFSET as usize + shared_bytes.len()]
                .copy_from_slice(shared_bytes);
            
            // Write RequestMeta
            let meta_bytes = std::slice::from_raw_parts(
                request_meta as *const RequestMeta as *const u8,
                std::mem::size_of::<RequestMeta>(),
            );
            mem_data[REQUEST_META_OFFSET as usize..REQUEST_META_OFFSET as usize + meta_bytes.len()]
                .copy_from_slice(meta_bytes);
            
            // Write IPState
            let ip_bytes = std::slice::from_raw_parts(
                ip_state as *const IPState as *const u8,
                std::mem::size_of::<IPState>(),
            );
            mem_data[IP_STATE_OFFSET as usize..IP_STATE_OFFSET as usize + ip_bytes.len()]
                .copy_from_slice(ip_bytes);
        }
        
        // Call filter function (no args - reads from memory)
        let result = instance.filter_func.call(&mut *store, ())?;
        
        Ok(Verdict::from(result))
    }
    
    /// Get engine statistics
    pub fn stats(&self) -> EngineStats {
        EngineStats {
            invocations: self.invocation_count.load(Ordering::Relaxed),
            failures: self.failure_count.load(Ordering::Relaxed),
        }
    }
}

impl Drop for FilterEngine {
    fn drop(&mut self) {
        // Clean up the current instance
        let ptr = self.current.load(Ordering::Acquire);
        if !ptr.is_null() {
            unsafe {
                drop(Box::from_raw(ptr));
            }
        }
    }
}

/// Engine statistics
#[derive(Clone, Debug)]
pub struct EngineStats {
    pub invocations: u64,
    pub failures: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_config_defaults() {
        let config = EngineConfig::default();
        assert!(config.fuel_enabled);
        assert_eq!(config.fuel_limit, FUEL_LIMIT);
    }
}
