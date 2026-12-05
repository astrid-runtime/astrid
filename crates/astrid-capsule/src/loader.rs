//! Factory and routing logic for instantiating Composite Capsules.

use std::path::PathBuf;
use std::sync::Arc;

use crate::capsule::{Capsule, CompositeCapsule};
use crate::engine::wasm::limits::{CapsuleRuntimeLimits, HttpLimits};
use crate::error::CapsuleResult;
use crate::fuel_ledger::{FuelLedger, FuelRateLimiter};
use crate::manifest::CapsuleManifest;
use crate::memory_ledger::MemoryLedger;

use astrid_mcp::SecureMcpClient;

/// Responsible for translating a declarative `Capsule.toml` manifest into
/// a live, unified `CompositeCapsule` packed with the correct execution engines.
pub struct CapsuleLoader {
    mcp_client: SecureMcpClient,
    /// Kernel-owned shared per-principal CPU ledger. The loader hands this same
    /// handle to every capsule's `WasmEngine` so CPU is aggregated per principal
    /// across all capsules (not per-capsule). See [`FuelLedger`].
    fuel_ledger: FuelLedger,
    /// Kernel-owned shared per-principal CPU-rate limiter (the deny side). Like
    /// `fuel_ledger`, handed to every `WasmEngine` so a principal's 1-second CPU
    /// rate is throttled cross-capsule. See [`FuelRateLimiter`].
    fuel_rate: FuelRateLimiter,
    /// Kernel-owned shared per-principal peak-memory ledger. Like `fuel_ledger`,
    /// handed to every `WasmEngine` so a principal's memory peak is the max
    /// across all capsules. See [`MemoryLedger`].
    memory_ledger: MemoryLedger,
    /// Host-derived (operator-overridable) concurrency ceilings, resolved once
    /// by the daemon and handed to every `WasmEngine` to size its host-call
    /// semaphores. A plain `Copy` value, not a shared handle. See
    /// [`CapsuleRuntimeLimits`].
    runtime_limits: CapsuleRuntimeLimits,
    /// Resolved `astrid:http` host ceilings (timeouts, redirect/stream caps,
    /// buffered-body limit), resolved once by the daemon from the `[http]`
    /// config section and handed to every `WasmEngine`. A global `Copy` value.
    /// See [`HttpLimits`].
    http_limits: HttpLimits,
    compiled_wasm: crate::engine::wasm::CompiledWasmCache,
    native_log_root: Option<Arc<crate::engine::wasm::NativeLogRoot>>,
    defer_background_activation: bool,
    runtime_id: Option<crate::registry::RuntimeId>,
    package_origin: Option<Arc<crate::capsule::RuntimePackageOrigin>>,
    #[cfg(target_os = "linux")]
    native_package: Option<Arc<crate::engine::mcp::NativePackageEntries>>,
}

impl CapsuleLoader {
    /// Create a new Capsule Loader.
    ///
    /// `fuel_ledger` is the kernel-owned, shared per-principal CPU ledger
    /// (clone of the kernel's single instance); pass `FuelLedger::default()` in
    /// tests that don't exercise cross-capsule CPU aggregation. `fuel_rate` is
    /// the matching shared per-principal CPU-rate limiter (the deny side); pass
    /// `FuelRateLimiter::default()` in tests that don't exercise enforcement.
    /// `runtime_limits` is the resolved per-host concurrency ceiling pair; pass
    /// [`CapsuleRuntimeLimits::default()`] for all-host-derived sizing in tests.
    /// `http_limits` is the resolved `astrid:http` host ceilings; pass
    /// [`HttpLimits::default()`] for the host's historical constants in tests.
    #[must_use]
    pub fn new(
        mcp_client: SecureMcpClient,
        fuel_ledger: FuelLedger,
        fuel_rate: FuelRateLimiter,
        memory_ledger: MemoryLedger,
        runtime_limits: CapsuleRuntimeLimits,
        http_limits: HttpLimits,
    ) -> Self {
        Self {
            mcp_client,
            fuel_ledger,
            fuel_rate,
            memory_ledger,
            runtime_limits,
            http_limits,
            compiled_wasm: crate::engine::wasm::CompiledWasmCache::default(),
            native_log_root: None,
            defer_background_activation: false,
            runtime_id: None,
            package_origin: None,
            #[cfg(target_os = "linux")]
            native_package: None,
        }
    }

    /// Stamp external child engines with the preallocated runtime generation.
    #[must_use]
    pub fn with_runtime_id(mut self, runtime_id: crate::registry::RuntimeId) -> Self {
        self.runtime_id = Some(runtime_id);
        self
    }

    /// Retain the durable origin selected by the host for this runtime.
    #[must_use]
    pub fn with_package_origin(
        mut self,
        origin: Option<Arc<crate::capsule::RuntimePackageOrigin>>,
    ) -> Self {
        self.package_origin = origin;
        self
    }

    /// Prepare autonomous engines without starting their background work.
    /// The kernel uses this while constructing a replacement generation, then
    /// activates it only after publishing the corresponding registry view.
    #[must_use]
    pub fn with_deferred_background_activation(mut self) -> Self {
        self.defer_background_activation = true;
        self
    }

    /// Reuse immutable compiled WASM artifacts across authority-scoped
    /// runtimes created by this loader family.
    #[must_use]
    pub fn with_compiled_wasm_cache(
        mut self,
        cache: crate::engine::wasm::CompiledWasmCache,
    ) -> Self {
        self.compiled_wasm = cache;
        self
    }

    /// Share one already-captured native home authority with private WASM stores.
    /// Without this service, log files retain their existing eager behavior.
    #[must_use]
    pub fn with_native_log_root(
        mut self,
        root: Option<Arc<crate::engine::wasm::NativeLogRoot>>,
    ) -> Self {
        self.native_log_root = root;
        self
    }

    /// Bind native command selection to the authenticated archive inventory.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn with_native_package_entries(
        mut self,
        package: Option<Arc<crate::engine::mcp::NativePackageEntries>>,
    ) -> Self {
        self.native_package = package;
        self
    }

    /// Parse a `CapsuleManifest` and build a unified `CompositeCapsule`.
    ///
    /// This method is the "router" of the Manifest-First architecture. It inspects
    /// the declarative TOML and provisions the correct runtime environments (WASM,
    /// Host Process, Static Context) securely into a single Capsule object.
    ///
    /// # Errors
    /// Returns a `CapsuleError` if the manifest is invalid or requests an
    /// unsupported engine configuration.
    pub fn create_capsule(
        &self,
        manifest: CapsuleManifest,
        capsule_dir: PathBuf,
    ) -> CapsuleResult<Box<dyn Capsule>> {
        let manifest = Arc::new(manifest);
        let mut composite =
            CompositeCapsule::new(Arc::clone(&manifest), self.defer_background_activation)?;

        // 1. WASM Component Engine
        if !manifest.components.is_empty() {
            composite.add_engine(Box::new(
                crate::engine::WasmEngine::new_shared(
                    Arc::clone(&manifest),
                    capsule_dir.clone(),
                    self.fuel_ledger.clone(),
                    self.fuel_rate.clone(),
                    self.memory_ledger.clone(),
                    self.runtime_limits,
                    self.http_limits,
                )
                .with_compiled_cache(self.compiled_wasm.clone())
                .with_native_log_root(self.native_log_root.clone())
                .with_runtime_id(self.runtime_id.clone())
                .with_deferred_activation(self.defer_background_activation),
            ));
        }

        // 2. Legacy Host MCP Engine (The Airlock Override)
        for server in &manifest.mcp_servers {
            // If server.server_type == "stdio", then the user is explicitly requesting
            // a host process breakout.
            if server.server_type.as_deref() == Some("stdio") {
                let engine = crate::engine::McpHostEngine::new_shared(
                    Arc::clone(&manifest),
                    server.clone(),
                    capsule_dir.clone(),
                    self.mcp_client.clone(),
                )
                .with_runtime_id(self.runtime_id.clone());
                #[cfg(target_os = "linux")]
                let engine = engine.with_native_package_entries(self.native_package.clone());
                composite.add_engine(Box::new(engine));
            }
        }
        // 3. Static Context Engine
        // Always added. Handles injecting context files and static commands
        // directly into the OS memory without booting any VMs or processes.
        composite.add_engine(Box::new(crate::engine::StaticEngine));

        composite.set_source_dir(capsule_dir);
        composite.set_package_origin(self.package_origin.clone());

        Ok(Box::new(composite))
    }
}
