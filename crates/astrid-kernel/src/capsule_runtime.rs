//! Construct private capsule engines with kernel-shared host services.

use std::sync::Arc;
use std::sync::atomic::Ordering;

#[cfg(target_os = "linux")]
use astrid_capsule::engine::mcp::NativePackageEntries;

#[cfg(test)]
use super::capsule_adversarial_tests;
use super::{Kernel, PrincipalId, explicit_workspace_portal_root};

pub(super) fn capture_native_log_root(
    home: &astrid_core::dirs::AstridHome,
) -> Option<Arc<astrid_capsule::engine::wasm::NativeLogRoot>> {
    match astrid_capsule::engine::wasm::NativeLogRoot::capture(home) {
        Ok(root) => Some(Arc::new(root)),
        Err(error) => {
            tracing::warn!(%error, "native log deferral unavailable; retaining eager logs");
            None
        },
    }
}

impl Kernel {
    #[cfg(target_os = "linux")]
    pub(super) fn confirm_native_package(
        &self,
        bound: Option<&super::BoundMaterialization>,
        dir: &std::path::Path,
        principal: &PrincipalId,
        manifest: &astrid_capsule_types::manifest::CapsuleManifest,
    ) -> anyhow::Result<Option<Arc<NativePackageEntries>>> {
        let Some(bound) = bound else {
            return Ok(None);
        };
        let package = self.confirm_published_materialization(dir, principal, manifest, bound)?;
        if !self.mcp.server_manager().has_hosted_linux_launch()
            || !manifest
                .mcp_servers
                .iter()
                .any(|server| server.server_type.as_deref() == Some("stdio"))
        {
            return Ok(None);
        }

        let sidecars = [
            ("meta.json", package.metadata_bytes()),
            (
                "authority.json",
                package.snapshot().package().authority.as_slice(),
            ),
        ];
        let publication = self
            .principal_store
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("native package release requires the durable store"))?
            .package_launch_authority(bound.uid, package.id(), package.snapshot())?;
        let entries = NativePackageEntries::from_archive(
            package.archive_entries().chain(sidecars),
            package.archive_directories(),
            publication,
        );
        Ok(Some(Arc::new(entries)))
    }

    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    fn construct_capsule_candidate(
        &self,
        loader: &astrid_capsule::loader::CapsuleLoader,
        manifest: astrid_capsule_types::manifest::CapsuleManifest,
        dir: &std::path::Path,
        build_permit: Option<astrid_capsule_install::InstallPermit>,
    ) -> anyhow::Result<super::capsule_candidate::CapsuleCandidate> {
        let executor = tokio::runtime::Handle::try_current()?;
        let work = self
            .runtime_work
            .admit_owned()
            .ok_or_else(|| anyhow::anyhow!("kernel is closing runtime work"))?;
        Ok(super::capsule_candidate::CapsuleCandidate::new(
            executor,
            work,
            loader.create_capsule(manifest, dir.to_path_buf())?,
            build_permit,
        ))
    }

    /// Build and load one mutable runtime. `Some(principal)` installs that
    /// principal's concrete KV/home/env authority from construction onward.
    /// `None` is reserved for an explicitly classified `SystemResident` service
    /// and receives a neutral system namespace rather than `default` authority.
    ///
    /// # Errors
    ///
    /// Returns an error if the capsule cannot be created, the KV scope cannot be
    /// built, or `capsule.load` fails.
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    pub(super) async fn build_capsule_runtime(
        &self,
        manifest: astrid_capsule_types::manifest::CapsuleManifest,
        dir: &std::path::Path,
        principal: Option<&PrincipalId>,
        admission: (
            astrid_capsule::registry::RuntimeId,
            Option<astrid_capsule_install::InstallPermit>,
        ),
        package_origin: Option<Arc<astrid_capsule::capsule::RuntimePackageOrigin>>,
        #[cfg(target_os = "linux")] archive: Option<Arc<NativePackageEntries>>,
    ) -> Result<super::capsule_candidate::CapsuleCandidate, anyhow::Error> {
        self.verify_workspace_capsule_tree(dir)?;
        let (runtime_id, build_permit) = admission;
        let load_principal = principal.cloned().unwrap_or_default();

        let loader = astrid_capsule::loader::CapsuleLoader::new(
            self.mcp.clone(),
            self.fuel_ledger.clone(),
            self.fuel_rate.clone(),
            self.memory_ledger.clone(),
            self.runtime_limits,
            self.http_limits,
        )
        .with_compiled_wasm_cache(self.compiled_wasm.clone())
        .with_native_log_root(self.native_log_root.clone())
        .with_runtime_id(runtime_id)
        .with_package_origin(package_origin)
        .with_deferred_background_activation();
        #[cfg(target_os = "linux")]
        let loader = loader.with_native_package_entries(archive);
        let capsule = self.construct_capsule_candidate(&loader, manifest, dir, build_permit)?;
        let capsule_name = capsule.runtime().id().to_string();

        let kv = astrid_storage::ScopedKvStore::new(
            Arc::clone(&self.kv),
            principal.map_or_else(
                || format!("system:capsule:{}", capsule.runtime().id()),
                |principal| format!("{principal}:capsule:{}", capsule.runtime().id()),
            ),
        )?;

        // Environment configuration is loaded from the host-only typed
        // control namespace during invocation setup. Never read a capsule
        // directory `.env.json` or a principal-home env file here: those paths
        // are legacy import sources only and are not authoritative runtime
        // state.
        self.verify_workspace_capsule_tree(dir)?;

        let capsule_listener = (!self.native_uplink_owns_listener.load(Ordering::Acquire))
            .then(|| self.cli_socket_listener.clone())
            .flatten();
        let mut ctx = astrid_capsule::context::CapsuleContext::new(
            load_principal,
            self.workspace_root.clone(),
            // Durable home VFS authority is threaded separately through the
            // UID-bound principal store. Do not pass a native PrincipalHome
            // path into the steady-state capsule context.
            None,
            kv,
            Arc::clone(&self.event_bus),
            capsule_listener,
        )
        .with_astrid_workspace()
        .with_principal_storage(
            self.principal_store.clone().ok_or_else(|| {
                anyhow::anyhow!("native capsule runtime requires the authoritative principal store")
            })?,
            self.principal_directory.clone(),
        )
        .with_workspace_branches(self.workspace_branches.clone().ok_or_else(|| {
            anyhow::anyhow!(
                "canonical Astrid workspace requires the kernel workspace branch service"
            )
        })?)
        .with_process_storage_mount_broker(
            self.process_storage_mount_broker
                .get()
                .cloned()
                .ok_or_else(|| {
                    anyhow::anyhow!("native process storage mount broker unavailable")
                })?,
        )
        .with_registry(Arc::clone(&self.capsules))
        .with_session_token(Arc::clone(&self.session_token))
        .with_device_sessions(self.device_sessions())
        .with_allowance_store(Arc::clone(&self.allowance_store))
        .with_identity_store(Arc::clone(&self.identity_store))
        .with_profile_cache(Arc::clone(&self.profile_cache))
        .with_overlay_registry(Arc::clone(&self.overlay_registry))
        // Thread the live group config so capsule invocation checks observe
        // runtime group mutations without requiring capsule reloads. Load-time
        // run-loop decisions take their own explicit snapshot.
        .with_guarded_group_config(Arc::clone(&self.groups), Arc::clone(&self.admin_write_lock))
        // Hand this capsule its operator-approved local-egress allowlist (if
        // any) so the SSRF airlock can exempt sanctioned loopback/private
        // endpoints for it. Absent entry = empty = no exemptions.
        .with_local_egress(
            self.local_egress
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
                .and_then(|snapshot| snapshot.get(&capsule_name))
                .cloned()
                .unwrap_or_default(),
        )
        // Hand the engine the signed per-action audit sink so sensitive
        // fs/net/process host calls (allowed, failed, OR denied) land on the
        // kernel's durable, hash-chained audit log — not just the
        // off-by-default observability tracing targets.
        .with_audit_sink(self.audit_sink.as_ref().clone())
        .with_client_lifecycle(self.client_lifecycle_publisher());
        ctx.user_cpu = Some(Arc::clone(&self.user_cpu));
        #[cfg(not(target_family = "wasm"))]
        {
            ctx.secret_elicits = self.native_secret_inputs.get().cloned();
        }
        if let Some(project_root) = explicit_workspace_portal_root(dir) {
            ctx = ctx.with_hosted_portal(project_root);
        }
        #[cfg(test)]
        capsule_adversarial_tests::record_capsule_context(&capsule_name, &ctx);
        capsule.load(&ctx).await
    }
}
