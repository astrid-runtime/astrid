use super::*;
use astrid_capsule::capsule::{Capsule, CapsuleState};
use astrid_capsule::context::CapsuleContext;
use astrid_capsule_types::error::CapsuleResult;
use std::sync::Arc;

struct HeldOldRuntime {
    id: CapsuleId,
    manifest: CapsuleManifest,
    source: std::path::PathBuf,
    entered: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
    retired: Arc<std::sync::atomic::AtomicBool>,
    whole_runtime: bool,
}

async fn assert_original_registered(
    kernel: &Arc<crate::Kernel>,
    principal: &PrincipalId,
    id: &CapsuleId,
    original: &astrid_capsule::registry::RuntimeId,
) {
    assert_eq!(
        kernel.capsules.read().await.runtime_id_for(principal, id),
        Some(original.clone()),
        "the old generation must remain registered until its work drains"
    );
}

struct HeldRuntimeControls {
    entered: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
    retired: Arc<std::sync::atomic::AtomicBool>,
    whole_runtime: bool,
}

impl HeldRuntimeControls {
    fn new() -> Self {
        Self {
            entered: Arc::new(tokio::sync::Notify::new()),
            release: Arc::new(tokio::sync::Notify::new()),
            retired: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            whole_runtime: false,
        }
    }
}

async fn register_held_runtime(
    kernel: &Arc<crate::Kernel>,
    principal: &PrincipalId,
    id: &CapsuleId,
    controls: &HeldRuntimeControls,
) -> astrid_capsule::registry::RuntimeId {
    let source = tempfile::tempdir().unwrap();
    let wasm = write_component_source(source.path(), id.as_str(), None);
    let package = publish_component_source(kernel, principal, source.path(), None).unwrap();
    let target = durable_target(kernel, principal, &package, id.as_str());
    materialize_capsule_package(&package, &target).unwrap();
    let hash = blake3::hash(&wasm).to_hex().to_string();
    kernel
        .principal_store
        .as_ref()
        .unwrap()
        .content()
        .put(
            &astrid_storage::StateOwner::System,
            &astrid_storage::ContentName::new(format!("bin/{hash}.wasm")).unwrap(),
            &wasm,
        )
        .unwrap();
    let uid = kernel.principal_directory.uid_for(principal).unwrap();
    kernel
        .capsules
        .write()
        .await
        .register_principal_runtime(
            Box::new(HeldOldRuntime {
                id: id.clone(),
                manifest: astrid_capsule::discovery::load_manifest(&target.join("Capsule.toml"))
                    .unwrap(),
                source: target,
                entered: Arc::clone(&controls.entered),
                release: Arc::clone(&controls.release),
                retired: Arc::clone(&controls.retired),
                whole_runtime: controls.whole_runtime,
            }),
            WasmHash::from_raw("held-old-generation"),
            principal,
            uid,
        )
        .unwrap()
}

#[async_trait::async_trait]
impl Capsule for HeldOldRuntime {
    fn id(&self) -> &CapsuleId {
        &self.id
    }

    fn manifest(&self) -> &CapsuleManifest {
        &self.manifest
    }

    fn state(&self) -> CapsuleState {
        CapsuleState::Ready
    }

    async fn load(&mut self, _: &CapsuleContext) -> CapsuleResult<()> {
        Ok(())
    }

    async fn unload(&mut self) -> CapsuleResult<()> {
        Ok(())
    }

    fn retire(&self) {
        self.retired
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    async fn invoke_interceptor(
        &self,
        _: &str,
        _: &[u8],
        _: Option<&astrid_events::ipc::IpcMessage>,
    ) -> CapsuleResult<astrid_capsule::capsule::InterceptResult> {
        if self.retired.load(std::sync::atomic::Ordering::SeqCst) {
            Ok(astrid_capsule::capsule::InterceptResult::Deny {
                reason: "old generation retired".into(),
            })
        } else {
            Ok(astrid_capsule::capsule::InterceptResult::Continue(
                Vec::new(),
            ))
        }
    }

    async fn quiesce_for(&self, _: &PrincipalId) {
        if !self.whole_runtime {
            self.entered.notify_one();
            self.release.notified().await;
        }
    }

    async fn quiesce_all(&self) {
        if self.whole_runtime {
            self.entered.notify_one();
            self.release.notified().await;
        }
    }

    fn source_dir(&self) -> Option<&Path> {
        Some(&self.source)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_waits_for_whole_runtime_work_before_replacing_it() {
    let (_temporary, home) = scratch_home();
    let kernel = crate::test_kernel_with_home(home).await;
    let principal = PrincipalId::default();
    let id = CapsuleId::from_static("restart-held-whole-runtime");
    let controls = HeldRuntimeControls {
        whole_runtime: true,
        ..HeldRuntimeControls::new()
    };
    let original = register_held_runtime(&kernel, &principal, &id, &controls).await;
    let replacing = {
        let kernel = Arc::clone(&kernel);
        let id = id.clone();
        let principal = principal.clone();
        tokio::spawn(async move { kernel.restart_capsule(&id, &principal, None).await })
    };
    let deadline = std::time::Duration::from_secs(5);
    tokio::time::timeout(deadline, controls.entered.notified())
        .await
        .expect("restart reached whole-runtime quiescence");
    assert_original_registered(&kernel, &principal, &id, &original).await;
    controls.release.notify_one();
    tokio::time::timeout(deadline, replacing)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let current = kernel.capsules.read().await.runtime_id_for(&principal, &id);
    assert!(current.is_some_and(|runtime| runtime != original));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_drain_cannot_replace_a_newly_registered_generation() {
    let (_temporary, home) = scratch_home();
    let kernel = crate::test_kernel_with_home(home).await;
    let principal = PrincipalId::default();
    let id = CapsuleId::from_static("restart-replaced-while-draining");
    let controls = HeldRuntimeControls {
        whole_runtime: true,
        ..HeldRuntimeControls::new()
    };
    let original = register_held_runtime(&kernel, &principal, &id, &controls).await;
    let replacing = {
        let kernel = Arc::clone(&kernel);
        let id = id.clone();
        let principal = principal.clone();
        tokio::spawn(async move { kernel.restart_capsule(&id, &principal, None).await })
    };
    let deadline = std::time::Duration::from_secs(5);
    tokio::time::timeout(deadline, controls.entered.notified())
        .await
        .expect("restart reached whole-runtime quiescence");

    let new_controls = HeldRuntimeControls::new();
    let competing = {
        let uid = kernel.principal_directory.uid_for(&principal).unwrap();
        let mut registry = kernel.capsules.write().await;
        let removed = registry.unregister_for(&principal, &id).unwrap();
        registry
            .register_principal_runtime(
                Box::new(HeldOldRuntime {
                    id: id.clone(),
                    manifest: removed.capsule.manifest().clone(),
                    source: removed.capsule.source_dir().unwrap().to_path_buf(),
                    entered: Arc::clone(&new_controls.entered),
                    release: Arc::clone(&new_controls.release),
                    retired: Arc::clone(&new_controls.retired),
                    whole_runtime: false,
                }),
                WasmHash::from_raw("competing-generation"),
                &principal,
                uid,
            )
            .unwrap()
    };
    assert_ne!(competing, original);
    controls.release.notify_one();
    let outcome = tokio::time::timeout(deadline, replacing)
        .await
        .expect("restart observed the registry change")
        .unwrap()
        .unwrap();
    assert!(matches!(
        outcome,
        crate::capsule_restart::RestartOutcome::Superseded
    ));
    assert_eq!(
        kernel.capsules.read().await.runtime_id_for(&principal, &id),
        Some(competing)
    );
    assert!(
        !new_controls
            .retired
            .load(std::sync::atomic::Ordering::SeqCst)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_drains_a_held_old_runtime_before_publishing_replacement() {
    let (_home_temp, home) = scratch_home();
    let kernel = crate::test_kernel_with_home(home).await;
    let principal = PrincipalId::default();
    let id = CapsuleId::from_static("restart-held-old");
    let controls = HeldRuntimeControls::new();
    let original_runtime = register_held_runtime(&kernel, &principal, &id, &controls).await;
    let held_old = kernel
        .capsules
        .read()
        .await
        .get_for(&principal, &id)
        .unwrap();
    let restarting = {
        let kernel = Arc::clone(&kernel);
        let id = id.clone();
        let principal = principal.clone();
        tokio::spawn(async move { kernel.restart_capsule(&id, &principal, None).await })
    };

    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        controls.entered.notified(),
    )
    .await
    .expect("old runtime must enter quiescence before replacement");
    assert!(
        controls.retired.load(std::sync::atomic::Ordering::SeqCst),
        "old route admission must close before quiescence"
    );
    assert!(!restarting.is_finished(), "restart must wait for old work");
    assert!(kernel.active_restarts.contains_key(&original_runtime));
    assert_eq!(
        kernel.capsules.read().await.runtime_id_for(&principal, &id),
        Some(original_runtime.clone()),
        "the old generation remains registered until its work drains"
    );
    controls.release.notify_one();
    assert!(
        matches!(
            restarting.await.unwrap().unwrap(),
            crate::capsule_restart::RestartOutcome::OldInstanceLingering
        ),
        "a held old Arc may defer exclusive unload after quiescence"
    );
    assert!(!kernel.active_restarts.contains_key(&original_runtime));
    assert!(
        !Arc::ptr_eq(
            &held_old,
            &kernel
                .capsules
                .read()
                .await
                .get_for(&principal, &id)
                .unwrap()
        ),
        "the published view must point to the replacement"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn abandoned_restart_releases_lifecycle_lock_and_retry_drains_old_runtime() {
    let (_home_temp, home) = scratch_home();
    let kernel = crate::test_kernel_with_home(home).await;
    let principal = PrincipalId::default();
    let id = CapsuleId::from_static("restart-abandoned-old");
    let controls = HeldRuntimeControls::new();
    let original_runtime = register_held_runtime(&kernel, &principal, &id, &controls).await;
    let held_old = kernel
        .capsules
        .read()
        .await
        .get_for(&principal, &id)
        .unwrap();
    let restarting = {
        let kernel = Arc::clone(&kernel);
        let id = id.clone();
        let principal = principal.clone();
        tokio::spawn(async move { kernel.restart_capsule(&id, &principal, None).await })
    };
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        controls.entered.notified(),
    )
    .await
    .expect("first restart must begin draining the old runtime");
    let lifecycle_guard = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        kernel.capsule_load_lock.lock(),
    )
    .await
    .expect("draining restart must release the global lifecycle lock");
    drop(lifecycle_guard);
    restarting.abort();
    restarting.await.unwrap_err();
    assert!(controls.retired.load(std::sync::atomic::Ordering::SeqCst));
    assert_original_registered(&kernel, &principal, &id, &original_runtime).await;

    let retrying = {
        let kernel = Arc::clone(&kernel);
        let id = id.clone();
        let principal = principal.clone();
        tokio::spawn(async move { kernel.restart_capsule(&id, &principal, None).await })
    };
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        controls.entered.notified(),
    )
    .await
    .expect("retry must drain the old runtime again");
    assert_original_registered(&kernel, &principal, &id, &original_runtime).await;
    controls.release.notify_one();
    tokio::time::timeout(std::time::Duration::from_secs(5), retrying)
        .await
        .expect("retry must finish after old work releases")
        .unwrap()
        .unwrap();
    assert!(
        !Arc::ptr_eq(
            &held_old,
            &kernel
                .capsules
                .read()
                .await
                .get_for(&principal, &id)
                .unwrap()
        ),
        "retry must publish a new generation"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_interrupts_restart_drain_before_its_normal_deadline() {
    let (_home_temp, home) = scratch_home();
    let limits = astrid_capsule_types::CapsuleRuntimeLimits {
        restart_quiesce_timeout: std::time::Duration::from_secs(30),
        ..Default::default()
    };
    let kernel = crate::test_kernel_with_home_and_limits(home, limits).await;
    let principal = PrincipalId::default();
    let id = CapsuleId::from_static("restart-shutdown-old");
    let controls = HeldRuntimeControls::new();
    let original_runtime = register_held_runtime(&kernel, &principal, &id, &controls).await;
    let held_old = kernel
        .capsules
        .read()
        .await
        .get_for(&principal, &id)
        .unwrap();
    let restarting = {
        let kernel = Arc::clone(&kernel);
        let id = id.clone();
        let principal = principal.clone();
        tokio::spawn(async move { kernel.restart_capsule(&id, &principal, None).await })
    };

    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        controls.entered.notified(),
    )
    .await
    .expect("restart must enter old-generation drain");
    kernel.shutdown_tx.send_replace(true);
    let error = tokio::time::timeout(std::time::Duration::from_secs(5), restarting)
        .await
        .expect("shutdown must interrupt the drain promptly")
        .unwrap()
        .expect_err("shutdown must prevent replacement publication");
    assert!(
        error.to_string().contains("interrupted by shutdown"),
        "{error}"
    );
    assert!(controls.retired.load(std::sync::atomic::Ordering::SeqCst));
    assert_original_registered(&kernel, &principal, &id, &original_runtime).await;
    assert!(matches!(
        held_old
            .invoke_interceptor("read", &[], None)
            .await
            .unwrap(),
        astrid_capsule::capsule::InterceptResult::Deny { .. }
    ));
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        kernel.runtime_work.close(),
    )
    .await
    .expect("candidate cleanup must release runtime work before shutdown grace");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_interrupts_candidate_preparation_without_retiring_old_view() {
    let barrier =
        crate::capsule_restart::preparation_test_hook::SHUTDOWN_BARRIER.get_or_init(|| {
            crate::capsule_restart::preparation_test_hook::Barrier {
                entered: tokio::sync::Notify::new(),
                release: tokio::sync::Semaphore::new(0),
            }
        });
    let (_home_temp, home) = scratch_home();
    let kernel = crate::test_kernel_with_home(home).await;
    let principal = PrincipalId::default();
    let id = CapsuleId::from_static("restart-shutdown-preparation");
    let controls = HeldRuntimeControls::new();
    let original_runtime = register_held_runtime(&kernel, &principal, &id, &controls).await;
    let restarting = {
        let kernel = Arc::clone(&kernel);
        let id = id.clone();
        let principal = principal.clone();
        tokio::spawn(async move { kernel.restart_capsule(&id, &principal, None).await })
    };

    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        barrier.entered.notified(),
    )
    .await
    .expect("restart must hold the prepared candidate before activation");
    kernel.shutdown_tx.send_replace(true);
    let error = tokio::time::timeout(std::time::Duration::from_secs(5), restarting)
        .await
        .expect("shutdown must interrupt candidate preparation")
        .unwrap()
        .expect_err("shutdown must prevent replacement publication");
    assert!(
        error.to_string().contains("interrupted by shutdown"),
        "{error}"
    );
    assert!(!controls.retired.load(std::sync::atomic::Ordering::SeqCst));
    assert_original_registered(&kernel, &principal, &id, &original_runtime).await;
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        kernel.runtime_work.close(),
    )
    .await
    .expect("candidate cleanup must release runtime work before shutdown grace");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quiescence_deadline_keeps_old_view_closed_until_retry_publishes() {
    let (_home_temp, home) = scratch_home();
    let limits = astrid_capsule_types::CapsuleRuntimeLimits {
        restart_quiesce_timeout: std::time::Duration::from_millis(100),
        ..Default::default()
    };
    let kernel = crate::test_kernel_with_home_and_limits(home, limits).await;
    let principal = PrincipalId::default();
    let id = CapsuleId::from_static("restart-deadline-old");
    let controls = HeldRuntimeControls::new();
    let original_runtime = register_held_runtime(&kernel, &principal, &id, &controls).await;
    let held_old = kernel
        .capsules
        .read()
        .await
        .get_for(&principal, &id)
        .unwrap();
    let restarting = {
        let kernel = Arc::clone(&kernel);
        let id = id.clone();
        let principal = principal.clone();
        tokio::spawn(async move { kernel.restart_capsule(&id, &principal, None).await })
    };
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        controls.entered.notified(),
    )
    .await
    .expect("restart must enter old-generation drain");
    let error = tokio::time::timeout(std::time::Duration::from_secs(5), restarting)
        .await
        .expect("deadline must bound restart")
        .unwrap()
        .expect_err("old generation cannot quiesce before deadline");
    assert!(error.is::<crate::capsule_restart::RestartDrainTimeout>());
    assert!(error.to_string().contains("principal drain"), "{error}");
    assert!(controls.retired.load(std::sync::atomic::Ordering::SeqCst));
    assert_original_registered(&kernel, &principal, &id, &original_runtime).await;
    assert!(matches!(
        held_old
            .invoke_interceptor("read", &[], None)
            .await
            .unwrap(),
        astrid_capsule::capsule::InterceptResult::Deny { .. }
    ));

    let retrying = {
        let kernel = Arc::clone(&kernel);
        let id = id.clone();
        let principal = principal.clone();
        tokio::spawn(async move { kernel.restart_capsule(&id, &principal, None).await })
    };
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        controls.entered.notified(),
    )
    .await
    .expect("retry must enter old-generation drain");
    controls.release.notify_one();
    tokio::time::timeout(std::time::Duration::from_secs(5), retrying)
        .await
        .expect("retry must finish after old work releases")
        .unwrap()
        .unwrap();
    assert!(
        !Arc::ptr_eq(
            &held_old,
            &kernel
                .capsules
                .read()
                .await
                .get_for(&principal, &id)
                .unwrap()
        ),
        "retry must publish a fresh generation"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_deadline_also_bounds_the_final_viewer_observation() {
    let (_temporary, home) = scratch_home();
    let limits = astrid_capsule_types::CapsuleRuntimeLimits {
        restart_quiesce_timeout: std::time::Duration::from_secs(1),
        ..Default::default()
    };
    let kernel = crate::test_kernel_with_home_and_limits(home, limits).await;
    let principal = PrincipalId::default();
    let id = CapsuleId::from_static("restart-deadline-registry-viewers");
    let controls = HeldRuntimeControls {
        whole_runtime: true,
        ..HeldRuntimeControls::new()
    };
    let original = register_held_runtime(&kernel, &principal, &id, &controls).await;
    let replacing = {
        let kernel = Arc::clone(&kernel);
        let principal = principal.clone();
        let id = id.clone();
        tokio::spawn(async move { kernel.restart_capsule(&id, &principal, None).await })
    };
    let bound = std::time::Duration::from_secs(5);
    tokio::time::timeout(bound, controls.entered.notified())
        .await
        .expect("restart reached whole-runtime quiescence");
    let registry = kernel.capsules.write().await;
    controls.release.notify_one();

    let error = tokio::time::timeout(bound, replacing)
        .await
        .expect("registry contention must not extend the restart deadline")
        .unwrap()
        .expect_err("restart cannot read the final viewers");
    assert!(error.is::<crate::capsule_restart::RestartDrainTimeout>());
    assert!(
        error.to_string().contains("registry viewer observation"),
        "{error}"
    );
    assert_eq!(registry.runtime_id_for(&principal, &id), Some(original));
    assert!(controls.retired.load(std::sync::atomic::Ordering::SeqCst));
    assert!(kernel.capsule_load_lock.try_lock().is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_restart_preparation_unloads_candidate_and_keeps_old_view() {
    let barrier = crate::capsule_restart::preparation_test_hook::BARRIER.get_or_init(|| {
        crate::capsule_restart::preparation_test_hook::Barrier {
            entered: tokio::sync::Notify::new(),
            release: tokio::sync::Semaphore::new(0),
        }
    });
    let (_home_temp, home) = scratch_home();
    let kernel = crate::test_kernel_with_home(home).await;
    let principal = PrincipalId::default();
    let uid = kernel.principal_directory.uid_for(&principal).unwrap();
    let id = CapsuleId::from_static("restart-abandoned-before-activation");
    let source = tempfile::tempdir().unwrap();
    let wasm = write_component_source(source.path(), id.as_str(), None);
    let package = publish_component_source(&kernel, &principal, source.path(), None).unwrap();
    let target = durable_target(&kernel, &principal, &package, id.as_str());
    materialize_capsule_package(&package, &target).unwrap();
    let hash = blake3::hash(&wasm).to_hex().to_string();
    kernel
        .principal_store
        .as_ref()
        .unwrap()
        .content()
        .put(
            &astrid_storage::StateOwner::System,
            &astrid_storage::ContentName::new(format!("bin/{hash}.wasm")).unwrap(),
            &wasm,
        )
        .unwrap();

    let retired = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let original_runtime = kernel
        .capsules
        .write()
        .await
        .register_principal_runtime(
            Box::new(HeldOldRuntime {
                id: id.clone(),
                manifest: astrid_capsule::discovery::load_manifest(&target.join("Capsule.toml"))
                    .unwrap(),
                source: target,
                entered: Arc::new(tokio::sync::Notify::new()),
                release: Arc::new(tokio::sync::Notify::new()),
                whole_runtime: false,
                retired: Arc::clone(&retired),
            }),
            WasmHash::from_raw("restart-preparation-old-generation"),
            &principal,
            uid,
        )
        .unwrap();
    let restarting = {
        let kernel = Arc::clone(&kernel);
        let id = id.clone();
        let principal = principal.clone();
        tokio::spawn(async move { kernel.restart_capsule(&id, &principal, None).await })
    };
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        barrier.entered.notified(),
    )
    .await
    .expect("candidate must be owned before activation waits");
    assert_original_registered(&kernel, &principal, &id, &original_runtime).await;
    assert!(!retired.load(std::sync::atomic::Ordering::SeqCst));
    restarting.abort();
    restarting.await.unwrap_err();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        kernel.runtime_work.close(),
    )
    .await
    .expect("shutdown must join abandoned candidate cleanup");
    assert_original_registered(&kernel, &principal, &id, &original_runtime).await;
    assert!(!retired.load(std::sync::atomic::Ordering::SeqCst));
}
