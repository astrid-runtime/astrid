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

    async fn quiesce_for(&self, _: &PrincipalId) {
        self.entered.notify_one();
        self.release.notified().await;
    }

    fn source_dir(&self) -> Option<&Path> {
        Some(&self.source)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_drains_a_held_old_runtime_before_publishing_replacement() {
    let (_home_temp, home) = scratch_home();
    let kernel = crate::test_kernel_with_home(home).await;
    let principal = PrincipalId::default();
    let uid = kernel.principal_directory.uid_for(&principal).unwrap();
    let id = CapsuleId::from_static("restart-held-old");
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

    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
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
                entered: Arc::clone(&entered),
                release: Arc::clone(&release),
                retired: Arc::clone(&retired),
            }),
            WasmHash::from_raw("restart-held-old-generation"),
            &principal,
            uid,
        )
        .unwrap();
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

    tokio::time::timeout(std::time::Duration::from_secs(5), entered.notified())
        .await
        .expect("old runtime must enter quiescence before replacement");
    assert!(
        retired.load(std::sync::atomic::Ordering::SeqCst),
        "old route admission must close before quiescence"
    );
    assert!(!restarting.is_finished(), "restart must wait for old work");
    assert_eq!(
        kernel.capsules.read().await.runtime_id_for(&principal, &id),
        Some(original_runtime),
        "the old generation remains registered until its work drains"
    );
    release.notify_one();
    assert!(
        matches!(
            restarting.await.unwrap().unwrap(),
            crate::capsule_restart::RestartOutcome::OldInstanceLingering
        ),
        "a held old Arc may defer exclusive unload after quiescence"
    );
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
    let uid = kernel.principal_directory.uid_for(&principal).unwrap();
    let id = CapsuleId::from_static("restart-abandoned-old");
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

    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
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
                entered: Arc::clone(&entered),
                release: Arc::clone(&release),
                retired: Arc::clone(&retired),
            }),
            WasmHash::from_raw("restart-abandoned-generation"),
            &principal,
            uid,
        )
        .unwrap();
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
    tokio::time::timeout(std::time::Duration::from_secs(5), entered.notified())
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
    assert!(retired.load(std::sync::atomic::Ordering::SeqCst));
    assert_original_registered(&kernel, &principal, &id, &original_runtime).await;

    let retrying = {
        let kernel = Arc::clone(&kernel);
        let id = id.clone();
        let principal = principal.clone();
        tokio::spawn(async move { kernel.restart_capsule(&id, &principal, None).await })
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), entered.notified())
        .await
        .expect("retry must drain the old runtime again");
    assert_original_registered(&kernel, &principal, &id, &original_runtime).await;
    release.notify_one();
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
