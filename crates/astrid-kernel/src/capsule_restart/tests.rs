use super::{PendingRestart, RestartOutcome, unload_replaced_runtime};
use crate::PreparedRuntimeReplacement;
use astrid_capsule::capsule::{Capsule, CapsuleState};
use astrid_capsule::context::CapsuleContext;
use astrid_capsule_types::{
    CapsuleId,
    error::{CapsuleError, CapsuleResult},
    manifest::CapsuleManifest,
};
use std::sync::Arc;

struct AbandonedCandidate {
    id: CapsuleId,
    manifest: CapsuleManifest,
    retired: Arc<std::sync::atomic::AtomicBool>,
    cancelled: Arc<std::sync::atomic::AtomicBool>,
    unloaded: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
}

#[async_trait::async_trait]
impl Capsule for AbandonedCandidate {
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
    fn retire(&self) {
        self.retired
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
    fn request_cancel(&self) {
        self.cancelled
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
    async fn unload(&mut self) -> CapsuleResult<()> {
        assert!(self.retired.load(std::sync::atomic::Ordering::SeqCst));
        assert!(self.cancelled.load(std::sync::atomic::Ordering::SeqCst));
        if let Some(done) = self.unloaded.lock().unwrap().take() {
            let _ = done.send(());
        }
        Ok(())
    }
}

#[tokio::test]
async fn abandoned_restart_candidate_is_cancelled_and_unloaded() {
    let id = CapsuleId::from_static("abandoned-restart");
    let runtime_id = astrid_capsule::registry::CapsuleRegistry::new()
        .reserve_runtime_id(
            id.clone(),
            astrid_capsule::registry::WasmHash::from_raw("abandoned-restart"),
            astrid_capsule::registry::RuntimeScope::SystemResident,
        )
        .unwrap();
    let retired = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (done, unloaded) = tokio::sync::oneshot::channel();
    let candidate = PendingRestart::new(PreparedRuntimeReplacement {
        capsule: Box::new(AbandonedCandidate {
            id,
            manifest: CapsuleManifest::default(),
            retired: Arc::clone(&retired),
            cancelled: Arc::clone(&cancelled),
            unloaded: std::sync::Mutex::new(Some(done)),
        }),
        runtime_id,
        principal_uid: None,
        system_runtime: true,
    });

    drop(candidate);
    assert!(retired.load(std::sync::atomic::Ordering::SeqCst));
    assert!(cancelled.load(std::sync::atomic::Ordering::SeqCst));
    tokio::time::timeout(std::time::Duration::from_secs(5), unloaded)
        .await
        .expect("abandoned candidate unload must be scheduled")
        .expect("candidate unload must signal completion");
}

struct UnloadProbe {
    id: CapsuleId,
    manifest: CapsuleManifest,
    result: Option<CapsuleResult<()>>,
}

#[async_trait::async_trait]
impl Capsule for UnloadProbe {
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
        self.result
            .take()
            .expect("exclusive unload should run once")
    }
}

#[tokio::test]
async fn published_replacement_reports_the_actual_exclusive_unload_result() {
    let id = CapsuleId::from_static("restart-probe");
    for fails in [false, true] {
        let result = if fails {
            Err(CapsuleError::ExecutionFailed("old engine cleanup".into()))
        } else {
            Ok(())
        };
        let mut previous: Arc<dyn Capsule> = Arc::new(UnloadProbe {
            id: id.clone(),
            manifest: CapsuleManifest::default(),
            result: Some(result),
        });
        let outcome = unload_replaced_runtime(&id, &mut previous).await;
        if fails {
            assert!(
                matches!(outcome, RestartOutcome::OldInstanceUnloadFailed(CapsuleError::ExecutionFailed(reason)) if reason == "old engine cleanup")
            );
        } else {
            assert!(matches!(outcome, RestartOutcome::Clean));
        }
    }
}
