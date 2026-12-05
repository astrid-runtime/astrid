use super::{RestartOutcome, wait_for_retired_runtime};
use crate::{
    capsule_retirement::{RetirementAdmission, unload_exclusive},
    runtime_work::RuntimeWork,
};
use astrid_capsule::capsule::{Capsule, CapsuleState};
use astrid_capsule::context::CapsuleContext;
use astrid_capsule_types::{
    CapsuleId,
    error::{CapsuleError, CapsuleResult},
    manifest::CapsuleManifest,
};
use std::sync::Arc;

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
        let previous: Arc<dyn Capsule> = Arc::new(UnloadProbe {
            id: id.clone(),
            manifest: CapsuleManifest::default(),
            result: Some(result),
        });
        let work = Arc::new(RuntimeWork::default());
        let admission = RetirementAdmission::reserve(&work, ()).unwrap();
        let (exclusive, started) = tokio::sync::oneshot::channel();
        let retired = admission.spawn(unload_exclusive(previous, move || {
            exclusive.send(()).unwrap();
        }));
        let outcome = wait_for_retired_runtime(&id, started, retired).await;
        if fails {
            assert!(
                matches!(outcome, RestartOutcome::OldInstanceUnloadFailed(CapsuleError::ExecutionFailed(reason)) if reason == "old engine cleanup")
            );
        } else {
            assert!(matches!(outcome, RestartOutcome::Clean));
        }
    }
}

#[tokio::test]
async fn replacement_observation_timeout_leaves_the_retired_runtime_owned() {
    let id = CapsuleId::from_static("restart-held-runtime");
    let previous: Arc<dyn Capsule> = Arc::new(UnloadProbe {
        id: id.clone(),
        manifest: CapsuleManifest::default(),
        result: Some(Ok(())),
    });
    let outstanding = Arc::clone(&previous);
    let work = Arc::new(RuntimeWork::default());
    let admission = RetirementAdmission::reserve(&work, ()).unwrap();
    let (exclusive, started) = tokio::sync::oneshot::channel();
    let retired = admission.spawn(unload_exclusive(previous, move || {
        assert!(exclusive.send(()).is_err());
    }));
    let outcome = wait_for_retired_runtime(&id, started, retired).await;
    assert!(matches!(outcome, RestartOutcome::OldInstanceLingering));

    let mut closing = std::pin::pin!(work.close());
    assert!(
        std::future::Future::poll(
            closing.as_mut(),
            &mut std::task::Context::from_waker(std::task::Waker::noop())
        )
        .is_pending()
    );
    drop(outstanding);
    tokio::time::timeout(std::time::Duration::from_secs(2), closing)
        .await
        .unwrap();
}
