use super::{RestartOutcome, wait_for_retired_runtime};
use crate::{capsule_retirement::RetirementAdmission, runtime_work::RuntimeWork};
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
    unload_started: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    unload_release: std::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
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
        if let Some(started) = self.unload_started.lock().unwrap().take() {
            let _ = started.send(());
        }
        let release = self.unload_release.lock().unwrap().take().unwrap();
        let _ = release.await;
        if let Some(done) = self.unloaded.lock().unwrap().take() {
            let _ = done.send(());
        }
        Ok(())
    }
}

#[tokio::test]
async fn abandoned_restart_candidate_is_cancelled_and_unloaded() {
    let id = CapsuleId::from_static("abandoned-restart");
    let retired = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (started, unload_started) = tokio::sync::oneshot::channel();
    let (release, unload_release) = tokio::sync::oneshot::channel();
    let (done, unloaded) = tokio::sync::oneshot::channel();
    let work = std::sync::Arc::new(RuntimeWork::default());
    let request = work.admit_owned().unwrap();
    let candidate = crate::capsule_candidate::CapsuleCandidate::new(
        tokio::runtime::Handle::current(),
        work.admit_owned().unwrap(),
        Box::new(AbandonedCandidate {
            id,
            manifest: CapsuleManifest::default(),
            retired: Arc::clone(&retired),
            cancelled: Arc::clone(&cancelled),
            unload_started: std::sync::Mutex::new(Some(started)),
            unload_release: std::sync::Mutex::new(Some(unload_release)),
            unloaded: std::sync::Mutex::new(Some(done)),
        }),
        None,
    );

    drop(candidate);
    assert!(retired.load(std::sync::atomic::Ordering::SeqCst));
    assert!(cancelled.load(std::sync::atomic::Ordering::SeqCst));
    drop(request);
    tokio::time::timeout(std::time::Duration::from_secs(5), unload_started)
        .await
        .expect("abandoned candidate unload must start")
        .expect("candidate unload must report start");
    let mut closing = Box::pin(work.close());
    assert!(
        std::future::Future::poll(
            closing.as_mut(),
            &mut std::task::Context::from_waker(std::task::Waker::noop())
        )
        .is_pending(),
        "runtime shutdown must wait for abandoned candidate unload"
    );
    release.send(()).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), unloaded)
        .await
        .expect("abandoned candidate unload must be scheduled")
        .expect("candidate unload must signal completion");
    closing.await;
}

#[tokio::test]
async fn cancelled_rejection_wait_still_finishes_candidate_unload() {
    let id = CapsuleId::from_static("rejected-restart");
    let retired = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (started, unload_started) = tokio::sync::oneshot::channel();
    let (release, unload_release) = tokio::sync::oneshot::channel();
    let (done, unloaded) = tokio::sync::oneshot::channel();
    let work = std::sync::Arc::new(RuntimeWork::default());
    let request = work.admit_owned().unwrap();
    let pending = crate::capsule_candidate::CapsuleCandidate::new(
        tokio::runtime::Handle::current(),
        work.admit_owned().unwrap(),
        Box::new(AbandonedCandidate {
            id: id.clone(),
            manifest: CapsuleManifest::default(),
            retired: Arc::clone(&retired),
            cancelled: Arc::clone(&cancelled),
            unload_started: std::sync::Mutex::new(Some(started)),
            unload_release: std::sync::Mutex::new(Some(unload_release)),
            unloaded: std::sync::Mutex::new(Some(done)),
        }),
        None,
    );
    let waiter = tokio::spawn(async move {
        pending.cleanup().await.unwrap();
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), unload_started)
        .await
        .expect("rejected candidate unload must start")
        .expect("candidate unload must report start");
    waiter.abort();
    waiter.await.expect_err("cleanup waiter was cancelled");
    assert!(retired.load(std::sync::atomic::Ordering::SeqCst));
    assert!(cancelled.load(std::sync::atomic::Ordering::SeqCst));
    drop(request);
    let mut closing = Box::pin(work.close());
    assert!(
        std::future::Future::poll(
            closing.as_mut(),
            &mut std::task::Context::from_waker(std::task::Waker::noop())
        )
        .is_pending(),
        "shutdown must retain rejected candidate cleanup after waiter cancellation"
    );
    release.send(()).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), unloaded)
        .await
        .expect("rejected candidate unload must finish")
        .expect("candidate unload must report completion");
    closing.await;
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
        let previous: Arc<dyn Capsule> = Arc::new(UnloadProbe {
            id: id.clone(),
            manifest: CapsuleManifest::default(),
            result: Some(result),
        });
        let work = Arc::new(RuntimeWork::default());
        let admission = RetirementAdmission::reserve(&work, ()).unwrap();
        let (exclusive, started) = tokio::sync::oneshot::channel();
        let retired = admission.spawn_unload(previous, move || {
            exclusive.send(()).unwrap();
        });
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
async fn cancelled_cleanup_task_is_reported_as_a_failure() {
    let id = CapsuleId::from_static("restart-join-cancelled");
    let (exclusive, started) = tokio::sync::oneshot::channel();
    exclusive.send(()).unwrap();
    let cleanup = tokio::spawn(std::future::pending::<CapsuleResult<()>>());
    cleanup.abort();

    let outcome = wait_for_retired_runtime(&id, started, cleanup).await;
    assert!(
        matches!(outcome, RestartOutcome::OldInstanceUnloadFailed(CapsuleError::ExecutionFailed(reason))
            if reason.starts_with("retired runtime cleanup task: "))
    );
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
    let retired = admission.spawn_unload(previous, move || {
        assert!(exclusive.send(()).is_err());
    });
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
