use super::*;
use astrid_capsule::capsule::{Capsule, CapsuleId, CapsuleState};
use astrid_capsule::context::CapsuleContext;
use astrid_capsule::error::CapsuleResult;
use astrid_capsule::manifest::CapsuleManifest;
use astrid_capsule::registry::{RuntimeScope, WasmHash};
use std::sync::{
    Mutex,
    atomic::{AtomicBool, Ordering},
    mpsc,
};
use std::time::Duration;

struct TestCapsule {
    id: CapsuleId,
    manifest: CapsuleManifest,
    retired: Arc<AtomicBool>,
    on_publish: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl TestCapsule {
    fn new(id: &CapsuleId, retired: Arc<AtomicBool>) -> Self {
        Self {
            id: id.clone(),
            manifest: CapsuleManifest::default(),
            retired,
            on_publish: Mutex::new(None),
        }
    }
}

#[async_trait::async_trait]
impl Capsule for TestCapsule {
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
        self.retired.store(true, Ordering::Release);
    }

    fn publish(&self) {
        if let Some(on_publish) = self.on_publish.lock().unwrap().take() {
            on_publish();
        }
    }
}

#[tokio::test]
async fn principal_replacement_holds_the_owner_binding_through_route_publication() {
    let dir = tempfile::tempdir().unwrap();
    let kernel =
        crate::test_kernel_with_home(astrid_core::dirs::AstridHome::from_path(dir.path())).await;
    let id = CapsuleId::new("replace-owner").unwrap();
    let principal = PrincipalId::new("view-owner").unwrap();
    let uid = astrid_core::PrincipalUid::from_bytes([42; 32]);
    kernel
        .principal_directory
        .register(principal.clone(), uid)
        .unwrap();
    let retired = Arc::new(AtomicBool::new(false));
    let (current, reserved) = {
        let mut registry = kernel.capsules.write().await;
        let current = registry
            .register_principal_runtime(
                Box::new(TestCapsule::new(&id, retired.clone())),
                WasmHash::from_raw("old"),
                &principal,
                uid,
            )
            .unwrap();
        let reserved = registry
            .reserve_runtime_id(
                id.clone(),
                WasmHash::from_raw("new"),
                RuntimeScope::Principal(uid),
            )
            .unwrap();
        (current, reserved)
    };

    let (attempt, queued) = mpsc::channel();
    let (started, observed) = mpsc::channel();
    let (finished, completion) = mpsc::channel();
    let directory = kernel.principal_directory.clone();
    let alias = principal.clone();
    let writer = std::thread::spawn(move || {
        queued.recv_timeout(Duration::from_secs(2)).unwrap();
        started.send(()).unwrap();
        directory
            .rename(uid, &alias, PrincipalId::new("moved-owner").unwrap())
            .unwrap();
        let _ = finished.send(());
    });
    let published = Arc::new(AtomicBool::new(false));
    let mark_published = published.clone();
    let candidate = TestCapsule::new(&id, Arc::new(AtomicBool::new(false)));
    *candidate.on_publish.lock().unwrap() = Some(Box::new(move || {
        assert!(retired.load(Ordering::Acquire));
        attempt.send(()).unwrap();
        observed.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(
            completion.recv_timeout(Duration::from_millis(100)),
            Err(mpsc::RecvTimeoutError::Timeout)
        );
        mark_published.store(true, Ordering::Release);
    }));

    kernel
        .publish_runtime_replacement(
            &id,
            &principal,
            current,
            crate::PreparedRuntimeReplacement {
                capsule: Box::new(candidate),
                runtime_id: reserved,
                principal_uid: Some(uid),
                system_runtime: false,
            },
        )
        .await
        .unwrap();

    writer.join().unwrap();
    assert!(published.load(Ordering::Acquire));
    assert_eq!(
        kernel.principal_directory.alias_for(uid).unwrap().as_str(),
        "moved-owner"
    );
}
