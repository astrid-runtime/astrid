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

#[derive(Debug, PartialEq, Eq)]
enum RouteStep {
    Retired,
    Cancelled,
    Resumed(PrincipalId),
    Published,
}

struct TestCapsule {
    id: CapsuleId,
    manifest: CapsuleManifest,
    steps: Arc<Mutex<Vec<RouteStep>>>,
    on_publish: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl TestCapsule {
    fn new(id: &CapsuleId, steps: Arc<Mutex<Vec<RouteStep>>>) -> Self {
        Self {
            id: id.clone(),
            manifest: CapsuleManifest::default(),
            steps,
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
        self.steps.lock().unwrap().push(RouteStep::Retired);
    }

    fn request_cancel(&self) {
        self.steps.lock().unwrap().push(RouteStep::Cancelled);
    }

    fn resume_for(&self, principal: &PrincipalId) {
        self.steps
            .lock()
            .unwrap()
            .push(RouteStep::Resumed(principal.clone()));
    }

    fn publish(&self) {
        self.steps.lock().unwrap().push(RouteStep::Published);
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
    let steps = Arc::new(Mutex::new(Vec::new()));
    let (current, reserved) = {
        let mut registry = kernel.capsules.write().await;
        let current = registry
            .register_principal_runtime(
                Box::new(TestCapsule::new(&id, Arc::clone(&steps))),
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
    let candidate = TestCapsule::new(&id, Arc::clone(&steps));
    let publication_steps = Arc::clone(&steps);
    let resumed_principal = principal.clone();
    *candidate.on_publish.lock().unwrap() = Some(Box::new(move || {
        assert_eq!(
            *publication_steps.lock().unwrap(),
            [
                RouteStep::Retired,
                RouteStep::Cancelled,
                RouteStep::Resumed(resumed_principal),
                RouteStep::Published,
            ],
        );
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
    assert_eq!(steps.lock().unwrap().len(), 4);
    assert_eq!(
        kernel.principal_directory.alias_for(uid).unwrap().as_str(),
        "moved-owner"
    );
}

#[tokio::test]
async fn system_replacement_resumes_each_attached_view_before_publishing() {
    let dir = tempfile::tempdir().unwrap();
    let kernel =
        crate::test_kernel_with_home(astrid_core::dirs::AstridHome::from_path(dir.path())).await;
    let id = CapsuleId::new("replace-system").unwrap();
    let principal = PrincipalId::new("system-owner").unwrap();
    let peer = PrincipalId::new("system-peer").unwrap();
    let steps = Arc::new(Mutex::new(Vec::new()));
    let (current, reserved) = {
        let mut registry = kernel.capsules.write().await;
        let original = WasmHash::from_raw("old");
        let current = registry
            .register_system_runtime(
                Box::new(TestCapsule::new(&id, Arc::clone(&steps))),
                original.clone(),
                &principal,
            )
            .unwrap();
        registry.register_existing(&id, &original, &peer).unwrap();
        let reserved = registry
            .reserve_runtime_id(
                id.clone(),
                WasmHash::from_raw("new"),
                RuntimeScope::SystemResident,
            )
            .unwrap();
        (current, reserved)
    };

    kernel
        .publish_runtime_replacement(
            &id,
            &principal,
            current,
            crate::PreparedRuntimeReplacement {
                capsule: Box::new(TestCapsule::new(&id, Arc::clone(&steps))),
                runtime_id: reserved,
                principal_uid: None,
                system_runtime: true,
            },
        )
        .await
        .unwrap();

    let steps = steps.lock().unwrap();
    let [
        RouteStep::Retired,
        RouteStep::Cancelled,
        first,
        second,
        RouteStep::Published,
    ] = steps.as_slice()
    else {
        panic!("unexpected system route handoff: {steps:?}");
    };
    let first_view = RouteStep::Resumed(principal);
    let second_view = RouteStep::Resumed(peer);
    assert!(
        (first == &first_view && second == &second_view)
            || (first == &second_view && second == &first_view),
        "system handoff resumed unexpected views: {steps:?}"
    );
}
