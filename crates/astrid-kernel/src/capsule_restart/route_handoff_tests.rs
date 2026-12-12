use super::*;
use crate::capsule_candidate::CapsuleCandidate;
use astrid_capsule::capsule::{Capsule, CapsuleId, CapsuleState, RuntimePackageOrigin};
use astrid_capsule::context::CapsuleContext;
use astrid_capsule::error::CapsuleResult;
use astrid_capsule::manifest::CapsuleManifest;
use astrid_capsule::registry::{RuntimeScope, WasmHash};
use std::sync::{Mutex, mpsc};
use std::time::Duration;

#[derive(Debug, PartialEq, Eq)]
enum RouteStep {
    Retired,
    Cancelled,
    Drained,
    Resumed(PrincipalId),
    Published,
}

struct TestCapsule {
    id: CapsuleId,
    manifest: CapsuleManifest,
    steps: Arc<Mutex<Vec<RouteStep>>>,
    on_publish: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    on_resume: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    origin: Option<RuntimePackageOrigin>,
    unloaded: Option<Arc<tokio::sync::Notify>>,
}

impl TestCapsule {
    fn new(id: &CapsuleId, steps: Arc<Mutex<Vec<RouteStep>>>) -> Self {
        Self {
            id: id.clone(),
            manifest: CapsuleManifest::default(),
            steps,
            on_publish: Mutex::new(None),
            on_resume: Mutex::new(None),
            origin: None,
            unloaded: None,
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
        if let Some(unloaded) = &self.unloaded {
            unloaded.notify_one();
        }
        Ok(())
    }

    fn package_origin(&self) -> Option<&RuntimePackageOrigin> {
        self.origin.as_ref()
    }

    fn retire(&self) {
        self.steps.lock().unwrap().push(RouteStep::Retired);
    }

    fn request_cancel(&self) {
        self.steps.lock().unwrap().push(RouteStep::Cancelled);
    }

    async fn quiesce_all(&self) {
        self.steps.lock().unwrap().push(RouteStep::Drained);
    }

    fn resume_for(&self, principal: &PrincipalId) {
        self.steps
            .lock()
            .unwrap()
            .push(RouteStep::Resumed(principal.clone()));
        if let Some(on_resume) = self.on_resume.lock().unwrap().take() {
            on_resume();
        }
    }

    fn publish(&self) {
        self.steps.lock().unwrap().push(RouteStep::Published);
        if let Some(on_publish) = self.on_publish.lock().unwrap().take() {
            on_publish();
        }
    }
}

struct ConcurrentWriter {
    start: mpsc::Sender<()>,
    entered: mpsc::Receiver<()>,
    complete: mpsc::Receiver<()>,
}

impl ConcurrentWriter {
    fn spawn(write: impl FnOnce() + Send + 'static) -> (Self, std::thread::JoinHandle<()>) {
        let (start, work) = mpsc::channel();
        let (entered, observed) = mpsc::channel();
        let (complete, finished) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            work.recv_timeout(Duration::from_secs(2)).unwrap();
            entered.send(()).unwrap();
            write();
            let _ = complete.send(());
        });
        (
            Self {
                start,
                entered: observed,
                complete: finished,
            },
            thread,
        )
    }

    fn assert_waiting(&self) {
        self.start.send(()).unwrap();
        self.entered.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(
            self.complete.recv_timeout(Duration::from_millis(100)),
            Err(mpsc::RecvTimeoutError::Timeout)
        );
    }
}

fn assert_principal_replacement_handoff(steps: &[RouteStep], principal: PrincipalId) {
    assert_eq!(
        steps,
        [
            RouteStep::Retired,
            RouteStep::Cancelled,
            RouteStep::Drained,
            RouteStep::Retired,
            RouteStep::Cancelled,
            RouteStep::Resumed(principal),
            RouteStep::Published,
        ],
    );
}

#[tokio::test]
async fn installed_replacement_holds_owner_binding_and_package_through_route_publication() {
    use astrid_storage::{CapsuleInstallExpectation, CapsulePackage, StateOwner};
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
    for alias in [&principal, &PrincipalId::new("moved-owner").unwrap()] {
        astrid_core::profile::PrincipalProfile::default()
            .save(&kernel.astrid_home, alias)
            .unwrap();
    }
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

    let owner = StateOwner::Principal(uid);
    let store = kernel.principal_store.as_ref().unwrap();
    let package = CapsulePackage::new(vec![1], vec![2], vec![3]);
    let installed = store
        .capsules()
        .install_publication(
            &owner,
            id.as_str(),
            &package,
            CapsuleInstallExpectation::Absent,
        )
        .unwrap();
    let activation = InstallRoute::new(&kernel, &principal, uid, &id, installed, None).unwrap();
    let catalog = store.capsules();
    let package_id = id.clone();
    let (removal, package_writer) = ConcurrentWriter::spawn(move || {
        assert!(catalog.remove(&owner, package_id.as_str()).unwrap());
    });
    let directory = kernel.principal_directory.clone();
    let alias = principal.clone();
    let (rebind, alias_writer) = ConcurrentWriter::spawn(move || {
        directory
            .rename(uid, &alias, PrincipalId::new("moved-owner").unwrap())
            .unwrap();
    });
    let candidate = TestCapsule::new(&id, Arc::clone(&steps));
    let publication_steps = Arc::clone(&steps);
    let resumed_principal = principal.clone();
    *candidate.on_publish.lock().unwrap() = Some(Box::new(move || {
        assert_principal_replacement_handoff(&publication_steps.lock().unwrap(), resumed_principal);
        rebind.assert_waiting();
        removal.assert_waiting();
    }));

    kernel
        .publish_runtime_replacement(
            &id,
            &principal,
            current,
            crate::PreparedRuntimeReplacement {
                capsule: CapsuleCandidate::for_test(&kernel, Box::new(candidate)),
                runtime_id: reserved,
                principal_uid: Some(uid),
                system_runtime: false,
            },
            Some(&activation),
        )
        .await
        .unwrap();

    alias_writer.join().unwrap();
    package_writer.join().unwrap();
    assert_eq!(steps.lock().unwrap().len(), 7);
    assert_eq!(
        kernel.principal_directory.alias_for(uid).unwrap().as_str(),
        "moved-owner"
    );
}

fn install_shared_test_package(
    kernel: &crate::Kernel,
    id: &CapsuleId,
    alias: &str,
    byte: u8,
    package: &astrid_storage::CapsulePackage,
) -> RuntimePackageOrigin {
    use astrid_storage::{CapsuleInstallExpectation, StateOwner};

    let principal = PrincipalId::new(alias).unwrap();
    let uid = astrid_core::PrincipalUid::from_bytes([byte; 32]);
    kernel
        .principal_directory
        .register(principal.clone(), uid)
        .unwrap();
    astrid_core::profile::PrincipalProfile::default()
        .save(&kernel.astrid_home, &principal)
        .unwrap();
    let publication = kernel
        .principal_store
        .as_ref()
        .unwrap()
        .capsules()
        .install_publication(
            &StateOwner::Principal(uid),
            id.as_str(),
            package,
            CapsuleInstallExpectation::Absent,
        )
        .unwrap();
    RuntimePackageOrigin {
        principal,
        uid,
        publication,
    }
}

#[tokio::test]
async fn shared_attachment_requires_the_live_source_package_and_matching_viewer_files() {
    use crate::shared_capsule_view::ViewAttachment;
    use astrid_storage::{CapsuleInstallExpectation, CapsulePackage, StateOwner};

    let dir = tempfile::tempdir().unwrap();
    let kernel =
        crate::test_kernel_with_home(astrid_core::dirs::AstridHome::from_path(dir.path())).await;
    let id = CapsuleId::new("shared-origin").unwrap();
    let artifact = WasmHash::from_raw("same-executable");
    let catalog = kernel.principal_store.as_ref().unwrap().capsules();
    let package = CapsulePackage::new(vec![1], vec![2], vec![3]);
    let changed_authority = CapsulePackage::new(vec![1], vec![2], vec![4]);
    let source = install_shared_test_package(&kernel, &id, "source-owner", 43, &package);
    let matching = install_shared_test_package(&kernel, &id, "matching-owner", 44, &package);
    let different =
        install_shared_test_package(&kernel, &id, "different-owner", 45, &changed_authority);
    let late_viewer = install_shared_test_package(&kernel, &id, "late-owner", 46, &package);
    assert!(source.publication.same_content(matching.publication));
    assert!(!source.publication.same(matching.publication));

    let steps = Arc::new(Mutex::new(Vec::new()));
    let mut capsule = TestCapsule::new(&id, Arc::clone(&steps));
    capsule.origin = Some(source.clone());
    let owner = StateOwner::Principal(source.uid);
    let writer_catalog = catalog.clone();
    let writer_id = id.clone();
    let (removal, writer) = ConcurrentWriter::spawn(move || {
        assert!(writer_catalog.remove(&owner, writer_id.as_str()).unwrap());
    });
    *capsule.on_resume.lock().unwrap() = Some(Box::new(move || removal.assert_waiting()));
    let mut registry = kernel.capsules.write().await;
    let runtime = registry
        .register_system_runtime(Box::new(capsule), artifact.clone(), &source.principal)
        .unwrap();
    let attach = |registry: &mut astrid_capsule::registry::CapsuleRegistry,
                  viewer: &RuntimePackageOrigin| {
        let route = InstallRoute::new(
            &kernel,
            &viewer.principal,
            viewer.uid,
            &id,
            viewer.publication,
            None,
        )
        .unwrap();
        kernel.attach_existing_capsule(
            registry,
            ViewAttachment {
                principal: &viewer.principal,
                uid: Some(viewer.uid),
                id: &id,
                artifact: &artifact,
                system_runtime: true,
                package: Some(viewer),
            },
            Some(&route),
        )
    };
    assert!(attach(&mut registry, &different).is_err());
    assert!(registry.runtime_id_for(&different.principal, &id).is_none());
    assert!(attach(&mut registry, &matching).unwrap());
    assert_eq!(
        registry.runtime_id_for(&matching.principal, &id),
        Some(runtime)
    );

    writer.join().unwrap();
    let owner = StateOwner::Principal(source.uid);
    let reinstalled = catalog
        .install_publication(
            &owner,
            id.as_str(),
            &package,
            CapsuleInstallExpectation::Absent,
        )
        .unwrap();
    assert!(source.publication.same_content(reinstalled));
    assert!(!source.publication.same(reinstalled));
    assert!(attach(&mut registry, &late_viewer).is_err());
    assert!(
        registry
            .runtime_id_for(&late_viewer.principal, &id)
            .is_none()
    );
    assert_eq!(
        *steps.lock().unwrap(),
        [RouteStep::Resumed(matching.principal)]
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
                capsule: CapsuleCandidate::for_test(
                    &kernel,
                    Box::new(TestCapsule::new(&id, Arc::clone(&steps))),
                ),
                runtime_id: reserved,
                principal_uid: None,
                system_runtime: true,
            },
            None,
        )
        .await
        .unwrap();

    let steps = steps.lock().unwrap();
    let [
        RouteStep::Retired,
        RouteStep::Cancelled,
        RouteStep::Drained,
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

#[tokio::test]
async fn install_replacement_rejects_a_newer_receipt_and_preserves_the_old_route() {
    use astrid_storage::{CapsuleInstallExpectation, CapsulePackage, StateOwner};

    let dir = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(dir.path());
    let kernel = crate::test_kernel_with_home(home).await;
    let id = CapsuleId::new("replace-installed").unwrap();
    let principal = PrincipalId::default();
    let uid = kernel.principal_directory.uid_for(&principal).unwrap();
    let owner = StateOwner::Principal(uid);
    let store = kernel.principal_store.as_ref().unwrap();
    let package = CapsulePackage::new(vec![1], vec![2], vec![3]);
    let installed = store
        .capsules()
        .install_publication(
            &owner,
            id.as_str(),
            &package,
            CapsuleInstallExpectation::Absent,
        )
        .unwrap();
    let activation = InstallRoute::new(&kernel, &principal, uid, &id, installed, None).unwrap();
    let old_steps = Arc::new(Mutex::new(Vec::new()));
    let new_steps = Arc::new(Mutex::new(Vec::new()));
    let (current, reserved) = {
        let mut registry = kernel.capsules.write().await;
        let current = registry
            .register_principal_runtime(
                Box::new(TestCapsule::new(&id, Arc::clone(&old_steps))),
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
    let candidate = crate::PreparedRuntimeReplacement {
        capsule: CapsuleCandidate::for_test(
            &kernel,
            Box::new(TestCapsule::new(&id, Arc::clone(&new_steps))),
        ),
        runtime_id: reserved,
        principal_uid: Some(uid),
        system_runtime: false,
    };

    store.capsules().remove(&owner, id.as_str()).unwrap();
    assert_ne!(
        store
            .capsules()
            .install_publication(
                &owner,
                id.as_str(),
                &package,
                CapsuleInstallExpectation::Absent,
            )
            .unwrap(),
        installed
    );
    let error = kernel
        .publish_runtime_replacement(
            &id,
            &principal,
            current.clone(),
            candidate,
            Some(&activation),
        )
        .await
        .expect_err("replacement must keep its installation generation");

    assert!(
        error
            .to_string()
            .contains("publication changed before route publication"),
        "{error}"
    );
    assert!(
        kernel
            .capsules
            .read()
            .await
            .is_current_runtime(&principal, &id, &current)
    );
    assert!(old_steps.lock().unwrap().is_empty());
    assert_eq!(
        *new_steps.lock().unwrap(),
        [RouteStep::Retired, RouteStep::Cancelled]
    );
}

#[tokio::test]
async fn initial_install_does_not_adopt_a_competing_live_runtime() {
    use astrid_storage::{CapsuleInstallExpectation, CapsulePackage, StateOwner};

    let dir = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(dir.path());
    let kernel = crate::test_kernel_with_home(home).await;
    let id = CapsuleId::new("initial-install-race").unwrap();
    let principal = PrincipalId::default();
    let uid = kernel.principal_directory.uid_for(&principal).unwrap();
    let store = kernel.principal_store.as_ref().unwrap();
    let publication = store
        .capsules()
        .install_publication(
            &StateOwner::Principal(uid),
            id.as_str(),
            &CapsulePackage::new(vec![1], vec![2], vec![3]),
            CapsuleInstallExpectation::Absent,
        )
        .unwrap();
    let activation = InstallRoute::new(&kernel, &principal, uid, &id, publication, None).unwrap();
    let old_steps = Arc::new(Mutex::new(Vec::new()));
    let new_steps = Arc::new(Mutex::new(Vec::new()));
    let (reserved, competing) = {
        let mut registry = kernel.capsules.write().await;
        let reserved = registry
            .reserve_runtime_id(
                id.clone(),
                WasmHash::from_raw("prepared"),
                RuntimeScope::Principal(uid),
            )
            .unwrap();
        let competing = registry
            .register_principal_runtime(
                Box::new(TestCapsule::new(&id, Arc::clone(&old_steps))),
                WasmHash::from_raw("competing"),
                &principal,
                uid,
            )
            .unwrap();
        (reserved, competing)
    };
    let error = kernel
        .publish_initial_runtime(
            CapsuleCandidate::for_test(
                &kernel,
                Box::new(TestCapsule::new(&id, Arc::clone(&new_steps))),
            ),
            reserved,
            &principal,
            Some(uid),
            Some(&activation),
        )
        .await
        .expect_err("a vacant-view install must not acknowledge a different runtime");
    assert!(
        error.to_string().contains("acquired a live generation"),
        "{error}"
    );
    assert!(
        kernel
            .capsules
            .read()
            .await
            .is_current_runtime(&principal, &id, &competing)
    );
    assert!(old_steps.lock().unwrap().is_empty());
    assert_eq!(
        *new_steps.lock().unwrap(),
        [RouteStep::Retired, RouteStep::Cancelled]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_replacement_waiter_leaves_the_retired_generation_in_shutdown_custody() {
    let root = tempfile::tempdir().unwrap();
    let kernel =
        crate::test_kernel_with_home(astrid_core::dirs::AstridHome::from_path(root.path())).await;
    let id = CapsuleId::new("retired-generation-custody").unwrap();
    let principal = PrincipalId::default();
    let uid = kernel.principal_directory.uid_for(&principal).unwrap();
    let scope = RuntimeScope::Principal(uid);
    let steps = Arc::new(Mutex::new(Vec::new()));
    let unloaded = Arc::new(tokio::sync::Notify::new());
    let mut old = TestCapsule::new(&id, Arc::clone(&steps));
    old.unloaded = Some(Arc::clone(&unloaded));
    let (old_runtime, replacement_runtime, outstanding) = {
        let mut registry = kernel.capsules.write().await;
        let old_runtime = registry
            .register_principal_runtime(Box::new(old), WasmHash::from_raw("old"), &principal, uid)
            .unwrap();
        let replacement_runtime = registry
            .reserve_runtime_id(id.clone(), WasmHash::from_raw("new"), scope)
            .unwrap();
        let outstanding = registry.get_for(&principal, &id).unwrap();
        (old_runtime, replacement_runtime, outstanding)
    };
    let published = Arc::new(tokio::sync::Notify::new());
    let next = TestCapsule::new(&id, Arc::new(Mutex::new(Vec::new())));
    let notify = Arc::clone(&published);
    *next.on_publish.lock().unwrap() = Some(Box::new(move || notify.notify_one()));
    let candidate = CapsuleCandidate::for_test(&kernel, Box::new(next));
    let waiter = {
        let kernel = Arc::clone(&kernel);
        let id = id.clone();
        let principal = principal.clone();
        let replacement_runtime = replacement_runtime.clone();
        tokio::spawn(async move {
            kernel
                .publish_runtime_replacement(
                    &id,
                    &principal,
                    old_runtime,
                    crate::PreparedRuntimeReplacement {
                        capsule: candidate,
                        runtime_id: replacement_runtime,
                        principal_uid: Some(uid),
                        system_runtime: false,
                    },
                    None,
                )
                .await
        })
    };
    let deadline = Duration::from_secs(3);
    tokio::time::timeout(deadline, published.notified())
        .await
        .unwrap();
    waiter.abort();
    assert!(waiter.await.unwrap_err().is_cancelled());

    let mut close = std::pin::pin!(kernel.runtime_work.close());
    assert!(
        std::future::Future::poll(
            close.as_mut(),
            &mut std::task::Context::from_waker(std::task::Waker::noop())
        )
        .is_pending()
    );
    assert_eq!(
        kernel.capsules.read().await.runtime_id_for(&principal, &id),
        Some(replacement_runtime)
    );
    assert_eq!(
        *steps.lock().unwrap(),
        [
            RouteStep::Retired,
            RouteStep::Cancelled,
            RouteStep::Drained,
            RouteStep::Retired,
            RouteStep::Cancelled,
        ]
    );
    drop(outstanding);
    tokio::time::timeout(deadline, unloaded.notified())
        .await
        .unwrap();
    tokio::time::timeout(deadline, close).await.unwrap();
}
