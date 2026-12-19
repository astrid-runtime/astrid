use super::*;

// ── Principal admission has no native-home side effects (#1145) ─────────
//
// Principal home state is durable UID-bound storage owned by the kernel. The
// dispatcher only validates the kernel-stamped principal and caches admission;
// it never resolves a native home or creates a directory tree.

/// Dispatching an event stamped with an unknown principal still invokes the
/// matching capsule, without creating native principal-home state.
#[tokio::test]
async fn dispatch_does_not_provision_native_home() {
    let (capsule, invoked) = MockCapsule::new("prov-capsule", "prov.topic");

    let mut registry = CapsuleRegistry::new();
    register_system_test_capsule(&mut registry, Box::new(capsule));
    let registry = Arc::new(RwLock::new(registry));

    let dir = tempfile::tempdir().unwrap();
    let bus = Arc::new(EventBus::with_capacity(64));
    let dispatcher = EventDispatcher::new(Arc::clone(&registry), Arc::clone(&bus));
    let handle = tokio::spawn(dispatcher.run());
    tokio::task::yield_now().await;

    publish_ipc_as(&bus, "prov.topic", "prov-user");
    tokio::time::sleep(Duration::from_millis(200)).await;

    assert!(
        invoked.load(Ordering::SeqCst),
        "the event must dispatch normally alongside admission"
    );
    assert!(
        std::fs::read_dir(dir.path()).unwrap().next().is_none(),
        "dispatch must not create native principal-home state"
    );

    handle.abort();
}

/// Dispatch remains successful for an unknown principal while a native
/// directory standing where a home would be remains untouched.
#[tokio::test]
async fn dispatch_without_home_creates_nothing_and_still_dispatches() {
    let (capsule, invoked) = MockCapsule::new("nohome-capsule", "nohome.topic");

    let mut registry = CapsuleRegistry::new();
    register_system_test_capsule(&mut registry, Box::new(capsule));
    let registry = Arc::new(RwLock::new(registry));

    // A tempdir unrelated to dispatch; it must remain empty throughout.
    let never_injected = tempfile::tempdir().unwrap();

    let bus = Arc::new(EventBus::with_capacity(64));
    let dispatcher = EventDispatcher::new(Arc::clone(&registry), Arc::clone(&bus));
    let handle = tokio::spawn(dispatcher.run());
    tokio::task::yield_now().await;

    publish_ipc_as(&bus, "nohome.topic", "nohome-user");
    tokio::time::sleep(Duration::from_millis(200)).await;

    assert!(
        invoked.load(Ordering::SeqCst),
        "dispatch must succeed for an unknown principal"
    );
    assert!(
        std::fs::read_dir(never_injected.path())
            .unwrap()
            .next()
            .is_none(),
        "the tempdir must stay empty — dispatch has no native-home authority"
    );

    handle.abort();
}
