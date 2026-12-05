use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn held_health_restart_does_not_block_another_runtime_or_duplicate_itself() {
    let (_d, home) = scratch_home();
    let kernel = test_kernel_with_home(home).await;
    let principal = PrincipalId::default();
    let uid = kernel.principal_directory.uid_for(&principal).unwrap();
    let held_id = CapsuleId::new("held-health-restart").unwrap();
    let peer_id = CapsuleId::new("peer-health-restart").unwrap();
    let (held_runtime, peer_runtime, deferred_runtime) = {
        let mut registry = kernel.capsules.write().await;
        let held = registry
            .register_principal_runtime(
                Box::new(FailingTestCapsule {
                    id: held_id.clone(),
                    manifest: CapsuleManifest::default(),
                }),
                astrid_capsule::registry::WasmHash::from_raw("held-health-restart"),
                &principal,
                uid,
            )
            .unwrap();
        let peer = registry
            .register_principal_runtime(
                Box::new(FailingTestCapsule {
                    id: peer_id.clone(),
                    manifest: CapsuleManifest::default(),
                }),
                astrid_capsule::registry::WasmHash::from_raw("peer-health-restart"),
                &principal,
                uid,
            )
            .unwrap();
        let deferred = registry
            .register_principal_runtime(
                Box::new(FailingTestCapsule {
                    id: CapsuleId::new("deferred-health-restart").unwrap(),
                    manifest: CapsuleManifest::default(),
                }),
                astrid_capsule::registry::WasmHash::from_raw("deferred-health-restart"),
                &principal,
                uid,
            )
            .unwrap();
        (held, peer, deferred)
    };
    let held_key = restart_tracker_key(&held_runtime);
    let peer_key = restart_tracker_key(&peer_runtime);
    let mut failures = vec![
        (
            principal.clone(),
            held_id.to_string(),
            held_runtime,
            "failed".into(),
        ),
        (
            principal.clone(),
            peer_id.to_string(),
            peer_runtime,
            "failed".into(),
        ),
    ];
    let deferred = (
        principal.clone(),
        "deferred-health-restart".to_owned(),
        deferred_runtime,
        "failed".into(),
    );
    let deferred_key = restart_tracker_key(&deferred.2);
    failures.push(deferred);
    let mut trackers = std::collections::HashMap::new();
    for key in [held_key.clone(), peer_key.clone(), deferred_key.clone()] {
        let mut tracker = RestartTracker::new();
        tracker.last_attempt = astrid_runtime::time::Instant::now()
            .checked_sub(RestartTracker::MAX_BACKOFF)
            .unwrap();
        trackers.insert(key, tracker);
    }
    let mut in_flight = std::collections::HashMap::new();
    let held_view = kernel.lock_capsule_view(&principal, &held_id).await;

    schedule_failed_capsule_restarts(&kernel, &failures, &mut trackers, &mut in_flight);
    assert_eq!(in_flight.len(), MAX_PARALLEL_HEALTH_RESTARTS);
    assert!(!in_flight.contains_key(&deferred_key));
    assert_eq!(trackers[&deferred_key].attempts, 0);
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while !in_flight.get(&peer_key).unwrap().is_finished() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("peer restart must finish while the first view is held");
    assert!(!in_flight.get(&held_key).unwrap().is_finished());
    schedule_failed_capsule_restarts(&kernel, &failures, &mut trackers, &mut in_flight);
    assert_eq!(in_flight.len(), 2, "a second tick cannot duplicate work");
    assert_eq!(trackers.get(&held_key).unwrap().attempts, 1);
    assert_eq!(trackers.get(&peer_key).unwrap().attempts, 1);
    reap_finished_health_restarts(&mut in_flight).await;
    schedule_failed_capsule_restarts(&kernel, &failures, &mut trackers, &mut in_flight);
    assert!(in_flight.contains_key(&deferred_key));
    assert_eq!(trackers[&deferred_key].attempts, 1);
    trackers.retain(|key, tracker| {
        in_flight.contains_key(key) || tracker_should_be_retained(tracker, true)
    });
    assert!(
        trackers.contains_key(&held_key),
        "in-flight budget must remain"
    );

    drop(held_view);
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while in_flight.values().any(|task| !task.is_finished()) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("both restart attempts must finish");
    reap_finished_health_restarts(&mut in_flight).await;
    assert!(in_flight.is_empty());
}
