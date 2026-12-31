use super::callback_revocation_tests::{WorkerCase, hold_worker, start_worker};
use super::lease_authority::worker::Worker;
use super::*;

#[tokio::test]
async fn retired_mount_cannot_remove_a_replaced_registry_slot() {
    let temporary = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = Arc::new(crate::test_kernel_with_home(home).await);
    let caller = PrincipalId::default();
    let mount = |name| {
        issue_lease(
            &kernel,
            caller.clone(),
            true,
            StorageProviderViewV1::Admin,
            StorageFilesystemTargetV1::OwnerRoot,
            StorageProviderAccessV1::ReadOnly,
            "test-provider".to_owned(),
            temporary.path().join(name),
        )
    };
    let original = mount("original").await.unwrap();
    let successor = mount("successor").await.unwrap();
    let original_state = Arc::clone(
        kernel
            .storage_mounts
            .get(&original.mount_id)
            .unwrap()
            .value(),
    );
    let successor_state = Arc::clone(
        kernel
            .storage_mounts
            .get(&successor.mount_id)
            .unwrap()
            .value(),
    );
    {
        let _issues = kernel.pending_mount_issues.lock();
        kernel
            .storage_mounts
            .insert(original.mount_id, Arc::clone(&successor_state));
    }

    let result = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        retire_lease(Some(&kernel), &original_state),
    )
    .await
    .unwrap();
    let original_manifest_preserved = original_state
        .resource_path
        .join(LEASE_MANIFEST_NAME)
        .is_file();
    let successor_preserved = {
        let _issues = kernel.pending_mount_issues.lock();
        kernel
            .storage_mounts
            .insert(original.mount_id, Arc::clone(&original_state))
            .is_some_and(|previous| Arc::ptr_eq(&previous, &successor_state))
    };
    let successor_endpoint_live =
        local_transport::endpoint_is_present(&successor.callback_path).unwrap();
    retire_lease(Some(&kernel), &original_state).await.unwrap();
    revoke_lease(&kernel, &caller, true, successor.mount_id)
        .await
        .unwrap();

    assert!(
        result
            .unwrap_err()
            .contains("was replaced during retirement")
    );
    assert!(original_manifest_preserved && successor_preserved && successor_endpoint_live);
}

#[tokio::test]
async fn listener_exit_waiter_ignores_values_until_sender_closure() {
    let (sender, receiver) = watch::channel(());
    let mut waiter = std::pin::pin!(observe_mount_listener_exit(7u64, receiver));
    std::future::poll_fn(|cx| {
        assert!(waiter.as_mut().poll(cx).is_pending());
        sender.send(()).unwrap();
        assert!(waiter.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    drop(sender);
    let lease = tokio::time::timeout(std::time::Duration::from_secs(5), waiter)
        .await
        .unwrap();
    assert_eq!(lease.into_lease(), 7);
}

#[tokio::test]
async fn dropping_an_unpolled_listener_closes_its_own_exit_channel() {
    let temporary = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = crate::test_kernel_with_home(home).await;
    let caller = PrincipalId::default();
    let lease = issue_lease(
        &kernel,
        caller.clone(),
        true,
        StorageProviderViewV1::Admin,
        StorageFilesystemTargetV1::OwnerRoot,
        StorageProviderAccessV1::ReadWrite,
        "test-provider".to_owned(),
        temporary.path().join("mount"),
    )
    .await
    .unwrap();
    let state = kernel.storage_mounts.observe(&lease.mount_id).unwrap();
    let directory = temporary.path().join("unpolled");
    astrid_core::platform_fs::ensure_private_directory(&directory).unwrap();
    let path = directory.join("control.sock");
    let socket = bind_private_listener(&directory, &path).unwrap();
    let (exit, receiver) = watch::channel(());
    let (peer_exit, peer_receiver) = watch::channel(());
    let shutdown = state.shutdown_tx.subscribe();
    let listener = serve_listener(
        Arc::downgrade(&kernel),
        MountedListener::new(Arc::clone(&state), socket, exit),
        shutdown,
    );
    let mut wait = std::pin::pin!(observe_mount_listener_exit(Arc::clone(&state), receiver));
    let mut peer_wait = std::pin::pin!(observe_mount_listener_exit((), peer_receiver));
    std::future::poll_fn(|cx| {
        assert!(wait.as_mut().poll(cx).is_pending());
        assert!(peer_wait.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    drop(listener);
    let observed = tokio::time::timeout(std::time::Duration::from_secs(5), wait)
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&observed.into_lease(), &state));
    std::future::poll_fn(|cx| {
        assert!(peer_wait.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    drop(peer_exit);
    revoke_lease(&kernel, &caller, true, lease.mount_id)
        .await
        .unwrap();
}

#[tokio::test]
async fn cancelled_mount_listener_drains_its_admitted_worker() {
    let temporary = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = crate::test_kernel_with_home(home).await;
    let caller = PrincipalId::default();
    let lease = issue_lease(
        &kernel,
        caller.clone(),
        true,
        StorageProviderViewV1::Admin,
        StorageFilesystemTargetV1::OwnerRoot,
        StorageProviderAccessV1::ReadWrite,
        "test-provider".to_owned(),
        temporary.path().join("mount"),
    )
    .await
    .unwrap();
    let state = Arc::clone(kernel.storage_mounts.get(&lease.mount_id).unwrap().value());

    let gate = Arc::new(WorkerTestGate {
        entered: tokio::sync::Semaphore::new(0),
        release: tokio::sync::Semaphore::new(0),
    });
    *state.effect_test_gate.lock().unwrap() = Some(Arc::clone(&gate));

    // The issued listener stays live. Use a separate endpoint so the test
    // controls cancellation without adding a production task-abort handle.
    let directory = temporary.path().join("cancel");
    astrid_core::platform_fs::ensure_private_directory(&directory).unwrap();
    let path = directory.join("control.sock");
    let socket = bind_private_listener(&directory, &path).unwrap();
    let (exit, receiver) = watch::channel(());
    let (_shutdown, shutdown_rx) = watch::channel(false);
    let mut listener = Box::pin(serve_listener(
        Arc::downgrade(&kernel),
        MountedListener::new(Arc::clone(&state), socket, exit),
        shutdown_rx,
    ));
    let observer = observe_mount_listener_exit(lease.mount_id, receiver);
    let deadline = std::time::Duration::from_secs(5);
    let mut stream = tokio::select! {
        () = &mut listener => panic!("listener exited before accepting the connection"),
        result = tokio::time::timeout(deadline, local_transport::connect(&path)) => {
            result.expect("connect must finish").unwrap()
        },
    };
    let worker_started = {
        let request = request_v1(
            &mut stream,
            &lease.lease_token,
            create("cancelled-listener.bin"),
        );
        tokio::select! {
            biased;
            reached = tokio::time::timeout(deadline, gate.entered.acquire()) => {
                if let Ok(Ok(permit)) = reached {
                    permit.forget();
                    true
                } else {
                    false
                }
            },
            () = &mut listener => false,
            _ = request => false,
        }
    };
    drop(listener);
    // Drain the aborted connection while the backend remains held. Otherwise
    // a pending revoke might only be waiting for the connection to exit.
    let connection_drained = tokio::time::timeout(deadline, state.connections.close_and_drain())
        .await
        .is_ok();
    let mut revoke = std::pin::pin!(revoke_lease(&kernel, &caller, true, lease.mount_id));
    let acknowledgement =
        std::future::poll_fn(|context| std::task::Poll::Ready(revoke.as_mut().poll(context))).await;
    let worker_retained = state.in_flight_mutations.load(Ordering::Acquire) == 1
        && kernel.storage_mount_mutations.try_lock().is_err();
    gate.release.add_permits(1);
    assert!(
        connection_drained,
        "the aborted connection must drain independently"
    );
    assert!(
        worker_retained,
        "the detached worker must retain serialization and accounting"
    );
    assert!(
        worker_started,
        "the filesystem worker must have entered the held operation"
    );
    assert!(
        acknowledgement.is_pending(),
        "revocation must wait for the worker"
    );
    let lease_id = tokio::time::timeout(deadline, observer).await.unwrap();
    assert_eq!(lease_id.into_lease(), lease.mount_id);
    assert_cancelled_mount_transport_closed(&mut stream, &path, deadline).await;
    let receipt = tokio::time::timeout(deadline, revoke)
        .await
        .expect("the detached mount worker must drain")
        .unwrap();
    assert_eq!(receipt.mount_id(), lease.mount_id);
    assert!(state.dirty.load(Ordering::Acquire));
}

async fn assert_cancelled_mount_transport_closed(
    stream: &mut LocalStream,
    path: &std::path::Path,
    deadline: std::time::Duration,
) {
    let mut trailing = [0_u8; 1];
    let read = tokio::time::timeout(deadline, stream.read(&mut trailing))
        .await
        .expect("cancelling the listener must close the accepted connection");
    assert!(
        matches!(read, Ok(0))
            || matches!(
                read,
                Err(ref error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::BrokenPipe
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::NotConnected
                    )
            ),
        "expected transport closure, got {read:?}"
    );
    let outcome = local_transport::connect_outcome(path).await.unwrap();
    assert!(matches!(
        outcome,
        local_transport::ConnectOutcome::Stale | local_transport::ConnectOutcome::Absent
    ));
}

#[tokio::test]
async fn another_leases_drain_evidence_cannot_authorize_mount_cleanup() {
    let temporary = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = Arc::new(crate::test_kernel_with_home(home).await);
    let caller = PrincipalId::default();
    let mount = |name| {
        issue_lease(
            &kernel,
            caller.clone(),
            true,
            StorageProviderViewV1::Admin,
            StorageFilesystemTargetV1::OwnerRoot,
            StorageProviderAccessV1::ReadOnly,
            "test-provider".to_owned(),
            temporary.path().join(name),
        )
    };
    let target = mount("target").await.unwrap();
    let peer = mount("peer").await.unwrap();
    let target_state = Arc::clone(kernel.storage_mounts.get(&target.mount_id).unwrap().value());
    let peer_state = Arc::clone(kernel.storage_mounts.get(&peer.mount_id).unwrap().value());

    revoke_lease(&kernel, &caller, true, peer.mount_id)
        .await
        .unwrap();
    let peer_exit = wait_for_mount_listener_exit(peer_state.as_ref()).await;
    // Keep the target listener alive so its autonomous retirement cannot
    // race the assertions. Supply the target identity in the single-gate
    // mismatch cases to isolate each gate check.
    let target_exit = || {
        lease_authority::retirement::ListenerExited::observe(
            target_state.as_ref(),
            &Err::<(), ()>(()),
        )
        .unwrap()
    };
    #[cfg(windows)]
    let endpoint = |lease| {
        lease_authority::retirement::EndpointAbsent::observe(lease, Ok::<_, ()>(())).unwrap()
    };
    let foreign_receipts = [
        MountDrain {
            #[cfg(windows)]
            endpoint: endpoint(target_state.as_ref()),
            callbacks: target_state.callbacks.close_and_drain().await,
            listener: peer_exit,
            connections: target_state.connections.close_and_drain().await,
        },
        MountDrain {
            #[cfg(windows)]
            endpoint: endpoint(target_state.as_ref()),
            callbacks: peer_state.callbacks.close_and_drain().await,
            listener: target_exit(),
            connections: target_state.connections.close_and_drain().await,
        },
        MountDrain {
            #[cfg(windows)]
            endpoint: endpoint(target_state.as_ref()),
            callbacks: target_state.callbacks.close_and_drain().await,
            listener: target_exit(),
            connections: peer_state.connections.close_and_drain().await,
        },
        // Ownership by the same lease cannot substitute for the exact
        // callback or connection gate carried by the drain witness.
        MountDrain {
            #[cfg(windows)]
            endpoint: endpoint(target_state.as_ref()),
            callbacks: target_state.connections.close_and_drain().await,
            listener: target_exit(),
            connections: target_state.callbacks.close_and_drain().await,
        },
        #[cfg(windows)]
        MountDrain {
            endpoint: endpoint(peer_state.as_ref()),
            callbacks: target_state.callbacks.close_and_drain().await,
            listener: target_exit(),
            connections: target_state.connections.close_and_drain().await,
        },
    ];
    // Seal the work gates without signaling the test listener to clean up.
    let sealed = lease_authority::retirement::SealedLease::seal(&target_state, |state| {
        state.callbacks.seal();
        state.connections.seal();
    });
    for drain in foreign_receipts {
        let error = remove_retired_lease(Some(&kernel), &sealed, drain)
            .expect_err("foreign evidence must refuse lease cleanup");
        assert!(
            error.contains("drain evidence for another lease"),
            "{error}"
        );
        assert!(
            target_state
                .resource_path
                .join(LEASE_MANIFEST_NAME)
                .is_file()
        );
        assert!(Arc::ptr_eq(
            kernel
                .storage_mounts
                .get(&target.mount_id)
                .expect("target stays registered")
                .value(),
            &target_state,
        ));
    }

    assert_matching_drain_retires_target(&kernel, &caller, target.mount_id, &target_state).await;
}

async fn assert_matching_drain_retires_target(
    kernel: &Kernel,
    caller: &PrincipalId,
    mount_id: StorageMountId,
    state: &StorageMountLeaseState,
) {
    let confirmed = revoke_lease(kernel, caller, true, mount_id)
        .await
        .expect("matching evidence retires the original lease");
    assert_eq!(confirmed.mount_id(), mount_id);
    assert!(!kernel.storage_mounts.contains_key(&mount_id));
    assert!(!state.resource_path.exists());
}

struct ObservePermitDuringDrop {
    gate: Arc<RuntimeWork>,
    still_counted: Arc<AtomicBool>,
}

impl Drop for ObservePermitDuringDrop {
    fn drop(&mut self) {
        let mut drain = std::pin::pin!(self.gate.close_and_drain());
        let context = &mut std::task::Context::from_waker(std::task::Waker::noop());
        self.still_counted
            .store(drain.as_mut().poll(context).is_pending(), Ordering::Release);
    }
}

#[tokio::test]
async fn rejected_sync_handoff_releases_resources_before_the_permit() {
    for (live, retained, expected) in [(false, true, "stale"), (true, false, "unavailable")] {
        let gate = Arc::new(RuntimeWork::default());
        let serialization = Arc::new(tokio::sync::Mutex::new(()));
        let guard = Arc::clone(&serialization).lock_owned().await;
        let permit = gate.admit_owned_if(|| true).unwrap();
        let still_counted = Arc::new(AtomicBool::new(false));
        let probe = ObservePermitDuringDrop {
            gate: Arc::clone(&gate),
            still_counted: Arc::clone(&still_counted),
        };

        let result = Queued::prepare_sync(
            ((guard, probe), permit),
            live,
            retained,
            "stale",
            "unavailable",
        );

        assert!(matches!(result, Err(error) if error == expected));
        assert!(still_counted.load(Ordering::Acquire));
        assert!(serialization.try_lock().is_ok());
        tokio::time::timeout(std::time::Duration::from_secs(5), gate.close_and_drain())
            .await
            .unwrap();
    }
}

#[test]
fn aborting_a_queued_mount_worker_releases_its_lock_and_permit() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let deadline = std::time::Duration::from_secs(5);
        let (started, occupied) = tokio::sync::oneshot::channel();
        let (resume, release) = std::sync::mpsc::channel();
        let blocker = tokio::task::spawn_blocking(move || {
            started.send(()).unwrap();
            release.recv().unwrap();
        });
        tokio::time::timeout(deadline, occupied)
            .await
            .unwrap()
            .unwrap();

        let gate = Arc::new(RuntimeWork::default());
        let mutex = Arc::new(tokio::sync::Mutex::new(()));
        let permit = gate.admit_owned_if(|| true).unwrap();
        let guard = Arc::clone(&mutex).lock_owned().await;
        let still_counted = Arc::new(AtomicBool::new(false));
        let probe = ObservePermitDuringDrop {
            gate: Arc::clone(&gate),
            still_counted: Arc::clone(&still_counted),
        };
        let work = Queued::prepare_sync(((guard, probe), permit), true, true, (), ()).unwrap();
        let task = start_mount_worker(work, |_, _| {
            panic!("the blocking worker must be cancelled before it starts");
        });
        let mut drain = std::pin::pin!(gate.close_and_drain());
        std::future::poll_fn(|cx| {
            assert!(drain.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        assert!(mutex.try_lock().is_err());

        task.abort();
        resume.send(()).unwrap();
        blocker.await.unwrap();
        tokio::time::timeout(deadline, drain).await.unwrap();
        assert!(mutex.try_lock().is_ok());
        assert!(
            tokio::time::timeout(deadline, task)
                .await
                .unwrap()
                .unwrap_err()
                .is_cancelled()
        );
        assert!(still_counted.load(Ordering::Acquire));
        assert!(gate.admit_if(|| true).is_none());
    });
}

#[tokio::test]
async fn mount_worker_unwind_releases_resources_before_drain() {
    struct ObserveDrainOnDrop {
        gate: Arc<RuntimeWork>,
        still_counted: Option<tokio::sync::oneshot::Sender<bool>>,
    }

    impl Drop for ObserveDrainOnDrop {
        fn drop(&mut self) {
            let mut drain = std::pin::pin!(self.gate.close_and_drain());
            let context = &mut std::task::Context::from_waker(std::task::Waker::noop());
            if let Some(still_counted) = self.still_counted.take() {
                let _ = still_counted.send(drain.as_mut().poll(context).is_pending());
            }
        }
    }

    // End the closure's access to the permit before its resources unwind.
    // This must leave the scheduler's counted ownership intact.
    fn stop_using_permit<P>(_permit: P) {}

    let gate = Arc::new(RuntimeWork::default());
    let permit = gate.admit_owned_if(|| true).unwrap();
    let serialization = Arc::new(tokio::sync::Mutex::new(()));
    let guard = Arc::clone(&serialization).lock_owned().await;
    let (observe, dropped) = tokio::sync::oneshot::channel();
    let probe = ObserveDrainOnDrop {
        gate: Arc::clone(&gate),
        still_counted: Some(observe),
    };
    let work = Queued::prepare_sync(((guard, probe), permit), true, true, (), ()).unwrap();
    let worker = start_mount_worker(work, |(guard, probe), permit| {
        let _resources = (guard, probe);
        stop_using_permit(permit);
        panic!("test worker unwinds before returning");
    });

    let deadline = std::time::Duration::from_secs(5);
    let error = tokio::time::timeout(deadline, worker)
        .await
        .unwrap()
        .unwrap_err();
    assert!(error.is_panic());
    assert!(
        tokio::time::timeout(deadline, dropped)
            .await
            .unwrap()
            .unwrap(),
        "resource drop must precede callback drain"
    );
    tokio::time::timeout(deadline, gate.close_and_drain())
        .await
        .unwrap();
    assert!(serialization.try_lock().is_ok());
}

#[test]
fn dropping_the_queued_waiter_retains_the_permit_until_the_sealed_worker_exits() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let deadline = std::time::Duration::from_secs(5);
        let (started, occupied) = tokio::sync::oneshot::channel();
        let (resume, release) = std::sync::mpsc::channel();
        let blocker = tokio::task::spawn_blocking(move || {
            started.send(()).unwrap();
            release.recv().ok();
        });
        tokio::time::timeout(deadline, occupied)
            .await
            .unwrap()
            .unwrap();

        let gate = Arc::new(RuntimeWork::default());
        let serialization = Arc::new(tokio::sync::Mutex::new(()));
        let guard = Arc::clone(&serialization).lock_owned().await;
        let permit = gate.admit_owned_if(|| true).unwrap();
        let (finished, completion) = tokio::sync::oneshot::channel();
        let work =
            Queued::prepare_sync(((guard, Arc::clone(&gate)), permit), true, true, (), ()).unwrap();
        drop(start_mount_worker(
            work,
            move |(guard, selected), queued| {
                let (_, effect) = Worker::new((guard, queued), &selected).acquire_and_run(
                    |&gate| gate.admit_if(|| true),
                    |permit, gate| permit.belongs_to(gate),
                    |_, _, _| true,
                );
                finished.send(effect).unwrap();
            },
        ));

        let mut drain = std::pin::pin!(gate.close_and_drain());
        std::future::poll_fn(|context| {
            assert!(drain.as_mut().poll(context).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        assert!(serialization.try_lock().is_err());

        resume.send(()).unwrap();
        tokio::time::timeout(deadline, blocker)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            tokio::time::timeout(deadline, completion)
                .await
                .unwrap()
                .unwrap(),
            None,
            "a queued worker cannot start its effect after sealing"
        );
        tokio::time::timeout(deadline, drain).await.unwrap();
        assert!(serialization.try_lock().is_ok());
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_seals_all_mounts_before_waiting_for_multiple_workers() {
    let root = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(root.path().join(".astrid"));
    let kernel = Arc::new(crate::test_kernel_with_home(home).await);
    let caller = PrincipalId::default();
    let mut workers = Vec::new();
    let mut endpoints = Vec::new();
    for name in ["mount-a", "mount-b"] {
        let lease = issue_lease(
            &kernel,
            caller.clone(),
            true,
            StorageProviderViewV1::Admin,
            StorageFilesystemTargetV1::OwnerRoot,
            StorageProviderAccessV1::ReadWrite,
            "test-provider".to_owned(),
            root.path().join(name),
        )
        .await
        .unwrap();
        endpoints.push(lease.callback_path.clone());
        let filename = format!("{name}.txt");
        assert_eq!(
            callback(&lease, &lease.lease_token, create(&filename)).await,
            StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Done)
        );
        let state = Arc::clone(kernel.storage_mounts.get(&lease.mount_id).unwrap().value());
        let gate = Arc::new(WorkerTestGate {
            entered: tokio::sync::Semaphore::new(0),
            release: tokio::sync::Semaphore::new(0),
        });
        *state.effect_test_gate.lock().unwrap() = Some(Arc::clone(&gate));
        let closure = (state.shutdown_tx.subscribe(), Arc::clone(&state));
        let worker = tokio::spawn(async move {
            dispatch_v1_operation(
                &state,
                &lease.lease_token,
                StorageFilesystemOperationV1::Read {
                    path: filename,
                    offset: 0,
                    length: 1,
                },
            )
            .await
        });
        workers.push((gate, closure, worker));
    }
    let deadline = std::time::Duration::from_secs(5);
    for (gate, _, _) in &workers {
        tokio::time::timeout(deadline, gate.entered.acquire())
            .await
            .expect("worker reached the effect gate")
            .unwrap()
            .forget();
    }
    let closing = Arc::clone(&kernel);
    let shutdown = tokio::spawn(async move { closing.shutdown(None).await });
    let sealed = tokio::time::timeout(deadline, async {
        for (_, (closing, lease), _) in &mut workers {
            assert_mount_admission_sealed_on_signal(closing, lease).await;
        }
    })
    .await;
    let storage_open = kernel.kv.exists("shutdown-order", "probe").await.is_ok();
    let drained_early = shutdown.is_finished();
    for (gate, _, _) in &workers {
        gate.release.add_permits(1);
    }
    assert!(sealed.is_ok() && storage_open && !drained_early);
    for (_, _, worker) in workers {
        let outcome = tokio::time::timeout(deadline, worker)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            outcome,
            StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Data(_))
        ));
    }
    tokio::time::timeout(deadline, shutdown)
        .await
        .unwrap()
        .unwrap();
    assert!(kernel.storage_mounts.is_empty());
    for endpoint in endpoints {
        assert!(!local_transport::endpoint_is_present(&endpoint).unwrap());
    }
    assert!(matches!(
        issue_lease(
            &kernel,
            caller,
            true,
            StorageProviderViewV1::Admin,
            StorageFilesystemTargetV1::OwnerRoot,
            StorageProviderAccessV1::ReadOnly,
            "test-provider".to_owned(),
            root.path().join("late"),
        )
        .await,
        Err(error) if error.contains("shutting down")
    ));
}

async fn assert_mount_admission_sealed_on_signal(
    closing: &mut watch::Receiver<bool>,
    lease: &StorageMountLeaseState,
) {
    drop(closing.wait_for(|closed| *closed).await.unwrap());
    assert!(lease.accept_callback().is_none());
    assert!(lease.admit_effect().is_none());
    assert!(lease.connections.admit_owned().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn shutdown_snapshot_includes_a_mount_whose_publication_was_pending() {
    shutdown_waits_for_mount_publication(PendingPublication::Present).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn shutdown_waits_for_refused_mount_publication_to_roll_back() {
    shutdown_waits_for_mount_publication(PendingPublication::Retired).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn shutdown_waits_for_a_mount_with_a_missing_reservation_to_roll_back() {
    shutdown_waits_for_mount_publication(PendingPublication::Missing).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn shutdown_waits_for_publication_with_a_mismatched_requester_to_roll_back() {
    shutdown_waits_for_mount_publication(PendingPublication::MismatchedRequester).await;
}

#[derive(Clone, Copy)]
enum PendingPublication {
    Present,
    Retired,
    Missing,
    MismatchedRequester,
}

async fn shutdown_waits_for_mount_publication(reservation: PendingPublication) {
    let temporary = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = crate::test_kernel_with_home(home).await;
    let (prepared, publish) = kernel.pending_mount_issues.hold_next_publication();
    let issuing = Arc::clone(&kernel);
    let mountpoint = temporary.path().join("pending");
    let issue = tokio::spawn(async move {
        issue_lease(
            &issuing,
            PrincipalId::default(),
            true,
            StorageProviderViewV1::Admin,
            StorageFilesystemTargetV1::OwnerRoot,
            StorageProviderAccessV1::ReadOnly,
            "test-provider".to_owned(),
            mountpoint,
        )
        .await
    });
    let deadline = std::time::Duration::from_secs(5);
    let (resource, endpoint) = tokio::time::timeout(deadline, prepared)
        .await
        .expect("mount preparation reached publication")
        .unwrap();
    let unpublished = kernel.storage_mounts.is_empty();
    let prepared_endpoint = local_transport::endpoint_is_present(&endpoint).unwrap();
    let prepared_manifest = resource.join(LEASE_MANIFEST_NAME).is_file();
    let sibling = tempfile::tempdir_in(resource.parent().unwrap()).unwrap();
    let sibling_manifest = sibling.path().join(LEASE_MANIFEST_NAME);
    std::fs::write(&sibling_manifest, b"unrelated mount").unwrap();
    match reservation {
        PendingPublication::Present => {},
        PendingPublication::Retired => {
            let requester = PrincipalId::default();
            let uid = kernel.principal_directory.uid_for(&requester).unwrap();
            retire_requester(&kernel, &requester, Some(uid)).await;
        },
        PendingPublication::Missing => {
            let mut pending = kernel.pending_mount_issues.lock();
            assert_eq!(pending.len(), 1);
            pending.clear();
        },
        PendingPublication::MismatchedRequester => {
            let mut pending = kernel.pending_mount_issues.lock();
            assert_eq!(pending.len(), 1);
            let replacement = PrincipalId::new("replacement-requester").unwrap();
            *pending.values_mut().next().unwrap() =
                lease_authority::reservation::Reservation::Preparing(Requester::new(
                    &replacement,
                    None,
                ));
        },
    }

    let mut shutdown = std::pin::pin!(kernel.shutdown(None));
    let pending = std::future::poll_fn(|cx| {
        std::task::Poll::Ready(std::future::Future::poll(shutdown.as_mut(), cx).is_pending())
    })
    .await;
    let sealed = kernel.runtime_work.admit().is_none();
    publish.send(()).unwrap();
    assert!(unpublished && prepared_endpoint && prepared_manifest && pending && sealed);
    let result = tokio::time::timeout(deadline, issue)
        .await
        .unwrap()
        .unwrap();
    if matches!(
        reservation,
        PendingPublication::Retired
            | PendingPublication::Missing
            | PendingPublication::MismatchedRequester
    ) {
        assert!(matches!(result, Err(error) if error.contains("requester retired")));
        assert!(!local_transport::endpoint_is_present(&endpoint).unwrap());
        assert!(!resource.exists());
    } else {
        assert_eq!(result.unwrap().callback_path, endpoint);
    }
    tokio::time::timeout(deadline, shutdown).await.unwrap();
    assert!(kernel.storage_mounts.is_empty());
    assert!(!local_transport::endpoint_is_present(&endpoint).unwrap());
    assert!(!resource.exists());
    assert_eq!(std::fs::read(sibling_manifest).unwrap(), b"unrelated mount");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn orderly_shutdown_joins_a_mount_worker_after_its_waiter_is_cancelled() {
    let temporary = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = Arc::new(crate::test_kernel_with_home(home).await);
    let caller = PrincipalId::default();
    let mount = |path: &'static str| {
        issue_lease(
            &kernel,
            caller.clone(),
            true,
            StorageProviderViewV1::Admin,
            StorageFilesystemTargetV1::OwnerRoot,
            StorageProviderAccessV1::ReadWrite,
            "test-provider".to_owned(),
            temporary.path().join(path),
        )
    };
    let first = mount("first").await.unwrap();
    let second = mount("second").await.unwrap();
    assert_eq!(
        callback(&first, &first.lease_token, create("in-flight.bin")).await,
        StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Done)
    );
    let state = Arc::clone(kernel.storage_mounts.get(&first.mount_id).unwrap().value());
    let peer = Arc::clone(kernel.storage_mounts.get(&second.mount_id).unwrap().value());
    let gate = hold_worker(&state);
    let wait = start_worker(
        WorkerCase::CancelledWrite,
        Arc::clone(&kernel),
        Arc::clone(&state),
        caller.clone(),
        first.lease_token.clone(),
    );
    let deadline = std::time::Duration::from_secs(5);
    tokio::time::timeout(deadline, gate.entered.acquire())
        .await
        .expect("mount worker entered")
        .unwrap()
        .forget();
    wait.abort();
    assert!(wait.await.unwrap_err().is_cancelled());

    let closing = Arc::clone(&kernel);
    let shutdown = tokio::spawn(async move { closing.shutdown(None).await });
    let mut peer_closed = peer.shutdown_tx.subscribe();
    let sealed = tokio::time::timeout(deadline, peer_closed.wait_for(|closed| *closed))
        .await
        .is_ok_and(|result| result.is_ok());
    let worker_still_running = state.in_flight_mutations.load(Ordering::Acquire) == 1;
    let finished = shutdown.is_finished();
    gate.release.add_permits(1);
    assert!(
        sealed,
        "the peer lease must be sealed before the held worker drains"
    );
    assert!(worker_still_running && !finished);
    tokio::time::timeout(deadline, shutdown)
        .await
        .unwrap()
        .unwrap();
    assert!(kernel.storage_mounts.is_empty());
    assert!(!local_transport::endpoint_is_present(&first.callback_path).unwrap());
    assert!(!local_transport::endpoint_is_present(&second.callback_path).unwrap());
    assert!(matches!(mount("late").await, Err(reason) if reason.contains("shutting down")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revocation_acknowledges_after_the_native_listener_exits() {
    let temporary = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = Arc::new(crate::test_kernel_with_home(home).await);
    let caller = PrincipalId::default();
    let lease = issue_lease(
        &kernel,
        caller.clone(),
        true,
        StorageProviderViewV1::Admin,
        StorageFilesystemTargetV1::OwnerRoot,
        StorageProviderAccessV1::ReadOnly,
        "test-provider".to_owned(),
        temporary.path().join("mount"),
    )
    .await
    .unwrap();
    let state = Arc::clone(kernel.storage_mounts.get(&lease.mount_id).unwrap().value());
    let gate = Arc::new(WorkerTestGate {
        entered: tokio::sync::Semaphore::new(0),
        release: tokio::sync::Semaphore::new(0),
    });
    *state.listener_exit_test_gate.lock().unwrap() = Some(Arc::clone(&gate));
    let deadline = std::time::Duration::from_secs(5);
    let mut revoke = std::pin::pin!(revoke_lease(&kernel, &caller, true, lease.mount_id));
    let before_exit = tokio::select! {
        result = &mut revoke => Some(result),
        reached = tokio::time::timeout(deadline, gate.entered.acquire()) => {
            reached.expect("native listener reached exit").unwrap().forget();
            None
        },
    };
    let endpoint_before_exit = local_transport::endpoint_is_present(&lease.callback_path).unwrap();
    gate.release.add_permits(1);
    assert!(
        before_exit.is_none(),
        "revoke completed while the listener was still held"
    );
    assert!(endpoint_before_exit);
    let receipt = tokio::time::timeout(deadline, revoke)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(receipt.mount_id(), lease.mount_id);
    assert!(!local_transport::endpoint_is_present(&lease.callback_path).unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revocation_joins_an_accepted_connection_before_acknowledging() {
    let temporary = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = crate::test_kernel_with_home(home).await;
    let caller = PrincipalId::default();
    let lease = issue_lease(
        &kernel,
        caller.clone(),
        false,
        StorageProviderViewV1::Principal(caller.clone()),
        StorageFilesystemTargetV1::OwnerRoot,
        StorageProviderAccessV1::ReadOnly,
        "test-provider".to_owned(),
        temporary.path().join("mount"),
    )
    .await
    .unwrap();
    let state = Arc::clone(kernel.storage_mounts.get(&lease.mount_id).unwrap().value());
    let gate = Arc::new(WorkerTestGate {
        entered: tokio::sync::Semaphore::new(0),
        release: tokio::sync::Semaphore::new(0),
    });
    *state.connection_exit_test_gate.lock().unwrap() = Some(Arc::clone(&gate));
    let mut stream = local_transport::connect(&lease.callback_path)
        .await
        .unwrap();
    assert!(matches!(
        request_v1(
            &mut stream,
            &lease.lease_token,
            StorageFilesystemOperationV1::Sync
        )
        .await,
        StorageFilesystemOutcomeV1::Success(_)
    ));

    let deadline = std::time::Duration::from_secs(5);
    let mut revoke = std::pin::pin!(revoke_lease(&kernel, &caller, false, lease.mount_id));
    let early = tokio::select! {
        result = &mut revoke => Some(result),
        reached = tokio::time::timeout(deadline, gate.entered.acquire()) => {
            reached.expect("accepted connection reached exit").unwrap().forget();
            None
        },
    };
    gate.release.add_permits(1);
    assert!(
        early.is_none(),
        "revocation returned before its accepted connection exited"
    );
    let receipt = tokio::time::timeout(deadline, revoke)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(receipt.mount_id(), lease.mount_id);
    #[cfg(unix)]
    {
        let mut trailing = [0_u8; 1];
        let read = tokio::time::timeout(deadline, stream.read(&mut trailing))
            .await
            .expect("acknowledged revocation closes the accepted socket")
            .unwrap();
        assert_eq!(read, 0, "the closed callback has no trailing reply");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_mount_cleanup_retains_the_sealed_lease_for_retry() {
    let temporary = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = crate::test_kernel_with_home(home).await;
    let caller = PrincipalId::default();
    let lease = issue_lease(
        &kernel,
        caller.clone(),
        false,
        StorageProviderViewV1::Principal(caller.clone()),
        StorageFilesystemTargetV1::OwnerRoot,
        StorageProviderAccessV1::ReadOnly,
        "test-provider".to_owned(),
        temporary.path().join("mount"),
    )
    .await
    .unwrap();
    let state = Arc::clone(kernel.storage_mounts.get(&lease.mount_id).unwrap().value());

    // A real nonempty directory error makes the earlier resource removals
    // succeed and leaves just the final directory cleanup to retry.
    let retained = lease.resource_path.join("retained");
    std::fs::write(&retained, b"leave untouched").unwrap();
    let error = revoke_lease(&kernel, &caller, false, lease.mount_id)
        .await
        .unwrap_err();
    assert!(error.contains("clean up storage mount"), "{error}");
    assert!(Arc::ptr_eq(
        kernel.storage_mounts.get(&lease.mount_id).unwrap().value(),
        &state
    ));
    assert!(!local_transport::endpoint_is_present(&lease.callback_path).unwrap());
    assert!(!lease.resource_path.join(LEASE_MANIFEST_NAME).exists());
    assert!(!state.is_live());
    assert!(state.accept_callback().is_none());
    assert_eq!(std::fs::read(&retained).unwrap(), b"leave untouched");

    std::fs::remove_file(retained).unwrap();
    // The listener can finish retiring this lease as soon as the obstruction
    // is gone. Retry the selected lease even if the registry row is gone.
    let receipt = retire_lease(Some(&kernel), &state).await.unwrap();
    assert_eq!(receipt.mount_id(), lease.mount_id);
    assert!(!kernel.storage_mounts.contains_key(&lease.mount_id));
    assert!(!lease.resource_path.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn requester_disable_reports_failed_cleanup_and_preserves_the_sealed_lease() {
    let temporary = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = crate::test_kernel_with_home(home).await;
    let caller = PrincipalId::default();
    let uid = kernel.principal_directory.uid_for(&caller).unwrap();
    let lease = issue_lease(
        &kernel,
        caller.clone(),
        false,
        StorageProviderViewV1::Principal(caller.clone()),
        StorageFilesystemTargetV1::OwnerRoot,
        StorageProviderAccessV1::ReadOnly,
        "test-provider".to_owned(),
        temporary.path().join("mount"),
    )
    .await
    .unwrap();
    let retained = lease.resource_path.join("retained");
    std::fs::write(&retained, b"keep").unwrap();

    let error = retire_disabled_alias(&kernel, &caller, Some(uid))
        .await
        .unwrap_err();
    assert!(
        error.contains(&format!("clean up storage mount {}", lease.mount_id)),
        "{error}"
    );
    assert!(
        !kernel
            .storage_mounts
            .get(&lease.mount_id)
            .unwrap()
            .is_live()
    );

    std::fs::remove_file(retained).unwrap();
    retire_disabled_alias(&kernel, &caller, Some(uid))
        .await
        .unwrap();
    assert!(!kernel.storage_mounts.contains_key(&lease.mount_id));
}
