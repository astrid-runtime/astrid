use super::*;

#[tokio::test]
async fn retire_waits_for_every_matching_session_and_fences_earlier_challenges() {
    let sessions = DeviceSessions::default();
    let alice = PrincipalId::new("alice").unwrap();
    let bob = PrincipalId::new("bob").unwrap();
    let key = DeviceKeyId::new("a".repeat(16)).unwrap();
    let other = DeviceKeyId::new("b".repeat(16)).unwrap();
    let pending = sessions.challenge(alice.clone()).unwrap();
    let pending_sibling = sessions.challenge(alice.clone()).unwrap();
    let mut a = sessions
        .challenge(alice.clone())
        .unwrap()
        .bind(key.clone(), None)
        .unwrap();
    let mut b = sessions
        .challenge(alice.clone())
        .unwrap()
        .bind(key.clone(), None)
        .unwrap();
    let foreign = sessions
        .challenge(bob)
        .unwrap()
        .bind(key.clone(), None)
        .unwrap();
    let sibling = sessions
        .challenge(alice.clone())
        .unwrap()
        .bind(other.clone(), None)
        .unwrap();
    {
        let mut retiring = std::pin::pin!(sessions.retire_with_receipt(&alice, &key));
        tokio::select! {
            biased;
            _ = &mut retiring => panic!("retired before the first session stopped"),
            () = a.retired() => {}
        }
        // Retirement is terminal even after an observer consumes the notification.
        a.retired().await;
        drop(a);
        tokio::select! {
            biased;
            _ = &mut retiring => panic!("retired before the second session stopped"),
            () = b.retired() => {}
        }
        drop(b);
        let receipt = retiring.await.unwrap();
        assert_eq!(receipt.principal(), alice.as_str());
        assert_eq!(receipt.key_id(), key.as_str());
    }
    assert!(matches!(
        pending.bind(key.clone(), None),
        Err(DeviceSessionError::Retired)
    ));
    assert!(pending_sibling.bind(other, None).is_ok());
    assert!(!foreign.signal.retirement.has_changed().unwrap());
    assert!(!sibling.signal.retirement.has_changed().unwrap());
    // A new challenge may authenticate the same key after an authorized re-pair.
    assert!(sessions.challenge(alice).unwrap().bind(key, None).is_ok());
}

#[tokio::test]
async fn retirement_wins_when_already_ready_work_would_return_a_value() {
    use std::future::poll_fn;
    use std::task::Poll;

    let sessions = DeviceSessions::default();
    let owner = PrincipalId::new("alice").unwrap();
    let key = DeviceKeyId::new("a".repeat(16)).unwrap();
    let mut session = sessions
        .challenge(owner.clone())
        .unwrap()
        .bind(key.clone(), None)
        .unwrap();

    let mut retirement = std::pin::pin!(sessions.retire(&owner, &key));
    tokio::select! {
        biased;
        _ = &mut retirement => panic!("retirement acknowledged with a live session"),
        () = session.retired() => {}
    }

    let ready_work =
        poll_fn(|_| -> Poll<u8> { panic!("work polled after retirement was observable") });
    assert_eq!(session.while_live(ready_work).await, None);
    drop(session);
    retirement.await.unwrap();
}

#[tokio::test]
async fn live_session_forwards_the_executor_context_and_work_result() {
    use std::future::{Future, poll_fn};
    use std::task::Poll;

    let sessions = DeviceSessions::default();
    let owner = PrincipalId::new("alice").unwrap();
    let key = DeviceKeyId::new("a".repeat(16)).unwrap();
    let session = sessions.challenge(owner).unwrap().bind(key, None).unwrap();
    let mut pending_once = true;
    let waker = std::task::Waker::noop();
    let work = poll_fn(|cx| {
        assert!(cx.waker().will_wake(waker));
        if std::mem::take(&mut pending_once) {
            Poll::Pending
        } else {
            Poll::Ready(42)
        }
    });
    let mut operation = std::pin::pin!(session.while_live(work));
    let mut cx = std::task::Context::from_waker(waker);
    assert_eq!(operation.as_mut().poll(&mut cx), Poll::Pending);
    assert_eq!(operation.as_mut().poll(&mut cx), Poll::Ready(Some(42)));
}

struct ObservedWork {
    channel: watch::Sender<bool>,
    first_poll: Option<tokio::sync::oneshot::Sender<()>>,
    dropped: Option<tokio::sync::oneshot::Sender<bool>>,
    ready: bool,
}

impl Future for ObservedWork {
    type Output = ();

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        if let Some(first_poll) = self.first_poll.take() {
            let _ = first_poll.send(());
        }
        if self.ready {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    }
}

impl Drop for ObservedWork {
    fn drop(&mut self) {
        if let Some(dropped) = self.dropped.take() {
            let _ = dropped.send(self.channel.is_closed());
        }
    }
}

#[tokio::test]
async fn serving_work_drops_before_session_closure_on_every_exit() {
    enum Exit {
        BeforePoll,
        Completed,
        Aborted,
        Retired,
    }
    for exit in [
        Exit::BeforePoll,
        Exit::Completed,
        Exit::Aborted,
        Exit::Retired,
    ] {
        let registry = DeviceSessions::default();
        let owner = PrincipalId::new("alice").unwrap();
        let key = DeviceKeyId::new("a".repeat(16)).unwrap();
        let challenge = registry.challenge(owner.clone()).unwrap();
        let channel = challenge.signal.clone();
        let session = challenge.bind(key.clone(), None).unwrap();
        let (first_poll, started) = tokio::sync::oneshot::channel();
        let (drop_tx, dropped) = tokio::sync::oneshot::channel();
        let work = ObservedWork {
            channel: channel.clone(),
            first_poll: Some(first_poll),
            dropped: Some(drop_tx),
            ready: matches!(exit, Exit::Completed),
        };
        let serving = session.serve(move || work);
        if matches!(exit, Exit::BeforePoll) {
            drop(serving);
        } else {
            let task = tokio::spawn(serving);
            started.await.unwrap();
            match exit {
                Exit::Completed => task.await.unwrap(),
                Exit::Aborted => {
                    task.abort();
                    assert!(task.await.unwrap_err().is_cancelled());
                },
                Exit::Retired => {
                    registry.retire(&owner, &key).await.unwrap();
                    task.await.unwrap();
                },
                Exit::BeforePoll => unreachable!(),
            }
        }
        assert!(
            !dropped.await.unwrap(),
            "session closed before serving work dropped"
        );
        assert!(channel.is_closed());
    }
}

#[tokio::test]
async fn exact_retirement_waits_only_for_the_removed_registration() {
    use crate::profile::{AuthConfig, DeviceKey, DeviceScope};

    let sessions = DeviceSessions::default();
    let owner = PrincipalId::new("alice").unwrap();
    let removed = DeviceKey::new("a".repeat(64), DeviceScope::Full, None, 0);
    let replacement = DeviceKey::new("a".repeat(64), DeviceScope::Full, None, 0);
    assert_eq!(removed.key_id, replacement.key_id);
    assert_ne!(removed.registration_id, replacement.registration_id);
    let key = DeviceKeyId::new(removed.key_id.clone()).unwrap();
    let target = AuthConfig {
        public_keys: vec![removed.clone()],
        ..AuthConfig::default()
    }
    .revocation_target(key.clone())
    .unwrap();
    let mut old_session = sessions
        .challenge(owner.clone())
        .unwrap()
        .bind(key.clone(), removed.registration_id)
        .unwrap();
    let new_session = sessions
        .challenge(owner.clone())
        .unwrap()
        .bind(key.clone(), replacement.registration_id)
        .unwrap();
    let legacy_session = sessions
        .challenge(owner.clone())
        .unwrap()
        .bind(key.clone(), None)
        .unwrap();
    let pending = sessions.challenge(owner.clone()).unwrap();
    let mut retirement = std::pin::pin!(sessions.retire_registration(&owner, &target));
    tokio::select! {
        biased;
        _ = &mut retirement => panic!("retired before releasing the removed registration"),
        () = old_session.retired() => {}
    }
    assert!(!new_session.signal.retirement.has_changed().unwrap());
    assert!(!legacy_session.signal.retirement.has_changed().unwrap());
    drop(old_session);
    let receipt = tokio::time::timeout(std::time::Duration::from_secs(2), retirement)
        .await
        .expect("retirement must not wait for replacement or legacy sessions")
        .unwrap();
    assert!(receipt.certifies_registration(&target));
    assert!(matches!(
        pending.bind(key, removed.registration_id),
        Err(DeviceSessionError::Retired)
    ));
}

#[tokio::test]
async fn principal_session_retirement_survives_a_cancelled_drain() {
    let sessions = DeviceSessions::default();
    let alice = PrincipalId::new("alice").unwrap();
    let bob = PrincipalId::new("bob").unwrap();
    let key = DeviceKeyId::new("a".repeat(16)).unwrap();
    let mut established = sessions
        .challenge(alice.clone())
        .unwrap()
        .bind(key.clone(), None)
        .unwrap();
    let mut pending = sessions.challenge(alice.clone()).unwrap();
    let foreign = sessions
        .challenge(bob.clone())
        .unwrap()
        .bind(key.clone(), None)
        .unwrap();

    {
        let mut drain = std::pin::pin!(sessions.retire_principal(&alice));
        tokio::select! {
            biased;
            _ = &mut drain => panic!("retirement returned before session closure"),
            () = established.retired() => {}
        }
        pending.retired().await;
        assert!(matches!(
            sessions.challenge(alice.clone()),
            Err(DeviceSessionError::PrincipalRetiring)
        ));
        assert!(sessions.finish_principal_retirement(&alice).is_err());
    }

    // Dropping the incomplete drain must not reopen the alias or clear a signal.
    assert!(matches!(
        sessions.challenge(alice.clone()),
        Err(DeviceSessionError::PrincipalRetiring)
    ));
    assert!(matches!(
        pending.bind(key, None),
        Err(DeviceSessionError::Retired)
    ));
    assert!(established.is_retired());
    assert!(!foreign.is_retired());
    assert!(sessions.challenge(bob).is_ok());
    drop(established);

    sessions.retire_principal(&alice).await.unwrap();
    sessions.finish_principal_retirement(&alice).unwrap();
    assert!(sessions.challenge(alice).is_ok());
}

#[tokio::test]
async fn queued_effects_follow_the_original_connection_and_only_actual_permits_drain() {
    let sessions = DeviceSessions::default();
    let principal = PrincipalId::new("alice").unwrap();
    let key = DeviceKeyId::new("a".repeat(16)).unwrap();
    let session = sessions
        .challenge(principal.clone())
        .unwrap()
        .bind(key.clone(), None)
        .unwrap();
    let queued = session.defer_effect();
    let mut admitted = queued.admit().unwrap();
    assert_eq!(admitted.subject(), session.subject());
    assert_eq!(admitted.registration(), session.registration());

    // Simulate an admission observer paused while holding a strong upgrade.
    let observing = queued.signal.upgrade().unwrap();
    drop(session);
    assert!(queued.admit().is_none());
    drop(observing);
    assert!(queued.admit().is_none());

    let mut retiring = std::pin::pin!(sessions.retire(&principal, &key));
    tokio::select! {
        biased;
        _ = &mut retiring => panic!("retirement completed with an admitted effect alive"),
        () = admitted.retired() => {}
    }
    drop(admitted);
    retiring.await.unwrap();
    assert!(queued.admit().is_none());
}

#[test]
fn deferred_effect_holds_the_original_close_guard() {
    let sessions = DeviceSessions::default();
    let principal = PrincipalId::new("alice").unwrap();
    let key = DeviceKeyId::new("a".repeat(16)).unwrap();
    let session = sessions
        .challenge(principal)
        .unwrap()
        .bind(key, None)
        .unwrap();
    let deferred = session.defer_effect();
    let original = deferred.signal.upgrade().unwrap();

    assert_eq!(
        deferred.with_live_poll(|| {
            assert!(matches!(
                original.closed.try_lock(),
                Err(std::sync::TryLockError::WouldBlock)
            ));
            7
        }),
        Some(7)
    );
    assert!(original.closed.try_lock().is_ok());

    // Keep the original allocation alive to exercise its closed flag.
    drop(session);
    assert_eq!(deferred.with_live_poll(|| 8), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn bind_current_refuses_a_key_retired_during_resolution() {
    let sessions = DeviceSessions::default();
    let alice = PrincipalId::new("alice").unwrap();
    let key = DeviceKeyId::new("c".repeat(16)).unwrap();
    let sessions_for_retire = sessions.clone();
    let retire_key = key.clone();
    let retire_principal = alice.clone();
    let result = sessions.bind_current(&alice, key, move |_owner, _fingerprint| {
        let principal = retire_principal;
        let key = retire_key;
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async move {
                sessions_for_retire.retire(&principal, &key).await.unwrap();
            });
        });
        Ok(None)
    });
    assert!(matches!(result, Err(DeviceSessionError::Retired)));
}
