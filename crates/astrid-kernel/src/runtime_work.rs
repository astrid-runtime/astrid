//! Close admission, then join already admitted kernel lifecycle work.

use std::sync::{Arc, Mutex, MutexGuard};
use tokio::sync::Notify;

mod state;
use state::State;

pub(crate) struct RuntimeWork {
    state: Mutex<State>,
    drained: Notify,
}

impl Default for RuntimeWork {
    fn default() -> Self {
        Self {
            state: Mutex::new(State::new()),
            drained: Notify::new(),
        }
    }
}

pub(crate) struct WorkPermit<'a>(&'a RuntimeWork);
pub(crate) struct OwnedWorkPermit(Arc<RuntimeWork>);

impl WorkPermit<'_> {
    pub(crate) fn belongs_to(&self, gate: &RuntimeWork) -> bool {
        std::ptr::eq(self.0, gate)
    }
}

#[cfg(not(target_family = "wasm"))]
impl OwnedWorkPermit {
    pub(crate) fn belongs_to(&self, gate: &RuntimeWork) -> bool {
        std::ptr::eq(self.0.as_ref(), gate)
    }
}

/// Evidence that this gate is sealed and all of its permits have drained.
pub(crate) struct DrainedWork<'a>(state::ObservedDrain<'a, RuntimeWork>);

impl DrainedWork<'_> {
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    pub(crate) fn select<T, R>(
        self,
        gate: &RuntimeWork,
        subject: T,
        select: impl FnOnce(T) -> R,
    ) -> Option<R> {
        self.0
            .observation
            .select_matching(std::ptr::eq(self.0.gate, gate), subject, select)
    }

    #[cfg(any(test, not(any(unix, windows))))]
    pub(crate) fn acknowledge<T>(self, gate: &RuntimeWork, identity: T) -> T {
        assert!(std::ptr::eq(self.0.gate, gate));
        self.0.observation.acknowledge(identity)
    }

    #[cfg(any(unix, windows))]
    pub(crate) fn acknowledge_matching<T>(
        self,
        gate: &RuntimeWork,
        first: Self,
        first_gate: &RuntimeWork,
        subject: T,
    ) -> Option<T> {
        self.0.acknowledge_pair(
            gate,
            first.0,
            first_gate,
            |observed, expected| std::ptr::eq(observed, expected),
            |observed, expected| std::ptr::eq(observed, expected),
            subject,
        )
    }
}

impl RuntimeWork {
    fn state(&self) -> MutexGuard<'_, State> {
        // Only scalar updates occur while held. A panic cannot leave a partial
        // external publication; admission still observes the closing fence.
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn admit(&self) -> Option<WorkPermit<'_>> {
        if self.state().admit() {
            Some(WorkPermit(self))
        } else {
            None
        }
    }

    pub(crate) fn admit_owned(self: &Arc<Self>) -> Option<OwnedWorkPermit> {
        self.state()
            .admit()
            .then(|| OwnedWorkPermit(Arc::clone(self)))
    }

    pub(crate) fn admit_if(&self, live: impl FnOnce() -> bool) -> Option<WorkPermit<'_>> {
        self.state().admit_permit(live, || WorkPermit(self))
    }

    pub(crate) fn admit_owned_if(
        self: &Arc<Self>,
        live: impl FnOnce() -> bool,
    ) -> Option<OwnedWorkPermit> {
        self.state()
            .admit_permit(live, || OwnedWorkPermit(Arc::clone(self)))
    }

    fn release(&self) {
        self.state()
            .release_and_notify(|| self.drained.notify_waiters())
            .expect("runtime work permit must be counted");
    }

    pub(crate) fn while_open<T>(&self, poll: impl FnOnce() -> T) -> Option<T> {
        // Keep the gate locked through the synchronous poll. Sealing can only
        // take effect before this observation or after the poll returns.
        let state = self.state();
        state.while_open(poll)
    }

    pub(crate) fn seal(&self) {
        self.state().close();
    }

    #[cfg(any(test, all(target_arch = "wasm32", target_os = "unknown")))]
    pub(crate) async fn close(&self) {
        self.close_and_drain().await;
    }

    pub(crate) async fn close_and_drain(&self) -> DrainedWork<'_> {
        self.seal();
        loop {
            // Register before testing the count so the last drop cannot be lost.
            let notified = self.drained.notified();
            tokio::pin!(notified);
            let observation = state::register_drain(
                self,
                notified.as_mut(),
                |mut waiter| {
                    waiter.as_mut().enable();
                    waiter
                },
                |gate, _registered| gate.state().observe_drain(),
            );
            if let Some(observation) = observation {
                return DrainedWork(observation);
            }
            notified.await;
        }
    }
}

impl Drop for WorkPermit<'_> {
    fn drop(&mut self) {
        self.0.release();
    }
}

#[cfg(not(target_family = "wasm"))]
impl astrid_storage::principal_state::AdmissionKeepAlive for OwnedWorkPermit {}

impl Drop for OwnedWorkPermit {
    fn drop(&mut self) {
        self.0.release();
    }
}

#[cfg(test)]
mod tests {
    use super::RuntimeWork;

    #[cfg(not(target_family = "wasm"))]
    #[tokio::test]
    async fn shutdown_selection_checks_gate_identity_before_running() {
        let gate = RuntimeWork::default();
        let other = RuntimeWork::default();
        let called = std::cell::Cell::new(false);
        let drain = gate.close_and_drain().await;
        let mismatch = drain.select(&other, &other, |_| called.set(true));
        assert!(mismatch.is_none());
        assert!(!called.get());

        let selected = gate
            .close_and_drain()
            .await
            .select(&gate, &gate, |gate| gate)
            .expect("same gate selects its original subject");
        assert!(std::ptr::eq(selected, &raw const gate));
    }

    #[tokio::test]
    #[cfg(any(unix, windows))]
    async fn paired_drain_refuses_either_wrong_gate() {
        let callbacks = RuntimeWork::default();
        let connections = RuntimeWork::default();
        let unrelated = RuntimeWork::default();
        for (first, second) in [(&unrelated, &connections), (&callbacks, &unrelated)] {
            let first = first.close_and_drain().await;
            let second = second.close_and_drain().await;
            assert_eq!(
                second.acknowledge_matching(&connections, first, &callbacks, 7),
                None
            );
        }
        let first = callbacks.close_and_drain().await;
        let second = connections.close_and_drain().await;
        assert_eq!(
            second.acknowledge_matching(&connections, first, &callbacks, 7),
            Some(7)
        );
    }

    #[tokio::test]
    async fn panicking_blocking_worker_releases_nested_and_owned_permits() {
        use std::sync::Arc;
        use tokio::sync::oneshot;

        let work = Arc::new(RuntimeWork::default());
        let callback = work.admit_owned().unwrap();
        let worker_gate = Arc::clone(&work);
        let (entered, admitted) = oneshot::channel();
        let (release, resume) = std::sync::mpsc::channel();
        let worker = tokio::task::spawn_blocking(move || {
            let _callback = callback;
            let _effect = worker_gate.admit().unwrap();
            entered.send(()).unwrap();
            resume
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            panic!("exercise worker unwinding");
        });
        admitted.await.unwrap();
        let mut close = std::pin::pin!(work.close_and_drain());
        std::future::poll_fn(|cx| {
            assert!(close.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        release.send(()).unwrap();
        assert!(worker.await.unwrap_err().is_panic());
        let drain = tokio::time::timeout(std::time::Duration::from_secs(5), close)
            .await
            .unwrap();
        drain.acknowledge(&work, ());
        assert!(work.admit().is_none());
    }

    #[tokio::test]
    async fn owned_observer_work_drains_before_close() {
        let work = std::sync::Arc::new(RuntimeWork::default());
        let permit = work.admit_owned().unwrap();
        let mut close = std::pin::pin!(work.close());
        assert!(
            std::future::poll_fn(|cx| {
                std::task::Poll::Ready(close.as_mut().poll(cx).is_pending())
            })
            .await
        );
        assert!(work.admit_owned().is_none());
        drop(permit);
        close.await;
    }

    #[test]
    fn final_release_wakes_the_registered_drain() {
        use std::future::Future;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::task::{Context, Wake, Waker};

        struct DrainWake(AtomicBool);

        impl Wake for DrainWake {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::Relaxed);
            }
        }

        let work = RuntimeWork::default();
        let permit = work.admit().unwrap();
        let wake = Arc::new(DrainWake(AtomicBool::new(false)));
        let waker = Waker::from(Arc::clone(&wake));
        let mut context = Context::from_waker(&waker);
        let mut drain = std::pin::pin!(work.close_and_drain());

        assert!(drain.as_mut().poll(&mut context).is_pending());
        assert!(!wake.0.load(Ordering::Relaxed));
        drop(permit);
        assert!(wake.0.load(Ordering::Relaxed));
        assert!(drain.as_mut().poll(&mut context).is_ready());
    }

    #[tokio::test]
    async fn close_waits_for_work_and_rejects_new_and_nested_admission() {
        let work = RuntimeWork::default();
        let first = work.admit().unwrap();
        assert!(first.belongs_to(&work));
        assert!(!first.belongs_to(&RuntimeWork::default()));
        let nested = work.admit().unwrap();
        let mut close = Box::pin(work.close());
        assert!(
            std::future::Future::poll(
                close.as_mut(),
                &mut std::task::Context::from_waker(std::task::Waker::noop())
            )
            .is_pending()
        );
        assert!(work.admit().is_none());
        drop(nested);
        assert!(
            std::future::Future::poll(
                close.as_mut(),
                &mut std::task::Context::from_waker(std::task::Waker::noop())
            )
            .is_pending()
        );
        drop(first);
        close.await;
        assert!(work.admit().is_none());
        work.close().await;
    }

    #[tokio::test]
    async fn final_release_wakes_all_remaining_drain_waiters() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::task::{Context, Wake, Waker};

        #[derive(Default)]
        struct WakeFlag(AtomicBool);
        impl Wake for WakeFlag {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::Relaxed);
            }
        }

        let gate = Arc::new(RuntimeWork::default());
        let permit = gate.admit_owned_if(|| true).unwrap();
        let mut cancelled = Box::pin(gate.close_and_drain());
        let mut first = std::pin::pin!(gate.close_and_drain());
        let mut second = std::pin::pin!(gate.close_and_drain());
        let first_wake = Arc::new(WakeFlag::default());
        let second_wake = Arc::new(WakeFlag::default());
        let first_waker = Waker::from(Arc::clone(&first_wake));
        let second_waker = Waker::from(Arc::clone(&second_wake));
        assert!(
            cancelled
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert!(
            first
                .as_mut()
                .poll(&mut Context::from_waker(&first_waker))
                .is_pending()
        );
        assert!(
            second
                .as_mut()
                .poll(&mut Context::from_waker(&second_waker))
                .is_pending()
        );
        drop(cancelled);
        assert!(gate.admit_if(|| true).is_none());

        drop(permit);
        assert!(first_wake.0.load(Ordering::Relaxed));
        assert!(second_wake.0.load(Ordering::Relaxed));
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(first, second);
        })
        .await
        .expect("the last permit must release both remaining drain waiters");
    }

    #[test]
    fn synchronous_reply_poll_holds_work_gate_until_it_returns() {
        let gate = RuntimeWork::default();
        assert_eq!(
            gate.while_open(|| {
                assert!(matches!(
                    gate.state.try_lock(),
                    Err(std::sync::TryLockError::WouldBlock)
                ));
                11
            }),
            Some(11)
        );
        assert!(gate.state.try_lock().is_ok());
        gate.seal();
        assert_eq!(
            gate.while_open(|| panic!("a sealed gate cannot poll the transport")),
            None::<()>
        );
    }

    #[tokio::test]
    async fn cancelling_a_task_releases_its_work_permit_before_drain() {
        use std::sync::Arc;
        use tokio::sync::oneshot;

        let work = Arc::new(RuntimeWork::default());
        let task_work = Arc::clone(&work);
        let (started, admission) = oneshot::channel();
        let worker = tokio::spawn(async move {
            let _permit = task_work.admit().unwrap();
            started.send(()).unwrap();
            std::future::pending::<()>().await;
        });
        admission.await.unwrap();

        let mut close = Box::pin(work.close());
        assert!(
            std::future::Future::poll(
                close.as_mut(),
                &mut std::task::Context::from_waker(std::task::Waker::noop())
            )
            .is_pending()
        );
        assert!(work.admit().is_none());
        worker.abort();
        assert!(worker.await.unwrap_err().is_cancelled());
        close.await;
        assert!(work.admit().is_none());
    }
}
