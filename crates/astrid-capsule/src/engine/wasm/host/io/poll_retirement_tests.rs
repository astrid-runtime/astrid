use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::sync::{Notify, oneshot};
use tokio_util::sync::CancellationToken;
use wasmtime::component::Resource;
use wasmtime_wasi::p2::subscribe;

use crate::engine::wasm::bindings::astrid::io::poll::{Host, HostPollable, Pollable};
use crate::engine::wasm::host_state::HostState;
use crate::engine::wasm::test_fixtures::minimal_host_state;

use super::ErrorCode;

/// Unblocks a pollable if this task is dropped before the host call returns.
///
/// A missed cancellation must not park the test worker. The guard stays
/// alive across the retirement sleep so a successful cancel is not raced
/// with an early wake.
struct ReleaseOnDrop(Arc<Notify>);

impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        self.0.notify_one();
    }
}

/// Wait until the pollable is inside its ready future, then retire the
/// invocation. The release fires on drop, including the entry-timeout
/// path, and again after a short sleep if retirement does not end the wait.
async fn retire_after_entry(
    entered_rx: oneshot::Receiver<()>,
    cancel: CancellationToken,
    release: Arc<Notify>,
    saw_entry: Arc<AtomicBool>,
) {
    let _release = ReleaseOnDrop(release);
    let entered = tokio::time::timeout(Duration::from_secs(5), entered_rx).await;
    let Ok(Ok(())) = entered else {
        return;
    };
    saw_entry.store(true, Ordering::SeqCst);
    cancel.cancel();
    tokio::time::sleep(Duration::from_secs(2)).await;
}

struct HeldPollable {
    entered: Option<oneshot::Sender<()>>,
    release: Arc<Notify>,
}

#[async_trait::async_trait]
impl wasmtime_wasi::p2::Pollable for HeldPollable {
    async fn ready(&mut self) {
        if let Some(entered) = self.entered.take() {
            let _ = entered.send(());
        }
        self.release.notified().await;
    }
}

fn held_pollable(
    state: &mut HostState,
) -> (Resource<Pollable>, Arc<Notify>, oneshot::Receiver<()>) {
    let (entered_tx, entered_rx) = oneshot::channel();
    let release = Arc::new(Notify::new());
    let resource = state
        .resource_table
        .push(HeldPollable {
            entered: Some(entered_tx),
            release: Arc::clone(&release),
        })
        .expect("resource table accepts the test pollable");
    let pollable = subscribe(
        &mut state.resource_table,
        Resource::<HeldPollable>::new_borrow(resource.rep()),
    )
    .expect("test pollable subscribes");
    (pollable, release, entered_rx)
}

/// `poll` runs on this multi-thread worker, which has already entered the
/// runtime. `spawn_blocking` is outside that context and would hide the
/// production `Handle::block_on` panic.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_poll_exits_when_invocation_is_cancelled() {
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let cancel = state.effective_cancel_token();
    let (pollable, release, entered_rx) = held_pollable(&mut state);
    let saw_entry = Arc::new(AtomicBool::new(false));
    let observer = tokio::spawn(retire_after_entry(
        entered_rx,
        cancel,
        Arc::clone(&release),
        Arc::clone(&saw_entry),
    ));
    tokio::task::yield_now().await;

    let result = Host::poll(&mut state, vec![pollable]);
    observer.abort();
    match observer.await {
        Ok(()) => {},
        Err(err) if err.is_cancelled() => {},
        Err(err) => panic!("retirement observer failed: {err}"),
    }

    assert!(
        saw_entry.load(Ordering::SeqCst),
        "poll returned before the pollable entered its wait: {result:?}"
    );
    assert!(
        matches!(result, Err(ErrorCode::Cancelled)),
        "poll stayed blocked or completed after cancellation: {result:?}"
    );
}

/// `block` is a separate host entry. It must retire on its own worker
/// call, not by sharing the `poll` regression.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_block_exits_when_invocation_is_cancelled() {
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let cancel = state.effective_cancel_token();
    let (pollable, release, entered_rx) = held_pollable(&mut state);
    let saw_entry = Arc::new(AtomicBool::new(false));
    let observer = tokio::spawn(retire_after_entry(
        entered_rx,
        cancel,
        Arc::clone(&release),
        Arc::clone(&saw_entry),
    ));
    tokio::task::yield_now().await;

    let result = HostPollable::block(&mut state, pollable);
    observer.abort();
    match observer.await {
        Ok(()) => {},
        Err(err) if err.is_cancelled() => {},
        Err(err) => panic!("retirement observer failed: {err}"),
    }

    assert!(
        saw_entry.load(Ordering::SeqCst),
        "block returned before the pollable entered its wait: {result:?}"
    );
    assert!(
        matches!(result, Err(ErrorCode::Cancelled)),
        "block stayed blocked or completed after cancellation: {result:?}"
    );
}

struct ImmediatePollable;

#[async_trait::async_trait]
impl wasmtime_wasi::p2::Pollable for ImmediatePollable {
    async fn ready(&mut self) {}
}

fn immediate_pollable(state: &mut HostState) -> Resource<Pollable> {
    let resource = state
        .resource_table
        .push(ImmediatePollable)
        .expect("resource table accepts the immediate pollable");
    subscribe(
        &mut state.resource_table,
        Resource::<ImmediatePollable>::new_borrow(resource.rep()),
    )
    .expect("immediate pollable subscribes")
}

/// `ready` is synchronous and non-blocking, but the sync WASI shim still
/// enters `in_tokio` and panics on this worker. A pending pollable must
/// report false without waiting to be released.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ready_on_worker_reports_pending_without_blocking() {
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let (pollable, release, _entered_rx) = held_pollable(&mut state);
    let backstop = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(2)).await;
        release.notify_one();
    });

    let ready = HostPollable::ready(&mut state, pollable);
    backstop.abort();

    assert!(
        !ready,
        "a pending pollable was reported ready, or the check waited for release"
    );
}

/// An already-ready pollable still reports ready, and `poll` still returns
/// its index, after both calls moved off the sync shim.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ready_pollable_completes_on_worker() {
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let probe = immediate_pollable(&mut state);
    assert!(HostPollable::ready(&mut state, probe));

    let polled = immediate_pollable(&mut state);
    let result = Host::poll(&mut state, vec![polled]);
    assert!(
        matches!(result, Ok(ref ready) if ready == &vec![0]),
        "immediate poll did not return its index: {result:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn poll_discloses_guest_positions_for_repeated_ready_handles() {
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let (pending, _release, _entered) = held_pollable(&mut state);
    let ready = immediate_pollable(&mut state);
    let repeated = || Resource::new_borrow(ready.rep());

    let indices = Host::poll(&mut state, vec![repeated(), pending, repeated()])
        .expect("the ready handle completes both positions");
    assert_eq!(indices, [0, 2]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn poll_resolves_the_whole_request_before_entering_readiness() {
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let (first, _release, mut entered) = held_pollable(&mut state);
    let non_pollable = state.resource_table.push("not a pollable").unwrap();
    let invalid = Resource::<Pollable>::new_borrow(non_pollable.rep());

    let result = Host::poll(&mut state, vec![first, invalid]);
    assert!(matches!(result, Err(ErrorCode::Unknown(_))));
    assert!(matches!(
        entered.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    ));
}
