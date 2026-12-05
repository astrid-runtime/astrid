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
