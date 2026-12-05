use crate::engine::wasm::bindings::astrid::io::poll::{Host, HostPollable};
use crate::engine::wasm::test_fixtures::minimal_host_state;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Notify, oneshot};
use wasmtime::component::Resource;
use wasmtime_wasi::p2::subscribe;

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

#[tokio::test]
async fn pending_poll_exits_when_invocation_is_cancelled() {
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let cancel = state.effective_cancel_token();
    let (entered_tx, entered_rx) = oneshot::channel();
    let release = Arc::new(Notify::new());
    let resource = state
        .resource_table
        .push(HeldPollable {
            entered: Some(entered_tx),
            release: Arc::clone(&release),
        })
        .unwrap();
    let pollable = subscribe(
        &mut state.resource_table,
        Resource::<HeldPollable>::new_borrow(resource.rep()),
    )
    .unwrap();
    let mut task = tokio::task::spawn_blocking(move || Host::poll(&mut state, vec![pollable]));
    tokio::time::timeout(Duration::from_secs(5), entered_rx)
        .await
        .unwrap()
        .unwrap();
    cancel.cancel();
    let result = tokio::time::timeout(Duration::from_millis(300), &mut task).await;
    release.notify_one();
    if result.is_err() {
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
    }
    assert!(
        matches!(result, Ok(Ok(Err(super::ErrorCode::Cancelled)))),
        "poll stayed blocked after cancellation: {result:?}"
    );
}

#[tokio::test]
async fn pending_block_exits_when_invocation_is_cancelled() {
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let cancel = state.effective_cancel_token();
    let (entered_tx, entered_rx) = oneshot::channel();
    let release = Arc::new(Notify::new());
    let resource = state
        .resource_table
        .push(HeldPollable {
            entered: Some(entered_tx),
            release: Arc::clone(&release),
        })
        .unwrap();
    let pollable = subscribe(
        &mut state.resource_table,
        Resource::<HeldPollable>::new_borrow(resource.rep()),
    )
    .unwrap();
    let mut task = tokio::task::spawn_blocking(move || HostPollable::block(&mut state, pollable));
    tokio::time::timeout(Duration::from_secs(5), entered_rx)
        .await
        .unwrap()
        .unwrap();
    cancel.cancel();
    let result = tokio::time::timeout(Duration::from_millis(300), &mut task).await;
    release.notify_one();
    if result.is_err() {
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
    }
    assert!(
        matches!(result, Ok(Ok(Err(super::ErrorCode::Cancelled)))),
        "block stayed blocked after cancellation: {result:?}"
    );
}
