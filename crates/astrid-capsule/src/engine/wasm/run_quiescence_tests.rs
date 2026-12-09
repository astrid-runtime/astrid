use super::*;
use std::sync::Arc;

#[tokio::test]
async fn instance_quiescence_waits_for_cancelled_run_worker_exit() {
    let mut engine = WasmEngine::new(
        toml::from_str("[package]\nname = 'run-drain'\nversion = '0.0.1'").unwrap(),
        std::path::PathBuf::new(),
        crate::FuelLedger::default(),
        crate::FuelRateLimiter::default(),
        crate::MemoryLedger::default(),
        limits::CapsuleRuntimeLimits::default(),
        limits::HttpLimits::default(),
    );
    let cancel = tokio_util::sync::CancellationToken::new();
    engine.cancel_token = Some(cancel.clone());
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Semaphore::new(0));
    let entered_worker = Arc::clone(&entered);
    let release_worker = Arc::clone(&release);
    engine.run_handles.push(tokio::spawn(async move {
        entered_worker.notify_one();
        cancel.cancelled().await;
        release_worker.acquire().await.unwrap().forget();
    }));
    entered.notified().await;
    let mut quiesce = Box::pin(engine.quiesce_all());
    assert!(
        std::future::Future::poll(
            quiesce.as_mut(),
            &mut std::task::Context::from_waker(std::task::Waker::noop())
        )
        .is_pending()
    );
    release.add_permits(1);
    tokio::time::timeout(std::time::Duration::from_secs(5), quiesce)
        .await
        .expect("instance quiescence must finish after run worker exit");
}
