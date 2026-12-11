use super::{tests::empty_pool, *};

#[tokio::test]
async fn cancelled_engine_unload_retains_the_pool_until_the_evictor_exits() {
    use crate::engine::ExecutionEngine as _;
    use std::future::{Future as _, poll_fn};
    use std::task::Poll;

    let cancel = CancellationToken::new();
    let mut pool = empty_pool(1, 1, &cancel).await;
    let evictor = tokio::spawn(std::future::pending());
    let evictor_id = evictor.id();
    pool.evict_task = Some(evictor);
    let mut engine = super::super::WasmEngine::new(
        toml::from_str("[package]\nname = 'pool-drain'\nversion = '0.0.1'").unwrap(),
        std::path::PathBuf::new(),
        crate::FuelLedger::default(),
        crate::FuelRateLimiter::default(),
        crate::MemoryLedger::default(),
        super::super::limits::CapsuleRuntimeLimits::default(),
        super::super::limits::HttpLimits::default(),
    );
    engine.pool = Some(pool);

    {
        let unload = engine.unload();
        tokio::pin!(unload);
        assert!(poll_fn(|cx| Poll::Ready(unload.as_mut().poll(cx).is_pending())).await);
    }
    let retained = engine
        .pool
        .as_ref()
        .expect("cancelled unload must retain the pool");
    assert!(retained.permits.is_closed());
    assert_eq!(retained.evict_task.as_ref().unwrap().id(), evictor_id);

    tokio::time::timeout(Duration::from_secs(5), engine.unload())
        .await
        .expect("pool retirement must finish")
        .unwrap();
    assert!(engine.pool.is_none());
}
