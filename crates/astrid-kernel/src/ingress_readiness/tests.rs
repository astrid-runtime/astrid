use super::*;
use std::sync::OnceLock;
use tokio::sync::{Notify, Semaphore};

struct LoadBarrier {
    loaded: Notify,
    cleaned: Notify,
    release: Semaphore,
}
static BARRIER: OnceLock<LoadBarrier> = OnceLock::new();
const NAME: &str = "native-cancel-owned-load";
static ABORT_BARRIER: OnceLock<LoadBarrier> = OnceLock::new();
const ABORT_NAME: &str = "native-abort-owned-load";

pub(crate) async fn pause_after_load(name: &str) {
    let barrier = match name {
        NAME => BARRIER.get(),
        ABORT_NAME => ABORT_BARRIER.get(),
        _ => None,
    };
    if let Some(barrier) = barrier {
        barrier.loaded.notify_one();
        barrier.release.acquire().await.unwrap().forget();
    }
}

pub(crate) fn record_cleanup(name: &str) {
    let barrier = match name {
        NAME => BARRIER.get(),
        ABORT_NAME => ABORT_BARRIER.get(),
        _ => None,
    };
    if let Some(barrier) = barrier {
        barrier.cleaned.notify_one();
    }
}

async fn wait_until_loaded(barrier: &LoadBarrier, waiter: &mut tokio::task::JoinHandle<bool>) {
    let loaded = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::select! {
            () = barrier.loaded.notified() => {},
            outcome = &mut *waiter => {
                panic!("readiness finished before the capsule load barrier: {outcome:?}");
            }
        }
    })
    .await;
    assert!(
        loaded.is_ok(),
        "capsule load barrier timed out; readiness waiter finished: {}",
        waiter.is_finished()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disconnected_native_waiter_cannot_cancel_a_loaded_runtime_before_cleanup() {
    let root = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(root.path());
    let kernel = crate::test_kernel_with_home(home.clone()).await;
    let principal = astrid_core::PrincipalId::default();
    let source = root.path().join("source");
    std::fs::create_dir(&source).unwrap();
    std::fs::write(
        source.join("Capsule.toml"),
        format!(
            r#"[package]
name = "{NAME}"
version = "1.0.0"
[[component]]
id = "main"
file = "main.wasm"
[subscribe]
"cli.v1.command.run.fixture" = {{ wit = "TODO" }}
"#
        ),
    )
    .unwrap();
    // load() spawns a deferred run worker. Returning without subscribing must
    // fail readiness and execute the real cancel/unload cleanup path. This
    // tests load ownership, without waiting for a CPU-bound guest's watchdog.
    let wasm = wat::parse_str(
        r#"(component
        (core module $m (func (export "run")))
        (core instance $i (instantiate $m))
        (func (export "run") (canon lift (core func $i "run"))))"#,
    )
    .unwrap();
    let hash = blake3::hash(&wasm).to_hex().to_string();
    let name = astrid_storage::ContentName::new(format!("bin/{hash}.wasm")).unwrap();
    kernel
        .principal_store
        .as_ref()
        .unwrap()
        .content()
        .put(&astrid_storage::StateOwner::System, &name, &wasm)
        .unwrap();
    std::fs::write(source.join("main.wasm"), wasm).unwrap();
    crate::capsule_adversarial_tests::publish_without_running_lifecycle(
        &kernel, &principal, &source,
    )
    .unwrap();
    assert!(
        BARRIER
            .set(LoadBarrier {
                loaded: Notify::new(),
                cleaned: Notify::new(),
                release: Semaphore::new(0)
            })
            .is_ok()
    );
    let barrier = BARRIER.get().unwrap();
    assert_eq!(kernel.sorted_principal_capsules(&principal, None).len(), 1);
    let probe = kernel.capsule_ingress_readiness();
    let mut waiter = tokio::spawn(async move {
        probe
            .ensure_subscribed("\0astrid.scoped-topic\0default\0cli.v1.command.run.fixture")
            .await
    });
    wait_until_loaded(barrier, &mut waiter).await;
    waiter.abort();
    assert!(waiter.await.unwrap_err().is_cancelled());
    let mut close = Box::pin(kernel.runtime_work.close());
    assert!(
        std::future::Future::poll(
            close.as_mut(),
            &mut std::task::Context::from_waker(std::task::Waker::noop())
        )
        .is_pending(),
        "owned load must retain admission after socket wait is dropped"
    );
    barrier.release.add_permits(1);
    tokio::time::timeout(Duration::from_secs(10), close)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), barrier.cleaned.notified())
        .await
        .unwrap();
    let id = astrid_capsule_types::CapsuleId::new(NAME).unwrap();
    assert!(
        kernel
            .capsules
            .read()
            .await
            .get_for(&principal, &id)
            .is_none()
    );
    kernel.shutdown(Some("cancelled socket wait".into())).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aborted_kernel_load_joins_candidate_unload_before_shutdown() {
    let root = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(root.path());
    let kernel = crate::test_kernel_with_home(home).await;
    let principal = astrid_core::PrincipalId::default();
    let source = root.path().join("abort-source");
    std::fs::create_dir(&source).unwrap();
    std::fs::write(
        source.join("Capsule.toml"),
        format!(
            r#"[package]
name = "{ABORT_NAME}"
version = "1.0.0"
[[component]]
id = "main"
file = "main.wasm"
[subscribe]
"cli.v1.command.run.fixture" = {{ wit = "TODO" }}
"#
        ),
    )
    .unwrap();
    let wasm = wat::parse_str(
        r#"(component
        (core module $m (func (export "run")))
        (core instance $i (instantiate $m))
        (func (export "run") (canon lift (core func $i "run"))))"#,
    )
    .unwrap();
    let hash = blake3::hash(&wasm).to_hex().to_string();
    kernel
        .principal_store
        .as_ref()
        .unwrap()
        .content()
        .put(
            &astrid_storage::StateOwner::System,
            &astrid_storage::ContentName::new(format!("bin/{hash}.wasm")).unwrap(),
            &wasm,
        )
        .unwrap();
    std::fs::write(source.join("main.wasm"), wasm).unwrap();
    crate::capsule_adversarial_tests::publish_without_running_lifecycle(
        &kernel, &principal, &source,
    )
    .unwrap();
    let path = kernel
        .sorted_principal_capsules(&principal, None)
        .into_iter()
        .find(|(manifest, _)| manifest.package.name == ABORT_NAME)
        .map(|(_, path)| path)
        .expect("published test capsule must be discoverable");
    let barrier = ABORT_BARRIER.get_or_init(|| LoadBarrier {
        loaded: Notify::new(),
        cleaned: Notify::new(),
        release: Semaphore::new(0),
    });
    let loading = {
        let kernel = Arc::clone(&kernel);
        let principal = principal.clone();
        tokio::spawn(async move { kernel.load_capsule(path, &principal).await })
    };
    tokio::time::timeout(Duration::from_secs(10), barrier.loaded.notified())
        .await
        .expect("load must reach the post-load cancellation boundary");
    loading.abort();
    assert!(loading.await.unwrap_err().is_cancelled());
    tokio::time::timeout(Duration::from_secs(10), kernel.runtime_work.close())
        .await
        .expect("shutdown must join the abandoned candidate unload");
    tokio::time::timeout(Duration::from_secs(1), barrier.cleaned.notified())
        .await
        .expect("candidate unload must complete");
    let id = astrid_capsule_types::CapsuleId::new(ABORT_NAME).unwrap();
    assert!(
        kernel
            .capsules
            .read()
            .await
            .get_for(&principal, &id)
            .is_none()
    );
    kernel.shutdown(Some("aborted candidate load".into())).await;
}
