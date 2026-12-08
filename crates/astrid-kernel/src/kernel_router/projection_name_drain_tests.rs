//! The projection-name diagnostic keeps its runtime admission on the worker.

use std::sync::Arc;
use std::time::Duration;

use astrid_core::principal::PrincipalId;
use astrid_core::profile::PrincipalProfile;
use astrid_events::ipc::{IpcMessage, IpcPayload, Topic};
use astrid_events::kernel_api::{PROJECTION_NAME_DIAGNOSTIC_METHOD, ProjectionNamePolicyPreset};
use astrid_storage::principal_state::ProjectionWorkerGate;

use super::projection_names::try_handle;

const WAIT: Duration = Duration::from_secs(5);

/// Build the diagnostic request of a caller that holds the required capability.
fn authorized_diagnostic(
    kernel: &Arc<crate::Kernel>,
    policy: ProjectionNamePolicyPreset,
) -> (IpcMessage, serde_json::Value) {
    let caller = PrincipalId::default();
    let profile = PrincipalProfile {
        grants: vec!["system:status".to_owned()],
        ..PrincipalProfile::default()
    };
    profile
        .save_to_path(&PrincipalProfile::path_for(&kernel.astrid_home, &caller))
        .expect("seed the diagnostic caller's profile");
    kernel.profile_cache.invalidate(&caller);
    let value = serde_json::json!({
        "method": PROJECTION_NAME_DIAGNOSTIC_METHOD,
        "params": { "policy": policy },
    });
    let mut message = IpcMessage::new(
        Topic::kernel_request("projection_names.drain"),
        IpcPayload::RawJson(value.clone()),
        kernel.session_id.0,
    );
    message.principal = Some(caller.to_string());
    (message, value)
}

/// Dropping the router future must not return the diagnostic's admission to the
/// runtime. The blocking worker owns that permit through the catalog read and
/// plan, so the shutdown drain joins the worker.
#[tokio::test(flavor = "multi_thread")]
async fn shutdown_joins_the_projection_worker_after_its_router_is_dropped() {
    drain_joins_the_worker(ProjectionNamePolicyPreset::WindowsCaselessV1).await;
}

/// The gate is per store, so a second drain test running in parallel on its
/// own kernel parks its own worker and never the other test's.
#[tokio::test(flavor = "multi_thread")]
async fn shutdown_joins_each_stores_own_projection_worker() {
    drain_joins_the_worker(ProjectionNamePolicyPreset::UnicodeCanonicalCaselessV1).await;
}

async fn drain_joins_the_worker(policy: ProjectionNamePolicyPreset) {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = astrid_core::dirs::AstridHome::from_path(dir.path());
    let kernel = crate::test_kernel_with_home(home).await;
    let (message, value) = authorized_diagnostic(&kernel, policy);

    let (gate, parked) = ProjectionWorkerGate::new();
    kernel
        .principal_store
        .as_ref()
        .expect("the kernel opened a principal store")
        .park_next_projection_worker(gate.clone());
    let router = {
        let kernel = Arc::clone(&kernel);
        tokio::spawn(async move { try_handle(&kernel, &message, &value).await })
    };
    let entered = tokio::task::spawn_blocking(move || parked.recv_timeout(WAIT)).await;
    entered
        .expect("wait for the worker")
        .expect("the worker parks while holding the diagnostic's admission");

    router.abort();
    assert!(
        router.await.expect_err("dropped router").is_cancelled(),
        "the router future is gone"
    );

    // The worker still owns the admission, so sealing cannot finish the drain.
    let mut drain = Box::pin(kernel.runtime_work.close());
    assert!(
        std::future::Future::poll(
            drain.as_mut(),
            &mut std::task::Context::from_waker(std::task::Waker::noop())
        )
        .is_pending(),
        "shutdown must join the projection worker"
    );
    assert!(kernel.runtime_work.admit_owned().is_none());

    assert!(gate.release(), "the parked worker is released exactly once");
    tokio::time::timeout(WAIT, drain)
        .await
        .expect("the drain completes once the worker finishes");
}
