//! Scheduling for automatic capsule restarts after health failures.
//!
//! [`super::RestartTracker`] and candidate activation stay on the kernel.
//! This module owns the monitor loop and the helpers shared with its tests.

use astrid_core::principal::PrincipalId;

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
use super::{
    Kernel, METRIC_BACKGROUND_TICKS_TOTAL, RestartDrainTimeout, RestartOutcome, RestartTracker,
};
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
use std::sync::Arc;

/// Attempts to restart a failed capsule, respecting backoff and max retries.
///
/// The monitor records ONE eligible attempt before spawning this work. The count
/// is a measure of CONSECUTIVE health failures: a busy
/// capsule whose restart legitimately leaves a lingering old instance is NOT
/// treated as a failure here — the tracker is pruned by the health monitor the
/// moment the capsule RECOVERS (see the retain in [`spawn_capsule_health_monitor`]),
/// so only a capsule that keeps failing across ticks accumulates toward the cap.
/// This deliberately does not key off the [`RestartOutcome`], which is diagnostic
/// only: keying the cap off "lingering" would let a busy-but-healthy capsule
/// (whose consumer holds a clone for up to its 60s idle grace) exhaust the cap
/// and be permanently disabled.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
async fn attempt_capsule_restart(
    kernel: &Kernel,
    id_str: &str,
    principal: &PrincipalId,
    expected_runtime: &astrid_capsule::registry::RuntimeId,
    attempt: u32,
) {
    tracing::warn!(
        capsule_id = %id_str,
        principal = %principal,
        attempt,
        max_attempts = RestartTracker::MAX_ATTEMPTS,
        "Attempting capsule restart"
    );

    let capsule_id = astrid_capsule_types::CapsuleId::from_static(id_str);
    let _view_guard = kernel.lock_capsule_view(principal, &capsule_id).await;
    if kernel.capabilities.is_principal_retiring(principal).await {
        tracing::debug!(capsule_id = %id_str, %principal, "Skipping health restart for retiring principal");
        return;
    }
    match kernel
        .restart_capsule(&capsule_id, principal, Some(expected_runtime))
        .await
    {
        Ok(RestartOutcome::Clean) => {
            tracing::info!(
                capsule_id = %id_str,
                principal = %principal,
                attempt,
                "Capsule restarted (old instance fully unloaded)"
            );
        },
        Ok(RestartOutcome::OldInstanceUnloadFailed(error)) => {
            tracing::warn!(capsule_id = %id_str, %principal, attempt, %error,
                "Capsule restarted but the old runtime failed to unload");
        },
        Ok(RestartOutcome::OldInstanceLingering) => {
            // Fresh instance loaded; the old one could not be exclusively
            // unloaded (an Arc clone was still held) but its run-loop/subprocess
            // were cancelled, so this is not a leak and NOT a restart failure.
            // The tracker is pruned on recovery, so a busy capsule that stays
            // healthy will not accumulate toward the cap.
            tracing::info!(
                capsule_id = %id_str,
                principal = %principal,
                attempt,
                "Capsule restarted (old instance lingering behind a held Arc; cancelled, \
                 memory reclaims when the last clone drops)"
            );
        },
        Ok(RestartOutcome::Superseded) => {
            tracing::debug!(
                capsule_id = %id_str,
                principal = %principal,
                "Skipping restart because the failed runtime generation was already replaced"
            );
        },
        Err(error) => {
            tracing::error!(
                capsule_id = %id_str,
                principal = %principal,
                attempt,
                error = %error,
                "Capsule restart failed"
            );
            if attempt >= RestartTracker::MAX_ATTEMPTS {
                let drain_timed_out = error.is::<RestartDrainTimeout>();
                tracing::error!(
                    capsule_id = %id_str,
                    principal = %principal,
                    attempt,
                    drain_timed_out,
                    "Automatic capsule restart attempts exhausted; inspect the last failure and retry reload after the underlying work has cleared"
                );
            }
        },
    }
}

/// Return the logical restart-tracker identity for one runtime generation.
///
/// A restart publishes a fresh [`astrid_capsule::registry::RuntimeId`] for the
/// same logical slot. The retry budget must therefore follow the generation-
/// independent [`astrid_capsule::registry::RuntimeKey`], or every restart
/// would reset the tracker to attempt one.
pub(super) fn restart_tracker_key(
    runtime_id: &astrid_capsule::registry::RuntimeId,
) -> astrid_capsule::registry::RuntimeKey {
    runtime_id.key().clone()
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub(super) async fn reap_finished_health_restarts(
    in_flight: &mut std::collections::HashMap<
        astrid_capsule::registry::RuntimeKey,
        astrid_runtime::JoinHandle<()>,
    >,
) {
    let finished: Vec<_> = in_flight
        .iter()
        .filter(|(_, task)| task.is_finished())
        .map(|(key, _)| key.clone())
        .collect();
    for key in finished {
        if let Some(task) = in_flight.remove(&key)
            && let Err(error) = task.await
        {
            tracing::error!(?key, %error, "Capsule health restart task failed");
        }
    }
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub(super) fn schedule_failed_capsule_restarts(
    kernel: &Arc<Kernel>,
    failures: &[(
        PrincipalId,
        String,
        astrid_capsule::registry::RuntimeId,
        String,
    )],
    trackers: &mut std::collections::HashMap<astrid_capsule::registry::RuntimeKey, RestartTracker>,
    in_flight: &mut std::collections::HashMap<
        astrid_capsule::registry::RuntimeKey,
        astrid_runtime::JoinHandle<()>,
    >,
) {
    // Candidate preparation can compile components, so the cap tracks
    // blocking host concurrency. The derived floor stays at 2 so one
    // blocked restart cannot occupy the only slot.
    let capacity = kernel.runtime_limits.lifecycle_parallelism();
    for (principal, id_str, runtime_id, _) in failures {
        if in_flight.len() >= capacity {
            break;
        }
        let key = restart_tracker_key(runtime_id);
        if in_flight.contains_key(&key) {
            continue;
        }
        let tracker = trackers
            .entry(key.clone())
            .or_insert_with(RestartTracker::new);
        if tracker.exhausted() {
            continue;
        }
        if !tracker.should_restart() {
            tracing::debug!(
                capsule_id = %id_str,
                next_attempt_in = ?tracker.backoff.saturating_sub(tracker.last_attempt.elapsed()),
                "Waiting for backoff before next restart attempt"
            );
            continue;
        }
        tracker.record_attempt();
        let attempt = tracker.attempts;
        let kernel = Arc::clone(kernel);
        let principal = principal.clone();
        let id_str = id_str.clone();
        let runtime_id = runtime_id.clone();
        let task = astrid_runtime::spawn(async move {
            attempt_capsule_restart(&kernel, &id_str, &principal, &runtime_id, attempt).await;
        });
        in_flight.insert(key, task);
    }
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
fn publish_capsule_health_failure(
    kernel: &Kernel,
    principal: &PrincipalId,
    id: &str,
    reason: &str,
) {
    tracing::error!(
        capsule_id = %id,
        principal = %principal,
        reason = %reason,
        "Capsule health check failed"
    );
    let msg = astrid_events::ipc::IpcMessage::new(
        astrid_events::ipc::Topic::from_raw("astrid.v1.health.failed"),
        astrid_events::ipc::IpcPayload::Custom {
            data: serde_json::json!({
                "capsule_id": id,
                "principal": principal.as_str(),
                "reason": reason,
            }),
        },
        uuid::Uuid::new_v4(),
    );
    let _ = kernel.event_bus.publish(astrid_events::AstridEvent::Ipc {
        metadata: astrid_events::EventMetadata::new("kernel"),
        message: msg,
    });
}

/// Spawns a background task that periodically probes capsule health.
///
/// Every 10 seconds, reads the capsule registry and calls `check_health()` on
/// each capsule that is currently in `Ready` state. If a capsule reports
/// `Failed`, attempts to restart it with exponential backoff (max 5 attempts).
/// Publishes `astrid.v1.health.failed` IPC events for each detected failure.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub(super) fn spawn_capsule_health_monitor(kernel: Arc<Kernel>) -> astrid_runtime::JoinHandle<()> {
    astrid_runtime::spawn(async move {
        let mut interval = astrid_runtime::time::interval(std::time::Duration::from_secs(10));
        interval.tick().await; // Skip the first immediate tick.

        let mut restart_trackers: std::collections::HashMap<
            astrid_capsule::registry::RuntimeKey,
            RestartTracker,
        > = std::collections::HashMap::new();
        let mut in_flight: std::collections::HashMap<
            astrid_capsule::registry::RuntimeKey,
            astrid_runtime::JoinHandle<()>,
        > = std::collections::HashMap::new();

        let mut shutdown = kernel.shutdown_tx.subscribe();
        loop {
            tokio::select! {
                _ = shutdown.wait_for(|closing| *closing) => break,
                _ = interval.tick() => {},
            }
            let Some(_work) = kernel.runtime_work.admit() else {
                break;
            };
            reap_finished_health_restarts(&mut in_flight).await;
            metrics::counter!(METRIC_BACKGROUND_TICKS_TOTAL, "loop" => "capsule_health")
                .increment(1);

            // Collect ready capsules under a brief read lock, then drop
            // the lock before calling check_health() or publishing events.
            let ready_capsules: Vec<(
                PrincipalId,
                astrid_capsule::registry::RuntimeId,
                std::sync::Arc<dyn astrid_capsule::capsule::Capsule>,
            )> = {
                let registry = kernel.capsules.read().await;
                registry
                    .cloned_runtimes_with_principal()
                    .into_iter()
                    .filter_map(|(principal, runtime_id, capsule)| {
                        if capsule.state() == astrid_capsule::capsule::CapsuleState::Ready
                            && !kernel.active_restarts.contains_key(&runtime_id)
                        {
                            Some((principal, runtime_id, capsule))
                        } else {
                            None
                        }
                    })
                    .collect()
            };

            // Probe health once per DISTINCT runtime, collect failures, then drop
            // the Arc Vec before restarting. This ensures restart_capsule's
            // Arc::get_mut can succeed (no other strong references held).
            //
            // RuntimeId already carries authority scope and generation, so each
            // mutable runtime is probed exactly once. A SystemResident runtime
            // likewise appears once regardless of its number of views.
            let mut failures = collect_failed_runtimes(&ready_capsules);
            failures
                .retain(|(_, _, runtime_id, _)| !kernel.active_restarts.contains_key(runtime_id));
            for (principal, id, _, reason) in &failures {
                publish_capsule_health_failure(&kernel, principal, id, reason);
            }

            let ready_this_tick: std::collections::HashSet<astrid_capsule::registry::RuntimeKey> =
                ready_capsules
                    .iter()
                    .map(|(_principal, runtime_id, _)| restart_tracker_key(runtime_id))
                    .collect();

            // Drop all Arc clones so restart_capsule's Arc::get_mut can
            // obtain exclusive access for calling unload().
            drop(ready_capsules);

            let failed_this_tick: std::collections::HashSet<astrid_capsule::registry::RuntimeKey> =
                failures
                    .iter()
                    .map(|(_principal, _id, runtime_id, _)| restart_tracker_key(runtime_id))
                    .collect();
            let recovered_this_tick: std::collections::HashSet<
                astrid_capsule::registry::RuntimeKey,
            > = ready_this_tick
                .difference(&failed_this_tick)
                .cloned()
                .collect();

            // Each distinct runtime owns at most one restart task. A slow
            // quiescence wait must not delay future health snapshots or a
            // different runtime's restart, while its task retains lifecycle
            // admission and shutdown still joins the work it started.
            schedule_failed_capsule_restarts(
                &kernel,
                &failures,
                &mut restart_trackers,
                &mut in_flight,
            );

            // Prune trackers only on observed RECOVERY: Ready this tick and
            // not failed. Absence from the Ready snapshot is not recovery — a
            // crash-looping extra often unloads itself, then extra-discovery
            // reloads it, and treating that gap as health reset the budget
            // to attempt 1 forever.
            restart_trackers.retain(|tracker_key, tracker| {
                in_flight.contains_key(tracker_key)
                    || tracker_should_be_retained(
                        tracker,
                        recovered_this_tick.contains(tracker_key),
                    )
            });
        }
    })
}

/// The health monitor's per-tick tracker-retention predicate.
///
/// Keep a restart tracker across ticks only while it is still relevant; pruning
/// it (returning `false`) is the SOLE path that resets a capsule's retry budget,
/// and it happens only on genuine RECOVERY — healthy this tick
/// (`!failed_this_tick`) AND past the backoff window. Exhausted trackers are
/// kept so an exhausted capsule stays down; a within-backoff tracker is kept
/// because a failed reload can drop the capsule from the registry so it is
/// absent from `ready_capsules` (hence `!failed_this_tick`) for a tick without
/// having recovered. Decoupling the budget reset from the restart-call outcome
/// (a lingering old instance is not a failure) is what stops a busy capsule from
/// exhausting the cap on transient hiccups.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub(super) fn tracker_should_be_retained(
    tracker: &RestartTracker,
    recovered_this_tick: bool,
) -> bool {
    if tracker.exhausted() {
        return true;
    }
    if tracker.last_attempt.elapsed() < tracker.backoff {
        return true;
    }
    !recovered_this_tick
}

/// Collect failed runtime generations from the health-monitor snapshot.
/// Returns `(requesting principal, capsule id, RuntimeId, failure reason)`.
pub(super) fn collect_failed_runtimes(
    ready_capsules: &[(
        PrincipalId,
        astrid_capsule::registry::RuntimeId,
        std::sync::Arc<dyn astrid_capsule::capsule::Capsule>,
    )],
) -> Vec<(
    PrincipalId,
    String,
    astrid_capsule::registry::RuntimeId,
    String,
)> {
    let mut failures = Vec::new();
    for (principal, runtime_id, capsule) in ready_capsules {
        // The registry snapshot is already unique by RuntimeId generation.
        // Probe health before allocating the diagnostic capsule-id String so
        // healthy runtimes remain allocation-free on the common path.
        let astrid_capsule::capsule::CapsuleState::Failed(reason) = capsule.check_health() else {
            continue;
        };
        let id_str = capsule.id().to_string();
        failures.push((principal.clone(), id_str, runtime_id.clone(), reason));
    }
    failures
}
