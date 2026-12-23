//! Drain a sealed mount and acknowledge cleanup of the same allocation.

#[cfg(windows)]
use super::endpoint_retirement;
use super::{
    Kernel, MountRevocation, StorageMountId, StorageMountLeaseState, lease_authority,
    remove_mount_resources,
};
#[cfg(windows)]
use lease_authority::retirement::EndpointAbsent;
#[cfg(any(unix, windows))]
use lease_authority::retirement::{ListenerExited, SelectedListenerExit};
use lease_authority::retirement::{RegistryObservation, SealedLease};
use std::sync::Arc;
#[cfg(any(unix, windows))]
use tokio::sync::watch;

pub(super) async fn retire_lease(
    kernel: Option<&Kernel>,
    state: &Arc<StorageMountLeaseState>,
) -> Result<MountRevocation, String> {
    let sealed = SealedLease::seal(state, |lease| lease.seal_callbacks());
    drain_retired_lease(kernel, sealed).await
}

pub(super) async fn drain_retired_lease(
    kernel: Option<&Kernel>,
    sealed: SealedLease<impl std::borrow::Borrow<Arc<StorageMountLeaseState>>>,
) -> Result<MountRevocation, String> {
    let state = sealed.as_lease().borrow();
    // A callback waiting for the mutation lock still owns its lease permit.
    // Drain without either the mutation lock or the issue reservation lock.
    #[cfg(any(unix, windows))]
    let (callback_gate, connection_gate) = lease_authority::retirement::select_drain_gates(
        state.as_ref(),
        |lease: &StorageMountLeaseState| lease.callbacks.as_ref(),
        |lease: &StorageMountLeaseState| lease.connections.as_ref(),
    );
    #[cfg(not(any(unix, windows)))]
    let callback_gate = state.callbacks.as_ref();
    let callbacks = callback_gate.close_and_drain().await;
    #[cfg(any(unix, windows))]
    let (listener, connections) = {
        let listener = wait_for_mount_listener_exit(state.as_ref()).await;
        let connections = connection_gate.close_and_drain().await;
        (listener, connections)
    };
    #[cfg(windows)]
    let endpoint = {
        let (selected, probe) = lease_authority::retirement::select_endpoint_probe(
            state.as_ref(),
            |lease: &StorageMountLeaseState| lease.callback_path.clone(),
            |path| async move { endpoint_retirement::wait_until_absent(&path).await },
        );
        let observed = probe.await.map_err(|error| {
            format!(
                "wait for storage mount {} endpoint: {error}",
                selected.issued.scope.id
            )
        });
        EndpointAbsent::observe(selected, observed)?
    };
    remove_retired_lease(
        kernel,
        &sealed,
        MountDrain {
            #[cfg(windows)]
            endpoint,
            callbacks,
            #[cfg(any(unix, windows))]
            listener,
            #[cfg(any(unix, windows))]
            connections,
        },
    )
}

#[cfg(any(unix, windows))]
pub(super) async fn wait_for_mount_listener_exit(
    state: &StorageMountLeaseState,
) -> ListenerExited<&StorageMountLeaseState> {
    let (state, receiver) = lease_authority::retirement::select_listener_exit(
        state,
        |lease: &StorageMountLeaseState| lease.listener_exit.clone(),
    );
    observe_mount_listener_exit(state, receiver).await
}

#[cfg(any(unix, windows))]
pub(super) async fn observe_mount_listener_exit<L>(
    lease: L,
    exit: watch::Receiver<()>,
) -> ListenerExited<L> {
    // Only sender closure witnesses listener exit. Values carry no evidence.
    let (lease, observation) =
        SelectedListenerExit::new(lease, exit).begin(|mut receiver| async move {
            receiver
                .wait_for(|()| false)
                .await
                .map(|_| ())
                .map_err(|_| ())
        });
    let observation = observation.await;
    ListenerExited::observe(lease, &observation)
        .expect("a false listener exit predicate cannot observe a successful value")
}

pub(super) struct MountDrain<'a> {
    #[cfg(windows)]
    pub(super) endpoint: EndpointAbsent<&'a StorageMountLeaseState>,
    pub(super) callbacks: crate::runtime_work::DrainedWork<'a>,
    #[cfg(any(unix, windows))]
    pub(super) listener: ListenerExited<&'a StorageMountLeaseState>,
    #[cfg(any(unix, windows))]
    pub(super) connections: crate::runtime_work::DrainedWork<'a>,
}

pub(super) fn remove_retired_lease(
    kernel: Option<&Kernel>,
    sealed: &SealedLease<impl std::borrow::Borrow<Arc<StorageMountLeaseState>>>,
    drained: MountDrain<'_>,
) -> Result<MountRevocation, String> {
    let state = sealed.as_lease().borrow();
    let subject =
        lease_authority::retirement::retirement_subject(state, |selected| selected.issued.scope.id);
    let reject = || "mount retirement received drain evidence for another lease".to_owned();
    let retire = |(id, selected)| remove_drained_lease(kernel, id, selected);
    #[cfg(any(unix, windows))]
    {
        #[cfg(windows)]
        let endpoint_matches = lease_authority::retirement::endpoint_matches_lease(
            drained.endpoint,
            state.as_ref(),
            |observed, selected| std::ptr::eq(observed, selected),
        );
        #[cfg(unix)]
        let endpoint_matches = true;
        lease_authority::retirement::retire_observed_drain(
            Some(drained.listener),
            (&state.as_ref(), endpoint_matches),
            |observed, expected| std::ptr::eq(observed, *expected),
            subject,
            |subject| {
                drained.connections.acknowledge_matching(
                    &state.connections,
                    drained.callbacks,
                    &state.callbacks,
                    subject,
                )
            },
            reject,
            retire,
        )
    }
    #[cfg(not(any(unix, windows)))]
    lease_authority::retirement::retire_after_drain(
        Some(drained.callbacks.acknowledge(&state.callbacks, subject)),
        reject,
        retire,
    )
}

fn remove_drained_lease(
    kernel: Option<&Kernel>,
    id: StorageMountId,
    state: &Arc<StorageMountLeaseState>,
) -> Result<MountRevocation, String> {
    // Keep path cleanup ordered against reserving the same mount ID again.
    let issues = kernel.map(|kernel| kernel.pending_mount_issues.lock());
    let registry = match (kernel, issues.as_ref()) {
        (Some(kernel), Some(guard)) => RetirementRegistry::Hosted(&kernel.storage_mounts, guard),
        (None, None) => RetirementRegistry::Detached,
        _ => {
            return Err(format!(
                "storage mount {id} retirement has no reservation guard"
            ));
        },
    };
    remove_drained_lease_with_registry(&registry, id, state)
}

pub(super) enum RetirementRegistry<'a, 'guard> {
    Hosted(
        &'a super::LiveMounts,
        &'a super::requester_lifecycle::ReservationGuard<'guard>,
    ),
    Detached,
}

pub(super) fn remove_drained_lease_with_registry(
    registry: &RetirementRegistry<'_, '_>,
    id: StorageMountId,
    state: &Arc<StorageMountLeaseState>,
) -> Result<MountRevocation, String> {
    let guard_matches = match registry {
        RetirementRegistry::Hosted(table, guard) => table.owns_guard(guard),
        RetirementRegistry::Detached => true,
    };
    let retired = lease_authority::retirement::cleanup_under_owning_registry_guard(
        guard_matches,
        &(),
        registry,
        id,
        state,
        |(), registry, key, selected| match registry {
            RetirementRegistry::Detached => RegistryObservation::Selected,
            RetirementRegistry::Hosted(table, _) => {
                let current = table.observe(key);
                RegistryObservation::observe(current.as_ref(), &selected, |left, right| {
                    Arc::ptr_eq(left, right)
                })
            },
        },
        format!("storage mount {id} was replaced during retirement"),
        |(), _, retired| {
            lease_authority::retirement::remove_selected_paths(
                retired,
                |lease| (lease.resource_path.as_path(), lease.callback_path.as_path()),
                remove_mount_resources,
            )
            .map_err(|error| format!("clean up storage mount {id}: {error}"))
        },
        |(), registry, id, retired| {
            let RetirementRegistry::Hosted(table, guard) = *registry else {
                return Ok(());
            };
            lease_authority::retirement::confirm_locked_registry_retirement(
                table,
                guard,
                id,
                retired,
                |table, guard, key, selected| table.remove_selected(guard, key, selected),
                |table, _, key| !table.contains_key(key),
                || format!("storage mount {id} removal was not confirmed"),
                || format!("storage mount {id} remained registered after removal"),
            )
        },
        |id| format!("storage mount {id} retirement has a foreign reservation guard"),
    );
    MountRevocation::from_retirement(retired)
}
