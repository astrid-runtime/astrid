//! Construct process custody without inheriting a live runtime's authority.
use vstd::prelude::*;

verus! {

pub(super) fn fresh<G, T, P, R, Table, Tracker, Registry>(
    table: Table, tracker: Tracker, registry: Registry,
) -> (state: (Option<G>, T, P, R))
    where Table: FnOnce() -> T, Tracker: FnOnce() -> P, Registry: FnOnce() -> R,
    requires table.requires(()), tracker.requires(()), registry.requires(()),
    ensures state.0.is_none(), table.ensures((), state.1),
        tracker.ensures((), state.2), registry.ensures((), state.3),
{
    (None, table(), tracker(), registry())
}

}

#[cfg(not(verus_keep_ghost))]
pub(super) mod native {
    use std::sync::Arc;

    use crate::engine::wasm::host::process::{PersistentProcessRegistry, ProcessTracker};
    use crate::security::CapsuleSecurityGate;
    use wasmtime::component::ResourceTable;

    type ProcessState = (
        Option<Arc<dyn CapsuleSecurityGate>>,
        ResourceTable,
        Arc<ProcessTracker>,
        Arc<PersistentProcessRegistry>,
    );

    pub(in crate::engine::wasm) fn one_shot_process_state(
        runtime: &tokio::runtime::Handle,
    ) -> ProcessState {
        super::fresh(
            ResourceTable::new,
            || Arc::new(ProcessTracker::new()),
            || Arc::new(PersistentProcessRegistry::new(runtime.clone())),
        )
    }
}
