//! Per-store caller observed by pollable futures.
//!
//! `Pollable::ready` cannot see [`HostState`](super::HostState).
//! `astrid:io/poll` publishes the live principal and runtime generation here
//! before the wasmtime future runs. Each store owns a fresh stamp so a
//! preserved resource table is admitted against the store that polls it.

use std::sync::{Arc, Mutex};

/// Caller identity last published by one store's poll entry points.
pub(crate) struct PollCallerStamp {
    principal: astrid_core::principal::PrincipalId,
    generation: Option<u64>,
}

impl PollCallerStamp {
    /// Stamp owned by one [`HostState`](super::HostState).
    ///
    /// Clone the `Arc` into resources of that same store. Do not reuse it
    /// when constructing another store.
    pub(crate) fn fresh(
        principal: astrid_core::principal::PrincipalId,
        generation: Option<u64>,
    ) -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self {
            principal,
            generation,
        }))
    }

    pub(crate) fn publish(
        stamp: &Mutex<Self>,
        principal: astrid_core::principal::PrincipalId,
        generation: Option<u64>,
    ) {
        let mut guard = stamp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.principal = principal;
        guard.generation = generation;
    }

    /// Compare under the lock. Read `principal` and `generation` only through
    /// this method; an unlocked field read could admit against a stale caller.
    pub(crate) fn matches(
        stamp: &Mutex<Self>,
        principal: &astrid_core::principal::PrincipalId,
        generation: Option<u64>,
    ) -> bool {
        let guard = stamp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        &guard.principal == principal && guard.generation == generation
    }
}
