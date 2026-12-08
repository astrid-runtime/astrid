//! Per-store caller observed by pollable futures.
//!
//! `Pollable::ready` cannot see [`HostState`](super::HostState).
//! `astrid:io/poll` publishes the live principal, runtime generation, and
//! device session here before the wasmtime future runs. Each store owns a
//! fresh stamp so a preserved resource table is admitted against the store
//! that polls it. The session stays in the stamp until that poll returns:
//! dropping it inside the admission check would let device retirement finish
//! during accept, and keeping it afterwards would stall a later retirement.

use std::sync::{Arc, Mutex};

use astrid_core::profile::device_sessions::DeviceSession;

/// Caller identity last published by one store's poll entry points.
pub(crate) struct PollCallerStamp {
    principal: astrid_core::principal::PrincipalId,
    generation: Option<u64>,
    device: PollDevice,
}

/// Device half of a published poll caller.
///
/// `Absent` is a caller with neither fingerprint nor registration, so it is
/// not a device effect. `Denied` is a captured registration that is not the
/// active one. `Live` is the session `retire` waits on.
enum PollDevice {
    Absent,
    Denied,
    Live(DeviceSession),
}

impl PollCallerStamp {
    /// Stamp owned by one [`HostState`](super::HostState).
    ///
    /// Clone the `Arc` into resources of that same store. Do not reuse it
    /// when constructing another store. The device half starts absent so a
    /// principal-only caller is admitted until a poll publishes a real one.
    pub(crate) fn fresh(
        principal: astrid_core::principal::PrincipalId,
        generation: Option<u64>,
    ) -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self {
            principal,
            generation,
            device: PollDevice::Absent,
        }))
    }

    /// Publish the caller `astrid:io/poll` just observed.
    ///
    /// `Ok(None)` keeps a non-device caller admitted. `Err` records a denial
    /// without dropping a live session early: the previous session, if any,
    /// is replaced only as this publish stores the new outcome.
    pub(crate) fn publish(
        stamp: &Mutex<Self>,
        principal: astrid_core::principal::PrincipalId,
        generation: Option<u64>,
        device: Result<Option<DeviceSession>, ()>,
    ) {
        let device = match device {
            Ok(None) => PollDevice::Absent,
            Ok(Some(session)) => PollDevice::Live(session),
            Err(()) => PollDevice::Denied,
        };
        let mut guard = stamp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.principal = principal;
        guard.generation = generation;
        guard.device = device;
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

    /// Whether the published device session still admits a listener effect.
    ///
    /// The session stays in the stamp. A denied bind or a retired session does
    /// not admit. `Ok(None)` does, so principal-only callers keep working.
    pub(crate) fn device_admitted(stamp: &Mutex<Self>) -> bool {
        let guard = stamp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &guard.device {
            PollDevice::Absent => true,
            PollDevice::Denied => false,
            PollDevice::Live(session) => !session.is_retired(),
        }
    }

    /// Drop the session once the poll that published it has returned.
    ///
    /// Principal and generation stay. The next poll publishes its own session.
    pub(crate) fn release_device(stamp: &Mutex<Self>) {
        let mut guard = stamp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.device = PollDevice::Absent;
    }
}
