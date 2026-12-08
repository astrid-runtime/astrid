//! Per-store caller observed by pollable futures.
//!
//! `Pollable::ready` cannot see [`HostState`](super::HostState).
//! `astrid:io/poll` publishes the live principal, runtime generation, and
//! device session here before the wasmtime future runs. Each store owns a
//! fresh stamp so a preserved resource table is admitted against the store
//! that polls it. Every listener in that store shares the stamp. A refused
//! listener parks until its own cancellation and must not demote a session
//! that is still current, or the caller's other listeners in the same poll
//! lose admission. A listener drops the session when device retirement wins
//! the accept. Any other parked poll drops it when retirement wins that
//! wait. Either way an idle guest cannot stall device retirement until the
//! call returns. The blocking permit is taken before that publish, so a
//! worker queued for a permit is not holding the session.

use std::sync::{Arc, Mutex};

use astrid_core::profile::device_sessions::DeviceSession;

/// One listener this poll entered. The endpoint is what the record names.
struct ListenerReadinessNote {
    listener: u32,
    endpoint: String,
    discarded_peer: Option<String>,
}

#[cfg(test)]
type PostAcceptHook = std::sync::Arc<dyn Fn() + Send + Sync>;

/// Caller identity last published by one store's poll entry points.
pub(crate) struct PollCallerStamp {
    principal: astrid_core::principal::PrincipalId,
    generation: Option<u64>,
    device: PollDevice,
    /// One note per listener resource this poll entered, in visit order.
    ///
    /// The note carries that listener's endpoint and the peer it dropped, if
    /// it had already taken a socket. A later listener appends its own note
    /// and does not replace an earlier discard, even when both slots share
    /// one socket and therefore one endpoint. A second readiness of a listener
    /// already noted does not append another. Cleared on the next publish.
    /// Empty when the poll entered no listener readiness.
    listener_notes: Vec<ListenerReadinessNote>,
    /// Listeners whose open note was dropped after a completed accept.
    ///
    /// Cleared on the next publish. A later subscription of one of these must
    /// not append a new open note: the dedup only sees notes still present,
    /// and that note would audit a held or quota-closed peer as `unaccepted`.
    /// Keyed by the listener, so one slot's reservation does not erase another
    /// slot that shares its endpoint.
    dropped_listeners: Vec<u32>,
    /// Runs once after a readiness accept takes a socket and before the stop
    /// check. Tests only. It must not yield: the poll entry selects
    /// retirement first and would drop the future before the peer is paired.
    #[cfg(test)]
    post_accept: Option<PostAcceptHook>,
    /// Runs once, synchronously, before a readiness select observes its
    /// accept. Tests only. It must not yield: the poll entry selects
    /// retirement first and would drop the future before that accept.
    #[cfg(test)]
    before_select: Option<PostAcceptHook>,
    /// Runs once after a readiness accept reserves its socket. Tests only.
    /// It must not yield: the poll entry selects retirement first.
    #[cfg(test)]
    after_reserved: Option<PostAcceptHook>,
    /// Fires when a listener poll reaches the pre-accept park. Armed by tests
    /// that must observe the park even if the session release is missing.
    #[cfg(test)]
    parked: Option<std::sync::Arc<tokio::sync::Notify>>,
    /// Fires when a poll is about to wait for a blocking permit, before the
    /// device session is published.
    #[cfg(test)]
    permit_wait: Option<std::sync::Arc<tokio::sync::Notify>>,
    /// `HostPollable::ready` has published its session and has not polled yet.
    ///
    /// Armed only by tests. Production does not construct it, so that call
    /// does not wait between the publish and `poll_immediate`.
    #[cfg(test)]
    ready_pause: Option<std::sync::Arc<ReadyPause>>,
}

/// Test pause between publishing a device session and polling readiness.
///
/// `ready` cannot host the accept gate: `poll_immediate` returns on the first
/// pending point and drops the future. This pause is before that poll.
#[cfg(test)]
struct ReadyPause {
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

#[cfg(test)]
impl ReadyPause {
    fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            entered: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        })
    }
}

/// Device half of a published poll caller.
///
/// `Absent` is a caller with neither fingerprint nor registration, so it is
/// not a device effect. `Denied` is a captured registration that is not the
/// active one. A refused park keeps a `Live` session until the call returns.
/// `Live` is the session `retire` waits on. `Retired` means that session was
/// dropped because retirement won the wait.
enum PollDevice {
    Absent,
    Denied,
    Live(DeviceSession),
    Retired,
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
            listener_notes: Vec::new(),
            dropped_listeners: Vec::new(),
            #[cfg(test)]
            post_accept: None,
            #[cfg(test)]
            before_select: None,
            #[cfg(test)]
            after_reserved: None,
            #[cfg(test)]
            parked: None,
            #[cfg(test)]
            permit_wait: None,
            #[cfg(test)]
            ready_pause: None,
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
        guard.listener_notes.clear();
        guard.dropped_listeners.clear();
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
            PollDevice::Denied | PollDevice::Retired => false,
            PollDevice::Live(session) => !session.is_retired(),
        }
    }

    /// Tell a test that this listener poll is parked before accept.
    pub(crate) fn note_listener_park(stamp: &Mutex<Self>) {
        #[cfg(test)]
        {
            let guard = stamp
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(notice) = &guard.parked {
                notice.notify_one();
            }
        }
        #[cfg(not(test))]
        {
            let _ = stamp;
        }
    }

    /// Tell a test that this call is about to wait for a blocking permit.
    ///
    /// The notice is distinct from [`Self::note_listener_park`]. It fires
    /// before the acquire, while the device session is still unpublished.
    pub(crate) fn note_permit_wait(stamp: &Mutex<Self>) {
        #[cfg(test)]
        {
            let guard = stamp
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(notice) = &guard.permit_wait {
                notice.notify_one();
            }
        }
        #[cfg(not(test))]
        {
            let _ = stamp;
        }
    }

    /// Arm the notice [`Self::note_permit_wait`] fires. One stamp, so
    /// parallel tests do not share it.
    #[cfg(test)]
    pub(crate) fn arm_permit_wait(
        stamp: &Mutex<Self>,
        notice: std::sync::Arc<tokio::sync::Notify>,
    ) {
        let mut guard = stamp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.permit_wait = Some(notice);
    }

    /// Whether the stamp still holds the session `retire` waits on.
    #[cfg(test)]
    pub(crate) fn holds_live_session(stamp: &Mutex<Self>) -> bool {
        let guard = stamp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        matches!(guard.device, PollDevice::Live(_))
    }

    /// Arm the notice [`Self::note_listener_park`] fires. One stamp, so
    /// parallel tests do not share it.
    #[cfg(test)]
    pub(crate) fn arm_park_notice(
        stamp: &Mutex<Self>,
        notice: std::sync::Arc<tokio::sync::Notify>,
    ) {
        let mut guard = stamp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.parked = Some(notice);
    }

    /// Drop the live session after retirement has been signalled.
    ///
    /// A session that is still current stays, so a caller change that only
    /// drops the socket is not reported as device retirement.
    pub(crate) fn retire_live(stamp: &Mutex<Self>) {
        let mut guard = stamp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let retired = match &guard.device {
            PollDevice::Live(session) => session.is_retired(),
            PollDevice::Absent | PollDevice::Denied | PollDevice::Retired => false,
        };
        if retired {
            guard.device = PollDevice::Retired;
        }
    }

    /// Retirement watch for the published session, or a future that never fires.
    ///
    /// The watch is a clone. Dropping it does not release the stamp's session.
    pub(crate) fn watch_retirement(
        stamp: &Mutex<Self>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        let guard = stamp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &guard.device {
            PollDevice::Live(session) => session.watch_retired(),
            PollDevice::Absent | PollDevice::Denied | PollDevice::Retired => {
                Box::pin(std::future::pending())
            },
        }
    }

    /// Whether readiness ended because the caller's device retired.
    pub(crate) fn ended_by_retirement(stamp: &Mutex<Self>) -> bool {
        let guard = stamp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        matches!(guard.device, PollDevice::Retired)
    }

    /// Record the listener a readiness future is about to wait on.
    ///
    /// One note per listener resource. A second subscription does not record
    /// another denial for a listener this poll already entered. A different
    /// listener still appends its own note, even when the endpoint string
    /// matches. A listener whose open note was dropped after a completed
    /// accept is not noted again until the next publish. `endpoint` is carried
    /// for the audit record.
    pub(crate) fn note_listener_endpoint(stamp: &Mutex<Self>, listener: u32, endpoint: String) {
        let mut guard = stamp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.dropped_listeners.contains(&listener)
            || guard
                .listener_notes
                .iter()
                .any(|note| note.listener == listener)
        {
            return;
        }
        guard.listener_notes.push(ListenerReadinessNote {
            listener,
            endpoint,
            discarded_peer: None,
        });
    }

    /// Drop the open note for `listener`, if this poll still has one.
    ///
    /// A completed accept is no longer an unnamed stop, whether the socket was
    /// reserved or closed because the stream quota was full. The listener stays
    /// dropped until the next publish so a later subscription cannot append a
    /// fresh open note. Leaving it would audit that peer as `unaccepted`.
    /// Another slot that shares the endpoint keeps its own note.
    pub(crate) fn drop_open_listener_note(stamp: &Mutex<Self>, listener: u32) {
        let mut guard = stamp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(index) = guard
            .listener_notes
            .iter()
            .rposition(|note| note.listener == listener && note.discarded_peer.is_none())
        {
            guard.listener_notes.remove(index);
            if !guard.dropped_listeners.contains(&listener) {
                guard.dropped_listeners.push(listener);
            }
        }
    }

    /// Pair `peer` with the note for `listener` that does not yet have one.
    ///
    /// A discard already recorded for that listener stays. A peer with no
    /// matching note is dropped: the readiness path notes the listener first.
    /// The endpoint string is not the key: two slots can share one socket.
    pub(crate) fn note_discarded_peer(stamp: &Mutex<Self>, listener: u32, peer: String) {
        let mut guard = stamp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(note) = guard
            .listener_notes
            .iter_mut()
            .rev()
            .find(|note| note.listener == listener && note.discarded_peer.is_none())
        {
            note.discarded_peer = Some(peer);
        }
    }

    /// Take every listener note this poll recorded, in visit order.
    ///
    /// The stamp forgets them. Emitting the returned notes is once.
    pub(crate) fn take_listener_notes(stamp: &Mutex<Self>) -> Vec<(String, Option<String>)> {
        let mut guard = stamp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::mem::take(&mut guard.listener_notes)
            .into_iter()
            .map(|note| (note.endpoint, note.discarded_peer))
            .collect()
    }

    /// Arm [`Self::run_post_accept`] for the next readiness accept.
    #[cfg(test)]
    pub(crate) fn arm_post_accept(stamp: &Mutex<Self>, hook: impl Fn() + Send + Sync + 'static) {
        let mut guard = stamp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.post_accept = Some(std::sync::Arc::new(hook));
    }

    /// Arm [`Self::run_before_readiness_select`] for the next readiness select.
    #[cfg(test)]
    pub(crate) fn arm_before_readiness_select(
        stamp: &Mutex<Self>,
        hook: impl Fn() + Send + Sync + 'static,
    ) {
        let mut guard = stamp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.before_select = Some(std::sync::Arc::new(hook));
    }

    /// Run the test hook before a readiness select observes its accept.
    ///
    /// The hook is taken first, so it cannot re-enter this stamp lock. It is
    /// synchronous on purpose: awaiting here lets the poll entry's retirement
    /// select drop the readiness future before a completed accept is observed.
    /// Arm [`Self::run_after_reserved`] for the next reserved readiness accept.
    #[cfg(test)]
    pub(crate) fn arm_after_reserved(stamp: &Mutex<Self>, hook: impl Fn() + Send + Sync + 'static) {
        let mut guard = stamp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.after_reserved = Some(std::sync::Arc::new(hook));
    }

    /// Run the test hook after a readiness accept reserves its socket.
    ///
    /// Taken before it runs, so the hook can lock this stamp. Synchronous:
    /// a yield lets the poll entry's retirement select drop the future.
    pub(crate) fn run_after_reserved(stamp: &Mutex<Self>) {
        #[cfg(test)]
        {
            let hook = {
                let mut guard = stamp
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.after_reserved.take()
            };
            if let Some(hook) = hook {
                hook();
            }
        }
        #[cfg(not(test))]
        {
            let _ = stamp;
        }
    }

    pub(crate) fn run_before_readiness_select(stamp: &Mutex<Self>) {
        #[cfg(test)]
        {
            let hook = {
                let mut guard = stamp
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.before_select.take()
            };
            if let Some(hook) = hook {
                hook();
            }
        }
        #[cfg(not(test))]
        {
            let _ = stamp;
        }
    }

    /// Run the test hook after the kernel accept, if one was armed.
    ///
    /// The hook is taken first, so it cannot re-enter this stamp lock. It is
    /// synchronous on purpose: awaiting here lets the poll entry's retirement
    /// select drop the readiness future before the discarded peer is paired.
    pub(crate) fn run_post_accept(stamp: &Mutex<Self>) {
        #[cfg(test)]
        {
            let hook = {
                let mut guard = stamp
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.post_accept.take()
            };
            if let Some(hook) = hook {
                hook();
            }
        }
        #[cfg(not(test))]
        {
            let _ = stamp;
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

    /// Wait after the session is published and before the readiness poll.
    ///
    /// No-op unless a test armed [`Self::arm_ready_pause`]. The lock is not
    /// held across that wait.
    pub(crate) async fn pause_ready_gate(stamp: &Mutex<Self>) {
        #[cfg(test)]
        {
            let gate = {
                let guard = stamp
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.ready_pause.clone()
            };
            if let Some(gate) = gate {
                gate.entered.notify_one();
                gate.release.notified().await;
            }
        }
        #[cfg(not(test))]
        {
            let _ = stamp;
        }
    }

    /// Arm [`Self::pause_ready_gate`] for one `ready` call.
    #[cfg(test)]
    pub(crate) fn arm_ready_pause(stamp: &Mutex<Self>) {
        let mut guard = stamp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.ready_pause = Some(ReadyPause::new());
    }

    /// Resolves once [`Self::pause_ready_gate`] has been entered.
    #[cfg(test)]
    pub(crate) async fn wait_ready_pause(stamp: &Mutex<Self>) {
        let gate = {
            let guard = stamp
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.ready_pause.clone().expect("ready pause was armed")
        };
        gate.entered.notified().await;
    }

    /// Let [`Self::pause_ready_gate`] poll the readiness future.
    #[cfg(test)]
    pub(crate) fn release_ready_pause(stamp: &Mutex<Self>) {
        let guard = stamp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .ready_pause
            .as_ref()
            .expect("ready pause was armed")
            .release
            .notify_one();
    }
}
