//! Process cancellation tracker — maps PIDs to optional `call_id`s so
//! a `tool.v1.request.cancel` event with specific call IDs only kills
//! the matching child processes.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
use tracing::warn;

/// Grace period between SIGINT and SIGKILL when cancelling processes.
#[cfg(unix)]
const SIGKILL_GRACE_PERIOD: Duration = Duration::from_secs(2);

type TrackedProcesses = HashMap<u32, (astrid_core::PrincipalId, Option<String>)>;

/// The tracked pids whose call id is one of `call_ids` and that belong to
/// `requester`, in pid order.
///
/// A child registered without a call id is never selected. Background
/// children carry no call id, and one tracker can hold the children of
/// several principals on a shared runtime, so selecting them would let one
/// caller's cancel signal another principal's child. They are retired by
/// [`ProcessTracker::cancel_for_principal`] and by the drop of their handle
/// when the capsule unloads. A matching call id selects a child only when it
/// was registered under `requester`; `None` selects every principal and is
/// meant for the system publisher, because a guest publish always stamps
/// the principal it runs for.
#[must_use]
fn pids_with_call_id<'a>(
    entries: impl Iterator<Item = (&'a u32, &'a (astrid_core::PrincipalId, Option<String>))>,
    call_ids: &HashSet<&String>,
    requester: Option<&astrid_core::PrincipalId>,
) -> Vec<u32> {
    let mut pids: Vec<u32> = entries
        .filter_map(|(&pid, (creator, stored_call_id))| {
            let call_id_matches = stored_call_id
                .as_ref()
                .is_some_and(|id| call_ids.contains(id));
            let same_caller = requester.is_none_or(|requester| requester == creator);
            (call_id_matches && same_caller).then_some(pid)
        })
        .collect();
    pids.sort_unstable();
    pids
}

/// Tracks active child process PIDs for cancellation, with optional
/// call_id association for multi-session scoping.
#[derive(Debug, Default)]
pub struct ProcessTracker {
    active_pids: Arc<Mutex<TrackedProcesses>>,
    pub(super) reapers: tokio_util::task::TaskTracker,
}

#[cfg(unix)]
struct GroupKiller;

#[cfg(unix)]
impl super::process_batch::Reaper<u32> for GroupKiller {
    fn reap(&mut self, pid: u32) {
        super::managed::kill_process_group(pid);
    }
}

impl ProcessTracker {
    /// Construct a fresh tracker.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Wait for cleanup transferred out of retired Stores.
    pub(crate) async fn wait_for_reapers(&self) {
        self.reapers.close();
        self.reapers.wait().await;
    }

    /// Register a child process PID with an optional call ID.
    ///
    /// This compatibility entry point associates legacy callers with the
    /// default principal. Principal-aware host paths use
    /// [`register_for_principal`](Self::register_for_principal) so retirement
    /// can cancel exactly one tenant's process group.
    pub fn register(&self, pid: u32, call_id: Option<String>) {
        self.register_for_principal(pid, astrid_core::PrincipalId::default(), call_id);
    }

    /// Register a child process PID under the principal that created it.
    pub fn register_for_principal(
        &self,
        pid: u32,
        principal: astrid_core::PrincipalId,
        call_id: Option<String>,
    ) {
        if !super::tracker_registry::registrable(pid) {
            return;
        }
        super::tracker_registry::register(
            &mut self
                .active_pids
                .lock()
                .expect("process tracker lock poisoned"),
            pid,
            (principal, call_id),
        );
    }

    /// Whether any child process is currently registered as running.
    ///
    /// The workspace copy-on-write promote/rollback interlock consults this to
    /// refuse mutating the merged tree while a spawned process (e.g. a `cargo`
    /// with `cwd == merged`) may still be running in it — swapping and deleting
    /// the tree under it would corrupt or destroy its work.
    #[must_use]
    pub fn has_active(&self) -> bool {
        !self
            .active_pids
            .lock()
            .expect("process tracker lock poisoned")
            .is_empty()
    }

    /// Unregister a child process PID (process has exited).
    pub fn unregister(&self, pid: u32) {
        super::tracker_registry::unregister(
            &mut self
                .active_pids
                .lock()
                .expect("process tracker lock poisoned"),
            pid,
        );
    }

    /// Cancel the requester's processes whose call id is one of the given IDs.
    ///
    /// Only an exact call-id match is selected, and only among the children
    /// registered under `requester`. `None` selects every principal and is
    /// meant for the system publisher. A child registered without a call id
    /// is left alone; see [`pids_with_call_id`].
    pub fn cancel_by_call_ids(
        &self,
        call_ids: &[String],
        requester: Option<&astrid_core::PrincipalId>,
        handle: &tokio::runtime::Handle,
    ) {
        if call_ids.is_empty() {
            return;
        }
        let call_id_set: HashSet<&String> = call_ids.iter().collect();
        let pids = pids_with_call_id(
            self.active_pids
                .lock()
                .expect("process tracker lock poisoned")
                .iter(),
            &call_id_set,
            requester,
        );
        self.signal_pids(&pids, handle);
    }

    /// Send SIGINT to all tracked processes, then SIGKILL after a grace
    /// period. Used for capsule-level shutdown.
    pub fn cancel_all(&self, handle: &tokio::runtime::Handle) {
        let pids: Vec<u32> = self
            .active_pids
            .lock()
            .expect("process tracker lock poisoned")
            .keys()
            .copied()
            .collect();
        self.signal_pids(&pids, handle);
    }

    /// Cancel every child created by one retiring principal while leaving
    /// shared-runtime peers untouched.
    pub fn cancel_for_principal(
        &self,
        principal: &astrid_core::PrincipalId,
        _handle: &tokio::runtime::Handle,
    ) {
        let pids = super::tracker_registry::owned_pids(
            &self
                .active_pids
                .lock()
                .expect("process tracker lock poisoned"),
            |creator| {
                super::registry_keys::owned_by(
                    principal.as_str().as_bytes(),
                    creator.as_str().as_bytes(),
                )
            },
        );
        // Principal deletion is a reclamation boundary, unlike cooperative
        // tool-call cancellation. Kill synchronously so filesystem/KV cleanup
        // cannot race a child during the ordinary SIGINT grace window.
        #[cfg(unix)]
        super::process_batch::reap_batch(pids, &mut GroupKiller);
        #[cfg(not(unix))]
        let _ = pids;
    }

    fn signal_pids(&self, pids: &[u32], handle: &tokio::runtime::Handle) {
        if pids.is_empty() {
            return;
        }

        #[cfg(unix)]
        {
            for &pid in pids {
                let Some(raw) = i32::try_from(pid).ok() else {
                    warn!(pid, "PID overflows i32, skipping signal");
                    continue;
                };
                let _ = nix::sys::signal::kill(
                    nix::unistd::Pid::from_raw(raw),
                    nix::sys::signal::Signal::SIGINT,
                );
            }

            let tracker = self.active_pids.clone();
            let target_pids: Vec<u32> = pids.to_vec();
            handle.spawn(async move {
                tokio::time::sleep(SIGKILL_GRACE_PERIOD).await;
                let still_active = tracker.lock().expect("process tracker lock poisoned");
                for pid in target_pids {
                    if !still_active.contains_key(&pid) {
                        continue;
                    }
                    let Some(raw) = i32::try_from(pid).ok() else {
                        continue;
                    };
                    let _ = nix::sys::signal::kill(
                        nix::unistd::Pid::from_raw(raw),
                        nix::sys::signal::Signal::SIGKILL,
                    );
                }
            });
        }

        #[cfg(not(unix))]
        {
            let _ = (pids, handle);
        }
    }

    /// Test helper: snapshot the active PID set. Visible only under
    /// `cfg(test)` so production callers can't introspect the map.
    #[cfg(test)]
    pub(crate) fn active_pids_snapshot(&self) -> Vec<u32> {
        let mut v: Vec<u32> = self
            .active_pids
            .lock()
            .expect("process tracker lock poisoned")
            .keys()
            .copied()
            .collect();
        v.sort_unstable();
        v
    }
}

#[cfg(test)]
mod tests {
    //! Regression tests for process registration and cancel selection.
    //!
    //! PR #752 review surfaced that backgrounded children were never
    //! registered in the tracker, so principal retirement could not reach
    //! them. They are registered without a call id, which a cancel by call
    //! id never selects. These tests pin the contract `spawn_background`
    //! relies on.
    use super::*;

    fn principal() -> astrid_core::PrincipalId {
        astrid_core::PrincipalId::new("tracker-test").unwrap()
    }

    #[test]
    fn register_adds_pid() {
        let t = ProcessTracker::new();
        t.register_for_principal(42, principal(), None);
        assert_eq!(t.active_pids_snapshot(), vec![42]);
    }

    #[test]
    fn legacy_register_signature_remains_available() {
        let t = ProcessTracker::new();
        t.register(42, Some("legacy-call".into()));
        assert_eq!(t.active_pids_snapshot(), vec![42]);
    }

    #[test]
    fn unregister_removes_pid() {
        let t = ProcessTracker::new();
        t.register_for_principal(42, principal(), None);
        t.register_for_principal(99, principal(), Some("call-a".into()));
        t.unregister(42);
        assert_eq!(t.active_pids_snapshot(), vec![99]);
    }

    #[test]
    fn pid_zero_is_rejected() {
        let t = ProcessTracker::new();
        t.register_for_principal(0, principal(), None);
        assert!(t.active_pids_snapshot().is_empty());
    }

    #[test]
    fn double_register_overwrites_call_id() {
        // Re-registering a PID with a different call_id must replace
        // the prior entry, otherwise stale call_id associations leak.
        let t = ProcessTracker::new();
        t.register_for_principal(42, principal(), Some("call-a".into()));
        t.register_for_principal(42, principal(), Some("call-b".into()));
        assert_eq!(t.active_pids_snapshot(), vec![42]);
    }

    #[test]
    fn cancel_selection_takes_exact_matches_only() {
        let t = ProcessTracker::new();
        t.register_for_principal(11, principal(), Some("call-b".into()));
        t.register_for_principal(10, principal(), Some("call-a".into()));
        let call_a = "call-a".to_string();
        let set: HashSet<&String> = [&call_a].into_iter().collect();
        assert_eq!(
            pids_with_call_id(t.active_pids.lock().unwrap().iter(), &set, None),
            vec![10]
        );
        let call_c = "call-c".to_string();
        let set: HashSet<&String> = [&call_c].into_iter().collect();
        assert!(pids_with_call_id(t.active_pids.lock().unwrap().iter(), &set, None).is_empty());
    }

    #[test]
    fn cancel_selection_skips_background_children_and_other_principals() {
        let t = ProcessTracker::new();
        let peer = astrid_core::PrincipalId::new("tracker-peer").unwrap();
        t.register_for_principal(20, principal(), None);
        t.register_for_principal(21, peer.clone(), None);
        t.register_for_principal(19, peer, Some("call-x".into()));
        let call_x = "call-x".to_string();
        let set: HashSet<&String> = [&call_x].into_iter().collect();
        // Neither background child is selected, whichever principal
        // registered it.
        let requester = principal();
        assert_eq!(
            pids_with_call_id(t.active_pids.lock().unwrap().iter(), &set, None),
            vec![19]
        );
        // A matching call id selects a child only for the principal that
        // registered it; the system publisher reaches every principal.
        assert!(
            pids_with_call_id(t.active_pids.lock().unwrap().iter(), &set, Some(&requester))
                .is_empty()
        );
        let peer = astrid_core::PrincipalId::new("tracker-peer").unwrap();
        assert_eq!(
            pids_with_call_id(t.active_pids.lock().unwrap().iter(), &set, Some(&peer)),
            vec![19]
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn principal_cancel_kills_descendant_group_and_preserves_peer_group() {
        use std::os::unix::process::CommandExt;

        let dir = tempfile::tempdir().unwrap();
        let alice_ready = dir.path().join("alice-ready");
        let alice_effect = dir.path().join("alice-effect");
        let alice_release = dir.path().join("alice-release");
        let bob_ready = dir.path().join("bob-ready");
        let bob_effect = dir.path().join("bob-effect");
        let bob_release = dir.path().join("bob-release");
        let script = |ready: &std::path::Path,
                      release: &std::path::Path,
                      effect: &std::path::Path| {
            format!(
                "(touch '{}'; while [ ! -e '{}' ]; do sleep 0.02; done; echo survived > '{}') & wait",
                ready.display(),
                release.display(),
                effect.display()
            )
        };
        let mut alice_child = std::process::Command::new("/bin/sh")
            .args(["-c", &script(&alice_ready, &alice_release, &alice_effect)])
            .process_group(0)
            .spawn()
            .unwrap();
        let mut bob_child = std::process::Command::new("/bin/sh")
            .args(["-c", &script(&bob_ready, &bob_release, &bob_effect)])
            .process_group(0)
            .spawn()
            .unwrap();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while (!alice_ready.exists() || !bob_ready.exists()) && std::time::Instant::now() < deadline
        {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(alice_ready.exists() && bob_ready.exists());

        let tracker = ProcessTracker::new();
        tracker.register_for_principal(alice_child.id(), principal(), None);
        let bob = astrid_core::PrincipalId::new("tracker-peer").unwrap();
        tracker.register_for_principal(bob_child.id(), bob, None);
        tracker.cancel_for_principal(&principal(), &tokio::runtime::Handle::current());

        // Reap the signalled leader before opening the effect gate. SIGKILL is
        // delivered to the whole group atomically; if group signalling ever
        // regresses to killing only the leader, its descendant remains alive
        // and will write the failure marker below.
        let _ = alice_child.wait();
        std::fs::write(&alice_release, b"release").unwrap();
        std::fs::write(&bob_release, b"release").unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        let _ = bob_child.try_wait();
        assert!(
            !alice_effect.exists(),
            "a descendant in the retired principal's process group must not outlive reclamation"
        );
        assert!(bob_effect.exists(), "peer process group must remain live");
        crate::engine::wasm::host::process::managed::kill_process_group(bob_child.id());
        let _ = bob_child.wait();
    }

    #[test]
    fn unregister_after_register_clears_call_id_match() {
        // The contract relied on by `spawn_background`'s drop path:
        // register on spawn, unregister on child exit. After
        // unregister, `cancel_by_call_ids` must find no PIDs to
        // signal — verified here by observing the snapshot is empty.
        let t = ProcessTracker::new();
        t.register_for_principal(42, principal(), Some("call-a".into()));
        t.unregister(42);
        assert!(t.active_pids_snapshot().is_empty());
    }
}
