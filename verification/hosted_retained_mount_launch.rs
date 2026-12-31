//! Check retained mount launch observations and restart record retirement.
use vstd::prelude::*;

verus! {

/// Bind retained metadata to the observed directory before using the record.
/// A mounted root or leaf stops the read. A changed directory stops admission.
fn retained_launch_observation_requires_same_directory<P, Identity, Read, Confirm>(
    root: &P, root_absent: bool, leaf_absent: bool,
    selected: u128, read: Read, confirm: Confirm,
) -> (result: Result<Option<Identity>, u8>)
    where Read: FnOnce(&P) -> Result<(Identity, bool, u8, u128, u32, bool), u8>,
        Confirm: FnOnce(&Identity) -> Result<bool, u8>,
    requires
        root_absent && leaf_absent ==> read.requires((root,)),
        forall|held: Identity, recorded: bool, version: u8, projection: u128,
            pid: u32, valid_start: bool|
            root_absent && leaf_absent
            && #[trigger] read.ensures((root,), Ok((held, recorded, version, projection, pid, valid_start)))
            && recorded && version == crate::process_restart_identity::RECORD_VERSION
            && projection == selected && pid > 1 && valid_start ==> confirm.requires((&held,)),
    ensures
        !(root_absent && leaf_absent) ==> result == Ok(None),
        result matches Ok(Some(held)) ==> root_absent && leaf_absent
            && confirm.ensures((&held,), Ok(true))
            && exists|pid: u32| pid > 1 && #[trigger] read.ensures((
                root,
            ), Ok((held, true, crate::process_restart_identity::RECORD_VERSION, selected, pid, true))),
{
    let Some(read_result) = crate::process_restart_identity::read_unmounted_record(
        root_absent, leaf_absent, root, read,
    ) else { return Ok(None); };
    let (held, recorded, version, projection, pid, valid_start) = read_result?;
    let matches = crate::process_restart_identity::matches(
        version, projection, selected, pid, valid_start, recorded,
    );
    if !crate::process_restart_identity::confirm_directory(matches, &held, confirm)? {
        return Ok(None);
    }
    assert(matches);
    assert(read.ensures((root,), Ok((held, true, version, projection, pid, true))));
    Ok(Some(held))
}


/// Follow the confirmed retained directory through startup's process and
/// mount observations to the reclaim-intent and replay boundaries.
fn reclaim_only_confirmed_retained_launch<P, Identity, Read, Confirm, Persist, Replay>(
    root: &P, root_absent: bool, leaf_absent: bool, selected: u128, read: Read, confirm: Confirm,
    daemon: crate::process_restart_identity::ProcessObservation,
    workspace: Option<crate::process_restart_identity::ProcessObservation>,
    owner: Option<crate::process_restart_identity::ProcessObservation>,
    shared: Option<crate::process_restart_identity::ProcessObservation>,
    has_shared: bool, subtree_mounted: Option<bool>, workspace_absent: bool,
    owner_absent: bool, shared_absent: Option<bool>, empty: bool, inventory: bool,
    boundary_clear: bool, persist: Persist, replay: Replay,
) -> (result: Result<Option<()>, u8>)
    where Read: FnOnce(&P) -> Result<(Identity, bool, u8, u128, u32, bool), u8>,
        Confirm: FnOnce(&Identity) -> Result<bool, u8>,
        Persist: FnOnce(Identity) -> Result<u128, u8>, Replay: FnOnce(u128),
    requires
        root_absent && leaf_absent ==> read.requires((root,)),
        forall|held: Identity, recorded: bool, version: u8, projection: u128,
            pid: u32, valid_start: bool|
            root_absent && leaf_absent
            && #[trigger] read.ensures((root,), Ok((held, recorded, version, projection, pid, valid_start)))
            && recorded && version == crate::process_restart_identity::RECORD_VERSION
            && projection == selected && pid > 1 && valid_start ==> confirm.requires((&held,)),
        forall|held: Identity| #[trigger] confirm.ensures((&held,), Ok(true))
            ==> persist.requires((held,)),
        forall|held: Identity, recorded: u128|
            #[trigger] persist.ensures((held,), Ok(recorded)) ==> recorded == selected,
        replay.requires((selected,)),
    ensures
        result == Ok(Some(())) ==> root_absent && leaf_absent
            && crate::process_restart_identity::clear_mount_snapshot(
                subtree_mounted, workspace_absent, owner_absent, shared_absent,
            )
            && daemon.gone()
            && crate::process_restart_identity::observed_gone(workspace)
            && crate::process_restart_identity::observed_gone(owner)
            && (!has_shared || crate::process_restart_identity::observed_gone(shared))
            && empty && inventory && boundary_clear
            && replay.ensures((selected,), ())
            && (exists|held: Identity| #[trigger] persist.ensures((held,), Ok(selected))
                && confirm.ensures((&held,), Ok(true))),
{
    use crate::process_restart_identity::{
        all_recorded_processes_gone, clear_mount_snapshot, prepare_reclaim_intent,
        replay_persisted_reclaim,
    };
    let Some(held) = retained_launch_observation_requires_same_directory(
        root, root_absent, leaf_absent, selected, read, confirm,
    )? else { return Ok(None); };
    let unmounted = crate::process_restart_identity::with_unmounted_projection(
        subtree_mounted, workspace_absent, owner_absent, shared_absent, (), |_: ()| {},
    );
    if unmounted.is_none() { return Ok(None); }
    assert(clear_mount_snapshot(subtree_mounted, workspace_absent, owner_absent, shared_absent));
    let gone = all_recorded_processes_gone(&daemon, workspace, owner, shared, has_shared);
    let Some(persisted) = prepare_reclaim_intent(
        held, gone, empty, inventory,
        |_: &Identity| -> (clear: bool) ensures clear == boundary_clear { boundary_clear },
        persist,
    ) else { return Ok(None); };
    assert(persist.ensures((held,), persisted));
    match persisted {
        Err(error) => Err(error),
        Ok(recorded) => {
            assert(persisted == Ok(recorded));
            assert(persist.ensures((held,), Ok(recorded)));
            assert(recorded == selected);
            assert(exists|identity: Identity| #[trigger] persist.ensures((identity,), Ok(selected))
                && confirm.ensures((&identity,), Ok(true))) by {
                assert(confirm.ensures((&held,), Ok(true)));
            };
            replay_persisted_reclaim(persisted, replay)?;
            Ok(Some(()))
        },
    }
}

fn retained_mount_capture_binds_path_and_descriptor<P: ?Sized, D, E, Open, Read>(
    path: &P, selected: core::num::NonZeroU64, open: Open, read: Read,
) -> (result: Result<Option<D>, E>)
    where Open: FnOnce(&P) -> Result<D, E>,
        Read: FnOnce(&D) -> Result<core::num::NonZeroU64, E>,
    requires open.requires((path,)),
        forall|descriptor: D| open.ensures((path,), Ok(descriptor)) ==> read.requires((&descriptor,)),
    ensures result matches Ok(Some(descriptor)) ==> open.ensures((path,), Ok(descriptor))
        && (exists|observed: core::num::NonZeroU64|
            read.ensures((&descriptor,), Ok(observed)) && observed.get() == selected.get()),
{
    crate::process_restart_identity::capture_linux_mount(path, selected, open, read)
}

fn retained_mount_confirmation_requires_the_selected_descriptor<D, E, Read>(
    selected: core::num::NonZeroU64, snapshot: Option<core::num::NonZeroU64>,
    nonshared: bool, descriptor: &D, read: Read,
) -> (confirmed: bool)
    where Read: FnOnce(&D) -> Result<core::num::NonZeroU64, E>,
    requires (snapshot matches Some(id) && id.get() == selected.get()) && nonshared ==> read.requires((descriptor,)),
    ensures confirmed ==> (snapshot matches Some(id) && id.get() == selected.get()) && nonshared
        && (exists|result: Result<core::num::NonZeroU64, E>|
            read.ensures((descriptor,), result) && (result matches Ok(id) && id.get() == selected.get())),
{
    crate::process_restart_identity::confirms_retained_mount(selected, snapshot, nonshared, descriptor, read)
}

// Follow the retained descriptor from the path open through both ID reads.
fn retained_mount_recheck_uses_the_captured_descriptor<P: ?Sized, D, E, Open, Read, Recheck>(
    path: &P, selected: core::num::NonZeroU64, snapshot: Option<core::num::NonZeroU64>,
    nonshared: bool, open: Open, read: Read, recheck: Recheck,
) -> (result: Result<Option<(D, bool)>, E>)
    where Open: FnOnce(&P) -> Result<D, E>,
        Read: FnOnce(&D) -> Result<core::num::NonZeroU64, E>,
        Recheck: FnOnce(&D) -> Result<core::num::NonZeroU64, E>,
    requires open.requires((path,)),
        forall|descriptor: D| open.ensures((path,), Ok(descriptor))
            ==> read.requires((&descriptor,)) && recheck.requires((&descriptor,)),
    ensures result matches Ok(Some((descriptor, confirmed))) ==>
        open.ensures((path,), Ok(descriptor))
        && (exists|initial: core::num::NonZeroU64|
            read.ensures((&descriptor,), Ok(initial)) && initial.get() == selected.get())
        && (confirmed ==> nonshared
            && (snapshot matches Some(id) && id.get() == selected.get())
            && (exists|observed: core::num::NonZeroU64|
                recheck.ensures((&descriptor,), Ok(observed)) && observed.get() == selected.get())),
{
    let Some(descriptor) = retained_mount_capture_binds_path_and_descriptor(
        path, selected, open, read,
    )? else {
        return Ok(None);
    };
    let confirmed = retained_mount_confirmation_requires_the_selected_descriptor(
        selected, snapshot, nonshared, &descriptor, recheck,
    );
    Ok(Some((descriptor, confirmed)))
}

// The native callbacks use one captured parent, two absence names and
// independently selected intent and checkpoint file names and payloads.
fn restart_records_retire_on_the_selected_parent<P, N, E, Fence, Observe, Remove, IntentFence, FinalFence>(
    parent: &P, original: N, moved: N, intent: &(N, &[u8]), checkpoint: &(N, &[u8]),
    fence: Fence, observe: Observe, remove: Remove, intent_fence: IntentFence, final_fence: FinalFence, occupied: E,
) -> (result: Result<(), E>)
    where Fence: FnOnce(&P) -> Result<(), E>,
        Observe: FnOnce(&P, &[N; 2]) -> Result<bool, E>,
        Remove: Fn(&P, &(N, &[u8])) -> Result<(), E>,
        IntentFence: FnOnce(&P) -> Result<(), E>, FinalFence: FnOnce(&P) -> Result<(), E>,
    requires
        fence.requires((parent,)),
        observe.requires((parent, &[original, moved])),
        remove.requires((parent, intent)),
        remove.requires((parent, checkpoint)),
        intent_fence.requires((parent,)), final_fence.requires((parent,)),
    ensures match result {
        Ok(()) => fence.ensures((parent,), Ok(()))
            && observe.ensures((parent, &[original, moved]), Ok(true))
            && (exists|out: Result<(), E>| out.is_ok() && remove.ensures((parent, intent), out))
            && (exists|out: Result<(), E>| out.is_ok() && remove.ensures((parent, checkpoint), out))
            && (exists|out: Result<(), E>| out.is_ok() && intent_fence.ensures((parent,), out))
            && (exists|r: Result<(), E>| r.is_ok() && final_fence.ensures((parent,), r)),
        Err(_) => true,
    },
{
    use crate::process_restart_identity::{retire_after_root_absence, retire_reclaim_records};
    retire_after_root_absence(
        &(parent, [original, moved]),
        |selected: &(&P, [N; 2])| -> (out: Result<(), E>)
            requires selected.0 == parent
            ensures fence.ensures((parent,), out)
        { fence(selected.0) },
        |selected: &(&P, [N; 2])| -> (out: Result<bool, E>)
            requires selected.0 == parent && selected.1 == [original, moved]
            ensures observe.ensures((parent, &selected.1), out)
        { observe(selected.0, &selected.1) },
        |selected: &(&P, [N; 2])| -> (out: Result<(), E>)
            requires selected.0 == parent
            ensures match out {
                Ok(()) => (exists|r: Result<(), E>| r.is_ok() && remove.ensures((parent, intent), r))
                    && (exists|r: Result<(), E>| r.is_ok() && remove.ensures((parent, checkpoint), r))
                    && (exists|r: Result<(), E>| r.is_ok() && intent_fence.ensures((parent,), r))
                    && (exists|r: Result<(), E>| r.is_ok() && final_fence.ensures((parent,), r)),
                Err(_) => true,
            }
        {
            let retired = retire_reclaim_records(selected.0, intent, checkpoint, remove, intent_fence, final_fence);
            match retired {
                Ok(()) => {
                    assert(exists|out: Result<(), E>| out.is_ok() && remove.ensures((parent, intent), out));
                    assert(exists|out: Result<(), E>| out.is_ok() && remove.ensures((parent, checkpoint), out));
                    assert(exists|out: Result<(), E>| out.is_ok() && intent_fence.ensures((parent,), out));
                    assert(final_fence.ensures((parent,), retired));
                    Ok(())
                },
                Err(error) => Err(error),
            }
        },
        occupied,
    )
}

// The native Drop adapter uses this selection for the flag write. Completion
// disarms it only after the checked cache eviction returns.
fn interruption_keeps_the_selected_retry_target<P>(
    selected: &P, eviction_finished: bool,
) -> (target: Option<&P>)
    ensures target == if eviction_finished { None } else { Some(selected) },
{
    let mut retry = crate::process_projection_release::ProjectionRetry::arm(selected);
    if eviction_finished {
        retry.disarm();
    }
    let target = retry.take();
    let repeated = retry.take();
    assert(repeated.is_none());
    target
}

}
