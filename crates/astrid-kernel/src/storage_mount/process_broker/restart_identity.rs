//! Match the decoded launch record to the projection root observed at boot.

use vstd::prelude::*;

verus! {

pub(super) const RECORD_VERSION: u8 = 3;

pub(super) fn matches(
    version: u8,
    projection: u128,
    root_projection: u128,
    parent_pid: u32,
    valid_start_identity: bool,
    recorded_directory_matches: bool,
) -> (matches: bool)
    ensures matches == (
        version == RECORD_VERSION && projection == root_projection && parent_pid > 1 && valid_start_identity
        && recorded_directory_matches
    ),
{
    version == RECORD_VERSION && projection == root_projection && parent_pid > 1 && valid_start_identity
        && recorded_directory_matches
}

#[cfg(any(unix, test, verus_keep_ghost))]
#[derive(Clone, Copy)]
pub(super) struct SharedReceiptPresence {
    pub(super) recorded: bool,
    pub(super) expected: bool,
}

/// Require a valid launch and an exact receipt envelope before trusting a checkpoint.
#[cfg(any(unix, test, verus_keep_ghost))]
pub(super) fn matches_drained_checkpoint(
    launch_valid: bool, launch_within_limit: bool, shared: SharedReceiptPresence, intent_matches: bool,
) -> (accepted: bool)
    ensures accepted == (launch_valid && launch_within_limit
        && shared.recorded == shared.expected && intent_matches),
{
    launch_valid && launch_within_limit && shared.recorded == shared.expected && intent_matches
}

/// Pass the exact saved role and bytes to decoding only within the limit.
#[cfg(any(unix, test, verus_keep_ghost))]
pub(super) fn validate_bounded_checkpoint_receipt<Role, R, E, Decode, TooLarge>(
    role: Role, bytes: &[u8], limit: u64, decode: Decode, too_large: TooLarge,
) -> (result: Result<R, E>)
    where Decode: FnOnce(Role, &[u8]) -> Result<R, E>, TooLarge: FnOnce() -> E,
    requires
        bytes.len() <= limit ==> decode.requires((role, bytes)),
        bytes.len() > limit ==> too_large.requires(()),
    ensures
        bytes.len() <= limit ==> decode.ensures((role, bytes), result),
        bytes.len() > limit ==> (result matches Err(error) && too_large.ensures((), error)),
{
    if bytes.len() as u64 > limit {
        return Err(too_large());
    }
    decode(role, bytes)
}

/// Retain receipt bytes only after the process recorded in them is known gone.
#[cfg(any(unix, test, verus_keep_ghost))]
pub(super) fn retain_exited_receipt<'a, B, Observe>(
    pid: u32, start: &'a str, bytes: B, observe: Observe,
) -> (result: Option<B>)
    where Observe: FnOnce(u32, &'a str) -> bool,
    requires observe.requires((pid, start)),
    ensures
        observe.ensures((pid, start), result.is_some()),
        result matches Some(saved) ==> saved == bytes,
{
    if observe(pid, start) {
        Some(bytes)
    } else {
        None
    }
}

/// Bind the retained launch bytes to the intent and to the recorded daemon exit.
#[cfg(any(unix, test, verus_keep_ghost))]
pub(super) fn retain_exited_launch<'a, B, Observe>(
    pid: u32, start: &'a str, bytes: B, canonical: &[u8], intent: &[u8], observe: Observe,
) -> (result: Option<B>)
    where Observe: FnOnce(u32, &'a str) -> bool,
    requires canonical@ == intent@ ==> observe.requires((pid, start)),
    ensures
        canonical@ != intent@ ==> result.is_none(),
        canonical@ == intent@ ==> observe.ensures((pid, start), result.is_some()),
        result matches Some(saved) ==> saved == bytes && canonical@ == intent@,
{
    if !record_bytes_equal(canonical, intent) {
        return None;
    }
    retain_exited_receipt(pid, start, bytes, observe)
}

/// Read mandatory provider receipts and the shared receipt only when applicable.
#[cfg(any(unix, test, verus_keep_ghost))]
pub(super) fn capture_reclaim_provider_receipts<Role: Copy, B, E, Read>(
    workspace: Role, owner: Role, shared: Option<Role>, read: Read,
) -> (result: Result<(B, B, Option<B>), E>)
    where Read: Fn(Role) -> Result<B, E>,
    requires read.requires((workspace,)), read.requires((owner,)),
        shared matches Some(role) ==> read.requires((role,)),
    ensures result matches Ok((workspace_bytes, owner_bytes, shared_bytes)) ==>
        read.ensures((workspace,), Ok(workspace_bytes))
        && read.ensures((owner,), Ok(owner_bytes))
        && match (shared, shared_bytes) {
            (None, None) => true,
            (Some(role), Some(bytes)) => read.ensures((role,), Ok(bytes)),
            _ => false,
        },
{
    let workspace_bytes = read(workspace)?;
    let owner_bytes = read(owner)?;
    let shared_bytes = match shared {
        Some(role) => Some(read(role)?),
        None => None,
    };
    Ok((workspace_bytes, owner_bytes, shared_bytes))
}

/// An observed intent must share the checkpoint's captured parent.
#[cfg(any(unix, test, verus_keep_ghost))]
pub(super) fn select_checkpoint_intent<B, E, Changed: FnOnce() -> E>(
    intent: Option<(bool, B)>, changed: Changed,
) -> (result: Result<Option<B>, E>)
    requires intent matches Some((false, _)) ==> changed.requires(()),
    ensures match intent {
        None => result == Ok(None),
        Some((true, bytes)) => result == Ok(Some(bytes)),
        Some((false, _)) => result matches Err(error) && changed.ensures((), error),
    },
{
    match intent {
        None => Ok(None),
        Some((true, bytes)) => Ok(Some(bytes)),
        Some((false, _)) => Err(changed()),
    }
}

/// Inspect the retired name only after the original name is known absent.
#[cfg(any(target_os = "linux", target_os = "macos", verus_keep_ghost))]
pub(super) fn inspect_reclaim_names<P, E, Original, Retired, Occupied>(
    parent: &P, original_absent: Original, retired_present: Retired, occupied: Occupied,
) -> (result: Result<bool, E>)
    where Original: FnOnce(&P) -> Result<bool, E>,
        Retired: FnOnce(&P) -> Result<bool, E>, Occupied: FnOnce() -> E,
    requires original_absent.requires((parent,)),
        original_absent.ensures((parent,), Ok(true)) ==> retired_present.requires((parent,)),
        original_absent.ensures((parent,), Ok(false)) ==> occupied.requires(()),
    ensures match result {
        Ok(present) => original_absent.ensures((parent,), Ok(true))
            && retired_present.ensures((parent,), Ok(present)),
        Err(error) => original_absent.ensures((parent,), Err(error))
            || (original_absent.ensures((parent,), Ok(true))
                && retired_present.ensures((parent,), Err(error)))
            || (original_absent.ensures((parent,), Ok(false)) && occupied.ensures((), error)),
    },
{
    let absent = original_absent(parent);
    assert(original_absent.ensures((parent,), absent));
    if !absent? {
        return Err(occupied());
    }
    retired_present(parent)
}

pub(super) const PROVIDER_RECEIPT_VERSION: u8 = 2;

#[cfg(any(unix, test, verus_keep_ghost))]
pub(super) struct ProviderReceiptFields {
    pub(super) version: u8,
    pub(super) role: u8,
    pub(super) projection: u128,
    pub(super) mount: u128,
    pub(super) pid: u32,
}

/// Match a decoded provider receipt to the selected launch and held directory.
#[cfg(any(unix, test, verus_keep_ghost))]
pub(super) fn matches_provider(
    receipt: &ProviderReceiptFields,
    expected_role: Option<u8>,
    expected_projection: u128,
    receipt_root_matches_held: bool,
    held_root_matches_launch: bool,
    valid_start: bool,
) -> (matches: bool)
    ensures matches == (
        receipt.version == PROVIDER_RECEIPT_VERSION && expected_role == Some(receipt.role)
        && receipt.projection == expected_projection && receipt_root_matches_held
        && held_root_matches_launch && receipt.mount != 0 && receipt.pid > 1 && valid_start
    ),
{
    receipt.version == PROVIDER_RECEIPT_VERSION && expected_role == Some(receipt.role)
        && receipt.projection == expected_projection && receipt_root_matches_held
        && held_root_matches_launch && receipt.mount != 0 && receipt.pid > 1 && valid_start
}

/// Bind the source of one exact root mount to the expected projection lease.
#[cfg(any(target_os = "macos", verus_keep_ghost))]
pub(super) fn matches_mount_source(
    source: Option<&[u8]>, another_row: bool, expected: &[u8],
) -> (matches: bool)
    ensures matches == (!another_row && (source matches Some(value) && value@ == expected@)),
{
    if another_row {
        return false;
    }
    match source {
        Some(value) => record_bytes_equal(value, expected),
        None => false,
    }
}

#[cfg(any(unix, test, verus_keep_ghost))]
#[expect(clippy::arithmetic_side_effects, reason = "Verus proves the cursor is below the slice length")]
pub(super) fn record_bytes_equal(value: &[u8], expected: &[u8]) -> (equal: bool)
    ensures equal == (value@ == expected@),
{
    if value.len() != expected.len() {
        return false;
    }
    let mut i = 0;
    while i < value.len()
        invariant
            value.len() == expected.len(),
            i <= value.len(),
            forall|j: int| 0 <= j < i ==> value@[j] == expected@[j],
        decreases value.len() - i,
    {
        if value[i] != expected[i] {
            return false;
        }
        i += 1;
    }
    assert(value@ =~= expected@);
    true
}

/// Fence matching bytes, create a missing record, and refuse a conflict.
#[cfg(any(unix, test, verus_keep_ghost))]
pub(super) fn persist_observed_reclaim_record<T, E, Sync, Write, Conflict>(
    target: T, expected: &[u8], existing: Option<&[u8]>,
    sync: Sync, write: Write, conflict: Conflict,
) -> (result: Result<(), E>)
    where Sync: FnOnce() -> Result<(), E>,
        Write: FnOnce(T, &[u8]) -> Result<(), E>, Conflict: FnOnce() -> E,
    requires
        (existing matches Some(bytes) && bytes@ == expected@) ==> sync.requires(()),
        existing.is_none() ==> write.requires((target, expected)),
        (existing matches Some(bytes) && bytes@ != expected@) ==> conflict.requires(()),
    ensures match existing {
        None => write.ensures((target, expected), result),
        Some(bytes) => if bytes@ == expected@ {
            sync.ensures((), result)
        } else {
            result matches Err(error) && conflict.ensures((), error)
        },
    },
{
    match existing {
        Some(bytes) if record_bytes_equal(bytes, expected) => sync(),
        Some(_) => Err(conflict()),
        None => write(target, expected),
    }
}

/// Compare the exact row identity with the ID read from an opened descriptor.
#[cfg(any(target_os = "linux", test, verus_keep_ghost))]
pub(super) fn confirm_linux_mount_id<E, Open>(
    expected: Option<core::num::NonZeroU64>, open: Open,
) -> (result: Result<bool, E>)
    where Open: FnOnce() -> Result<core::num::NonZeroU64, E>,
    requires expected.is_some() ==> open.requires(()),
    ensures match expected {
        None => result == Ok(false),
        Some(id) => match result {
            Ok(matches) => exists|out: Result<core::num::NonZeroU64, E>|
                open.ensures((), out) && (out matches Ok(observed)
                && matches == (observed.get() == id.get())),
            Err(error) => open.ensures((), Err(error)),
        },
    },
{
    let Some(id) = expected else { return Ok(false) };
    let read = open();
    assert(open.ensures((), read));
    let ghost evidence = read;
    match read {
        Ok(observed) => {
            let matches = observed.get() == id.get();
            assert(evidence matches Ok(value) && value == observed);
            Ok(matches)
        },
        Err(error) => Err(error),
    }
}

/// Retain the opened mount only when that descriptor reports the selected ID.
#[cfg(any(target_os = "linux", test, verus_keep_ghost))]
pub(super) fn capture_linux_mount<P: ?Sized, D, E, Open, Read>(
    path: &P, selected: core::num::NonZeroU64, open: Open, read: Read,
) -> (result: Result<Option<D>, E>)
    where Open: FnOnce(&P) -> Result<D, E>,
        Read: FnOnce(&D) -> Result<core::num::NonZeroU64, E>,
    requires open.requires((path,)),
        forall|descriptor: D| open.ensures((path,), Ok(descriptor)) ==> read.requires((&descriptor,)),
    ensures match result {
        Ok(Some(descriptor)) => open.ensures((path,), Ok(descriptor))
            && (exists|observed: core::num::NonZeroU64|
                read.ensures((&descriptor,), Ok(observed)) && observed.get() == selected.get()),
        Ok(None) => exists|descriptor: D, observed: core::num::NonZeroU64|
            open.ensures((path,), Ok(descriptor)) && read.ensures((&descriptor,), Ok(observed))
            && observed.get() != selected.get(),
        Err(error) => open.ensures((path,), Err(error))
            || (exists|descriptor: D| open.ensures((path,), Ok(descriptor))
                && read.ensures((&descriptor,), Err(error))),
    },
{
    let opened = open(path);
    assert(open.ensures((path,), opened));
    let descriptor = opened?;
    let observation = read(&descriptor);
    assert(read.ensures((&descriptor,), observation));
    let observed = observation?;
    if observed.get() == selected.get() {
        Ok(Some(descriptor))
    } else {
        Ok(None)
    }
}

/// Combine snapshot identity, attachment policy, and the retained descriptor.
#[cfg(any(target_os = "linux", test, verus_keep_ghost))]
pub(super) fn confirms_retained_mount<D, E, Read>(
    selected: core::num::NonZeroU64,
    snapshot: Option<core::num::NonZeroU64>,
    nonshared: bool,
    descriptor: &D, read: Read,
) -> (confirmed: bool)
    where Read: FnOnce(&D) -> Result<core::num::NonZeroU64, E>,
    requires (snapshot matches Some(id) && id.get() == selected.get()) && nonshared ==> read.requires((descriptor,)),
    ensures confirmed ==> (snapshot matches Some(id) && id.get() == selected.get()) && nonshared
        && (exists|result: Result<core::num::NonZeroU64, E>|
            read.ensures((descriptor,), result) && (result matches Ok(id) && id.get() == selected.get())),
{
    let Some(observed) = snapshot else { return false };
    if observed.get() != selected.get() || !nonshared {
        return false;
    }
    confirm_linux_mount_id(Some(selected), || -> (result: Result<core::num::NonZeroU64, E>)
        ensures read.ensures((descriptor,), result),
    {
        read(descriptor)
    }).unwrap_or_default()
}

/// Attach identities in the same order as the prepared mountpoints.
pub(super) fn mountpoint_identities<I>(
    workspace: I, owner: I, shared: Option<I>,
) -> (identities: (I, I, Option<I>))
    ensures identities == (workspace, owner, shared),
{
    (workspace, owner, shared)
}

#[cfg(any(unix, test, verus_keep_ghost))]
#[derive(Debug, PartialEq, Eq)]
pub(super) enum MountpointObservation {
    RecordedDirectory,
    DifferentDirectory,
    Unavailable,
}

/// Classify a native lookup without promoting missing evidence to a match.
#[cfg(any(unix, test, verus_keep_ghost))]
pub(super) fn classify_mountpoint(observation: Option<bool>) -> (result: MountpointObservation)
    ensures
        result is RecordedDirectory <==> observation == Some(true),
        result is DifferentDirectory <==> observation == Some(false),
        result is Unavailable <==> observation.is_none(),
{
    match observation {
        Some(true) => MountpointObservation::RecordedDirectory,
        Some(false) => MountpointObservation::DifferentDirectory,
        None => MountpointObservation::Unavailable,
    }
}

/// Pass the exact recorded root, relative name and child to the adapter.
#[cfg(any(unix, test, verus_keep_ghost))]
pub(super) fn observe_mountpoint<I, N: ?Sized, Observe: FnOnce(&I, &N, &I) -> Option<bool>>(
    root: &I, name: &N, child: &I, observe: Observe,
) -> (result: (MountpointObservation, Option<bool>))
    requires observe.requires((root, name, child)),
    ensures
        observe.ensures((root, name, child), result.1),
        result.0 is RecordedDirectory <==> result.1 == Some(true),
        result.0 is DifferentDirectory <==> result.1 == Some(false),
        result.0 is Unavailable <==> result.1.is_none(),
{
    let observation = observe(root, name, child);
    (classify_mountpoint(observation), observation)
}

/// Observe inventory on the recorded root using the exact expected names.
#[cfg(any(unix, test, verus_keep_ghost))]
pub(super) fn observe_inventory<I, N: ?Sized, Observe: FnOnce(&I, &N) -> Option<bool>>(
    root: &I, names: &N, observe: Observe,
) -> (result: (bool, Option<bool>))
    requires observe.requires((root, names)),
    ensures observe.ensures((root, names), result.1),
        result.0 == (result.1 == Some(true)),
{
    let observed = observe(root, names);
    (observed == Some(true), observed)
}

/// Read the selected record only when its root and leaf were observed clear.
#[cfg(any(target_os = "linux", target_os = "macos", verus_keep_ghost))]
pub(super) fn read_unmounted_record<P: ?Sized, R, Read: FnOnce(&P) -> R>(
    root_absent: bool, record_absent: bool, root: &P, read: Read,
) -> (result: Option<R>)
    requires root_absent && record_absent ==> read.requires((root,)),
    ensures
        result.is_some() == (root_absent && record_absent),
        result matches Some(value) ==> read.ensures((root,), value),
{
    if root_absent && record_absent { Some(read(root)) } else { None }
}

pub(super) open spec fn clear_mount_snapshot(
    subtree_mounted: Option<bool>, workspace_absent: bool, owner_absent: bool,
    shared_absent: Option<bool>,
) -> bool {
    subtree_mounted == Some(false) && workspace_absent && owner_absent
        && (shared_absent.is_none() || shared_absent == Some(true))
}

/// Run direct probes only under clear observations from the caller's snapshot.
#[cfg(any(target_os = "linux", target_os = "macos", all(unix, test), verus_keep_ghost))]
pub(super) fn with_unmounted_projection<T, R, Probe: FnOnce(T) -> R>(
    subtree_mounted: Option<bool>, workspace_absent: bool, owner_absent: bool,
    shared_absent: Option<bool>, target: T, probe: Probe,
) -> (out: Option<R>)
    requires clear_mount_snapshot(subtree_mounted, workspace_absent, owner_absent, shared_absent)
        ==> probe.requires((target,)),
    ensures
        out.is_some() == clear_mount_snapshot(subtree_mounted, workspace_absent, owner_absent, shared_absent),
        out matches Some(observed) ==> probe.ensures((target,), observed),
{
    if subtree_mounted == Some(false) && workspace_absent && owner_absent && shared_absent.unwrap_or(true) {
        Some(probe(target))
    } else {
        None
    }
}

/// Recheck the identity returned by the held read after the record matches.
pub(super) fn confirm_directory<I, E, Confirm: FnOnce(&I) -> Result<bool, E>>(
    record_matches: bool, held_identity: &I, confirm: Confirm,
) -> (result: Result<bool, E>)
    requires record_matches ==> confirm.requires((held_identity,)),
    ensures
        !record_matches ==> result == Ok(false),
        record_matches ==> confirm.ensures((held_identity,), result),
{
    if record_matches { confirm(held_identity) } else { Ok(false) }
}

#[cfg(any(unix, test, verus_keep_ghost))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ProcessObservation {
    SameInstance,
    DifferentInstance,
    AbsentAtObservation,
    ExitedInstance,
    Unavailable,
}

#[cfg(any(unix, test, verus_keep_ghost))]
impl ProcessObservation {
    pub(super) open spec fn gone(self) -> bool {
        self is DifferentInstance || self is AbsentAtObservation || self is ExitedInstance
    }

    pub(super) fn original_instance_is_gone(&self) -> (gone: bool)
        ensures gone == self.gone(),
    {
        matches!(self, Self::DifferentInstance | Self::AbsentAtObservation | Self::ExitedInstance)
    }
}

#[cfg(any(unix, test, verus_keep_ghost))]
pub(super) open spec fn observed_gone(observation: Option<ProcessObservation>) -> bool {
    observation matches Some(process) && process.gone()
}

#[cfg(any(unix, test, verus_keep_ghost))]
fn provider_instance_is_gone(observation: Option<ProcessObservation>) -> (gone: bool)
    ensures gone == observed_gone(observation),
{
    match observation {
        Some(process) => process.original_instance_is_gone(),
        None => false,
    }
}

/// Require positive evidence for the original daemon and each applicable provider.
#[cfg(any(unix, test, verus_keep_ghost))]
pub(super) fn all_recorded_processes_gone(
    daemon: &ProcessObservation,
    workspace: Option<ProcessObservation>,
    owner: Option<ProcessObservation>,
    shared: Option<ProcessObservation>,
    has_shared: bool,
) -> (gone: bool)
    ensures gone == (
        daemon.gone() && observed_gone(workspace) && observed_gone(owner)
        && (!has_shared || observed_gone(shared))
    ),
{
    daemon.original_instance_is_gone()
        && provider_instance_is_gone(workspace)
        && provider_instance_is_gone(owner)
        && (!has_shared || provider_instance_is_gone(shared))
}

/// Accept emptiness only from an observation of the exact recorded child.
#[cfg(any(unix, test, verus_keep_ghost))]
pub(super) fn observe_empty_mountpoint<I, N: ?Sized, Observe: FnOnce(&I, &N, &I) -> Option<bool>>(
    root: &I, name: &N, child: &I, observe: Observe,
) -> (result: (bool, Option<bool>))
    requires observe.requires((root, name, child)),
    ensures observe.ensures((root, name, child), result.1),
        result.0 == (result.1 == Some(true)),
{
    let observation = observe(root, name, child);
    (observation == Some(true), observation)
}

/// Require both private original directories and the Fleet directory when present.
#[cfg(any(unix, test, verus_keep_ghost))]
pub(super) fn original_mountpoints_empty(
    workspace: bool, owner: bool, shared: Option<bool>,
) -> (empty: bool)
    ensures empty == (workspace && owner && (!shared.is_some() || shared == Some(true))),
{
    workspace && owner && shared.unwrap_or(true)
}

/// Select the local reclaim preparation only after the previous launch is quiescent.
#[cfg(any(unix, test, verus_keep_ghost))]
pub(super) fn may_prepare_reclaim(gone: bool, empty: bool, inventory: bool) -> (eligible: bool)
    ensures eligible == (gone && empty && inventory),
{
    gone && empty && inventory
}

/// Permit Unix replay only with a clear intent path and both clear root trees.
#[cfg(any(target_os = "linux", target_os = "macos", verus_keep_ghost))]
pub(super) fn reclaim_paths_clear(intent_clear: bool, original_clear: bool, moved_clear: bool)
    -> (clear: bool)
    ensures clear == (intent_clear && original_clear && moved_clear),
{
    intent_clear && original_clear && moved_clear
}

/// A fresh mutation snapshot must clear the parent, projection, and checkpoint.
#[cfg(any(target_os = "linux", target_os = "macos", verus_keep_ghost))]
pub(super) fn reclaim_mutation_boundary_clear(
    parent_clear: bool, projection_clear: bool, checkpoint_clear: bool,
) -> (clear: bool)
    ensures clear == (parent_clear && projection_clear && checkpoint_clear),
{
    parent_clear && projection_clear && checkpoint_clear
}

/// Acquire one snapshot per check and apply every predicate to that snapshot and target.
#[cfg(any(target_os = "linux", target_os = "macos", verus_keep_ghost))]
pub(super) fn check_fresh_reclaim_boundary<T, S, E, Read, Parent, Paths, Checkpoint, Changed>(
    target: &T, read: Read, parent: Parent, paths: Paths, checkpoint: Checkpoint, changed: Changed,
) -> (out: Result<(), E>)
    where Read: FnOnce() -> Result<S, E>, Parent: FnOnce(&S, &T) -> bool,
        Paths: FnOnce(&S, &T) -> bool, Checkpoint: FnOnce(&S, &T) -> bool,
        Changed: FnOnce() -> E,
    requires read.requires(()), changed.requires(()),
        forall|snapshot: S| #[trigger] read.ensures((), Ok(snapshot)) ==>
            parent.requires((&snapshot, target))
            && paths.requires((&snapshot, target))
            && checkpoint.requires((&snapshot, target)),
    ensures match out {
        Ok(()) => exists|snapshot: S| #[trigger] read.ensures((), Ok(snapshot))
            && parent.ensures((&snapshot, target), true)
            && paths.ensures((&snapshot, target), true)
            && checkpoint.ensures((&snapshot, target), true),
        Err(error) => read.ensures((), Err(error))
            || (changed.ensures((), error)
                && exists|snapshot: S| #[trigger] read.ensures((), Ok(snapshot))
                    && (parent.ensures((&snapshot, target), false)
                        || paths.ensures((&snapshot, target), false)
                        || checkpoint.ensures((&snapshot, target), false))),
    },
{
    let snapshot = read()?;
    if reclaim_mutation_boundary_clear(
        parent(&snapshot, target), paths(&snapshot, target), checkpoint(&snapshot, target),
    ) {
        Ok(())
    } else {
        Err(changed())
    }
}

/// Run replay for the selected projection after a clear boundary and a fresh claim.
#[cfg(any(target_os = "linux", target_os = "macos", verus_keep_ghost))]
pub(super) fn replay_clear_reclaim<T: Copy, R, Observe, Claim, Replay>(
    projection: T, observe: Observe, claim: Claim, replay: Replay,
) -> (result: Option<R>)
    where Observe: FnOnce(T) -> bool, Claim: FnOnce(T) -> bool, Replay: FnOnce(T) -> R,
    requires observe.requires((projection,)),
        observe.ensures((projection,), true) ==> claim.requires((projection,)),
        observe.ensures((projection,), true) && claim.ensures((projection,), true)
            ==> replay.requires((projection,)),
    ensures
        result.is_none() && observe.ensures((projection,), false)
        || (observe.ensures((projection,), true) && claim.ensures((projection,), result.is_some())),
        result matches Some(value) ==> replay.ensures((projection,), value),
{
    let paths_clear = observe(projection);
    assert(observe.ensures((projection,), paths_clear));
    if !paths_clear {
        return None;
    }
    let claimed = claim(projection);
    assert(claim.ensures((projection,), claimed));
    if !claimed {
        return None;
    }
    Some(replay(projection))
}

/// Forward the selected record to persistence only after the last observation.
#[cfg(any(unix, test, verus_keep_ghost))]
pub(super) fn prepare_reclaim_intent<T, R, Check: FnOnce(&T) -> bool, Persist: FnOnce(T) -> R>(
    target: T, gone: bool, empty: bool, inventory: bool, check: Check, persist: Persist,
) -> (result: Option<R>)
    requires
        gone && empty && inventory ==> check.requires((&target,)),
        check.ensures((&target,), true) && gone && empty && inventory
            ==> persist.requires((target,)),
    ensures
        !(gone && empty && inventory) ==> result.is_none(),
        gone && empty && inventory ==> check.ensures((&target,), result.is_some()),
        result matches Some(receipt) ==> persist.ensures((target,), receipt),
{
    if !may_prepare_reclaim(gone, empty, inventory) || !check(&target) {
        return None;
    }
    Some(persist(target))
}

/// Begin replay only after the selected reclaim intent has been persisted.
#[cfg(any(unix, test, verus_keep_ghost))]
pub(super) fn replay_persisted_reclaim<T, E, R, Replay: FnOnce(T) -> R>(
    target: T, persistence: Result<(), E>, replay: Replay,
) -> (result: Result<R, E>)
    requires persistence.is_ok() ==> replay.requires((target,)),
    ensures match persistence {
        Ok(()) => result matches Ok(value) && replay.ensures((target,), value),
        Err(error) => result == Err(error),
    },
{
    persistence?;
    Ok(replay(target))
}

/// Fence the intent before moving the exact root named by the record.
#[cfg(any(test, verus_keep_ghost))]
pub(super) fn persist_before_reclaim_move<T, E, Persist, Move>(
    target: T, persist: Persist, move_root: Move,
) -> (result: Result<(), E>)
    where Persist: FnOnce(&T) -> Result<(), E>, Move: FnOnce(T) -> Result<(), E>,
    requires
        persist.requires((&target,)),
        persist.ensures((&target,), Ok(())) ==> move_root.requires((target,)),
    ensures
        result.is_ok() ==> persist.ensures((&target,), Ok(())),
        (persist.ensures((&target,), Ok(())) && move_root.ensures((target,), result))
            || (result.is_err() && persist.ensures((&target,), result)),
{
    persist(&target)?;
    move_root(target)
}

/// Select the sole recorded name observed in the parent namespace.
#[cfg(any(unix, test, verus_keep_ghost))]
pub(super) fn select_reclaim_root<P>(
    source: P, moved: P, source_exists: bool, moved_exists: bool,
) -> (selected: Option<(P, bool)>)
    ensures selected == match (source_exists, moved_exists) {
        (true, false) => Some((source, false)),
        (false, true) => Some((moved, true)),
        _ => None,
    },
{
    match (source_exists, moved_exists) {
        (true, false) => Some((source, false)),
        (false, true) => Some((moved, true)),
        _ => None,
    }
}

/// Validate just the unambiguous root selected from the parent namespace.
#[cfg(any(unix, test, verus_keep_ghost))]
pub(super) fn validate_selected_reclaim_root<P, R, Read: FnOnce(P) -> R>(
    source: P, moved: P, source_exists: bool, moved_exists: bool, read: Read,
) -> (result: Option<(R, bool)>)
    requires
        source_exists && !moved_exists ==> read.requires((source,)),
        !source_exists && moved_exists ==> read.requires((moved,)),
    ensures match result {
        Some((value, relocated)) => if relocated {
            !source_exists && moved_exists && read.ensures((moved,), value)
        } else {
            source_exists && !moved_exists && read.ensures((source,), value)
        },
        None => source_exists == moved_exists,
    },
{
    let (root, relocated) = select_reclaim_root(source, moved, source_exists, moved_exists)?;
    Some((read(root), relocated))
}

/// Classify the selected root only after its record matches the intent.
#[cfg(any(unix, test, verus_keep_ghost))]
pub(super) fn classify_reopened_reclaim_root<E, Conflict: FnOnce() -> E>(
    observed: &[u8], intended: &[u8], relocated: bool, conflict: Conflict,
) -> (result: Result<bool, E>)
    requires observed@ != intended@ ==> conflict.requires(()),
    ensures
        (observed@ == intended@ ==> result == Ok(relocated)),
        (observed@ != intended@ ==> (result matches Err(error) && conflict.ensures((), error))),
{
    if record_bytes_equal(observed, intended) {
        Ok(relocated)
    } else {
        Err(conflict())
    }
}

/// A prepared reclaim has no move to commit. A validated moved root needs the fence.
/// A moved root may resume only after fencing and observing the same target again.
#[cfg(any(target_os = "linux", target_os = "macos", test, verus_keep_ghost))]
pub(super) fn resume_reclaim_move<T, E, Before, Fence, After, Changed>(
    target: &T, before: Before, fence: Fence, after: After, changed: Changed,
) -> (result: Result<bool, E>)
    where Before: FnOnce(&T) -> Result<bool, E>, Fence: FnOnce(&T) -> Result<(), E>,
        After: FnOnce(&T) -> Result<bool, E>, Changed: FnOnce() -> E,
    requires before.requires((target,)), fence.requires((target,)),
        after.requires((target,)), changed.requires(()),
    ensures match result {
        Ok(false) => before.ensures((target,), Ok(false)),
        Ok(true) => fence.ensures((target,), Ok(()))
            && before.ensures((target,), Ok(true)) && after.ensures((target,), Ok(true)),
        Err(error) => before.ensures((target,), Err(error))
            || (before.ensures((target,), Ok(true)) && (
                fence.ensures((target,), Err(error))
                || (fence.ensures((target,), Ok(())) && (
                    after.ensures((target,), Err(error))
                    || (after.ensures((target,), Ok(false)) && changed.ensures((), error))
                ))
            )),
    },
{
    let first = before(target);
    assert(before.ensures((target,), first));
    if !first? {
        return Ok(false);
    }
    let synced = fence(target);
    assert(fence.ensures((target,), synced));
    synced?;
    let second = after(target);
    assert(after.ensures((target,), second));
    if second? {
        Ok(true)
    } else {
        Err(changed())
    }
}

/// Carry each recorded identity to its exact mountpoint role.
#[cfg(any(unix, test, verus_keep_ghost))]
pub(super) fn reclaim_child_targets<N, I>(
    workspace: (N, I), owner: (N, I), shared: (N, Option<I>),
) -> (targets: [(N, Option<I>); 3])
    ensures
        targets@[0] == (workspace.0, Some(workspace.1)),
        targets@[1] == (owner.0, Some(owner.1)),
        targets@[2] == shared,
{
    [(workspace.0, Some(workspace.1)), (owner.0, Some(owner.1)), shared]
}

/// Preserve each receipt's name and bytes, including the optional shared role.
#[cfg(any(target_os = "linux", target_os = "macos", verus_keep_ghost))]
pub(super) fn reclaim_receipt_targets<N, B>(
    workspace: (N, B), owner: (N, B), shared: (N, Option<B>), launch: (N, B),
) -> (targets: [(N, Option<B>); 4])
    ensures
        targets@[0] == (workspace.0, Some(workspace.1)),
        targets@[1] == (owner.0, Some(owner.1)),
        targets@[2] == shared,
        targets@[3] == (launch.0, Some(launch.1)),
{
    [(workspace.0, Some(workspace.1)), (owner.0, Some(owner.1)),
        shared, (launch.0, Some(launch.1))]
}

/// Persist completion only when the moved root contains the exact retained records.
#[cfg(any(all(windows, test), verus_keep_ghost))]
pub(super) fn may_record_mountpoints_removed(exact_inventory: bool) -> (permitted: bool)
    ensures permitted == exact_inventory,
{
    exact_inventory
}

/// Attach the selected native directory and its recorded identity to the leaf target.
#[cfg(any(target_os = "linux", target_os = "macos", verus_keep_ghost))]
pub(super) fn mutate_recorded_child<P, I, N, V, E, Check, Remove>(
    parent: P, identity: I, leaf: N, expected: V, check: Check, remove: Remove,
) -> (result: Result<(), E>)
    where Check: FnOnce() -> Result<(), E>, Remove: FnOnce((P, I, N, V)) -> Result<(), E>,
    requires check.requires(()), remove.requires(((parent, identity, leaf, expected),)),
    ensures
        result.is_ok() ==> check.ensures((), Ok(()))
            && remove.ensures(((parent, identity, leaf, expected),), result),
        result matches Err(error) ==> check.ensures((), Err(error))
            || check.ensures((), Ok(()))
                && remove.ensures(((parent, identity, leaf, expected),), Err(error)),
{
    mutate_after_mount_check((parent, identity, leaf, expected), check, remove)
}

/// Require fresh mount evidence before mutating the exact selected target.
#[cfg(any(target_os = "linux", target_os = "macos", test, verus_keep_ghost))]
pub(super) fn mutate_after_mount_check<T, E, Check, Mutate>(
    target: T, check: Check, mutate: Mutate,
) -> (result: Result<(), E>)
    where Check: FnOnce() -> Result<(), E>, Mutate: FnOnce(T) -> Result<(), E>,
    requires check.requires(()), mutate.requires((target,)),
    ensures
        result.is_ok() ==> check.ensures((), Ok(())) && mutate.ensures((target,), result),
        result matches Err(error) ==> check.ensures((), Err(error))
            || check.ensures((), Ok(())) && mutate.ensures((target,), Err(error)),
{
    let checked = check();
    assert(check.ensures((), checked));
    let ghost observation = checked;
    checked?;
    assert(observation.is_ok());
    mutate(target)
}

/// Check the mount boundary before relocation and recheck before acknowledgement.
#[cfg(any(target_os = "linux", target_os = "macos", test, verus_keep_ghost))]
pub(super) fn move_under_rechecked_boundary<T, E, Before, Move, After>(
    target: T, before: Before, move_root: Move, after: After,
) -> (result: Result<(), E>)
    where Before: FnOnce() -> Result<(), E>, Move: FnOnce(T) -> Result<(), E>,
        After: FnOnce() -> Result<(), E>,
    requires before.requires(()), move_root.requires((target,)), after.requires(()),
    ensures
        result.is_ok() ==> before.ensures((), Ok(())) && move_root.ensures((target,), Ok(()))
            && after.ensures((), result),
        result matches Err(error) ==> before.ensures((), Err(error))
            || before.ensures((), Ok(())) && move_root.ensures((target,), Err(error))
            || before.ensures((), Ok(())) && move_root.ensures((target,), Ok(()))
                && after.ensures((), Err(error)),
{
    let before_result = before();
    assert(before.ensures((), before_result));
    let ghost observation = before_result;
    before_result?;
    assert(observation.is_ok());
    let move_result = move_root(target);
    assert(move_root.ensures((target,), move_result));
    let ghost relocation = move_result;
    move_result?;
    assert(relocation.is_ok());
    after()
}

/// A saved checkpoint alone can retire records, but cannot authorize deleting a root.
#[cfg(any(target_os = "linux", target_os = "macos", test, verus_keep_ghost))]
pub(super) enum ReclaimRootAction {
    RemoveRecordedRoot,
    FinishAbsentRoot,
    Preserve,
}

#[cfg(any(target_os = "linux", target_os = "macos", test, verus_keep_ghost))]
pub(super) fn classify_reclaim_root(root_present: bool, intent_present: bool)
    -> (action: ReclaimRootAction)
    ensures
        action is RemoveRecordedRoot <==> (root_present && intent_present),
        action is FinishAbsentRoot <==> !root_present,
        action is Preserve <==> (root_present && !intent_present),
{
    match (root_present, intent_present) {
        (true, true) => ReclaimRootAction::RemoveRecordedRoot,
        (false, _) => ReclaimRootAction::FinishAbsentRoot,
        (true, false) => ReclaimRootAction::Preserve,
    }
}

/// Reopen receipt cleanup only after draining the selected projection.
#[cfg(any(target_os = "linux", target_os = "macos", verus_keep_ghost))]
pub(super) fn drain_before_reopening_receipts<T: Copy, R, E, Drain, Reopen, Missing>(
    target: T, drain: Drain, reopen: Reopen, missing: Missing,
) -> (result: Result<R, E>)
    where Drain: FnOnce(T) -> Result<(), E>, Reopen: FnOnce(T) -> Result<Option<R>, E>,
        Missing: FnOnce() -> E,
    requires drain.requires((target,)),
        drain.ensures((target,), Ok(())) ==> reopen.requires((target,)),
        reopen.ensures((target,), Ok(None)) ==> missing.requires(()),
    ensures match result {
        Ok(value) => drain.ensures((target,), Ok(()))
            && reopen.ensures((target,), Ok(Some(value))),
        Err(error) => drain.ensures((target,), Err(error))
            || (drain.ensures((target,), Ok(())) && (
                reopen.ensures((target,), Err(error))
                || (reopen.ensures((target,), Ok(None)) && missing.ensures((), error))
            )),
    },
{
    let drained = drain(target);
    assert(drain.ensures((target,), drained));
    drained?;
    let reopened = reopen(target);
    assert(reopen.ensures((target,), reopened));
    match reopened? {
        Some(value) => Ok(value),
        None => Err(missing()),
    }
}

/// Admit terminal record removal only after fencing and rechecking root absence.
#[cfg(any(target_os = "linux", target_os = "macos", test, verus_keep_ghost))]
pub(super) fn retire_after_root_absence<T, E, Fence, Observe, Retire>(
    target: &T, fence: Fence, observe_absence: Observe, retire: Retire, occupied: E,
) -> (result: Result<(), E>)
    where Fence: FnOnce(&T) -> Result<(), E>, Observe: FnOnce(&T) -> Result<bool, E>,
        Retire: FnOnce(&T) -> Result<(), E>,
    requires fence.requires((target,)), observe_absence.requires((target,)), retire.requires((target,)),
    ensures
        (result.is_err() && fence.ensures((target,), result))
        || (fence.ensures((target,), Ok(())) && (
            (result matches Err(error) && observe_absence.ensures((target,), Err(error)))
            || (observe_absence.ensures((target,), Ok(false)) && result == Err(occupied))
            || (observe_absence.ensures((target,), Ok(true)) && retire.ensures((target,), result))
        )),
{
    let root_fenced = fence(target);
    assert(fence.ensures((target,), root_fenced));
    root_fenced?;
    let observed = observe_absence(target);
    assert(observe_absence.ensures((target,), observed));
    if observed? {
        let result = retire(target);
        assert(retire.ensures((target,), result));
        result
    } else {
        Err(occupied)
    }
}

/// Keep the drain checkpoint discoverable until removal of the intent is durable.
#[cfg(any(target_os = "linux", target_os = "macos", test, verus_keep_ghost))]
pub(super) fn retire_reclaim_records<P, T, E, Remove, FenceIntent, FenceCheckpoint>(
    parent: &P, intent: &T, checkpoint: &T, remove: Remove, fence_intent: FenceIntent,
    fence_checkpoint: FenceCheckpoint,
) -> (result: Result<(), E>)
    where Remove: Fn(&P, &T) -> Result<(), E>,
        FenceIntent: FnOnce(&P) -> Result<(), E>, FenceCheckpoint: FnOnce(&P) -> Result<(), E>,
    requires remove.requires((parent, intent)), remove.requires((parent, checkpoint)),
        fence_intent.requires((parent,)), fence_checkpoint.requires((parent,)),
    ensures match result {
        Ok(()) => (exists|out: Result<(), E>| out.is_ok() && remove.ensures((parent, intent), out))
            && (exists|out: Result<(), E>| out.is_ok() && fence_intent.ensures((parent,), out))
            && (exists|out: Result<(), E>| out.is_ok() && remove.ensures((parent, checkpoint), out))
            && fence_checkpoint.ensures((parent,), result),
        Err(error) => remove.ensures((parent, intent), Err(error))
            || ((exists|out: Result<(), E>| out.is_ok() && remove.ensures((parent, intent), out)) && (
                fence_intent.ensures((parent,), Err(error))
                || ((exists|out: Result<(), E>| out.is_ok() && fence_intent.ensures((parent,), out)) && (
                    remove.ensures((parent, checkpoint), Err(error))
                    || ((exists|out: Result<(), E>| out.is_ok() && remove.ensures((parent, checkpoint), out))
                        && fence_checkpoint.ensures((parent,), Err(error)))
                ))
            )),
    },
{
    let removed_intent = remove(parent, intent);
    assert(remove.ensures((parent, intent), removed_intent));
    let ghost outcome = removed_intent;
    removed_intent?;
    assert(outcome.is_ok());
    let intent_sync_result = fence_intent(parent);
    assert(fence_intent.ensures((parent,), intent_sync_result));
    let ghost outcome = intent_sync_result;
    intent_sync_result?;
    assert(outcome.is_ok());
    let removed_checkpoint = remove(parent, checkpoint);
    assert(remove.ensures((parent, checkpoint), removed_checkpoint));
    let ghost outcome = removed_checkpoint;
    removed_checkpoint?;
    assert(outcome.is_ok());
    let result = fence_checkpoint(parent);
    assert(fence_checkpoint.ensures((parent,), result));
    result
}

/// Keep an unavailable lookup distinct from a positive observation of PID reuse.
#[cfg(any(unix, test, verus_keep_ghost))]
pub(super) fn classify_process(
    expected: &str, observed: Option<&str>, pid_absent: bool, exited: bool,
) -> (result: ProcessObservation)
    ensures
        result is Unavailable <==> (observed.is_none() && !pid_absent),
        result is AbsentAtObservation <==> (observed.is_none() && pid_absent),
        result is SameInstance <==> (observed matches Some(start) && start@ == expected@ && !exited),
        result is ExitedInstance <==> (observed matches Some(start) && start@ == expected@ && exited),
        result is DifferentInstance <==> (observed matches Some(start) && start@ != expected@),
{
    match observed {
        Some(start) if start == expected && exited => ProcessObservation::ExitedInstance,
        Some(start) if start == expected => ProcessObservation::SameInstance,
        Some(_) => ProcessObservation::DifferentInstance,
        None if pid_absent => ProcessObservation::AbsentAtObservation,
        None => ProcessObservation::Unavailable,
    }
}

}
