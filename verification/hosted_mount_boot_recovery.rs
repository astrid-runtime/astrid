//! Compose journal reclaim recovery with the native mount boot handoff.
use vstd::prelude::*;

use crate::hosted_reclaim_crash::{
    self, Cut, JournalRegions, Names, StableReclaim, VolumeImage,
};
use crate::hosted_volume_reclaim_region::RecoveryArtifact;
use crate::native_recovered_store::inspect_after_recovery;

verus! {

/// Carry the acknowledged certificate through reclaim recovery, inspection
/// and the first old-ID lookup. A native opener and registry must refine
/// the recovered image and fresh table observations respectively.
fn lookup_after_reclaim_restart<S, C, P, E, K, R, O, Pending, Table, MountId, Lease,
    Inspect, PendingEmpty, LiveEmpty, Lookup, Authorize>(
    recovered: Result<S, E>, custody: C, run: &P, inspect: Inspect,
    pending: Pending, live: Table, old_id: &MountId,
    pending_empty: PendingEmpty, live_empty: LiveEmpty, lookup: Lookup, authorize: Authorize,
    Ghost(cut): Ghost<Cut>, Ghost(trace): Ghost<Seq<Names>>,
    Ghost(selected): Ghost<RecoveryArtifact>, Ghost(stable): Ghost<StableReclaim>,
    Ghost(reopened): Ghost<VolumeImage>,
    Ghost(decode): Ghost<spec_fn(Seq<u8>) -> JournalRegions>,
    Ghost(roots): Ghost<Map<K, R>>, Ghost(objects): Ghost<O>,
    Ghost(certifies): Ghost<spec_fn(Seq<u8>, Seq<u8>, Map<K, R>, O) -> bool>,
    Ghost(store_matches): Ghost<spec_fn(S, VolumeImage) -> bool>,
) -> (out: Result<Option<((S, C), Result<Option<Lease>, E>)>, E>)
    where Inspect: FnOnce(&C, &P), PendingEmpty: FnOnce(&Pending) -> bool,
        LiveEmpty: FnOnce(&Table) -> bool, Lookup: FnOnce(&Table, &MountId) -> Option<Lease>,
        Authorize: FnOnce(Lease) -> Result<Lease, E>,
    requires
        recovered.is_ok() ==> inspect.requires((&custody, run)),
        recovered.is_ok() ==> pending_empty.requires((&pending,)) && live_empty.requires((&live,)),
        recovered.is_ok() && live_empty.ensures((&live,), true) ==> lookup.requires((&live, old_id)),
        recovered.is_ok() && live_empty.ensures((&live,), true) ==>
            forall|entry: Lease| !lookup.ensures((&live, old_id), Some(entry)),
        recovered matches Ok(store) ==> store_matches(store, reopened),
        0 < trace.len(),
        hosted_reclaim_crash::recovered_names(cut, trace[0]),
        forall|i: int| 0 < i < trace.len() ==>
            #[trigger] hosted_reclaim_crash::recovery_restart(trace[i - 1], trace[i]),
        (selected is Active) == !(trace.last().active is Missing),
        (selected is Previous) == (trace.last().active is Missing && !(trace.last().previous is Missing)),
        hosted_reclaim_crash::reopened_selected(trace.last(), selected, stable, reopened),
        decode(stable.rebuilt.bytes).journal == decode(stable.original.bytes).journal,
        decode(stable.rebuilt.bytes).arena == decode(stable.original.bytes).arena,
        certifies(decode(stable.original.bytes).journal, decode(stable.original.bytes).arena, roots, objects),
    ensures match recovered {
        Err(error) => out == Err(error),
        Ok(store) => inspect.ensures((&custody, run), ())
            && store_matches(store, reopened)
            && hosted_reclaim_crash::can_resume(trace.last())
            && certifies(decode(reopened.bytes).journal, decode(reopened.bytes).arena, roots, objects)
            && match out {
                Ok(Some(ready)) => ready == ((store, custody), Ok(None))
                    && pending_empty.ensures((&pending,), true)
                    && live_empty.ensures((&live,), true)
                    && lookup.ensures((&live, old_id), None),
                Ok(None) => pending_empty.ensures((&pending,), false)
                    || (pending_empty.ensures((&pending,), true) && live_empty.ensures((&live,), false)),
                Err(_) => false,
            },
    },
{
    if recovered.is_ok() {
        proof {
            hosted_reclaim_crash::recover_journal_after_restarts(
                cut, trace, selected, stable, reopened, decode, roots, objects, certifies,
            );
        }
    }
    first_mount_lookup_after_recovery(
        recovered, custody, run, inspect, pending, live, old_id, pending_empty,
        live_empty, lookup, authorize,
    )
}

/// Withhold native boot inspection when the selected arena or root recovery fails.
fn inspect_mount_sync_after_index_recovery<C, P, S, Recover, Inspect>(
    cached: Option<u64>, scanned: Result<u64, u8>, published: Result<(), u8>,
    durable_arena: u64, custody: C, run: &P, recover_roots: Recover, inspect: Inspect,
) -> (out: Result<(S, C), u8>)
    where Recover: FnOnce(u64) -> Result<S, u8>, Inspect: FnOnce(&C, &P),
    requires
        cached.is_some() ==> cached == Some(durable_arena),
        scanned.is_ok() ==> scanned == Ok(durable_arena),
        recover_roots.requires((durable_arena,)),
        inspect.requires((&custody, run)),
    ensures
        cached.is_none() ==> match scanned { Err(error) => out == Err(error), Ok(_) => true },
        cached.is_none() && scanned.is_ok() ==> match published { Err(error) => out == Err(error), Ok(()) => true },
        out matches Ok((store, returned)) ==> returned == custody
            && recover_roots.ensures((durable_arena,), Ok(store))
            && inspect.ensures((&custody, run), ()),
{
    let recovered = match crate::hosted_mount_admission::recover_mount_sync_arena(
        cached, scanned, published, durable_arena,
    ) {
        Ok(arena) => recover_roots(arena),
        Err(error) => Err(error),
    };
    inspect_after_recovery(recovered, custody, run, inspect)
}

/// Once a caller has accepted successful recovery, failure to establish
/// fresh authority withholds the boot handoff. On success, the native
/// lookup adapter must return no entry for the retired ID on that table.
fn first_mount_lookup_after_recovery<S, C, P, E, Pending, Table, K, L, Inspect,
    PendingEmpty, LiveEmpty, Lookup, Authorize>(
    recovered: Result<S, E>, custody: C, run: &P, inspect: Inspect,
    pending: Pending, live: Table, old_id: &K,
    pending_empty: PendingEmpty, live_empty: LiveEmpty, lookup: Lookup, authorize: Authorize,
) -> (out: Result<Option<((S, C), Result<Option<L>, E>)>, E>)
    where Inspect: FnOnce(&C, &P), PendingEmpty: FnOnce(&Pending) -> bool,
        LiveEmpty: FnOnce(&Table) -> bool, Lookup: FnOnce(&Table, &K) -> Option<L>,
        Authorize: FnOnce(L) -> Result<L, E>,
    requires
        recovered.is_ok() ==> inspect.requires((&custody, run)),
        recovered.is_ok() ==> pending_empty.requires((&pending,)) && live_empty.requires((&live,)),
        recovered.is_ok() && live_empty.ensures((&live,), true) ==> lookup.requires((&live, old_id)),
        recovered.is_ok() && live_empty.ensures((&live,), true) ==>
            forall|entry: L| !lookup.ensures((&live, old_id), Some(entry)),
    ensures match recovered {
        Err(error) => out == Err(error),
        Ok(store) => inspect.ensures((&custody, run), ()) && match out {
            Ok(Some(ready)) => ready == ((store, custody), Ok(None))
                && pending_empty.ensures((&pending,), true)
                && live_empty.ensures((&live,), true)
                && lookup.ensures((&live, old_id), None),
            Ok(None) => pending_empty.ensures((&pending,), false)
                || (pending_empty.ensures((&pending,), true) && live_empty.ensures((&live,), false)),
            Err(_) => false,
        },
    },
{
    let boot = inspect_after_recovery(recovered, custody, run, inspect)?;
    let first_lookup = crate::lease_model::fresh_boot_mount_lookup(
        pending, live, old_id, pending_empty, live_empty, lookup, authorize,
    );
    Ok(match first_lookup {
        Some(result) => Some((boot, result)),
        None => None,
    })
}

}
