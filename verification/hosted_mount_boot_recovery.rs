//! Compose journal reclaim recovery with the native mount boot handoff.
use vstd::prelude::*;

use crate::hosted_reclaim_crash::{
    self, Cut, JournalRegions, Names, StableReclaim, VolumeImage,
};
use crate::hosted_volume_reclaim_region::RecoveryArtifact;
use crate::native_recovered_store::inspect_after_recovery;

verus! {

/// Each admitted reclaim trace retains the acknowledged certificate through the
/// production handoff. The native store opener must refine the selected image.
fn inspect_after_reclaim_restart<S, C, P, E, K, R, O, Inspect>(
    recovered: Result<S, E>, custody: C, run: &P, inspect: Inspect,
    Ghost(cut): Ghost<Cut>, Ghost(trace): Ghost<Seq<Names>>,
    Ghost(selected): Ghost<RecoveryArtifact>, Ghost(stable): Ghost<StableReclaim>,
    Ghost(reopened): Ghost<VolumeImage>,
    Ghost(decode): Ghost<spec_fn(Seq<u8>) -> JournalRegions>,
    Ghost(roots): Ghost<Map<K, R>>, Ghost(objects): Ghost<O>,
    Ghost(certifies): Ghost<spec_fn(Seq<u8>, Seq<u8>, Map<K, R>, O) -> bool>,
    Ghost(store_matches): Ghost<spec_fn(S, VolumeImage) -> bool>,
) -> (out: Result<(S, C), E>)
    where Inspect: FnOnce(&C, &P),
    requires
        recovered.is_ok() ==> inspect.requires((&custody, run)),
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
        Ok(store) => out == Ok((store, custody))
            && inspect.ensures((&custody, run), ())
            && store_matches(store, reopened)
            && certifies(decode(reopened.bytes).journal, decode(reopened.bytes).arena, roots, objects),
    },
{
    if recovered.is_ok() {
        proof {
            hosted_reclaim_crash::recover_journal_after_restarts(
                cut, trace, selected, stable, reopened, decode, roots, objects, certifies,
            );
        }
    }
    inspect_after_recovery(recovered, custody, run, inspect)
}

/// Successful recovery and retained-launch inspection preserve custody into
/// the first management lookup on the same freshly initialized live table.
fn first_mount_lookup_after_recovery<S, C, P, E, K, L, Inspect, Lookup, Authorize>(
    recovered: Result<S, E>, custody: C, run: &P, inspect: Inspect,
    pending_count: u64, live_count: u64, old_id: &K, lookup: Lookup, authorize: Authorize,
) -> (out: Result<Option<((S, C), Result<Option<L>, E>)>, E>)
    where Inspect: FnOnce(&C, &P), Lookup: FnOnce(&u64, &K) -> Option<L>,
        Authorize: FnOnce(L) -> Result<L, E>,
    requires
        recovered.is_ok() ==> inspect.requires((&custody, run)),
        live_count == 0 ==> lookup.requires((&live_count, old_id)),
        live_count == 0 ==> forall|entry: L| !lookup.ensures((&live_count, old_id), Some(entry)),
    ensures out == match recovered {
        Err(error) => Err(error),
        Ok(store) => if pending_count == 0 && live_count == 0 {
            Ok(Some(((store, custody), Ok(None))))
        } else {
            Ok(None)
        },
    }, out.is_ok() ==> inspect.ensures((&custody, run), ()),
{
    let boot = inspect_after_recovery(recovered, custody, run, inspect)?;
    let first_lookup = crate::lease_model::fresh_boot_mount_lookup(
        pending_count, live_count, old_id,
        |pending: &u64| -> (empty: bool) ensures empty == (*pending == 0) { *pending == 0 },
        |live: &u64| -> (empty: bool) ensures empty == (*live == 0) { *live == 0 },
        lookup, authorize,
    );
    Ok(match first_lookup {
        Some(result) => Some((boot, result)),
        None => None,
    })
}

}
