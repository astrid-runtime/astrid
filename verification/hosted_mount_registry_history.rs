//! Mount reservation, publication, and stale lookup over registry history.
use vstd::string::StringSliceAdditionalSpecFns;
use super::refuse_missing_mount_management;
use vstd::prelude::*;

verus! {

// The reservation's pending and live checks select the same requested ID.
fn reserve_absent_mount_id(
    id: u64, pending: bool, live: bool,
) -> (allowed: bool)
    ensures allowed == (!pending && !live),
{
    crate::mount_reservation::mount_id_available(
        &id,
        pending,
        |key: &u64| -> (present: bool)
            requires *key == id,
            ensures present == live,
        { live },
    )
}

// Under the pending-issues lock, a successful admission can add
// only the requested key, and only if that key is absent from live mounts.
// The snapshot tracks preparing rows. Closed rows can still block admission.
fn reserve_mount_registry_key<L, R>(
    id: u128, requester: R,
    Ghost(pending): Ghost<Map<u128, R>>, Ghost(live): Ghost<Map<u128, L>>,
    pending_contains: bool, live_contains: bool,
) -> (reservation: Option<R>)
    requires
        pending.contains_key(id) ==> pending_contains,
        !pending_contains ==> live_contains == live.contains_key(id),
        forall|key: u128| #[trigger] pending.contains_key(key) ==> !live.contains_key(key),
    ensures
        reservation == if pending_contains || live.contains_key(id) {
            None
        } else { Some(requester) },
        reservation.is_some() ==> forall|key: u128|
            #[trigger] pending.insert(id, requester).contains_key(key) ==> !live.contains_key(key),
{
    let available = crate::mount_reservation::mount_id_available(
        &id, pending_contains,
        |key: &u128| -> (present: bool)
            requires *key == id,
            ensures present == live_contains,
        { live_contains },
    );
    if available {
        assert forall|key: u128| #[trigger] pending.insert(id, requester).contains_key(key)
            implies !live.contains_key(key) by {
            if key != id { assert(pending.contains_key(key)); }
        };
        Some(requester)
    } else {
        None
    }
}

// Closing the preparing row and adding the corresponding live row
// preserves registry separation for every key.
proof fn publish_preparing_mount_key<L, R>(
    id: u128, lease: L, preparing: Map<u128, R>, live: Map<u128, L>,
)
    requires
        preparing.contains_key(id),
        forall|key: u128| #[trigger] preparing.contains_key(key) ==> !live.contains_key(key),
    ensures
        !live.contains_key(id),
        live.insert(id, lease).contains_key(id),
        live.insert(id, lease)[id] == lease,
        !preparing.remove(id).contains_key(id),
        forall|key: u128| #[trigger] preparing.remove(id).contains_key(key)
            ==> !live.insert(id, lease).contains_key(key),
{
    assert forall|key: u128| #[trigger] preparing.remove(id).contains_key(key)
        implies !live.insert(id, lease).contains_key(key) by {
        assert(key != id);
        assert(preparing.contains_key(key));
    };
}

// Installing the reserved replacement cannot reintroduce the retired
// key or change any unrelated live lease.
proof fn publish_replacement_preserves_retired_mount<L, R>(
    retired: u128, replacement: u128, lease: L,
    preparing: Map<u128, R>, live: Map<u128, L>,
)
    requires
        retired != replacement,
        preparing.contains_key(replacement),
        !live.contains_key(retired),
        forall|key: u128| #[trigger] preparing.contains_key(key) ==> !live.contains_key(key),
    ensures
        !live.insert(replacement, lease).contains_key(retired),
        live.insert(replacement, lease)[replacement] == lease,
        forall|key: u128| key != replacement && #[trigger] live.contains_key(key)
            ==> live.insert(replacement, lease).contains_key(key)
                && live.insert(replacement, lease)[key] == live[key],
        forall|key: u128| #[trigger] preparing.remove(replacement).contains_key(key)
            ==> !live.insert(replacement, lease).contains_key(key),
{
    publish_preparing_mount_key(replacement, lease, preparing, live);
}

// A shard lookup may return only the mapping at the exact requested
// key. The shard projection supplies the native table observation.
proof fn mount_shard_lookup_refines_registry<L>(
    live: Map<u128, L>, shard: Map<u128, L>, key: u128, observed: Option<L>,
)
    requires
        shard.contains_key(key) == live.contains_key(key),
        shard.contains_key(key) ==> shard[key] == live[key],
        observed == shard.get(key),
    ensures observed == live.get(key),
{
    if shard.contains_key(key) {
        assert(observed == Some(live[key]));
    } else {
        assert(observed.is_none());
    }
}

/// The shared native read adapter transfers only the guard's lease.
pub(crate) fn observe_mount_shard<L,Table,Guard,Get,CopyLease>(
    table:&Table,id:&u128,get:Get,copy_lease:CopyLease,
    Ghost(shard):Ghost<Map<u128,L>>,Ghost(value):Ghost<spec_fn(Guard)->L>,
) -> (out:Option<L>)
    where Get:FnOnce(&Table,&u128)->Option<Guard>,CopyLease:FnOnce(&Guard)->L,
    requires get.requires((table,id)),
        get.ensures((table,id),None) ==> !shard.contains_key(*id),
        forall|guard:&Guard| #[trigger] get.ensures((table,id),Some(*guard))
            ==> shard.get(*id)==Some(value(*guard)) && copy_lease.requires((guard,)),
        forall|guard:&Guard,lease:L| #[trigger] copy_lease.ensures((guard,),lease)
            ==> lease==value(*guard),
    ensures out==shard.get(*id), out.is_none() ==> get.ensures((table,id),None),
{
    crate::storage_lease_requester::observe_row(table,id,get,copy_lease,Ghost(shard.get(*id)))
}

// Read the retired full-width key from the registry after moving the
// replacement out of the preparing set and into the live map.
fn retired_lookup_after_replacement_publication<L, R, Table, Insert, Lookup, Authorize>(
    retired: u128, replacement: u128, lease: L, table: &Table,
    Ghost(preparing): Ghost<Map<u128, R>>, Ghost(live): Ghost<Map<u128, L>>,
    Ghost(shard): Ghost<Map<u128, L>>,
    insert: Insert, lookup: Lookup, authorize: Authorize,
) -> (result: Result<Option<L>, String>)
    where Insert: FnOnce(&Table, &u128, &L),
        Lookup: FnOnce(&Table, &u128) -> Option<L>, Authorize: FnOnce(L) -> Result<L, String>,
    requires
        retired != replacement,
        preparing.contains_key(replacement),
        !live.contains_key(retired),
        forall|key: u128| #[trigger] preparing.contains_key(key) ==> !live.contains_key(key),
        insert.requires((table, &replacement, &lease)),
        insert.ensures((table, &replacement, &lease), ()) ==> lookup.requires((table, &retired)),
        shard.contains_key(retired) == live.insert(replacement, lease).contains_key(retired),
        shard.contains_key(retired) ==> shard[retired] == live.insert(replacement, lease)[retired],
        forall|observed: Option<L>| #[trigger] lookup.ensures((table, &retired), observed)
            ==> observed == shard.get(retired),
    ensures result == Ok(None), lookup.ensures((table, &retired), None),
        insert.ensures((table, &replacement, &lease), ()),
{
    let Ghost(published) = record_mount_publication(table, &replacement, &lease, insert, Ghost(live));
    assert(insert.ensures((table, &replacement, &lease), ()));
    proof {
        publish_replacement_preserves_retired_mount(retired, replacement, lease, preparing, live);
        assert forall|entry: L| #[trigger] lookup.ensures((table, &retired), Some(entry))
            implies false by {
            mount_shard_lookup_refines_registry(
                published, shard, retired, Some(entry),
            );
        };
    }
    crate::storage_lease_requester::resolve_from_live_table(table, &retired, lookup, authorize)
}

// Status, sync and explicit revoke continue to refuse the retired
// full-width key after the replacement publication.
fn replacement_publication_preserves_retired_management_refusal<L, R, Table, Insert, Lookup, Authorize>(
    retired: u128, replacement: u128, lease: L, table: &Table,
    Ghost(preparing): Ghost<Map<u128, R>>, Ghost(live): Ghost<Map<u128, L>>,
    Ghost(shard): Ghost<Map<u128, L>>,
    insert: Insert, lookup: Lookup, authorize: Authorize,
    missing: String, revoke_missing: String, stale: String,
) -> (result: (Result<L, String>, Result<L, String>))
    where Insert: FnOnce(&Table, &u128, &L),
        Lookup: FnOnce(&Table, &u128) -> Option<L>, Authorize: FnOnce(L) -> Result<L, String>,
    requires
        retired != replacement,
        preparing.contains_key(replacement),
        !live.contains_key(retired),
        forall|key: u128| #[trigger] preparing.contains_key(key) ==> !live.contains_key(key),
        insert.requires((table, &replacement, &lease)),
        insert.ensures((table, &replacement, &lease), ()) ==> lookup.requires((table, &retired)),
        shard.contains_key(retired) == live.insert(replacement, lease).contains_key(retired),
        shard.contains_key(retired) ==> shard[retired] == live.insert(replacement, lease)[retired],
        forall|observed: Option<L>| #[trigger] lookup.ensures((table, &retired), observed)
            ==> observed == shard.get(retired),
    ensures result == (Err(missing), Err(revoke_missing)),
        lookup.ensures((table, &retired), None),
        insert.ensures((table, &replacement, &lease), ()),
{
    let selected = retired_lookup_after_replacement_publication::<L, R, Table, Insert, Lookup, Authorize>(
        retired, replacement, lease, table, Ghost(preparing), Ghost(live), Ghost(shard), insert, lookup, authorize,
    );
    refuse_missing_mount_management(selected, missing, revoke_missing, stale)
}

// A restored registry begins empty. Publishing any number of different
// keys leaves the retired key absent, regardless of replacement order.
spec fn publish_mount_keys<L>(mounts: Map<u64,L>, published: Seq<(u64,L)>) -> Map<u64,L>
    decreases published.len(),
{
    if published.len() == 0 {
        mounts
    } else {
        let (key, mount) = published.last();
        publish_mount_keys(mounts,published.drop_last()).insert(key,mount)
    }
}

proof fn distinct_mount_publications_preserve_absence<L>(
    mounts: Map<u64,L>, published: Seq<(u64,L)>, retired: u64,
)
    requires !mounts.contains_key(retired),
        forall|i: int| 0 <= i < published.len() ==> (#[trigger] published[i]).0 != retired,
    ensures !publish_mount_keys(mounts,published).contains_key(retired),
    decreases published.len(),
{
    if published.len() > 0 {
        let prefix = published.drop_last();
        assert forall|i: int| 0 <= i < prefix.len() implies (#[trigger] prefix[i]).0 != retired by {
            assert(prefix[i] == published[i]);
        }
        distinct_mount_publications_preserve_absence(mounts,prefix,retired);
        assert(published.last() == published[published.len() - 1]);
    }
}

pub(crate) enum MountRegistryChange<L> {
    Publish(u128, L),
    RemoveObserved(u128, L),
}

pub(crate) closed spec fn mount_registry_after<L>(initial: Map<u128, L>, changes: Seq<MountRegistryChange<L>>) -> Map<u128, L>
    decreases changes.len(),
{
    if changes.len() == 0 {
        initial
    } else {
        let before = mount_registry_after(initial, changes.drop_last());
        match changes.last() {
            MountRegistryChange::Publish(key, lease) => before.insert(key, lease),
            MountRegistryChange::RemoveObserved(key, lease) =>
                if before.get(key) == Some(lease) { before.remove(key) } else { before },
        }
    }
}

// A guarded shard read needs only the operations on the requested key.
closed spec fn mount_registry_key_after<L>(
    initial: Option<L>, changes: Seq<MountRegistryChange<L>>, key: u128,
) -> Option<L>
    decreases changes.len(),
{
    if changes.len() == 0 {
        initial
    } else {
        let current = mount_registry_key_after(initial, changes.drop_last(), key);
        match changes.last() {
            MountRegistryChange::Publish(id, lease) =>
                if id == key { Some(lease) } else { current },
            MountRegistryChange::RemoveObserved(id, lease) =>
                if id == key && current == Some(lease) { None } else { current },
        }
    }
}

proof fn mount_registry_key_history_refines_map<L>(
    initial: Map<u128, L>, changes: Seq<MountRegistryChange<L>>, key: u128,
)
    ensures mount_registry_key_after(initial.get(key), changes, key)
        == mount_registry_after(initial, changes).get(key),
    decreases changes.len(),
{
    reveal(mount_registry_key_after);
    reveal(mount_registry_after);
    if changes.len() > 0 {
        let prefix = changes.drop_last();
        mount_registry_key_history_refines_map(initial, prefix, key);
        let before = mount_registry_after(initial, prefix);
        match changes.last() {
            MountRegistryChange::Publish(id, lease) => {
                if id == key {
                    assert(before.insert(id, lease).get(key) == Some(lease));
                } else {
                    assert(before.insert(id, lease).get(key) == before.get(key));
                }
            },
            MountRegistryChange::RemoveObserved(id, lease) => {
                if before.get(id) == Some(lease) {
                    if id == key {
                        assert(before.remove(id).get(key).is_none());
                    } else {
                        assert(before.remove(id).get(key) == before.get(key));
                    }
                }
            },
        }
    }
}

// Writers are serialized. At a guarded lookup, only the initial run of
// writes whose commit points precede the read can have taken effect.
closed spec fn mount_registry_commit_prefix(commits: Seq<int>, read_point: int) -> int
    decreases commits.len(),
{
    if commits.len() == 0 {
        0
    } else if commits.last() < read_point {
        commits.len() as int
    } else {
        mount_registry_commit_prefix(commits.drop_last(), read_point)
    }
}

proof fn mount_registry_commit_prefix_cuts_at_read(commits: Seq<int>, read_point: int)
    requires forall|i: int, j: int| 0 <= i < j < commits.len()
        ==> #[trigger] commits[i] < #[trigger] commits[j],
    ensures
        0 <= mount_registry_commit_prefix(commits, read_point) <= commits.len(),
        forall|i: int| 0 <= i < commits.len() ==> (
            (i < mount_registry_commit_prefix(commits, read_point))
            == (#[trigger] commits[i] < read_point)
        ),
    decreases commits.len(),
{
    reveal(mount_registry_commit_prefix);
    if commits.len() > 0 {
        let last = commits.len() - 1;
        assert(commits[last] == commits.last());
        if commits.last() >= read_point {
            let earlier = commits.drop_last();
            assert forall|i: int, j: int| 0 <= i < j < earlier.len()
                implies #[trigger] earlier[i] < #[trigger] earlier[j] by {
                assert(earlier[i] == commits[i] && earlier[j] == commits[j]);
            };
            mount_registry_commit_prefix_cuts_at_read(earlier, read_point);
            assert forall|i: int| 0 <= i < last implies
                (i < mount_registry_commit_prefix(earlier, read_point))
                == (#[trigger] commits[i] < read_point) by {
                assert(earlier[i] == commits[i]);
            };
        }
    }
}

// A serialized mix of later publications and conditional retirements
// preserves absence of the old ID if no publication reuses it.
proof fn mount_registry_history_preserves_retired_absence<L>(
    initial: Map<u128, L>, changes: Seq<MountRegistryChange<L>>, retired: u128,
)
    requires
        !initial.contains_key(retired),
        forall|i: int| 0 <= i < changes.len() ==> match #[trigger] changes[i] {
            MountRegistryChange::Publish(key, _) => key != retired,
            MountRegistryChange::RemoveObserved(..) => true,
        },
    ensures !mount_registry_after(initial, changes).contains_key(retired),
    decreases changes.len(),
{
    if changes.len() > 0 {
        let prefix = changes.drop_last();
        assert forall|i: int| 0 <= i < prefix.len() implies match #[trigger] prefix[i] {
            MountRegistryChange::Publish(key, _) => key != retired,
            MountRegistryChange::RemoveObserved(..) => true,
        } by {
            assert(prefix[i] == changes[i]);
        };
        mount_registry_history_preserves_retired_absence(initial, prefix, retired);
        assert(changes.last() == changes[changes.len() - 1]);
    }
}

// Re-enrollment into a different mount namespace excludes the old key
// even if that namespace starts at a lower durable sequence.
proof fn mount_registry_history_preserves_retirement_across_namespaces<L>(
    initial: Map<u128, L>, changes: Seq<MountRegistryChange<L>>,
    retired: u128, retired_namespace: u64, retired_sequence: u64, recovered: u64,
)
    requires
        !initial.contains_key(retired),
        (((retired >> 80) << 10) | ((retired >> 66) & 0x3ff)) == retired_namespace as u128,
        ((retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62))
            == retired_sequence as u128,
        (retired >> 76) & 0xf == 8 ==> retired_sequence <= recovered,
        forall|i: int| 0 <= i < changes.len() ==> match #[trigger] changes[i] {
            MountRegistryChange::Publish(key, _) =>
                (key >> 76) & 0xf == 8
                && ((((key >> 80) << 10) | ((key >> 66) & 0x3ff)) != retired_namespace as u128
                    || ((key & 0x3fff_ffff_ffff_ffff) | (((key >> 64) & 3) << 62)) > recovered as u128),
            MountRegistryChange::RemoveObserved(..) => true,
        },
    ensures !mount_registry_after(initial, changes).contains_key(retired),
{
    assert forall|i: int| 0 <= i < changes.len() implies match #[trigger] changes[i] {
        MountRegistryChange::Publish(key, _) => key != retired,
        MountRegistryChange::RemoveObserved(..) => true,
    } by {
        if let MountRegistryChange::Publish(key, _) = changes[i] {
            if key == retired {
                assert((retired >> 76) & 0xf == 8);
                assert((((key >> 80) << 10) | ((key >> 66) & 0x3ff)) == retired_namespace as u128);
                assert(((key & 0x3fff_ffff_ffff_ffff) | (((key >> 64) & 3) << 62))
                    == retired_sequence as u128);
            }
        }
    };
    mount_registry_history_preserves_retired_absence(initial, changes, retired);
}

// Absence holds at every lookup point in the serialized history,
// including before any later registry operation.
proof fn mount_registry_prefixes_preserve_durable_retirement<L>(
    initial: Map<u128, L>, changes: Seq<MountRegistryChange<L>>,
    retired: u128, retired_namespace: u64, retired_sequence: u64, recovered: u64,
)
    requires
        !initial.contains_key(retired),
        (retired >> 76) & 0xf == 8 ==> retired_sequence <= recovered,
        (((retired >> 80) << 10) | ((retired >> 66) & 0x3ff)) == retired_namespace as u128,
        ((retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62))
            == retired_sequence as u128,
        forall|i: int| 0 <= i < changes.len() ==> match #[trigger] changes[i] {
            MountRegistryChange::Publish(key, _) =>
                (key >> 76) & 0xf == 8
                    && ((((key >> 80) << 10) | ((key >> 66) & 0x3ff)) != retired_namespace as u128
                        || ((key & 0x3fff_ffff_ffff_ffff) | (((key >> 64) & 3) << 62)) > recovered as u128),
            MountRegistryChange::RemoveObserved(..) => true,
        },
    ensures forall|count: int| 0 <= count <= changes.len()
        ==> !(#[trigger] mount_registry_after(initial, changes.take(count))).contains_key(retired),
{
    assert forall|count: int| 0 <= count <= changes.len()
        implies !(#[trigger] mount_registry_after(initial, changes.take(count))).contains_key(retired) by {
        let prefix = changes.take(count);
        assert forall|i: int| 0 <= i < prefix.len() implies match #[trigger] prefix[i] {
            MountRegistryChange::Publish(key, _) =>
                (key >> 76) & 0xf == 8
                    && ((((key >> 80) << 10) | ((key >> 66) & 0x3ff)) != retired_namespace as u128
                        || ((key & 0x3fff_ffff_ffff_ffff) | (((key >> 64) & 3) << 62)) > recovered as u128),
            MountRegistryChange::RemoveObserved(..) => true,
        } by {
            assert(prefix[i] == changes[i]);
        };
        mount_registry_history_preserves_retirement_across_namespaces(
            initial, prefix, retired, retired_namespace, retired_sequence, recovered,
        );
    };
}

// A live retirement starts the suffix with the map produced by its
// conditional removal, including when lookup happens before any new write.
proof fn mount_registry_suffix_after_selected_removal<L>(
    before: Map<u128, L>, after: Map<u128, L>, retired: u128, allocation: L,
    changes: Seq<MountRegistryChange<L>>,
)
    requires
        before.get(retired) == Some(allocation),
        after == mount_registry_after(
            before, seq![MountRegistryChange::RemoveObserved(retired, allocation)],
        ),
        forall|i: int| 0 <= i < changes.len() ==> match #[trigger] changes[i] {
            MountRegistryChange::Publish(key, _) => key != retired,
            MountRegistryChange::RemoveObserved(..) => true,
        },
    ensures
        !after.contains_key(retired),
        forall|count: int| 0 <= count <= changes.len()
            ==> !(#[trigger] mount_registry_after(after, changes.take(count))).contains_key(retired),
{
    let removal = seq![MountRegistryChange::RemoveObserved(retired, allocation)];
    reveal_with_fuel(mount_registry_after, 2);
    assert(removal.drop_last() =~= Seq::<MountRegistryChange<L>>::empty());
    assert(removal.last() == MountRegistryChange::RemoveObserved(retired, allocation));
    assert(after == before.remove(retired));
    assert forall|count: int| 0 <= count <= changes.len()
        implies !(#[trigger] mount_registry_after(after, changes.take(count))).contains_key(retired) by {
        let prefix = changes.take(count);
        assert forall|i: int| 0 <= i < prefix.len() implies match #[trigger] prefix[i] {
            MountRegistryChange::Publish(key, _) => key != retired,
            MountRegistryChange::RemoveObserved(..) => true,
        } by {
            assert(prefix[i] == changes[i]);
        };
        mount_registry_history_preserves_retired_absence(after, prefix, retired);
    };
}

// A publication observed on the live table contributes one exact history step.
fn record_mount_publication<Table, L, Insert>(
    table: &Table, key: &u128, lease: &L, insert: Insert,
    Ghost(before): Ghost<Map<u128, L>>,
) -> (after: Ghost<Map<u128, L>>)
    where Insert: FnOnce(&Table, &u128, &L),
    requires insert.requires((table, key, lease)),
    ensures
        insert.ensures((table, key, lease), ()),
        after@ == mount_registry_after(before, seq![MountRegistryChange::Publish(*key, *lease)]),
        after@ == before.insert(*key, *lease),
{
    crate::mount_reservation::publish_live_row(table, key, lease, insert);
    proof {
        reveal_with_fuel(mount_registry_after, 2);
        let publication = seq![MountRegistryChange::Publish(*key, *lease)];
        assert(publication.drop_last() =~= Seq::<MountRegistryChange<L>>::empty());
        assert(publication.last() == MountRegistryChange::Publish(*key, *lease));
    }
    Ghost(before.insert(*key, *lease))
}

// Project a native conditional removal into the corresponding history step.
fn record_selected_mount_removal<Table, G, L, Remove>(
    table: &Table, guard: &G, key: &u128, selected: &L, remove: Remove,
    Ghost(before): Ghost<Map<u128, L>>,
) -> (out: (bool, Ghost<Map<u128, L>>))
    where Remove: FnOnce(&Table, &G, &u128, &L) -> Option<L>,
    requires remove.requires((table, guard, key, selected)),
        forall|row: L| #[trigger] remove.ensures((table, guard, key, selected), Some(row))
            ==> row == *selected && before.get(*key) == Some(row),
        remove.ensures((table, guard, key, selected), None) ==> before.get(*key) != Some(*selected),
    ensures
        out.1@ == mount_registry_after(before, seq![MountRegistryChange::RemoveObserved(*key, *selected)]),
        out.0 ==> out.1@ == before.remove(*key)
            && remove.ensures((table, guard, key, selected), Some(*selected)),
        !out.0 ==> out.1@ == before && remove.ensures((table, guard, key, selected), None),
{
    let removed = crate::mount_retirement::remove_from_live_table(table, guard, key, selected, remove);
    let ghost after = if removed { before.remove(*key) } else { before };
    proof {
        reveal_with_fuel(mount_registry_after, 2);
        let removal = seq![MountRegistryChange::RemoveObserved(*key, *selected)];
        assert(removal.drop_last() =~= Seq::<MountRegistryChange<L>>::empty());
        assert(removal.last() == MountRegistryChange::RemoveObserved(*key, *selected));
    }
    (removed, Ghost(after))
}

// The production lookup adapter supplies the exact slot observed by
// its read guard. Compose that observation with history after live retirement.
type RetiredMountReplies = (Result<(), String>, Result<(), String>, Result<(), String>);

// The codec supplies both the serialized payload measured by egress and the
// complete frame body written by the socket, for the same refusal.
type EncodedMountReply = (Vec<u8>, Vec<u8>);

spec fn mount_reply_frame_body(bytes: &[u8], limit: usize, body: &[u8]) -> bool {
    &&& bytes.len() >= 4
    &&& crate::native_frame_segments::declared(bytes@) <= limit
    &&& 4 + crate::native_frame_segments::declared(bytes@) <= bytes.len()
    &&& body@ == bytes@.subrange(4, 4 + crate::native_frame_segments::declared(bytes@))
}

fn live_retirement_refuses_later_registry_lookup<'a, Table, Guard, Row, Lookup, Cleanup, Remove, Missing, ReadAfter, Get, CopyLease, Authorize, Encode, Flush, Decode>(
    retired: u128, allocation: u64, table: &Table, guard: &Guard, replaced: String,
    lookup: Lookup, cleanup: Cleanup, remove: Remove, missing: Missing, read_after: ReadAfter,
    Ghost(before): Ghost<Map<u128, u64>>, Ghost(expected_after): Ghost<Map<u128, u64>>,
    Ghost(changes): Ghost<Seq<MountRegistryChange<u64>>>, Ghost(value): Ghost<spec_fn(Row) -> u64>,
    Ghost(commits): Ghost<Seq<int>>, Ghost(read_point): Ghost<spec_fn(Row) -> int>,
    get: Get, copy_lease: CopyLease, authorize: Authorize,
    missing_mount: String, missing_sync: String, missing_revoke: String, stale: String,
    bytes: &'a [u8], counts: &[usize], limit: usize,
    queue: crate::native_delivery_queue::DeliveryQueue<(Vec<u8>, Option<u64>)>,
    registered_writer: crate::native_delivery_queue::Writer<'_>,
    handshake_writer: crate::native_delivery_queue::Writer<'_>,
    registered_uid: Option<&[u8; 32]>,
    ahead: usize, queue_slots: usize, queue_budget: usize,
    configured_publisher: Option<u64>, presented_publisher: Option<u64>,
    captured_owner: Option<u128>, socket_owner: u128,
    offered: &crate::native_recipient::Address<'_>, socket: &crate::native_recipient::Address<'_>,
    socket_uid: Option<&[u8; 32]>, current_uid: Option<&[u8; 32]>,
    captured_uid: Option<&[u8; 32]>, require_uid: bool,
    scope_live: bool, device_live: bool, flush: Flush,
    response_topic: &str, request_id: &str, encode: Encode, decode: Decode,
) -> (result: Result<Option<(Result<(), String>, Result<(), String>, Result<(), String>)>, String>)
    where Lookup: FnOnce(&Table, &Guard, &u128) -> Option<u64>,
        Cleanup: FnOnce(&Table, &Guard, &u64) -> Result<(), String>,
        Remove: FnOnce(&Table, &Guard, &u128, &u64) -> bool, Missing: FnOnce() -> String,
        ReadAfter: FnOnce(&Table, &Guard, &u128) -> Option<u64>,
        Get: FnOnce(&Table, &u128) -> Option<Row>, CopyLease: FnOnce(&Row) -> u64,
        Authorize: FnOnce(u64) -> Result<u64, String>,
        Encode: FnOnce(&RetiredMountReplies) -> Option<EncodedMountReply>,
        Flush: FnOnce() -> Result<Option<()>, u8>,
        Decode: FnOnce(&'a [u8]) -> Option<(&'a str, Option<&'a str>, RetiredMountReplies)>,
    requires
        queue.consistent(),
        ahead == queue.contents().len(),
        registered_writer.owner == socket_owner,
        socket.principal matches Some(principal) && principal@ == registered_writer.principal.spec_bytes(),
        socket.registration == registered_writer.registration,
        match (socket.device, registered_writer.fingerprint) {
            (Some(device), Some(fingerprint)) => device@ == fingerprint.spec_bytes(),
            (None, None) => true,
            _ => false,
        },
        scope_live && device_live ==> flush.requires(()),
        forall|body: &'a [u8]| mount_reply_frame_body(bytes, limit, body)
            ==> #[trigger] decode.requires((body,)),
        encode.requires((&(Err(missing_mount), Err(missing_sync), Err(missing_revoke)),)),
        forall|replies: &RetiredMountReplies, encoded: EncodedMountReply, body: &'a [u8],
            topic: &'a str, id: Option<&'a str>, decoded: RetiredMountReplies|
            #![trigger encode.ensures((replies,), Some(encoded)), decode.ensures((body,), Some((topic, id, decoded)))]
            encode.ensures((replies,), Some(encoded)) && body@ == encoded.1@
            && decode.ensures((body,), Some((topic, id, decoded))) ==> decoded == *replies,
        before.get(retired) == Some(allocation),
        lookup.requires((table, guard, &retired)),
        forall|observed: Option<u64>| #[trigger] lookup.ensures((table, guard, &retired), observed)
            ==> observed == Some(allocation),
        cleanup.requires((table, guard, &allocation)),
        cleanup.ensures((table, guard, &allocation), Ok(()))
            ==> remove.requires((table, guard, &retired, &allocation)),
        remove.ensures((table, guard, &retired, &allocation), false) ==> missing.requires(()),
        forall|removed: bool| #[trigger] remove.ensures((table, guard, &retired, &allocation), removed)
            ==> removed && expected_after == before.remove(retired),
        expected_after == before.remove(retired),
        read_after.requires((table, guard, &retired)),
        forall|observed: Option<u64>| #[trigger] read_after.ensures((table, guard, &retired), observed)
            ==> observed == expected_after.get(retired),
        forall|i: int| 0 <= i < changes.len() ==> match #[trigger] changes[i] {
            MountRegistryChange::Publish(key, _) => key != retired,
            MountRegistryChange::RemoveObserved(..) => true,
        },
        commits.len() == changes.len(),
        forall|i: int, j: int| 0 <= i < j < commits.len()
            ==> #[trigger] commits[i] < #[trigger] commits[j],
        get.requires((table, &retired)),
        forall|row: &Row| #[trigger] get.ensures((table, &retired), Some(*row))
            ==> mount_registry_key_after(
                expected_after.get(retired),
                changes.take(mount_registry_commit_prefix(commits, read_point(*row))),
                retired,
            ) == Some(value(*row)),
    ensures result.is_ok() ==> {
        &&& result matches Ok(Some(replies)) ==> scope_live && device_live
            && (response_topic.spec_bytes() == b"astrid.v1.admin.response.storage.mount.status"@
                || response_topic.spec_bytes() == b"astrid.v1.admin.response.storage.mount.sync"@
                || response_topic.spec_bytes() == b"astrid.v1.admin.response.storage.mount.revoke"@)
            && !b"astrid.v1.response."@.is_prefix_of(response_topic.spec_bytes())
            && registered_writer.matches(&handshake_writer)
            && (match registered_uid {
                Some(uid) => socket_uid matches Some(peer) && peer@ == uid@,
                None => socket_uid.is_none(),
            })
            && !queue.terminal() && ahead < queue_slots
            && configured_publisher.is_some() && presented_publisher == configured_publisher
            && captured_owner == Some(socket_owner)
            && crate::native_recipient::present_equal(offered.principal, socket.principal)
            && (offered.device.is_some() ==> crate::native_recipient::present_equal(offered.device, socket.device)
                && offered.registration == socket.registration)
            && (match socket_uid {
                Some(uid) => (current_uid matches Some(live_uid) && live_uid@ == uid@)
                    && (match captured_uid { Some(target) => target@ == uid@, None => true }),
                None => !require_uid && captured_uid.is_none(),
            })
            && flush.ensures((), Ok(Some(())))
            && replies == (Err(missing_mount), Err(missing_sync), Err(missing_revoke))
            && (exists|used: int| 0 <= used <= counts.len()
                && crate::hosted_broker_reply::mount_sync_written(counts@.take(used)) == bytes.len())
            && exists|body: &'a [u8], topic: &'a str, id: &'a str, encoded: EncodedMountReply|
                #![trigger decode.ensures((body,), Some((topic, Some(id), replies))), encode.ensures((&replies,), Some(encoded))]
                decode.ensures((body,), Some((topic, Some(id), replies)))
                && encode.ensures((&replies,), Some(encoded)) && body@ == encoded.1@
                && queue.retained() + crate::native_delivery_queue::estimated_charge(
                    Some(encoded.0.len()), response_topic.spec_bytes().len() as usize,
                    match offered.principal { Some(principal) => principal.len(), None => 0 },
                ) <= queue_budget
                && mount_reply_frame_body(bytes, limit, body)
                && topic@ == response_topic@ && id@ == request_id@
        &&& get.ensures((table, &retired), None)
        &&& read_after.ensures((table, guard, &retired), None)
    },
{
    let receipt = crate::hosted_mount_retirement_receipts::observed_native_retirement_leaves_key_absent(
        table, guard, retired, allocation, replaced, Ghost(before), Ghost(expected_after),
        lookup, cleanup, remove, missing, read_after,
    )?;
    assert(receipt == (retired, None));
    assert(read_after.ensures((table, guard, &retired), None));
    let ghost after = expected_after;
    proof {
        let removal = seq![MountRegistryChange::RemoveObserved(retired, allocation)];
        reveal_with_fuel(mount_registry_after, 2);
        assert(removal.drop_last() =~= Seq::<MountRegistryChange<u64>>::empty());
        assert(removal.last() == MountRegistryChange::RemoveObserved(retired, allocation));
        assert(after == mount_registry_after(before, removal));
        mount_registry_suffix_after_selected_removal(before, after, retired, allocation, changes);
        assert forall|row: &Row| #[trigger] get.ensures((table, &retired), Some(*row))
            implies false by {
            let point = read_point(*row);
            mount_registry_commit_prefix_cuts_at_read(commits, point);
            let prefix = mount_registry_commit_prefix(commits, point);
            mount_registry_key_history_refines_map(after, changes.take(prefix), retired);
            assert(!mount_registry_after(after, changes.take(prefix)).contains_key(retired));
        };
    }
    let lookup = |installed: &Table, key: &u128| -> (entry: Option<u64>)
        requires *installed == *table, *key == retired,
        ensures entry.is_none(), get.ensures((installed, key), None),
    {
        crate::storage_lease_requester::observe_row(installed, key, get, copy_lease, Ghost(None))
    };
    let result = crate::storage_lease_requester::resolve_from_live_table(table, &retired, lookup, authorize);
    assert(get.ensures((table, &retired), None));
    let (status, revoke) =
        refuse_missing_mount_management(result, missing_mount, missing_revoke, stale);
    let ghost expected_sync = missing_sync;
    let sync = crate::storage_lease_requester::begin_sync(
        Ok(None::<u64>),
        || -> (error: String) ensures error == expected_sync { missing_sync },
        String::new(),
        |_: &u64| -> (live: bool) requires false { false },
        |_: &u64| -> (permit: Option<()>) requires false { None },
        || -> (error: String) requires false { String::new() },
    );
    let replies = (
        render_retired_management_error(status),
        render_retired_management_error(sync),
        render_retired_management_error(revoke),
    );
    let recipient =
        crate::hosted_broker_reply::reply_recipient::capture_reply_recipient(captured_owner, captured_uid);
    let mut owner = None;
    let mut reply_uid = None;
    crate::hosted_broker_reply::reply_recipient::stamp_reply_recipient(&mut owner, &mut reply_uid, recipient);
    if !crate::native_recipient::management_owner(owner, socket_owner)
        || !crate::native_recipient::admits(
            offered, socket, true, false, crate::native_recipient::FrameKind::Ordinary,
        )
        || !crate::native_transport_identity::allows(socket_uid, current_uid, reply_uid, require_uid)
    {
        return Ok(None);
    }
    let Some((payload, encoded)) = encode(&replies) else { return Ok(None); };
    let Some(prefix) = crate::native_frame_segments::body_prefix(encoded.as_slice()) else { return Ok(None); };
    if !crate::native_topic_policy::requires_mount_reply_publisher(response_topic.as_bytes()) {
        return Ok(None);
    }
    let stamp = crate::kernel_reply_stamp::select(
        configured_publisher.as_ref(), presented_publisher.as_ref(),
        |expected: &u64, actual: &u64| -> (equal: bool)
            ensures equal == (*expected == *actual),
        { *expected == *actual },
    );
    if stamp.is_none() {
        return Ok(None);
    }
    let stamp = stamp.copied();
    if !crate::native_transport_identity::same_captured_uid(registered_uid, socket_uid) {
        return Ok(None);
    }
    let Some(mut queue) = crate::native_delivery_queue::bind_writer(registered_writer, handshake_writer, queue)
    else {
        return Ok(None);
    };
    let ghost pending = queue.contents();
    let ghost retained = queue.retained();
    let ghost published = (encoded, stamp);
    let principal_bytes = match offered.principal { Some(principal) => principal.len(), None => 0 };
    let charged = crate::native_delivery_queue::frame_charge(
        Some(payload.len()), response_topic.as_bytes().len(), principal_bytes,
    );
    if !queue.enqueue((encoded, stamp), charged, queue_slots, queue_budget, false) {
        return Ok(None);
    }

    // The writer receives all earlier entries before this reply at the tail.
    assert(queue.contents() == pending.push((published, charged)));
    assert(queue.contents().len() == (ahead as int) + 1);
    assert(queue.contents().last() == (published, charged));
    let mut received = 0;
    while received < ahead
        invariant
            received <= ahead,
            !queue.terminal(),
            queue.contents().len() == (ahead as int) + 1 - received,
            queue.contents().last() == (published, charged),
        decreases ahead - received,
    {
        let ghost remaining = queue.contents();
        assert(remaining.len() > 1);
        let receipt = queue.receive();
        assert(receipt matches crate::native_delivery_queue::Receipt::Event(_));
        assert(queue.contents().len() + 1 == remaining.len());
        assert(queue.contents().last() == remaining.last());
        received += 1;
    }
    assert(queue.contents() =~= seq![(published, charged)]);
    // Check even under guest classification: mount replies are in the admin
    // namespace and already passed the separate kernel publisher check.
    let allows = |_: &(Vec<u8>, Option<u64>)| -> (allowed: bool)
        ensures allowed == !b"astrid.v1.response."@.is_prefix_of(response_topic.spec_bytes()),
    {
        !crate::native_topic_policy::requires_guest_response_ticket(true, response_topic.as_bytes())
    };
    let crate::native_delivery_queue::Selection::Event((encoded, published_stamp)) = queue.receive_selected(allows)
    else {
        return Ok(None);
    };
    assert((encoded, published_stamp) == published);
    assert(retained + charged <= queue_budget);
    let (frame, used) =
        crate::hosted_broker_reply::mount_sync_frame_write_history(&prefix, encoded.as_slice(), counts);
    if frame.next_write().is_some() {
        return Ok(None);
    }
    let flushed = crate::hosted_broker_reply::poll_mount_sync_flush(&frame, scope_live, !device_live, flush);
    let Some(status) = flushed else {
        return Ok(None);
    };
    assert(scope_live && device_live && flush.ensures((), status));
    if status != Ok(Some(())) {
        return Ok(None);
    };
    assert(flush.ensures((), Ok(Some(()))));
    let crate::native_frame_segments::Incoming::Complete { body, consumed } =
        crate::native_frame_segments::incoming(bytes, limit) else { return Ok(None); };
    if consumed != bytes.len() {
        return Ok(None);
    }
    if body != encoded.as_slice() {
        return Ok(None);
    }
    assert(body@ == encoded@);
    assert(mount_reply_frame_body(bytes, limit, body));
    assert(exists|n: int| 0 <= n <= counts.len()
        && crate::hosted_broker_reply::mount_sync_written(counts@.take(n)) == bytes.len()) by {
        assert(0 <= used as int <= counts.len());
        assert(crate::hosted_broker_reply::mount_sync_written(counts@.take(used as int))
            == (prefix@ + encoded@).len());
        assert(bytes.len() == 4 + body.len());
    };
    let decoded = decode(body);
    assert(decode.ensures((body,), decoded));
    let Some((reply_topic, reply_id, received)) = decoded else { return Ok(None); };
    if !crate::native_admin_reply::matches_topic(response_topic, reply_topic) {
        return Ok(None);
    }
    let selected = crate::native_admin_reply::select_body(request_id, reply_id, received);
    if let Some(selected) = &selected {
        let ghost id = reply_id.unwrap();
        assert(decode.ensures((body,), Some((reply_topic, Some(id), *selected))));
        assert(*selected == replies);
        assert(exists|frame: &'a [u8], topic: &'a str, id: &'a str, emitted: EncodedMountReply|
            #![trigger decode.ensures((frame,), Some((topic, Some(id), *selected))), encode.ensures((selected,), Some(emitted))]
            decode.ensures((frame,), Some((topic, Some(id), *selected)))
            && encode.ensures((selected,), Some(emitted)) && frame@ == emitted.1@
            && retained + crate::native_delivery_queue::estimated_charge(
                Some(emitted.0.len()), response_topic.spec_bytes().len() as usize, principal_bytes,
            ) <= queue_budget
            && mount_reply_frame_body(bytes, limit, frame)
            && topic@ == response_topic@ && id@ == request_id@);
    }
    Ok(selected)
}

// Use the same reply selection as the production management dispatcher.
fn render_retired_management_error<L>(outcome: Result<L, String>) -> (reply: Result<(), String>)
    requires outcome.is_err(),
    ensures reply == Err(outcome->Err_0),
{
    crate::mount_retirement::render_management_result(
        outcome,
        |_: L| -> (reply: Result<(), String>) requires false { Ok(()) },
        |error: String| -> (reply: Result<(), String>) ensures reply == Err(error) { Err(error) },
    )
}

// An inconsistent row in the guarded shard fails before requester authorization.
fn management_lookup_refuses_inconsistent_registry_row<Table, Guard, Get, CopyLease, Authorize>(
    table: &Table, requested: u128, published: u128, mismatched: String,
    Ghost(shard): Ghost<Map<u128, u128>>, Ghost(value): Ghost<spec_fn(Guard) -> u128>,
    get: Get, copy_lease: CopyLease, authorize: Authorize,
) -> (result: Result<Option<u128>, String>)
    where Get: FnOnce(&Table, &u128) -> Option<Guard>,
        CopyLease: FnOnce(&Guard) -> u128,
        Authorize: FnOnce(u128) -> Result<u128, String>,
    requires
        requested != published,
        shard.get(requested) == Some(published),
        get.requires((table, &requested)),
        !get.ensures((table, &requested), None),
        forall|guard: &Guard| #[trigger] get.ensures((table, &requested), Some(*guard))
            ==> value(*guard) == published && copy_lease.requires((guard,)),
        forall|guard: &Guard, lease: u128| #[trigger] copy_lease.ensures((guard,), lease)
            ==> lease == value(*guard),
    ensures result == Err(mismatched),
{
    crate::storage_lease_requester::resolve_from_live_table(
        table, &requested,
        |live: &Table, key: &u128| -> (row: Option<u128>)
            requires *live == *table, *key == requested,
            ensures row == Some(published),
        {
            observe_mount_shard(live, key, get, copy_lease, Ghost(shard), Ghost(value))
        },
        |row: u128| -> (outcome: Result<u128, String>)
            requires row == published,
            ensures outcome == Err(mismatched),
        {
            crate::mount_shutdown::authorize_registry_row(
                &requested, row,
                |lease: &u128| -> (id: u128) ensures id == *lease { *lease },
                || -> (error: String) ensures error == mismatched { mismatched },
                |lease: u128| -> (out: Result<u128, String>) requires false { authorize(lease) },
            )
        },
    )
}

// A lookup after later registry changes must sample the shard of the
// resulting live table, carrying the exact full-width retired key.
pub(crate) fn retired_lookup_after_mount_registry_history<L, Table, E, Lookup, Authorize>(
    retired: u128, retired_namespace: u64, retired_sequence: u64, recovered: u64, table: &Table,
    Ghost(initial): Ghost<Map<u128, L>>, Ghost(changes): Ghost<Seq<MountRegistryChange<L>>>,
    Ghost(observed_after): Ghost<int>, Ghost(shard): Ghost<Map<u128, L>>,
    lookup: Lookup, authorize: Authorize,
) -> (result: Result<Option<L>, E>)
    where Lookup: FnOnce(&Table, &u128) -> Option<L>, Authorize: FnOnce(L) -> Result<L, E>,
    requires
        !initial.contains_key(retired),
        (retired >> 76) & 0xf == 8 ==> retired_sequence <= recovered,
        (((retired >> 80) << 10) | ((retired >> 66) & 0x3ff)) == retired_namespace as u128,
        ((retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62))
            == retired_sequence as u128,
        forall|i: int| 0 <= i < changes.len() ==> match #[trigger] changes[i] {
            MountRegistryChange::Publish(key, _) =>
                (key >> 76) & 0xf == 8
                    && ((((key >> 80) << 10) | ((key >> 66) & 0x3ff)) != retired_namespace as u128
                        || ((key & 0x3fff_ffff_ffff_ffff) | (((key >> 64) & 3) << 62)) > recovered as u128),
            MountRegistryChange::RemoveObserved(..) => true,
        },
        0 <= observed_after <= changes.len(),
        shard.contains_key(retired) == mount_registry_after(initial, changes.take(observed_after)).contains_key(retired),
        shard.contains_key(retired) ==> shard[retired] == mount_registry_after(initial, changes.take(observed_after))[retired],
        lookup.requires((table, &retired)),
        forall|observed: Option<L>| #[trigger] lookup.ensures((table, &retired), observed)
            ==> observed == shard.get(retired),
    ensures result == Ok(None), lookup.ensures((table, &retired), None),
{
    proof {
        mount_registry_prefixes_preserve_durable_retirement(
            initial, changes, retired, retired_namespace, retired_sequence, recovered,
        );
        assert forall|entry: L| #[trigger] lookup.ensures((table, &retired), Some(entry))
            implies false by {
            mount_shard_lookup_refines_registry(
                mount_registry_after(initial, changes.take(observed_after)), shard, retired, Some(entry),
            );
        };
    }
    crate::storage_lease_requester::resolve_from_live_table(table, &retired, lookup, authorize)
}

// Connect publication to the subsequent old-ID lookup. The registry
// adapter must project only keys present in the modeled registry.
fn mount_publications_preserve_old_management_refusal<L, Insert, Start, Lookup, Authorize>(
    old_id: u64, new_id: u64, lease: L,
    Ghost(registry): Ghost<Map<u64,L>>, Ghost(prior): Ghost<Seq<(u64,L)>>,
    insert: Insert, start: Start, lookup: Lookup, authorize: Authorize,
    missing: String, revoke_missing: String, stale: String,
) -> (result: (Result<L, String>, Result<L, String>))
    where Insert: FnOnce(&L), Start: FnOnce(L), Lookup: FnOnce(&u64) -> Option<L>,
        Authorize: FnOnce(L) -> Result<L, String>,
    requires old_id != new_id, !registry.contains_key(old_id),
        forall|i: int| 0 <= i < prior.len() ==> (#[trigger] prior[i]).0 != old_id,
        insert.requires((&lease,)),
        insert.ensures((&lease,), ()) ==> start.requires((lease,)),
        insert.ensures((&lease,), ()) && start.ensures((lease,), ())
            ==> lookup.requires((&old_id,)),
        insert.ensures((&lease,), ()) && start.ensures((lease,), ())
            ==> forall|entry: L| #[trigger] lookup.ensures((&old_id,), Some(entry))
                ==> publish_mount_keys(registry,prior.push((new_id,lease))).contains_key(old_id),
    ensures result == (Err(missing), Err(revoke_missing))
        && insert.ensures((&lease,), ()) && start.ensures((lease,), ()),
{
    crate::mount_reservation::install_before_start(lease, insert, start);
    proof {
        let published = prior.push((new_id,lease));
        assert forall|i: int| 0 <= i < published.len() implies
            (#[trigger] published[i]).0 != old_id by {
            if i < prior.len() { assert(published[i] == prior[i]); }
        }
        distinct_mount_publications_preserve_absence(registry,published,old_id);
    }
    let observed = crate::storage_lease_requester::resolve_live_entry(&old_id, lookup, authorize);
    refuse_missing_mount_management(observed, missing, revoke_missing, stale)
}

}
