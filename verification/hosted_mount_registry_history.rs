//! Mount reservation, publication, and stale lookup over registry history.
use super::refuse_missing_mount_management;
use vstd::prelude::*;

#[path = "hosted_mount_reply_delivery.rs"]
pub(crate) mod reply_delivery;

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
pub(super) closed spec fn mount_registry_key_after<L>(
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

// Other keys can be omitted from the observed shard history. The selected
// shard may still contain unrelated keys, so only the exact key is projected.
pub(super) closed spec fn mount_registry_changes_for_key<L>(
    changes: Seq<MountRegistryChange<L>>, key: u128,
) -> Seq<MountRegistryChange<L>>
    decreases changes.len(),
{
    if changes.len() == 0 {
        Seq::empty()
    } else {
        let earlier = mount_registry_changes_for_key(changes.drop_last(), key);
        match changes.last() {
            MountRegistryChange::Publish(id, _) | MountRegistryChange::RemoveObserved(id, _) =>
                if id == key { earlier.push(changes.last()) } else { earlier },
        }
    }
}

proof fn mount_registry_ignores_other_keys<L>(
    initial: Option<L>, changes: Seq<MountRegistryChange<L>>, key: u128,
)
    ensures mount_registry_key_after(initial, changes, key)
        == mount_registry_key_after(initial, mount_registry_changes_for_key(changes, key), key),
    decreases changes.len(),
{
    reveal(mount_registry_changes_for_key);
    reveal(mount_registry_key_after);
    if changes.len() > 0 {
        let earlier = changes.drop_last();
        mount_registry_ignores_other_keys(initial, earlier, key);
        let projected = mount_registry_changes_for_key(earlier, key);
        match changes.last() {
            MountRegistryChange::Publish(id, _) | MountRegistryChange::RemoveObserved(id, _) => {
                if id == key {
                    let extended = projected.push(changes.last());
                    assert(extended.drop_last() =~= projected);
                    assert(extended.last() == changes.last());
                }
            },
        }
    }
}

pub(super) proof fn mount_registry_key_history_refines_map<L>(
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
pub(crate) closed spec fn mount_registry_commit_prefix(commits: Seq<int>, read_point: int) -> int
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

pub(crate) proof fn mount_registry_commit_prefix_cuts_at_read(commits: Seq<int>, read_point: int)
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

// A whole-key shard observation, including an absent row, is the value of
// that key at the read's cut in the serialized commit history.
pub(super) fn observe_registry_at_read<L, Table, Guard, Get, CopyLease>(
    table: &Table, key: &u128, get: Get, copy: CopyLease,
    Ghost(initial): Ghost<Map<u128, L>>, Ghost(changes): Ghost<Seq<MountRegistryChange<L>>>,
    Ghost(commits): Ghost<Seq<int>>, Ghost(read_point): Ghost<int>,
    Ghost(value): Ghost<spec_fn(Guard) -> L>,
) -> (observed: Option<L>)
    where Get: FnOnce(&Table, &u128) -> Option<Guard>, CopyLease: FnOnce(&Guard) -> L,
    requires
        commits.len() == changes.len(),
        forall|i: int, j: int| 0 <= i < j < commits.len()
            ==> #[trigger] commits[i] < #[trigger] commits[j],
        get.requires((table, key)),
        get.ensures((table, key), None) ==> mount_registry_key_after(
            initial.get(*key),
            mount_registry_changes_for_key(changes.take(mount_registry_commit_prefix(commits, read_point)), *key),
            *key,
        ).is_none(),
        forall|guard: &Guard| #[trigger] get.ensures((table, key), Some(*guard)) ==>
            copy.requires((guard,)) && mount_registry_key_after(
                initial.get(*key),
            mount_registry_changes_for_key(changes.take(mount_registry_commit_prefix(commits, read_point)), *key),
            *key,
            ) == Some(value(*guard)),
        forall|guard: &Guard, lease: L| #[trigger] copy.ensures((guard,), lease)
            ==> lease == value(*guard),
    ensures
        observed == mount_registry_after(
            initial, changes.take(mount_registry_commit_prefix(commits, read_point)),
        ).get(*key),
        observed.is_none() ==> get.ensures((table, key), None),
{
    let ghost prefix = mount_registry_commit_prefix(commits, read_point);
    let ghost projected = mount_registry_changes_for_key(changes.take(prefix), *key);
    let ghost expected = mount_registry_key_after(initial.get(*key), projected, *key);
    proof {
        mount_registry_commit_prefix_cuts_at_read(commits, read_point);
        mount_registry_key_history_refines_map(initial, changes.take(prefix), *key);
        mount_registry_ignores_other_keys(initial.get(*key), changes.take(prefix), *key);
    }
    crate::storage_lease_requester::observe_row(table, key, get, copy, Ghost(expected))
}

// Authorize the row retained at the guarded read, even if later commits
// change the live table. A miss at that read cannot reach authorization.
pub(super) fn resolve_management_at_registry_read<L, Table, Guard, E, Get, CopyLease, Authorize>(
    table: &Table, key: &u128, get: Get, copy: CopyLease, authorize: Authorize,
    Ghost(initial): Ghost<Map<u128, L>>, Ghost(changes): Ghost<Seq<MountRegistryChange<L>>>,
    Ghost(commits): Ghost<Seq<int>>, Ghost(read_point): Ghost<int>,
    Ghost(value): Ghost<spec_fn(Guard) -> L>,
) -> (out: Result<Option<L>, E>)
    where Get: FnOnce(&Table, &u128) -> Option<Guard>, CopyLease: FnOnce(&Guard) -> L,
        Authorize: FnOnce(L) -> Result<L, E>,
    requires
        commits.len() == changes.len(),
        forall|i: int, j: int| 0 <= i < j < commits.len()
            ==> #[trigger] commits[i] < #[trigger] commits[j],
        get.requires((table, key)),
        get.ensures((table, key), None) ==> mount_registry_key_after(
            initial.get(*key),
            mount_registry_changes_for_key(changes.take(mount_registry_commit_prefix(commits, read_point)), *key),
            *key,
        ).is_none(),
        forall|guard: &Guard| #[trigger] get.ensures((table, key), Some(*guard)) ==>
            copy.requires((guard,)) && mount_registry_key_after(
                initial.get(*key),
            mount_registry_changes_for_key(changes.take(mount_registry_commit_prefix(commits, read_point)), *key),
            *key,
            ) == Some(value(*guard)),
        forall|guard: &Guard, lease: L| #[trigger] copy.ensures((guard,), lease)
            ==> lease == value(*guard),
        mount_registry_after(initial, changes.take(mount_registry_commit_prefix(commits, read_point)))
            .get(*key) matches Some(lease) ==> authorize.requires((lease,)),
    ensures
        match mount_registry_after(initial, changes.take(mount_registry_commit_prefix(commits, read_point)))
            .get(*key) {
            None => out == Ok(None) && get.ensures((table, key), None),
            Some(row) => match out {
                Ok(Some(lease)) => authorize.ensures((row,), Ok(lease)),
                Err(error) => authorize.ensures((row,), Err(error)),
                Ok(None) => false,
            },
        },
{
    let ghost expected = mount_registry_after(
        initial, changes.take(mount_registry_commit_prefix(commits, read_point)),
    ).get(*key);
    let lookup = |selected: &Table, requested: &u128| -> (row: Option<L>)
        requires *selected == *table, *requested == *key,
        ensures row == expected, row.is_none() ==> get.ensures((selected, requested), None),
    {
        observe_registry_at_read(selected, requested, get, copy,
            Ghost(initial), Ghost(changes), Ghost(commits), Ghost(read_point), Ghost(value))
    };
    crate::storage_lease_requester::resolve_from_live_table(table, key, lookup, authorize)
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
pub(super) proof fn mount_registry_suffix_after_selected_removal<L>(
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
    table: Table, key: &u128, lease: &L, insert: Insert,
    Ghost(before): Ghost<Map<u128, L>>,
) -> (after: Ghost<Map<u128, L>>)
    where Insert: FnOnce(Table, &u128, &L),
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

/// The publication gate returns the same listener without mutating the map
/// when a live row already occupies the requested key.
fn publication_requires_vacant_live_slot(
    table:&mut std::collections::HashMap<u128,u64>,id:u128,allocation:u64,listener:u64,
) -> (out:Result<(),u64>)
    requires vstd::std_specs::hash::hash_map_inv(old(table)),
    ensures vstd::std_specs::hash::hash_map_inv(final(table)),
        if old(table)@.contains_key(id) {
            out == Err(listener) && final(table)@ == old(table)@
        } else {
            out == Ok(()) && final(table)@ == old(table)@.insert(id,allocation)
        },
{
    let occupied = table.contains_key(&id);
    let probe = |key:&u128| -> (present:bool)
        requires *key == id,
        ensures present == occupied,
    { let _ = key; occupied };
    crate::mount_reservation::require_vacant_publication(&id,listener,probe)?;
    assert(!occupied);
    let _ = table.insert(id,allocation);
    Ok(())
}

// Use the same binding as the native borrowed writer. A matching guard
// retains its exact table, while a foreign guard cannot reach publication.
fn publish_mount_under_owning_guard(
    table: u64, guard: u64, owning_guard: u64, key: u128, allocation: u64,
    Ghost(before): Ghost<Map<u128, u64>>,
) -> (out: (Option<(u64, u64, u128, u64)>, Ghost<Map<u128, u64>>))
    ensures
        out.0 == if guard == owning_guard { Some((table, guard, key, allocation)) } else { None },
        out.1@ == if guard == owning_guard { before.insert(key, allocation) } else { before },
{
    let Some(binding) = crate::mount_reservation::bind_registry_writer(
        table, guard,
        |_: &u64, held: &u64| -> (matched: bool) ensures matched == (*held == owning_guard)
        { *held == owning_guard },
        |selected: u64, held: u64| -> (writer: (u64, u64)) ensures writer == (selected, held)
        { (selected, held) },
    ) else {
        return (None, Ghost(before));
    };
    let mut receipt = None;
    let after = record_mount_publication(
        (binding, &mut receipt), &key, &allocation,
        |(writer, receipt): ((u64, u64), &mut Option<(u64, u64, u128, u64)>),
            selected: &u128, lease: &u64|
            ensures *final(receipt) == Some((writer.0, writer.1, *selected, *lease)),
        { *receipt = Some((writer.0, writer.1, *selected, *lease)); },
        Ghost(before),
    );
    (receipt, after)
}

// Production claims the preparation before its writer publishes and
// starts the listener. A failed claim contributes no publication.
fn record_scoped_mount_publication(
    pending: &mut crate::mount_reservation::Reservation<u64>,
    table: u64, guard: u64, key: u128, allocation: u64, requester: u64,
    same_mount: bool, same_registry: bool,
    Ghost(before): Ghost<Map<u128, u64>>,
) -> (out: (Result<(), u64>, Ghost<Map<u128, u64>>))
    ensures
        out.0.is_ok() ==> same_mount && same_registry
            && *old(pending) == crate::mount_reservation::Reservation::Preparing(requester)
            && *final(pending) is Closed,
        out.1@ == if out.0.is_ok() { before.insert(key, allocation) } else { before },
{
    let result = crate::mount_reservation::publish_scoped(
        Some(pending), same_mount, same_registry, allocation,
        |owner: &u64| -> (matches: bool) ensures matches == (*owner == requester)
        { *owner == requester },
        |selected: &u64|
            requires *selected == allocation,
        {
            let (_, after) = publish_mount_under_owning_guard(
                table, guard, guard, key, *selected, Ghost(before),
            );
            assert(after@ == before.insert(key, allocation));
        },
        |_: u64| (),
    );
    let ghost recorded = if result.is_ok() { before.insert(key, allocation) } else { before };
    (result, Ghost(recorded))
}

// Bind removal to both the owning reservation lock and the selected row.
fn registry_remove_under_owning_guard(
    registry: u64, held_registry: u64,
    key: &u128, observed_key: &u128, selected: &u64, observed: &u64,
    Ghost(before): Ghost<Map<u128, u64>>,
) -> (out: (bool, Ghost<Map<u128, u64>>))
    requires
        (before.get(*key) == Some(*selected)) == (*key == *observed_key && *selected == *observed),
    ensures
        out.0 == (registry == held_registry && *key == *observed_key && *selected == *observed),
        out.1@ == if out.0 { before.remove(*key) } else { before },
{
    let Some((table, guard)) = crate::mount_reservation::bind_registry_writer(
        registry, held_registry,
        |table: &u64, guard: &u64| -> (matches: bool) ensures matches == (*table == *guard)
        { *table == *guard },
        |table: u64, guard: u64| -> (binding: (u64, u64)) ensures binding == (table, guard)
        { (table, guard) },
    ) else {
        return (false, Ghost(before));
    };
    record_selected_mount_removal(
        &table, &guard, key, selected,
        |checked_table: &u64, checked_guard: &u64, requested: &u128, lease: &u64| -> (removed: Option<(u128,u64)>)
            requires *checked_table == registry, *checked_guard == held_registry,
                *requested == *key, *lease == *selected,
            ensures removed == if *requested == *observed_key && *lease == *observed {
                Some((*requested,*lease))
            } else { None },
        {
            if registry_removal_checks_the_exact_key_and_allocation(requested, observed_key, lease, observed) {
                Some((*requested,*lease))
            } else {
                None
            }
        },
        Ghost(before),
    )
}

// An exact publication, a stale retirement attempt and the matching
// retirement compose without changing any other key in the table.
fn guarded_mount_lifecycle_preserves_other_rows(
    registry: u64, key: u128, allocation: u64, stale: u64,
    Ghost(before): Ghost<Map<u128, u64>>,
) -> (after: Ghost<Map<u128, u64>>)
    requires !before.contains_key(key), allocation != stale,
    ensures after@ == before,
{
    let (published, Ghost(installed)) = publish_mount_under_owning_guard(
        registry, registry, registry, key, allocation, Ghost(before),
    );
    assert(published == Some((registry, registry, key, allocation)));
    let (removed, Ghost(after_stale)) = registry_remove_under_owning_guard(
        registry, registry, &key, &key, &stale, &allocation, Ghost(installed),
    );
    assert(!removed);
    let (removed, Ghost(after)) = registry_remove_under_owning_guard(
        registry, registry, &key, &key, &allocation, &allocation, Ghost(after_stale),
    );
    assert(removed);
    assert(after =~= before);
    Ghost(after)
}

// The production remove_if predicate admits precisely a same-key hit on the
// allocation selected during guarded retirement.
fn registry_removal_checks_the_exact_key_and_allocation(
    key: &u128, observed_key: &u128, selected: &u64, observed: &u64,
) -> (removed: bool)
    ensures removed == (*key == *observed_key && *selected == *observed),
{
    crate::mount_retirement::matches_registry_removal(
        key, observed_key, selected, observed,
        |key: &u128, actual: &u128| -> (same: bool) ensures same == (*key == *actual) {
            *key == *actual
        },
        |selected: &u64, actual: &u64| -> (same: bool) ensures same == (*selected == *actual) {
            *selected == *actual
        },
    )
}

// Project a native conditional removal into the corresponding history step.
fn record_selected_mount_removal<Table, G, L, Remove>(
    table: &Table, guard: &G, key: &u128, selected: &L, remove: Remove,
    Ghost(before): Ghost<Map<u128, L>>,
) -> (out: (bool, Ghost<Map<u128, L>>))
    where Remove: FnOnce(&Table, &G, &u128, &L) -> Option<(u128,L)>,
    requires remove.requires((table, guard, key, selected)),
        forall|observed: u128, row: L| #[trigger] remove.ensures((table, guard, key, selected), Some((observed,row)))
            ==> observed == *key && row == *selected && before.get(*key) == Some(row),
        remove.ensures((table, guard, key, selected), None) ==> before.get(*key) != Some(*selected),
    ensures
        out.1@ == mount_registry_after(before, seq![MountRegistryChange::RemoveObserved(*key, *selected)]),
        out.0 ==> out.1@ == before.remove(*key)
            && remove.ensures((table, guard, key, selected), Some((*key,*selected))),
        !out.0 ==> out.1@ == before && remove.ensures((table, guard, key, selected), None),
{
    let removed = crate::mount_retirement::remove_from_live_table(table, guard, key, selected, remove,
        |expected:&u128, observed:&u128| -> (same:bool) ensures same == (*expected == *observed),
        { *expected == *observed },
        |expected:&L, observed:&L| -> (same:bool)
            requires *expected == *observed,
            ensures same,
        { true },
    );
    let ghost after = if removed { before.remove(*key) } else { before };
    proof {
        reveal_with_fuel(mount_registry_after, 2);
        let removal = seq![MountRegistryChange::RemoveObserved(*key, *selected)];
        assert(removal.drop_last() =~= Seq::<MountRegistryChange<L>>::empty());
        assert(removal.last() == MountRegistryChange::RemoveObserved(*key, *selected));
    }
    (removed, Ghost(after))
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
