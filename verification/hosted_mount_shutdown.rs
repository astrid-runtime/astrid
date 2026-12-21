//! Compose lifecycle drain, guarded mount selection and shutdown sealing.
use crate::hosted_mount_admission::hosted_mount_registry_history::{
    MountRegistryChange, mount_registry_after, mount_registry_commit_prefix,
    mount_registry_commit_prefix_cuts_at_read,
};
use crate::hosted_runtime_work::drain_sealed_mount;
use crate::runtime_work_state::State;
use vstd::prelude::*;

verus! {

fn mount_shutdown_signal_uses_the_sealed_lease<L, Callbacks, Connections, Signal>(
    lease: &L, callbacks: Callbacks, connections: Connections, signal: Signal,
)
    where Callbacks: FnOnce(&L), Connections: FnOnce(&L), Signal: FnOnce(&L),
    requires
        callbacks.requires((lease,)),
        callbacks.ensures((lease,), ()) ==> connections.requires((lease,)),
        callbacks.ensures((lease,), ()) && connections.ensures((lease,), ())
            ==> signal.requires((lease,)),
    ensures callbacks.ensures((lease,), ()), connections.ensures((lease,), ()),
        signal.ensures((lease,), ()),
{
    crate::mount_shutdown::seal_before_signal(lease, callbacks, connections, signal)
}

// Mount selection consumes the lifecycle gate observation and keeps the
// exact kernel passed to the native snapshot adapter.
fn select_shutdown_mounts<K, L, Snapshot: FnOnce(K) -> Vec<L>, Seal: Fn(&L)>(
    lifecycle: &State, kernel: K, snapshot: Snapshot, seal: Seal,
) -> (result: Option<Vec<L>>)
    requires
        lifecycle.parts() == (true, 0usize) ==> snapshot.requires((kernel,)),
        forall|leases: Vec<L>, i: int| snapshot.ensures((kernel,), leases)
            && 0 <= i < leases@.len() ==> seal.requires((&leases[i],)),
    ensures
        result.is_some() == (lifecycle.parts() == (true, 0usize)),
        result matches Some(mounts) ==>
            (exists|leases: Vec<L>| snapshot.ensures((kernel,), leases) && mounts@ == leases@)
            && (forall|i: int| 0 <= i < mounts@.len() ==> seal.ensures((&mounts[i],), ())),
{
    let Some(drained) = lifecycle.observe_drain() else { return None; };
    let select = |source: K| -> (mounts: Vec<L>)
        requires source == kernel,
        ensures
            exists|leases: Vec<L>| snapshot.ensures((kernel,), leases) && mounts@ == leases@,
            forall|i: int| 0 <= i < mounts@.len() ==> seal.ensures((&mounts[i],), ()),
    { crate::mount_shutdown::select_and_seal(source, snapshot, seal).into_leases() };
    drained.select_matching(true, kernel, select)
}

// A locked traversal need not assume it visited every key. Distinct
// observed keys, membership and a matching table count suffice.
proof fn complete_mount_snapshot_keys<L>(live: Map<u128, L>, keys: Seq<u128>)
    requires
        keys.no_duplicates(),
        keys.len() == live.dom().len(),
        forall|i: int| 0 <= i < keys.len() ==> live.contains_key(#[trigger] keys[i]),
    ensures keys.to_set() == live.dom(),
{
    keys.unique_seq_to_set();
    assert forall|key: u128| #[trigger] keys.to_set().contains(key) implies
        live.dom().contains(key) by {
        let i = choose|i: int| 0 <= i < keys.len() && keys[i] == key;
        assert(live.contains_key(keys[i]));
    };
    vstd::set_lib::lemma_subset_equality(keys.to_set(), live.dom());
}

// DashMap counts the locked shards separately. The reservation guard
// holds the registry stable across those individual reads.
spec fn mount_shard_keys(shards: Seq<Set<u128>>) -> Set<u128> {
    shards.fold_left(Set::empty(), |keys: Set<u128>, shard: Set<u128>| keys.union(shard))
}

spec fn mount_shard_count(shards: Seq<Set<u128>>) -> nat {
    shards.fold_left(0nat, |count: nat, shard: Set<u128>| count + shard.len())
}

proof fn count_disjoint_mount_shards(shards: Seq<Set<u128>>)
    requires forall|i: int, j: int| 0 <= i < j < shards.len()
        ==> #[trigger] shards[i].disjoint(#[trigger] shards[j]),
    ensures mount_shard_count(shards) == mount_shard_keys(shards).len(),
    decreases shards.len(),
{
    reveal(mount_shard_count);
    reveal(mount_shard_keys);
    if shards.len() == 0 {
        return;
    }
    let earlier = shards.drop_last();
    let last = shards.last();
    assert forall|i: int, j: int| 0 <= i < j < earlier.len()
        implies #[trigger] earlier[i].disjoint(#[trigger] earlier[j]) by {
        assert(earlier[i] == shards[i]);
        assert(earlier[j] == shards[j]);
    };
    count_disjoint_mount_shards(earlier);
    mount_shard_keys_membership(earlier);
    let prior_keys = mount_shard_keys(earlier);
    assert forall|key: u128| #[trigger] prior_keys.contains(key) implies !last.contains(key) by {
        let i = choose|i: int| 0 <= i < earlier.len() && #[trigger] earlier[i].contains(key);
        assert(earlier[i] == shards[i]);
        assert(shards[i].disjoint(last));
    };
    assert(prior_keys.intersect(last) =~= Set::empty());
    vstd::set_lib::lemma_set_intersect_union_lens(prior_keys, last);
}

proof fn mount_shard_keys_membership(shards: Seq<Set<u128>>)
    ensures forall|key: u128| #[trigger] mount_shard_keys(shards).contains(key)
        ==> exists|i: int| 0 <= i < shards.len() && #[trigger] shards[i].contains(key),
    decreases shards.len(),
{
    reveal(mount_shard_keys);
    if shards.len() == 0 {
        return;
    }
    let earlier = shards.drop_last();
    let last = shards.last();
    mount_shard_keys_membership(earlier);
    assert forall|key: u128| #[trigger] mount_shard_keys(shards).contains(key) implies
        exists|i: int| 0 <= i < shards.len() && #[trigger] shards[i].contains(key) by {
        if last.contains(key) {
            assert(shards[shards.len() - 1].contains(key));
        } else {
            assert(mount_shard_keys(earlier).contains(key));
            let i = choose|i: int| 0 <= i < earlier.len() && #[trigger] earlier[i].contains(key);
            assert(shards[i].contains(key));
        }
    };
}

// A key belongs to the shard chosen by the table's stable index function.
spec fn mount_shards_at<L>(
    live: Map<u128, L>, shard_count: nat, shard_of: spec_fn(u128) -> int,
) -> Seq<Set<u128>> {
    Seq::new(shard_count, |index: int| live.dom().filter(|key: u128| shard_of(key) == index))
}

proof fn mount_shard_contains_key(shards: Seq<Set<u128>>, i: int, key: u128)
    requires 0 <= i < shards.len(), shards[i].contains(key),
    ensures mount_shard_keys(shards).contains(key),
    decreases shards.len(),
{
    reveal(mount_shard_keys);
    if i == shards.len() - 1 {
        assert(shards.last().contains(key));
    } else {
        let earlier = shards.drop_last();
        assert(earlier[i] == shards[i]);
        mount_shard_contains_key(earlier, i, key);
    }
}

proof fn mount_shards_cover_live_registry<L>(
    live: Map<u128, L>, shard_count: nat, shard_of: spec_fn(u128) -> int,
)
    requires forall|key: u128| #[trigger] live.contains_key(key)
        ==> 0 <= shard_of(key) < shard_count,
    ensures mount_shard_count(mount_shards_at(live, shard_count, shard_of)) == live.dom().len(),
{
    let shards = mount_shards_at(live, shard_count, shard_of);
    assert forall|i: int, j: int| 0 <= i < j < shards.len()
        implies #[trigger] shards[i].disjoint(#[trigger] shards[j]) by {
        assert forall|key: u128| #[trigger] shards[i].contains(key)
            implies !shards[j].contains(key) by {
            assert(shard_of(key) == i);
            assert(shards[j].contains(key) ==> shard_of(key) == j);
        };
    };
    count_disjoint_mount_shards(shards);
    mount_shard_keys_membership(shards);
    assert forall|key: u128| #[trigger] mount_shard_keys(shards).contains(key)
        == live.dom().contains(key) by {
        if mount_shard_keys(shards).contains(key) {
            let i = choose|i: int| 0 <= i < shards.len() && #[trigger] shards[i].contains(key);
            assert(live.dom().contains(key));
        }
        if live.dom().contains(key) {
            assert(live.contains_key(key));
            let i = shard_of(key);
            assert(shards[i].contains(key));
            mount_shard_contains_key(shards, i, key);
        }
    };
    assert(mount_shard_keys(shards) =~= live.dom());
}

// The same collector used by LiveMounts retains the first allocation
// and rejects an inconsistent or repeated row before cloning its lease.
fn checked_mount_snapshot_retains_only_the_first_row<L: Copy>(
    key: u128, issuing_key: u128, lease: L, repeated: L,
) -> (out: Option<Vec<(u128, L)>>)
    ensures if issuing_key == key {
        out matches Some(rows) && rows@ == seq![(key, lease)]
    } else {
        out.is_none()
    },
{
    let mut rows = crate::mount_shutdown::SnapshotRows::new(1);
    let accepted = rows.retain(key, key, issuing_key, || -> (out: L)
        ensures out == lease { lease });
    if accepted {
        assert(rows.rows() =~= seq![(key, lease)]);
        assert(rows.keys().contains(key));
        let duplicate = rows.retain(key, key, key, || -> (out: L)
            requires false,
            ensures out == repeated { repeated });
        assert(!duplicate);
    }
    rows.finish()
}

// Run the native collector across the traversal supplied by the guarded
// adapter. A failed row aborts the snapshot, discarding its accepted prefix.
fn collect_guarded_mount_rows<L: Copy>(
    observed: &[(u128, L)], count: usize,
    Ghost(issuing_key): Ghost<spec_fn(u128, L) -> u128>,
    read_issuing_key: impl Fn(u128, L) -> u128,
) -> (out: Option<Vec<(u128, L)>>)
    requires
        forall|key: u128, lease: L| read_issuing_key.requires((key, lease)),
        forall|key: u128, lease: L, id: u128| #[trigger] read_issuing_key.ensures((key, lease), id)
            ==> id == issuing_key(key, lease),
    ensures
        out matches Some(rows) ==> rows@ == observed@ && rows@.len() == count
            && rows@.map_values(|row: (u128, L)| row.0).no_duplicates()
            && (forall|i: int| 0 <= i < rows@.len() ==> {
                let row = #[trigger] rows@[i];
                issuing_key(row.0, row.1) == row.0
            }),
{
    let mut collected = crate::mount_shutdown::SnapshotRows::new(count);
    let mut i = 0;
    while i < observed.len()
        invariant
            i <= observed@.len(),
            collected.valid(), collected.expected() == count,
            collected.rows() == observed@.take(i as int),
            forall|j: int| 0 <= j < i ==> #[trigger] collected.keys().contains(observed@[j].0),
            forall|j: int, k: int| 0 <= j < k < i ==> (#[trigger] observed@[j]).0 != (#[trigger] observed@[k]).0,
            forall|j: int| 0 <= j < i ==> {
                let row = #[trigger] observed@[j];
                issuing_key(row.0, row.1) == row.0
            },
            forall|key: u128, lease: L| read_issuing_key.requires((key, lease)),
            forall|key: u128, lease: L, id: u128| #[trigger] read_issuing_key.ensures((key, lease), id)
                ==> id == issuing_key(key, lease),
        decreases observed@.len() - i,
    {
        let (key, lease) = observed[i];
        let id = read_issuing_key(key, lease);
        let ghost prior = collected.keys();
        if !collected.retain(key, key, id, || -> (out: L) ensures out == lease { lease }) {
            return None;
        }
        assert(collected.rows() =~= observed@.take(i as int + 1));
        assert forall|j: int| 0 <= j < i implies (#[trigger] observed@[j]).0 != key by {
            assert(prior.contains(observed@[j].0));
        };
        i += 1;
    }
    let out = collected.finish();
    if let Some(ref rows) = out {
        let ghost keys = rows@.map_values(|row: (u128, L)| row.0);
        assert(rows@ =~= observed@);
        assert forall|j: int, k: int| 0 <= j < k < keys.len()
            implies #[trigger] keys[j] != #[trigger] keys[k] by {
            assert(keys[j] == observed@[j].0);
            assert(keys[k] == observed@[k].0);
        };
        assert(keys.no_duplicates());
    }
    out
}

// All reads under one reservation guard see the same commit prefix
// when the owning guard excludes registry mutations through the last read.
proof fn mount_snapshot_prefix_stays_fixed(commits: Seq<int>, first: int, last: int)
    requires
        first <= last,
        forall|i: int, j: int| 0 <= i < j < commits.len()
            ==> #[trigger] commits[i] < #[trigger] commits[j],
        forall|i: int| 0 <= i < commits.len()
            ==> !(first <= #[trigger] commits[i] < last),
    ensures mount_registry_commit_prefix(commits, first) == mount_registry_commit_prefix(commits, last),
{
    mount_registry_commit_prefix_cuts_at_read(commits, first);
    mount_registry_commit_prefix_cuts_at_read(commits, last);
    let start = mount_registry_commit_prefix(commits, first);
    let end = mount_registry_commit_prefix(commits, last);
    if start < end {
        assert(commits[start] < last && commits[start] >= first);
    } else if end < start {
        assert(commits[end] < first && commits[end] >= last);
    }
}

spec fn mount_snapshot_at<L>(
    initial: Map<u128, L>, changes: Seq<MountRegistryChange<L>>, commits: Seq<int>, point: int,
) -> Map<u128, L> {
    mount_registry_after(initial, changes.take(mount_registry_commit_prefix(commits, point)))
}

// Iteration observes a key and allocation together in one shard. Restrict
// the live map to that shard before relating its row to the full history.
spec fn mount_shard_binding<L>(
    live: Map<u128, L>, shard_of: spec_fn(u128) -> int, shard: int, key: u128,
) -> Option<L> {
    if shard_of(key) == shard { live.get(key) } else { None }
}

// Snapshot collection is allowed only after the same lifecycle has
// drained and the snapshot adapter accepts its table's reservation guard.
fn select_guarded_shutdown_mounts<L: Copy, Seal: Fn(&L)>(
    lifecycle: &State, table: u64, guard: u64, owner: u64,
    rows: Vec<(u128, L)>, table_count: usize, seal: Seal,
    Ghost(issuing_key): Ghost<spec_fn(u128, L) -> u128>,
    read_issuing_key: impl Fn(u128, L) -> u128,
    Ghost(initial): Ghost<Map<u128, L>>,
    Ghost(published): Ghost<Seq<MountRegistryChange<L>>>,
    Ghost(commits): Ghost<Seq<int>>, Ghost(first): Ghost<int>, Ghost(last): Ghost<int>,
    Ghost(shard_count): Ghost<nat>, Ghost(shard_of): Ghost<spec_fn(u128) -> int>,
    Ghost(row_shards): Ghost<Seq<int>>, Ghost(row_points): Ghost<Seq<int>>,
) -> (out: Option<crate::mount_shutdown::SealedSnapshot<L>>)
    requires
        commits.len() == published.len(),
        first <= last,
        forall|i: int, j: int| 0 <= i < j < commits.len()
            ==> #[trigger] commits[i] < #[trigger] commits[j],
        forall|i: int| 0 <= i < commits.len()
            ==> !(first <= #[trigger] commits[i] < last),
        forall|i: int| 0 <= i < rows@.len() ==> seal.requires((&rows@[i].1,)),
        row_shards.len() == rows@.len(), row_points.len() == rows@.len(),
        forall|i: int| 0 <= i < rows@.len() ==> {
            let row = #[trigger] rows@[i];
            &&& first <= row_points[i] <= last
            &&& 0 <= row_shards[i] < shard_count
            &&& mount_shard_binding(
                mount_snapshot_at(initial, published, commits, row_points[i]),
                shard_of, row_shards[i], row.0,
            ) == Some(row.1)
        },
        table_count == mount_shard_count(mount_shards_at(
            mount_snapshot_at(initial, published, commits, first), shard_count, shard_of)),
        forall|key: u128| #[trigger] mount_snapshot_at(initial, published, commits, last).contains_key(key)
            ==> 0 <= shard_of(key) < shard_count,
        forall|key: u128, lease: L| read_issuing_key.requires((key, lease)),
        forall|key: u128, lease: L, id: u128| #[trigger] read_issuing_key.ensures((key, lease), id)
            ==> id == issuing_key(key, lease),
    ensures
        out.is_some() ==> lifecycle.parts() == (true, 0usize) && guard == owner && rows@.len() == table_count,
        out matches Some(sealed) ==> sealed.entries().len() == rows@.len()
            && (forall|i: int| 0 <= i < rows@.len() ==> #[trigger] sealed.entries()[i] == rows@[i].1)
            && (forall|i: int| 0 <= i < rows@.len() ==> seal.ensures((&rows@[i].1,), ())),
        out matches Some(sealed) ==> forall|id: u128| #[trigger]
            mount_snapshot_at(initial, published, commits, last).contains_key(id)
            ==> exists|i: int| 0 <= i < sealed.entries().len()
                && #[trigger] rows@[i].0 == id
                && mount_snapshot_at(initial, published, commits, last)
                    .get(id) == Some(sealed.entries()[i])
                && seal.ensures((&sealed.entries()[i],), ()),
{
    let Some(drained) = lifecycle.observe_drain() else { return None; };
    let selected = drained.select_matching(
        true, table,
        |selected: u64| -> (snapshot: Option<Vec<(u128, L)>>)
            requires selected == table,
            ensures snapshot matches Some(accepted) ==> guard == owner
                && accepted@ == rows@ && accepted@.len() == table_count
                && accepted@.map_values(|row: (u128, L)| row.0).no_duplicates(),
        {
            crate::mount_reservation::bind_registry_writer(
                selected, guard,
                |_: &u64, held: &u64| -> (matches: bool) ensures matches == (*held == owner)
                { *held == owner },
                |_: u64, _: u64| -> (snapshot: Option<Vec<(u128, L)>>)
                    ensures snapshot matches Some(accepted) ==> accepted@ == rows@
                        && accepted@.len() == table_count
                        && accepted@.map_values(|row: (u128, L)| row.0).no_duplicates(),
                { collect_guarded_mount_rows(rows.as_slice(), table_count, Ghost(issuing_key), read_issuing_key) },
            )?
        },
    )??;
    let allocations = crate::mount_shutdown::snapshot_allocations(
            selected.as_slice(),
            |lease: &L| -> (retained: L) ensures retained == *lease { *lease },
    );
    assert forall|i: int| 0 <= i < allocations@.len()
        implies seal.requires((&allocations@[i],)) by {
        assert(allocations@[i] == rows@[i].1);
    };
    let sealed = crate::mount_shutdown::select_and_seal(
        allocations,
        |snapshot: Vec<L>| -> (out: Vec<L>) ensures out == snapshot { snapshot },
        seal,
    );
    proof {
        assert forall|i: int| 0 <= i < rows@.len() implies
            #[trigger] seal.ensures((&rows@[i].1,), ()) by {
            assert(sealed.entries()[i] == rows@[i].1);
            assert(seal.ensures((&sealed.entries()[i],), ()));
        };
        let ghost live = mount_snapshot_at(initial, published, commits, last);
        let ghost keys = rows@.map_values(|row: (u128, L)| row.0);
        assert forall|i: int| 0 <= i < rows@.len() implies
            live.get(#[trigger] rows@[i].0) == Some(rows@[i].1) by {
            let row = rows@[i];
            let point = row_points[i];
            assert forall|j: int| 0 <= j < commits.len()
                implies !(point <= #[trigger] commits[j] < last) by {
                assert(!(first <= commits[j] < last));
            };
            mount_snapshot_prefix_stays_fixed(commits, point, last);
            assert(mount_shard_binding(
                mount_snapshot_at(initial, published, commits, point),
                shard_of, row_shards[i], row.0,
            ) == Some(row.1));
        };
        assert forall|i: int| 0 <= i < keys.len() implies live.contains_key(#[trigger] keys[i]) by {
            assert(keys[i] == rows@[i].0);
        };
        mount_snapshot_prefix_stays_fixed(commits, first, last);
        mount_shards_cover_live_registry(live, shard_count, shard_of);
        complete_mount_snapshot_keys(live, keys);
        assert forall|id: u128| #[trigger] live.contains_key(id) implies
            exists|i: int| 0 <= i < sealed.entries().len() && #[trigger] rows@[i].0 == id
                && live.get(id) == Some(sealed.entries()[i])
                && seal.ensures((&sealed.entries()[i],), ()) by {
            assert(keys.to_set().contains(id));
            let i = choose|i: int| 0 <= i < keys.len() && keys[i] == id;
            assert(keys[i] == rows@[i].0);
            assert(live.get(rows@[i].0) == Some(rows@[i].1));
        };
    }
    Some(sealed)
}

// A different gate cannot select mounts even when the receipt is a valid drain.
fn foreign_shutdown_drain_cannot_select_mounts<K, L, Select: FnOnce(K) -> L>(
    lifecycle: &State, kernel: K, select: Select,
) -> (selected: Option<L>)
    ensures selected.is_none(),
{
    let Some(drained) = lifecycle.observe_drain() else { return None; };
    drained.select_matching(false, kernel, select)
}

// A writer can stop only with an observation from its own sealed HTTP gate.
fn detached_http_writer_shutdown<W, R, Stop: FnOnce(W) -> R>(
    gate: &State, matches_gate: bool, writer: W, stop: Stop,
) -> (out: Option<R>)
    requires gate.parts() == (true, 0usize) && matches_gate ==> stop.requires((writer,)),
    ensures
        out.is_some() == (gate.parts() == (true, 0usize) && matches_gate),
        out matches Some(stopped) ==> stop.ensures((writer,), stopped),
{
    let Some(drained) = gate.observe_drain() else { return None; };
    drained.select_matching(matches_gate, writer, stop)
}

// Shutdown closes issuance, finishes outstanding issuances, then closes
// both gates of each resulting lease before draining any of them.
// No lease can be admitted
// between the issuance drain and storage finalization.
fn shutdown_mounts_before_storage(
    issuance: &mut State,
    leases: &mut Vec<(State, State)>,
    issuance_count: usize,
)
    requires old(issuance).parts().1 == issuance_count,
    ensures
        final(issuance).parts() == (true, 0usize),
        final(leases)@.len() == old(leases)@.len(),
        forall |i: int| 0 <= i < final(leases)@.len() ==>
            (#[trigger] final(leases)@[i].0.parts()) == (true, 0usize)
                && final(leases)@[i].1.parts() == (true, 0usize),
{
    issuance.close();
    drain_sealed_mount(issuance, issuance_count, (), || ());
    let rejected = issuance.admit();
    assert(!rejected);

    let mut i = 0;
    while i < leases.len()
        invariant
            0 <= i <= leases@.len(),
            leases@.len() == old(leases)@.len(),
            forall |j: int| 0 <= j < i ==>
                (#[trigger] leases@[j].0.parts()).0 && leases@[j].1.parts().0,
        decreases leases@.len() - i,
    {
        let lease = &mut leases[i];
        lease.0.close();
        lease.1.close();
        i += 1;
    }

    let mut i = 0;
    while i < leases.len()
        invariant
            0 <= i <= leases@.len(),
            leases@.len() == old(leases)@.len(),
            forall |j: int| 0 <= j < leases@.len() ==>
                (#[trigger] leases@[j].0.parts()).0 && leases@[j].1.parts().0,
            forall |j: int| 0 <= j < i ==>
                (#[trigger] leases@[j].0.parts()) == (true, 0usize)
                    && leases@[j].1.parts() == (true, 0usize),
        decreases leases@.len() - i,
    {
        assert(leases@[i as int].0.parts().0);
        let lease = &mut leases[i];
        let callbacks = lease.0.active_count();
        drain_sealed_mount(&mut lease.0, callbacks, (), || ());
        let connections = lease.1.active_count();
        drain_sealed_mount(&mut lease.1, connections, (), || ());
        i += 1;
    }
}

}
