//! Compose journal reclaim recovery with the native mount boot handoff.
use vstd::prelude::*;
use vstd::{laws_cmp::{obeys_cmp, obeys_cmp_concrete_eq}, std_specs::btree::btree_map_inv};

use crate::closure_walk::Source;
use crate::hosted_reclaim_crash::{
    self, Cut, JournalRegions, Names, StableReclaim, VolumeImage,
};
use crate::hosted_volume_reclaim_region::RecoveryArtifact;
use crate::native_recovered_store::inspect_after_recovery;

#[path = "hosted_mount_ingress_cursor.rs"]
mod hosted_mount_ingress_cursor;
use hosted_mount_ingress_cursor::{compose_lag_cursors, cursor_after_lag, next_ordinal};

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
    where Inspect: FnOnce(&C, &P) -> Result<(), E>, PendingEmpty: FnOnce(&Pending) -> bool,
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
        Ok(store) => store_matches(store, reopened)
            && hosted_reclaim_crash::can_resume(trace.last())
            && certifies(decode(reopened.bytes).journal, decode(reopened.bytes).arena, roots, objects)
            && (match out {
                Err(error) => inspect.ensures((&custody, run), Err(error)),
                Ok(Some(ready)) => inspect.ensures((&custody, run), Ok(()))
                    && ready == ((store, custody), Ok(None))
                    && pending_empty.ensures((&pending,), true)
                    && live_empty.ensures((&live,), true)
                    && lookup.ensures((&live, old_id), None),
                Ok(None) => inspect.ensures((&custody, run), Ok(()))
                    && (pending_empty.ensures((&pending,), false)
                        || (pending_empty.ensures((&pending,), true) && live_empty.ensures((&live,), false))),
            }),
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

/// A mount sync receipt carries the certified journal and arena of its
/// selected backing through interrupted volume reclaim and reopening.
fn mount_sync_certificate_survives_reclaim<K, R, O>(
    id: u64, target: u64, backing: u64, lock: u64, guard: u64,
    live: bool, callback: u64, permit: Option<u64>, authority: Result<(), u8>, checkpoint: Result<(), u8>,
    Ghost(cut): Ghost<Cut>, Ghost(trace): Ghost<Seq<Names>>,
    Ghost(selected): Ghost<RecoveryArtifact>, Ghost(stable): Ghost<StableReclaim>,
    Ghost(reopened): Ghost<VolumeImage>, Ghost(decode): Ghost<spec_fn(Seq<u8>) -> JournalRegions>,
    Ghost(roots): Ghost<Map<K, R>>, Ghost(objects): Ghost<O>,
    Ghost(certifies): Ghost<spec_fn(Seq<u8>, Seq<u8>, Map<K, R>, O) -> bool>,
) -> (receipt: Option<Result<u64, u8>>)
    requires
        authority.is_ok() && checkpoint.is_ok() ==> {
            &&& stable.original.identity == backing as int
            &&& certifies(decode(stable.original.bytes).journal,
                decode(stable.original.bytes).arena, roots, objects)
        },
        0 < trace.len(),
        hosted_reclaim_crash::recovered_names(cut, trace[0]),
        forall|i: int| 0 < i < trace.len() ==>
            #[trigger] hosted_reclaim_crash::recovery_restart(trace[i - 1], trace[i]),
        (selected is Active) == !(trace.last().active is Missing),
        (selected is Previous) == (trace.last().active is Missing && !(trace.last().previous is Missing)),
        hosted_reclaim_crash::reopened_selected(trace.last(), selected, stable, reopened),
        decode(stable.rebuilt.bytes).journal == decode(stable.original.bytes).journal,
        decode(stable.rebuilt.bytes).arena == decode(stable.original.bytes).arena,
    ensures
        receipt.is_some() == (live && guard == lock && callback == id && permit == Some(id)),
        receipt.is_some() && receipt.unwrap().is_ok() ==> authority.is_ok() && checkpoint.is_ok(),
        receipt matches Some(Ok(mount)) ==>
        mount == id && stable.original.identity == backing as int
        && hosted_reclaim_crash::can_resume(trace.last())
        && certifies(decode(reopened.bytes).journal, decode(reopened.bytes).arena, roots, objects),
{
    let receipt = crate::hosted_mount_admission::administrative_sync_receipt(
        id, target, backing, lock, guard, live, callback, permit, authority, checkpoint, |_| (),
    );
    if receipt.is_some() && receipt.unwrap().is_ok() {
        proof {
            hosted_reclaim_crash::recover_journal_after_restarts(
                cut, trace, selected, stable, reopened, decode, roots, objects, certifies,
            );
        }
    }
    receipt
}

/// Compose the named-volume sync observation with the authorized mount
/// receipt and reclaim recovery. The callbacks model the native barriers.
fn mount_sync_after_named_volume_barriers<S, K, R, O, Namespace, Durable>(
    id: u64, target: u64, backing: u64, lock: u64, guard: u64,
    live: bool, callback: u64, permit: Option<u64>, checkpoint: Result<(), u8>,
    state: S, namespace: Namespace, durable: Durable,
    Ghost(identity): Ghost<spec_fn(S) -> int>,
    Ghost(named): Ghost<spec_fn(int) -> bool>,
    Ghost(stable_bytes): Ghost<spec_fn(int, Seq<u8>) -> bool>,
    Ghost(cut): Ghost<Cut>, Ghost(trace): Ghost<Seq<Names>>,
    Ghost(selected): Ghost<RecoveryArtifact>, Ghost(stable): Ghost<StableReclaim>,
    Ghost(reopened): Ghost<VolumeImage>, Ghost(decode): Ghost<spec_fn(Seq<u8>) -> JournalRegions>,
    Ghost(roots): Ghost<Map<K, R>>, Ghost(objects): Ghost<O>,
    Ghost(certifies): Ghost<spec_fn(Seq<u8>, Seq<u8>, Map<K, R>, O) -> bool>,
) -> (receipt: Option<Result<u64, u8>>)
    where Namespace: FnOnce(S) -> Result<S, u8>, Durable: FnOnce(S) -> Result<(), u8>,
    requires
        stable.original.identity == backing as int,
        namespace.requires((state,)),
        forall|prepared: S| #[trigger] namespace.ensures((state,), Ok(prepared)) ==>
            identity(prepared) == stable.original.identity && named(identity(prepared))
                && durable.requires((prepared,)),
        forall|prepared: S| #[trigger] durable.ensures((prepared,), Ok(()))
            && identity(prepared) == stable.original.identity ==>
            stable_bytes(identity(prepared), stable.original.bytes)
                && certifies(decode(stable.original.bytes).journal,
                    decode(stable.original.bytes).arena, roots, objects),
        0 < trace.len(),
        hosted_reclaim_crash::recovered_names(cut, trace[0]),
        forall|i: int| 0 < i < trace.len() ==>
            #[trigger] hosted_reclaim_crash::recovery_restart(trace[i - 1], trace[i]),
        (selected is Active) == !(trace.last().active is Missing),
        (selected is Previous) == (trace.last().active is Missing && !(trace.last().previous is Missing)),
        hosted_reclaim_crash::reopened_selected(trace.last(), selected, stable, reopened),
        decode(stable.rebuilt.bytes).journal == decode(stable.original.bytes).journal,
        decode(stable.rebuilt.bytes).arena == decode(stable.original.bytes).arena,
    ensures
        receipt.is_some() == (live && guard == lock && callback == id && permit == Some(id)),
        receipt matches Some(Ok(mount)) ==>
        mount == id && named(backing as int) && stable_bytes(backing as int, stable.original.bytes)
        && hosted_reclaim_crash::can_resume(trace.last())
        && certifies(decode(reopened.bytes).journal, decode(reopened.bytes).arena, roots, objects),
{
    if !live || guard != lock || callback != id || permit != Some(id) {
        return None;
    }
    let authority = hosted_reclaim_crash::acknowledge_named_journal::<S, u8, Namespace, Durable, K, R, O>(
        state, namespace, durable, Ghost(stable.original), Ghost(identity), Ghost(named),
        Ghost(stable_bytes), Ghost(decode), Ghost(roots), Ghost(objects), Ghost(certifies),
    );
    let receipt = mount_sync_certificate_survives_reclaim::<K, R, O>(
        id, target, backing, lock, guard, live, callback, permit, authority, checkpoint,
        Ghost(cut), Ghost(trace), Ghost(selected), Ghost(stable), Ghost(reopened),
        Ghost(decode), Ghost(roots), Ghost(objects), Ghost(certifies),
    );
    assert(receipt.is_some() && receipt.unwrap().is_ok() ==> authority.is_ok());
    receipt
}

/// A whole-root inspection error withholds assembly under the original
/// boot custody. Recovery and inspection errors keep their original values.
fn assemble_after_successful_projection_inspection<S, C, P, E, K, Inspect, Assemble>(
    recovery: Result<S, E>, custody: C, run: &P, inspect: Inspect, assemble: Assemble,
) -> (out: Result<K, E>)
    where Inspect: FnOnce(&C, &P) -> Result<(), E>,
        Assemble: FnOnce(S, C) -> Result<K, E>,
    requires
        recovery.is_ok() ==> inspect.requires((&custody, run)),
        forall|store: S| recovery == Ok(store) && inspect.ensures((&custody, run), Ok(()))
            ==> #[trigger] assemble.requires((store, custody)),
    ensures match recovery {
        Err(error) => out == Err(error),
        Ok(store) => (exists|error: E|
            #[trigger] inspect.ensures((&custody, run), Err(error)) && out == Err(error))
            || (inspect.ensures((&custody, run), Ok(()))
                && assemble.ensures((store, custody), out)),
    },
{
    let (store, custody) = crate::native_recovered_store::require_inspection_after_recovery(
        recovery, custody, run, inspect,
    )?;
    assemble(store, custody)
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

/// Validate the recovered journal's owning closures before exposing the root map.
fn validate_mount_sync_roots<P: Ord>(
    history: &std::collections::BTreeMap<P, (crate::RootState, u64)>,
    preload: &std::collections::BTreeMap<crate::ObjectId, crate::ObjectRecord>,
    candidate: std::collections::BTreeMap<P, crate::RootState>,
) -> (out: Option<(std::collections::BTreeMap<P, crate::RootState>, std::collections::BTreeSet<crate::ObjectId>)>)
    requires
        btree_map_inv(history), btree_map_inv(&candidate),
        obeys_cmp::<P>(), obeys_cmp_concrete_eq::<P>(),
        crate::closure_load::Preload(preload).valid(),
    ensures
        out matches Some((roots, known)) ==>
            roots@ == history@.map_values(|entry: (crate::RootState, u64)| entry.0)
            && forall|owner: P| #[trigger] history@.contains_key(owner) ==>
                exists|closure: Set<crate::ObjectId>|
                    #[trigger] crate::journal_closure::admitted(
                        preload, history@[owner].0.commit, closure,
                    ) && closure.subset_of(known@),
{
    let known = crate::journal_closure::validate(history, preload).ok()?;
    let roots = crate::journal_closure::project(history, candidate)?;
    Some((roots, known))
}

/// Admit only the journal roots backed by records read from the selected arena.
fn inspect_mount_sync_from_arena<P: Ord, M: crate::positional_read::Media,
    H: Fn([u8; 8], u64, &[u8]) -> [u8; 32] + Copy,
    I: Fn(&crate::ObjectRecord) -> [u8; 32] + Copy, C, Path, Inspect: FnOnce(&C, &Path)>(
    index: &std::collections::BTreeMap<crate::ObjectId, crate::ArenaLocation>,
    history: &std::collections::BTreeMap<P, (crate::RootState, u64)>,
    arena: &M, span_target: u64, format: crate::indexed_frame::Format,
    hash: H, identify: I, candidate: std::collections::BTreeMap<P, crate::RootState>,
    custody: C, run: &Path, inspect: Inspect,
) -> (out: Result<(std::collections::BTreeMap<P, crate::RootState>, C), ()>)
    requires
        btree_map_inv(index), btree_map_inv(history), btree_map_inv(&candidate),
        obeys_cmp::<P>(), obeys_cmp_concrete_eq::<P>(),
        obeys_cmp::<crate::ObjectId>(), obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|m: [u8; 8], n: u64, p: &[u8]| #[trigger] hash.requires((m, n, p)),
        forall|r: &crate::ObjectRecord| #[trigger] identify.requires((r,)),
        inspect.requires((&custody, run)),
    ensures
        out matches Ok((roots, retained)) ==> retained == custody
            && roots@ == history@.map_values(|entry: (crate::RootState, u64)| entry.0)
            && inspect.ensures((&custody, run), ()),
{
    let recovery = crate::hosted_journal_history::preload_closure(
        index, history, arena, span_target, format, hash, identify, candidate,
    );
    let roots = match recovery {
        Some((roots, _)) => {
            assert(roots@ =~= history@.map_values(|entry: (crate::RootState, u64)| entry.0));
            Ok(roots)
        },
        None => Err(()),
    };
    inspect_after_recovery(roots, custody, run, inspect)
}

/// Admit a native-file journal only after any discarded tail is durably repaired.
fn inspect_mount_sync_from_journal<P: Ord, R: crate::frame_repair::FrameReader,
    J: crate::frame_repair::Medium, M: crate::positional_read::Media, D: Fn(&[u8]) -> Option<P> + Copy,
    Encode: Fn(&P) -> Vec<u8> + Copy, H: Fn([u8; 8], u64, &[u8]) -> [u8; 32] + Copy,
    I: Fn(&crate::ObjectRecord) -> [u8; 32] + Copy, C, Path, Inspect: FnOnce(&C, &Path)>(
    journal: &mut R, journal_file: &mut J, end: u64, protected: u64,
    journal_limit: u64, decode: D, recode: Encode,
    index: &std::collections::BTreeMap<crate::ObjectId, crate::ArenaLocation>,
    arena: &M, span_target: u64, format: crate::indexed_frame::Format,
    hash: H, identify: I, candidate: std::collections::BTreeMap<P, crate::RootState>,
    custody: C, run: &Path, inspect: Inspect,
) -> (out: Result<(std::collections::BTreeMap<P, crate::RootState>, C), ()>)
    requires
        old(journal).position() == 0, protected <= end == old(journal).image().len(),
        old(journal_file).syncs_file(),
        old(journal).target() == old(journal_file).target(),
        old(journal).image() == old(journal_file).bytes(),
        btree_map_inv(index), btree_map_inv(&candidate),
        obeys_cmp::<P>(), obeys_cmp_concrete_eq::<P>(),
        obeys_cmp::<crate::ObjectId>(), obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|bytes: &[u8]| #[trigger] decode.requires((bytes,)),
        forall|principal: &P| #[trigger] recode.requires((principal,)),
        forall|magic: [u8; 8], count: u64, bytes: &[u8]| #[trigger] hash.requires((magic, count, bytes)),
        forall|record: &crate::ObjectRecord| #[trigger] identify.requires((record,)),
        inspect.requires((&custody, run)),
    ensures
        out matches Ok((roots, retained)) ==> retained == custody
            && inspect.ensures((&custody, run), ())
            && final(journal_file).target() == old(journal).target()
            && exists|history: Map<P, (crate::RootState, u64)>, at: u64|
                #[trigger] crate::hosted_journal_scan::recovered(
                    history, final(journal_file).bytes(), at, journal_limit, format.scheme,
                    decode, recode, hash,
                ) && protected <= at <= end
                    && (at < end ==> final(journal_file).durable() == final(journal_file).bytes())
                    && roots@ == history.map_values(|entry: (crate::RootState, u64)| entry.0),
{
    use crate::hosted_journal_scan::{self, Live};
    let (history, at) = match hosted_journal_scan::recover_live(
        journal, journal_file, end, protected, journal_limit, format.scheme, decode, recode, hash,
    ) {
        Live::Complete(history) => (history, end),
        Live::Repaired(at, _, history) => (history, at),
        _ => return Err(()),
    };
    let ready = inspect_mount_sync_from_arena(
        index, &history, arena, span_target, format, hash, identify, candidate,
        custody, run, inspect,
    );
    if let Ok((roots, _)) = &ready {
        assert(roots@ == history@.map_values(|entry: (crate::RootState, u64)| entry.0));
        assert(crate::hosted_journal_scan::recovered(
            history@, journal_file.bytes(), at, journal_limit, format.scheme, decode, recode, hash,
        ));
    }
    ready
}

/// Native recovery opens the canonical regions and any retained WAL on one container.
fn open_mount_sync_volume_regions<V, F, E, Arena, Journal, Wal>(
    volume: &V, container: Ghost<int>, open_arena: Arena, open_journal: Journal, open_wal: Wal,
    target: Ghost<spec_fn(F) -> (int, Seq<char>)>,
) -> (out: Result<(F, F, Option<F>), E>)
    where Arena: FnOnce(&V) -> Result<F, E>, Journal: FnOnce(&V) -> Result<F, E>,
        Wal: FnOnce(&V) -> Result<Option<F>, E>,
    requires
        open_arena.requires((volume,)), open_journal.requires((volume,)), open_wal.requires((volume,)),
        forall|file: F| #[trigger] open_arena.ensures((volume,), Ok(file))
            ==> (target@)(file) == (container@, "objects.arena"@),
        forall|file: F| #[trigger] open_journal.ensures((volume,), Ok(file))
            ==> (target@)(file) == (container@, "roots.journal"@),
        forall|file: F| #[trigger] open_wal.ensures((volume,), Ok(Some(file)))
            ==> (target@)(file) == (container@, "transactions.wal"@),
    ensures
        out matches Ok((arena, journal, wal)) ==>
            (target@)(arena) == (container@, "objects.arena"@)
            && (target@)(journal) == (container@, "roots.journal"@)
            && (target@)(arena).1 != (target@)(journal).1
            && open_wal.ensures((volume,), Ok(wal))
            && (wal matches Some(file) ==> (target@)(file) == (container@, "transactions.wal"@)
                && (target@)(file).1 != (target@)(arena).1 && (target@)(file).1 != (target@)(journal).1),
{
    let opened = crate::recovery_barrier::open_recovery_regions_with_wal(volume, open_arena, open_journal, open_wal);
    if let Ok((arena, journal, wal)) = &opened {
        assert(open_arena.ensures((volume,), Ok(*arena)));
        assert(open_journal.ensures((volume,), Ok(*journal)));
        proof {
            reveal_strlit("objects.arena");
            reveal_strlit("roots.journal");
            reveal_strlit("transactions.wal");
            assert("objects.arena"@[0] == 'o');
            assert("roots.journal"@[0] == 'r');
            assert("transactions.wal"@[0] == 't');
        }
        if let Some(file) = wal {
            assert(open_wal.ensures((volume,), Ok(Some(*file))));
        }
    }
    opened
}

/// Tie the opening certificate to the byte-addressed handles used for recovery.
proof fn volume_recovery_addresses<M: crate::positional_read::Media, J: crate::frame_repair::Medium>(
    arena: &M, journal: &J, container: int,
    arena_name: Seq<char>, journal_name: Seq<char>,
)
    requires
        arena.target().0 == container, journal.target().0 == container,
        arena.target().1.map_values(|byte: u8| byte as char) == arena_name,
        journal.target().1.map_values(|byte: u8| byte as char) == journal_name,
        arena_name == "objects.arena"@, journal_name == "roots.journal"@,
    ensures
        arena.target().0 == journal.target().0,
        arena.target().1 != journal.target().1,
{
    reveal_strlit("objects.arena");
    reveal_strlit("roots.journal");
    assert(arena_name[0] == 'o');
    assert(journal_name[0] == 'r');
    if arena.target().1 == journal.target().1 {
        assert(arena_name == journal_name);
    }
}

/// Admit volume-backed roots only after repair is stable on the selected container.
fn inspect_mount_sync_from_volume<P: Ord, R: crate::frame_repair::FrameReader,
    J: crate::frame_repair::Medium, M: crate::positional_read::Media, D: Fn(&[u8]) -> Option<P> + Copy,
    Encode: Fn(&P) -> Vec<u8> + Copy, H: Fn([u8; 8], u64, &[u8]) -> [u8; 32] + Copy,
    I: Fn(&crate::ObjectRecord) -> [u8; 32] + Copy,
    V: crate::frontier::JournalContainer, Capture: FnOnce(&J) -> V,
    C, Path, Inspect: FnOnce(&C, &Path)>(
    journal: &mut R, journal_region: &mut J, capture: Capture, end: u64, protected: u64,
    journal_limit: u64, decode: D, recode: Encode,
    Ghost(container): Ghost<int>,
    index: &std::collections::BTreeMap<crate::ObjectId, crate::ArenaLocation>,
    arena: &M, span_target: u64, format: crate::indexed_frame::Format,
    hash: H, identify: I, candidate: std::collections::BTreeMap<P, crate::RootState>,
    custody: C, run: &Path, inspect: Inspect,
) -> (out: Result<(std::collections::BTreeMap<P, crate::RootState>, C, Option<V>), ()>)
    requires
        old(journal).position() == 0, protected <= end == old(journal).image().len(),
        !old(journal_region).syncs_file(),
        old(journal_region).bytes() == old(journal_region).durable(),
        arena.target().0 == container, old(journal_region).target().0 == container,
        arena.target().1.map_values(|byte: u8| byte as char) == "objects.arena"@,
        old(journal_region).target().1.map_values(|byte: u8| byte as char) == "roots.journal"@,
        forall|m: &J| m.target() == old(journal_region).target() && !m.syncs_file()
            ==> #[trigger] capture.requires((m,)),
        forall|m: &J, v: V| #[trigger] capture.ensures((m,), v)
            ==> (v.container_id(), v.region_id()) == m.target() && v.journal_image() == m.bytes(),
        old(journal).target() == old(journal_region).target(),
        old(journal).image() == old(journal_region).bytes(),
        btree_map_inv(index), btree_map_inv(&candidate),
        obeys_cmp::<P>(), obeys_cmp_concrete_eq::<P>(),
        obeys_cmp::<crate::ObjectId>(), obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|bytes: &[u8]| #[trigger] decode.requires((bytes,)),
        forall|principal: &P| #[trigger] recode.requires((principal,)),
        forall|magic: [u8; 8], count: u64, bytes: &[u8]| #[trigger] hash.requires((magic, count, bytes)),
        forall|record: &crate::ObjectRecord| #[trigger] identify.requires((record,)),
        inspect.requires((&custody, run)),
    ensures
        out matches Ok((roots, retained, volume)) ==> retained == custody
            && inspect.ensures((&custody, run), ())
            && final(journal_region).target() == old(journal).target()
            && exists|history: Map<P, (crate::RootState, u64)>, at: u64|
                #[trigger] crate::hosted_journal_scan::recovered(
                    history, final(journal_region).bytes(), at, journal_limit, format.scheme,
                    decode, recode, hash,
                ) && protected <= at <= end
                    && final(journal_region).bytes() == old(journal).image().take(at as int)
                    && match volume {
                        None => at == end && final(journal_region).bytes() == final(journal_region).durable(),
                        Some(stable) => at < end && stable.container_id() == arena.target().0
                            && stable.region_id() == old(journal).target().1
                            && stable.durable_image() == final(journal_region).bytes(),
                    }
                    && roots@ == history.map_values(|entry: (crate::RootState, u64)| entry.0),
{
    use crate::hosted_journal_scan::{self, VolumeRecovery};
    proof {
        volume_recovery_addresses(arena, journal_region, container, "objects.arena"@, "roots.journal"@);
    }
    let (history, at, stable) = match hosted_journal_scan::recover_volume(
        journal, journal_region, end, protected, journal_limit, format.scheme, decode, recode, hash,
        capture,
    ) {
        VolumeRecovery::Unmodified(history) => (history, end, None),
        VolumeRecovery::Persisted(at, history, stable) => (history, at, Some(stable)),
        _ => return Err(()),
    };
    assert(journal_region.bytes() =~= old(journal).image().take(at as int));
    let (roots, retained) = inspect_mount_sync_from_arena(
        index, &history, arena, span_target, format, hash, identify, candidate,
        custody, run, inspect,
    )?;
    assert(roots@ == history@.map_values(|entry: (crate::RootState, u64)| entry.0));
    assert(crate::hosted_journal_scan::recovered(
        history@, journal_region.bytes(), at, journal_limit, format.scheme, decode, recode, hash,
    ));
    Ok((roots, retained, stable))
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
    where Inspect: FnOnce(&C, &P) -> Result<(), E>, PendingEmpty: FnOnce(&Pending) -> bool,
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
        Ok(store) => match out {
            Err(error) => inspect.ensures((&custody, run), Err(error)),
            Ok(Some(ready)) => inspect.ensures((&custody, run), Ok(()))
                && ready == ((store, custody), Ok(None))
                && pending_empty.ensures((&pending,), true)
                && live_empty.ensures((&live,), true)
                && lookup.ensures((&live, old_id), None),
            Ok(None) => inspect.ensures((&custody, run), Ok(()))
                && (pending_empty.ensures((&pending,), false)
                    || (pending_empty.ensures((&pending,), true) && live_empty.ensures((&live,), false))),
        },
    },
{
    let boot = crate::native_recovered_store::require_inspection_after_recovery(
        recovered, custody, run, inspect,
    )?;
    let first_lookup = crate::lease_model::fresh_boot_mount_lookup(
        pending, live, old_id, pending_empty, live_empty, lookup, authorize,
    );
    Ok(match first_lookup {
        Some(result) => Some((boot, result)),
        None => None,
    })
}

// The production opening sequence preserves the exact recovered state and
// optional checkpointed writer when it assembles the engine for that volume.
fn boot_mount_volume_after_wal_checkpoint(
    volume: u64, canonical: (bool, bool, bool), replay: Result<(u64, Option<u64>), u8>, checkpoint: Result<u64, u8>,
) -> (out: Result<(u64, u64, Option<u64>), u8>)
    ensures out == match replay {
        Err(error) => Err(error),
        Ok(_) if !(canonical.0 && canonical.1 && canonical.2) => Err(254u8),
        Ok((state, None)) => Ok((volume, state, None)),
        Ok((_, Some(backing))) if backing != volume => Err(255u8),
        Ok((state, Some(_))) => match checkpoint {
            Ok(writer) => Ok((volume, state, Some(writer))),
            Err(error) => Err(error),
        },
    },
{
    crate::recovery_barrier::assemble_recovered_volume(
        volume,
        |selected: &u64| -> (recovered: Result<(u64, Option<u64>), u8>)
            requires *selected == volume,
            ensures recovered == match replay {
                Err(error) => Err(error),
                Ok(_) if !(canonical.0 && canonical.1 && canonical.2) => Err(254u8),
                Ok((state, None)) => Ok((state, None)),
                Ok((_, Some(backing))) if backing != volume => Err(255u8),
                Ok((state, Some(_))) => match checkpoint {
                    Ok(writer) => Ok((state, Some(writer))),
                    Err(error) => Err(error),
                },
            },
        {
            crate::recovery_barrier::recover_and_checkpoint(
                selected,
                |_: &u64| -> (result: Result<(u64, Option<u64>), u8>)
                    ensures result == replay,
                { replay },
                |(state, wal): (u64, Option<u64>)| -> (out: Result<(u64, Option<u64>), u8>)
                    ensures out == if !(canonical.0 && canonical.1 && canonical.2) { Err(254u8) } else { match wal {
                        None => Ok((state, None)),
                        Some(backing) if backing != volume => Err(255u8),
                        Some(_) => match checkpoint {
                            Ok(writer) => Ok((state, Some(writer))),
                            Err(error) => Err(error),
                        },
                    } },
                {
                    crate::durable_explicit_flush::validate_authority_backing(
                        canonical.0, canonical.1, canonical.2, 254u8,
                    )?;
                    crate::recovery_barrier::retire_recovered_wal(
                        state, wal,
                        |writer: u64| -> (result: Result<u64, u8>)
                            ensures result == if writer == volume { checkpoint } else { Err(255u8) },
                        {
                            crate::recovery_barrier::checkpoint_matching_wal(
                                writer,
                                writer == volume,
                                255u8,
                                |_: u64| -> (result: Result<u64, u8>) ensures result == checkpoint,
                                { checkpoint },
                            )
                        },
                    )
                },
            )
        },
        |selected: u64, (state, wal): (u64, Option<u64>)|
            -> (engine: Result<(u64, u64, Option<u64>), u8>)
            ensures engine == Ok((selected, state, wal)),
        { Ok((selected, state, wal)) },
    )
}

// Retained WAL recovery and fresh mount authority must both finish
// before the installed kernel can be handed to ingress.
fn start_mount_ingress_after_wal_recovery<Kernel, Inspect, Install, Start>(
    volume: u64, canonical: (bool, bool, bool), replay: Result<(u64, Option<u64>), u8>, checkpoint: Result<u64, u8>,
    pending: u64, live: u64, pending_empty: bool, live_empty: bool, tables_error: u8,
    boot_custody: u64, run: &u64, inspect: Inspect, install: Install, start: Start,
) -> (out: Result<Kernel, u8>)
    where Inspect: FnOnce(&u64, &u64) -> Result<(), u8>,
        Install: FnOnce(((u64, u64, Option<u64>), (u64, u64))) -> Kernel,
        Start: FnOnce(&Kernel),
    requires
        inspect.requires((&boot_custody, run)),
        forall|state: u64, writer: Option<u64>|
            #[trigger] install.requires((((volume, state, writer), (pending, live)),)),
        forall|state: u64, writer: Option<u64>, installed: Kernel|
            #[trigger] install.ensures((((volume, state, writer), (pending, live)),), installed)
                ==> start.requires((&installed,)),
    ensures
        replay matches Err(error) ==> out == Err(error),
        replay.is_ok() && !(canonical.0 && canonical.1 && canonical.2) ==> out == Err(254u8),
        replay matches Ok((_, Some(backing))) && backing != volume
            && canonical.0 && canonical.1 && canonical.2 ==> out == Err(255u8),
        match (replay, checkpoint) {
            (Ok((_, Some(backing))), Err(error)) if backing == volume && canonical.0 && canonical.1 && canonical.2 => out == Err(error),
            _ => true,
        },
        out matches Ok(kernel) ==> {
            &&& inspect.ensures((&boot_custody, run), Ok(()))
            &&& canonical.0 && canonical.1 && canonical.2
            &&& pending_empty && live_empty
            &&& start.ensures((&kernel,), ())
            &&& exists|state: u64, writer: Option<u64>|
                #[trigger] install.ensures((((volume, state, writer), (pending, live)),), kernel)
                && match replay {
                    Err(_) => false,
                    Ok((original, None)) => state == original && writer.is_none(),
                    Ok((original, Some(backing))) => backing == volume && (checkpoint matches Ok(updated)
                        && state == original && writer == Some(updated)),
                }
        },
{
    let recovered = boot_mount_volume_after_wal_checkpoint(volume, canonical, replay, checkpoint);
    let (recovered, _) = crate::native_recovered_store::require_inspection_after_recovery(
        recovered, boot_custody, run, inspect,
    )?;
    let tables = crate::storage_lease_requester::confirm_fresh_tables(
        pending, live,
        |_: &u64| -> (empty: bool) ensures empty == pending_empty { pending_empty },
        |_: &u64| -> (empty: bool) ensures empty == live_empty { live_empty },
    ).ok_or(tables_error)?;
    let result = crate::recovery_barrier::install_before_ready(Ok((recovered, tables)), install, start);
    proof {
        assert(tables == (pending, live));
        assert(pending_empty && live_empty);
        if let Ok(kernel) = &result {
            assert(install.ensures(((recovered, tables),), *kernel));
            assert(start.ensures((kernel,), ()));
        }
    }
    result
}

// A claimed listener carries the kernel produced by the earlier boot boundary.
fn claim_listener_after_mount_boot<K>(
    boot: Result<K, u8>, claimed: bool, listener: Option<u64>, missing: u8,
) -> (ready: Result<crate::native_ingress::ClaimedIngress<K, u64>, u8>)
    ensures match boot {
        Err(error) => ready == Err(error),
        Ok(kernel) => if claimed && listener.is_some() {
            ready matches Ok(ingress) && ingress.pair() == (kernel, listener.unwrap())
        } else { ready == Err(missing) },
    },
{
    let kernel = boot?;
    crate::native_ingress::claim_for_ingress(kernel,
        |_: &K| -> (out: Result<u64, u8>)
            ensures out == if claimed && listener.is_some() {
                Ok(listener.unwrap())
            } else { Err(missing) },
        {
            crate::native_listener_claim::claim_listener(
                || -> (out: bool) ensures out == claimed { claimed },
                || -> (out: Option<u64>) ensures out == listener { listener },
            ).ok_or(missing)
        },
    )
}

// Start the native accept loop with the listener and authority from the
// same successful boot. A reserved socket can exist before either step.
fn spawn_mount_ingress_with_boot_authority<K, Bus, Task, Select, Start>(
    boot: Result<K, u8>, claimed: bool, listener: Option<u64>, missing: u8,
    configured: Result<(), u8>, select: Select, start: Start,
) -> (out: Result<(Task, Ghost<(K, u64, Bus)>), u8>)
    where Select: FnOnce(&K) -> Bus, Start: FnOnce(K, u64, Bus) -> Task,
    requires
        forall|kernel: K| boot == Ok(kernel) && claimed
            && listener.is_some() && configured.is_ok() ==> #[trigger] select.requires((&kernel,)),
        forall|kernel: K, endpoint: u64, bus: Bus| boot == Ok(kernel) && claimed
            && listener == Some(endpoint) && configured.is_ok() && #[trigger] select.ensures((&kernel,), bus)
                ==> #[trigger] start.requires((kernel, endpoint, bus)),
    ensures
        boot matches Err(error) ==> out == Err(error),
        boot.is_ok() && (!claimed || listener.is_none()) ==> out == Err(missing),
        boot.is_ok() && claimed && listener.is_some() ==> match configured {
            Err(error) => out == Err(error),
            Ok(()) => true,
        },
        boot.is_ok() && claimed && listener.is_some() && configured.is_ok() ==> out.is_ok(),
        out matches Ok((task, selected)) ==> {
            &&& configured.is_ok()
            &&& claimed
            &&& boot == Ok(selected@.0)
            &&& listener == Some(selected@.1)
            &&& select.ensures((&selected@.0,), selected@.2)
            &&& start.ensures(selected@, task)
        },
{
    let ingress = claim_listener_after_mount_boot(boot, claimed, listener, missing)?;
    let ghost selected = ingress.pair();
    let ingress = ingress.configure(
        |_: &K| -> (out: Result<(), u8>) ensures out == configured { configured },
    )?;
    let (task, Ghost(bus)) = ingress.start_on_bus(select,
        |kernel: K, listener: u64, bus: Bus, _: ()| -> (task: Task)
            requires start.requires((kernel, listener, bus)),
            ensures start.ensures((kernel, listener, bus), task),
        { start(kernel, listener, bus) },
    );
    Ok((task, Ghost((selected.0, selected.1, bus))))
}

// The first sync dispatched for the retired ID must resolve against
// the live table installed on the claimed kernel.
fn first_retired_mount_sync_at_native_ingress<K, Uid: Copy, Device: Copy, Bus, Table, Lease, Permit, BusOf, TableOf, Lookup, Authorize, Live, Acquire>(
    boot: Result<K, u8>, claimed: bool, listener: Option<u64>, no_listener: u8, configured: Result<(), u8>,
    retired_id: u128, captured: Option<Option<Uid>>, grants: &crate::mount_management_authority::MountGrants,
    device: Device, actual_topic: &str, expected_topic: &str, subscribed: bool,
    published: u64, next: u64, capacity: u64, cursor: u64,
    Ghost(lag_tails): Ghost<Seq<int>>,
    submitted_sequence: u64, allocated_sequence: u64, mismatched: u8,
    unauthorized: u8, missing: u8, stale: u8,
    bus_of: BusOf, table_of: TableOf, lookup: Lookup, authorize: Authorize, live: Live, acquire: Acquire,
) -> (out: Result<Lease, u8>)
    where BusOf: FnOnce(&K) -> Bus, TableOf: FnOnce(K, Bus) -> Table,
        Lookup: FnOnce(&Table, &u128) -> Option<Lease>,
        Authorize: FnOnce(Lease) -> Result<Lease, u8>, Live: FnOnce(&Lease) -> bool,
        Acquire: FnOnce(&Lease) -> Option<Permit>,
    requires
        cursor <= next, capacity > 0,
        forall|i: int| 0 <= i < lag_tails.len() ==> 0 <= #[trigger] lag_tails[i] <= next,
        forall|i: int, j: int|
            #![trigger lag_tails[i], lag_tails[j]]
            0 <= i <= j < lag_tails.len() ==> lag_tails[i] <= lag_tails[j],
        forall|kernel: K| boot == Ok(kernel) ==> #[trigger] bus_of.requires((&kernel,)),
        forall|kernel: K, bus: Bus| boot == Ok(kernel) && #[trigger] bus_of.ensures((&kernel,), bus)
            ==> #[trigger] table_of.requires((kernel, bus)),
        forall|kernel: K, bus: Bus, table: Table| boot == Ok(kernel)
            && #[trigger] bus_of.ensures((&kernel,), bus)
            && #[trigger] table_of.ensures((kernel, bus), table) ==> lookup.requires((&table, &retired_id))
                && (forall|lease: Lease| !#[trigger] lookup.ensures((&table, &retired_id), Some(lease))),
    ensures
        boot matches Err(error) ==> out == Err(error),
        boot.is_ok() && (!claimed || listener.is_none()) ==> out == Err(no_listener),
        boot.is_ok() && claimed && listener.is_some() ==> match configured {
            Err(error) => out == Err(error),
            Ok(()) => true,
        },
        boot.is_ok() && claimed && listener.is_some() && configured.is_ok() ==>
            out == Err(if !(published < next && published == if cursor >= next as int - capacity { cursor as int } else { next as int - capacity })
                || !subscribed || actual_topic@ != expected_topic@ { mismatched }
                else if captured.is_some() { missing } else { unauthorized }),
{
    let (outcome, _) = spawn_mount_ingress_with_boot_authority(
        boot, claimed, listener, no_listener, configured, bus_of,
        |kernel: K, endpoint: u64, bus: Bus| -> (result: Result<Lease, u8>)
            requires boot == Ok(kernel), claimed, listener == Some(endpoint),
                bus_of.ensures((&kernel,), bus),
            ensures result == Err(if !(published < next && published == if cursor >= next as int - capacity { cursor as int } else { next as int - capacity })
                || !subscribed || actual_topic@ != expected_topic@ { mismatched }
                else if captured.is_some() { missing } else { unauthorized }),
        {
            let session = (captured, device);
            let envelope = crate::native_transport_identity::bind_ingress(
                    (actual_topic, retired_id), &session,
                    |session: &(Option<Option<Uid>>, Device)| -> (out: (Option<Option<Uid>>, Device))
                        ensures out == *session,
                    { *session },
                );
            let mut sequence = submitted_sequence;
            crate::bus_publication::stamp_sequence(&mut sequence, allocated_sequence);
            proof {
                let through_poll = lag_tails.push(next as int);
                assert forall|i: int| 0 <= i < through_poll.len() implies 0 <= #[trigger] through_poll[i] by {
                    if i < lag_tails.len() { assert(through_poll[i] == lag_tails[i]); }
                }
                assert forall|i: int, j: int|
                    #![trigger through_poll[i], through_poll[j]]
                    0 <= i <= j < through_poll.len() implies through_poll[i] <= through_poll[j] by {
                    if i < lag_tails.len() { assert(through_poll[i] == lag_tails[i]); }
                    if j < lag_tails.len() { assert(through_poll[j] == lag_tails[j]); }
                }
                compose_lag_cursors(cursor as int, through_poll, capacity as int, through_poll.len());
                assert(cursor_after_lag(cursor as int, through_poll, capacity as int, through_poll.len())
                    == if cursor >= next as int - capacity { cursor as int } else { next as int - capacity });
            }
            let delivered = next_ordinal(next, capacity, cursor) == Some(published);
            let queued = crate::bus_publication::broadcast(
                &bus, (sequence, envelope), (),
                |_: &Bus, event: (u64, ((&str, u128), (Option<Option<Uid>>, Device)))|
                    -> (out: Option<(u64, ((&str, u128), (Option<Option<Uid>>, Device)))>)
                    ensures out == if delivered { Some(event) } else { None },
                { if delivered { Some(event) } else { None } },
            );
            let Some(observed) = queued else { return Err(mismatched); };
            let Some((observed_sequence, ((topic, requested), (requester, stamp)))) =
                crate::bus_publication::matching_event(
                    observed, |_: &(u64, ((&str, u128), (Option<Option<Uid>>, Device)))| -> (matched: bool)
                        ensures matched == subscribed,
                    { subscribed },
                )
            else { return Err(mismatched); };
            let Ok((routed_sequence, (requester, _, requested_id))) = crate::admin_request_route::select(
                topic, expected_topic, (observed_sequence, (requester, stamp, requested)),
            ) else { return Err(mismatched); };
            assert(routed_sequence == allocated_sequence);
            let admitted = match requester {
                Some(expected) => crate::management_caller_uid::capture_mount(
                    true, &(), expected, |_: &()| -> (uid: Option<Uid>) ensures uid.is_none() { None },
                ),
                None => None,
            };
            assert(admitted == captured);
            let Some((_, mount_id, _)) =
                crate::mount_management_authority::mutation_inputs(admitted, requested_id, grants)
            else { return Err(unauthorized); };
            let table = table_of(kernel, bus);
            assert(mount_id == retired_id);
            let selected = crate::storage_lease_requester::resolve_from_live_table(
                &table, &mount_id, lookup, authorize,
            );
            assert(selected == Ok(None));
            let (lease, _) = crate::storage_lease_requester::begin_sync(
                selected, || -> (error: u8) ensures error == missing { missing },
                stale, live, acquire, || stale,
            )?;
            Ok(lease)
        },
    )?;
    outcome
}

/// Derive the retired lookup result from inspected recovery, the bound listener
/// and empty table construction at boot.
/// Intervening mount publications preserve that result when their reserved
/// sequences are beyond the recovered watermark.
pub(crate) fn fresh_mount_ingress_denies_retired_sync(
    recovered: Result<(crate::RootState, u64, u64), u8>, inspected: Result<(), u8>, sample_failure: Option<u8>, configured: Result<(), u8>, claimed: bool,
    listener: Option<u64>, retired_id: u128, retired_sequence: u64,
    admissions: &[(u64, u128, u64, bool)], missing: u8, no_listener: u8,
) -> (out: Result<u64, u8>)
    requires
        (retired_id & 0x3fff_ffff_ffff_ffff) | (((retired_id >> 64) & 3) << 62)
            == retired_sequence as u128,
        recovered matches Ok((_, _, watermark)) ==> retired_sequence <= watermark
            && (forall|i: int| 0 <= i < admissions.len() ==>
                watermark < admissions@[i].0
                && ((admissions@[i].1 & 0x3fff_ffff_ffff_ffff)
                    | (((admissions@[i].1 >> 64) & 3) << 62)) == admissions@[i].0 as u128),
    ensures out == match recovered {
        Err(error) => Err(error),
        Ok(_) => match inspected {
            Err(error) => Err(error),
            Ok(()) => if let Some(error) = sample_failure { Err(error) } else if claimed && listener.is_some() {
            match configured { Ok(()) => Err(missing), Err(error) => Err(error) }
        } else { Err(no_listener) },
        },
    },
{
    use std::collections::HashMap;
    use vstd::std_specs::hash::hash_map_inv;
    broadcast use vstd::std_specs::hash::group_hash_axioms;

    let recovery = crate::native_recovered_store::recover_for_listener(
        recovered, (), (),
        |_: &(), _: &()| -> (result: Result<(), u8>) ensures result == inspected { inspected },
    )?;
    let sampled = match sample_failure { Some(error) => Err(error), None => Ok(*recovery.store()) };
    let (recovered_root, _, bound_listener, startup_observation) = recovery.with_observation(sampled)?.bind(
        |_: &()| -> (out: Result<u64, u8>) ensures out == listener.ok_or(no_listener) {
            listener.ok_or(no_listener)
        },
    )?;
    assert(startup_observation == recovered_root);
    assert(listener == Some(bound_listener));
    let tables = crate::storage_lease_requester::initialize_fresh_tables(
        || -> (out: bool) ensures !out { false },
        || -> (out: HashMap<u128, u64>) ensures hash_map_inv(&out), out@ == Map::empty() {
            HashMap::new()
        },
        |pending: &bool| -> (out: bool) ensures out == !*pending { !*pending },
        |live: &HashMap<u128, u64>| -> (out: bool)
            requires hash_map_inv(live),
            ensures out == live@.is_empty(),
        { live.is_empty() },
    );
    let (_, live_table, startup_observation) =
        crate::storage_lease_requester::bind_fresh_mount_authority(
            tables.ok_or(no_listener), startup_observation,
        )?;
    assert(hash_map_inv(&live_table) && live_table@ == Map::empty());
    assert(recovered == Ok(recovered_root));
    let boot = Ok((startup_observation, live_table));
    let grants = crate::mount_management_authority::MountGrants {
        full: false, read: false, write: false,
    };
    first_retired_mount_sync_at_native_ingress(
        boot, claimed, Some(bound_listener), no_listener, configured, retired_id, Some(Some(())), &grants,
        (), "astrid.v1.admin.storage.mount.sync", "astrid.v1.admin.storage.mount.sync",
        true, 0, 1, 1, 0, Ghost(Seq::empty()), u64::MAX, 1, missing, missing, missing, missing,
        |kernel: &((crate::RootState, u64, u64), HashMap<u128, u64>)| -> (bus: crate::RootState)
            ensures bus == kernel.0.0 { kernel.0.0 },
        |(selected, mut live): ((crate::RootState, u64, u64), HashMap<u128, u64>),
            bus: crate::RootState| -> (table: HashMap<u128, u64>)
            requires selected == recovered_root, hash_map_inv(&live), live@ == Map::empty(),
                bus == selected.0,
            ensures hash_map_inv(&table), !table@.contains_key(retired_id),
        {
            crate::hosted_mount_id_history::publish_mount_history_without_reviving_retired_id(
                &mut live, retired_id, retired_sequence, selected.2, admissions,
            );
            live
        },
        |table: &HashMap<u128, u64>, id: &u128| -> (lease: Option<u64>)
            requires hash_map_inv(table), !table@.contains_key(*id),
            ensures lease.is_none(),
        { table.get(id).copied() },
        |lease: u64| Ok(lease),
        |_: &u64| true,
        |lease: &u64| Some(*lease),
    )
}

pub(super) fn cold_lookup_from_projected_row(
    point: Result<(Option<crate::RootState>,Option<Vec<u8>>), String>,
    installed: crate::RootState, wrong_root: String,
    retired: u128, retired_sequence: u64, namespace: u64, recovered: u64,
    admissions: &[(u64, u128, u64, bool)],
    missing_row: String, malformed_row: String, inconsistent_row: String,
    missing: String, revoke_missing: String, stale: String,
) -> (out: Result<(Result<u64, String>, Result<u64, String>), String>)
    requires
        retired_sequence <= recovered,
        (retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62) == retired_sequence as u128,
        forall|i: int| 0 <= i < admissions.len() ==>
            recovered < admissions@[i].0
            && ((admissions@[i].1 & 0x3fff_ffff_ffff_ffff)
                | (((admissions@[i].1 >> 64) & 3) << 62)) == admissions@[i].0 as u128,
    ensures out == match point {
        Err(error) => Err(error),
        Ok((root, row)) => if root.is_none() && row.is_some() { Err(wrong_root) }
            else {
                match row {
                    Some(bytes) if crate::mount_watermark_codec::decoded_mount_watermark(bytes@).is_none() =>
                        Err(malformed_row),
                    _ => if root != Some(installed) { Err(wrong_root) } else {
                        crate::hosted_mount_id_history::restart_lookup_outcome(
                            crate::hosted_mount_id_history::restart_row_bytes(Ok(row)), namespace, recovered,
                            missing_row, malformed_row, inconsistent_row, missing, revoke_missing)
                    },
                }
            },
    },
{
    let decode = |row: Option<Vec<u8>>| -> (out: Result<Option<(u64,u64)>, String>)
        ensures out == match row {
            None => Ok(None),
            Some(bytes) => match crate::mount_watermark_codec::decoded_mount_watermark(bytes@) {
                Some(value) => Ok(Some(value)),
                None => Err(malformed_row),
            },
        },
    {
        crate::mount_watermark_codec::decode_mount_watermark_observation(Ok(row), malformed_row)
    };
    let (root, value) =
        crate::mount_watermark_codec::decode_rooted_observation(point, wrong_root.clone(), decode)?;
    if !crate::hot_lookup::same_root(root, Some(installed)) {
        return Err(wrong_root);
    }
    let (observed_namespace, observed_sequence) = value.ok_or(missing_row)?;
    if observed_namespace != namespace || observed_sequence != recovered {
        return Err(inconsistent_row);
    }
    Ok(crate::hosted_mount_id_history::cold_mount_publications_refuse_retired_management(
        retired, retired_sequence, observed_sequence, admissions, missing, revoke_missing, stale,
    ))
}

}
