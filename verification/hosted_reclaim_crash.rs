//! The name-selection step of recovering an acknowledged journal through reclaim.
use vstd::prelude::*;
use crate::hosted_volume_reclaim_cleanup::{CleanupError, cleanup_confirmed, promote_locked, sync_published};

use crate::hosted_volume_reclaim_region::{RecoveryArtifact, SwapError, copy_region, install_reclaimed_extent, legacy_region_state, publish_prepared, read_reclaimed_window, select_artifact};

verus! {

pub(crate) enum Image {
    Missing,
    Incomplete,
    Original,
    Rebuilt,
}

pub(crate) enum Cut {
    BuildStaging,
    UnixReplace,
    WindowsDetachOrRestore,
    WindowsInstall,
    ActiveNameSynced,
}

pub(crate) struct Names {
    pub active: Image,
    pub previous: Image,
    pub staging: Image,
}

impl Image {
    pub open spec fn complete(self) -> bool {
        self is Original || self is Rebuilt
    }
}

// Filesystem premises for a *recovered* namespace. For an interrupted
// metadata operation, either endpoint may survive. Detach and install
// are separate operations, and an incomplete staging file can persist.
pub(crate) open spec fn recovered_names(cut: Cut, names: Names) -> bool {
    match cut {
        Cut::BuildStaging => names.active is Original,
        Cut::UnixReplace => names.active.complete(),
        Cut::WindowsDetachOrRestore =>
            names.active is Original || (names.active is Missing && names.previous is Original),
        Cut::WindowsInstall =>
            names.active is Rebuilt || (names.active is Missing && names.previous is Original),
        Cut::ActiveNameSynced => names.active.complete(),
    }
}

pub(crate) open spec fn selected_image(names: Names, selected: RecoveryArtifact) -> Image {
    match selected {
        RecoveryArtifact::Active => names.active,
        RecoveryArtifact::Previous => names.previous,
        RecoveryArtifact::Temporary => names.staging,
        RecoveryArtifact::Create => Image::Missing,
    }
}

/// For each modeled cut, the production selector reaches a complete image.
/// The caller must establish the namespace premises and that both complete
/// images represent the same acknowledged journal and reachable objects.
pub(crate) proof fn select_complete_image(cut: Cut, names: Names, selected: RecoveryArtifact)
    requires recovered_names(cut, names),
        (selected is Active) == !(names.active is Missing),
        (selected is Previous) == (names.active is Missing && !(names.previous is Missing)),
    ensures selected_image(names, selected).complete(),
{
    match cut {
        Cut::BuildStaging | Cut::UnixReplace | Cut::ActiveNameSynced => {
            assert(selected is Active);
        },
        Cut::WindowsDetachOrRestore | Cut::WindowsInstall => {
            if names.active is Missing {
                assert(selected is Previous);
            } else {
                assert(selected is Active);
            }
        },
    }
}

pub(crate) fn select_after_cut(
    Ghost(cut): Ghost<Cut>,
    Ghost(names): Ghost<Names>,
    active: bool,
    previous: bool,
    staging: bool,
) -> (selected: RecoveryArtifact)
    requires recovered_names(cut, names),
        active == !(names.active is Missing),
        previous == (!active && !(names.previous is Missing)),
        staging == (!active && !previous && !(names.staging is Missing)),
    ensures selected_image(names, selected).complete(),
{
    let selected = select_artifact(active, previous, staging);
    proof { select_complete_image(cut, names, selected); }
    selected
}

/// Reduce the recovery obligation to the two durable images, even when
/// compaction changes physical offsets. The recovery certificate is a
/// relation over logical roots and the reachable object bytes.
pub(crate) proof fn preserves_acknowledged_journal<K, J, O>(
    cut: Cut,
    names: Names,
    selected: RecoveryArtifact,
    roots: Map<K, J>,
    objects: O,
    certifies: spec_fn(Image, Map<K, J>, O) -> bool,
)
    requires
        recovered_names(cut, names),
        (selected is Active) == !(names.active is Missing),
        (selected is Previous) == (names.active is Missing && !(names.previous is Missing)),
        certifies(Image::Original, roots, objects),
        certifies(Image::Rebuilt, roots, objects),
    ensures certifies(selected_image(names, selected), roots, objects),
{
    select_complete_image(cut, names, selected);
    match selected_image(names, selected) {
        Image::Original | Image::Rebuilt => {},
        _ => assert(false),
    }
}

/// Existing-canonical open accepts only the active name. During a Windows
/// cut with a detached active name, the predecessor remains the recovery
/// witness even though that entry point must withhold service.
pub(crate) proof fn canonical_open_cut(cut: Cut, names: Names)
    requires recovered_names(cut, names),
    ensures
        !(names.active is Missing) ==> names.active.complete(),
        names.active is Missing ==> names.previous is Original,
{
    match cut {
        Cut::BuildStaging | Cut::UnixReplace | Cut::ActiveNameSynced => {},
        Cut::WindowsDetachOrRestore | Cut::WindowsInstall => {},
    }
}

/// The source and rebuilt containers can have different physical layouts.
/// Replay consumes the logical journal and arena streams, which the copy
/// must preserve byte for byte at their original region addresses.
pub(crate) struct JournalRegions {
    pub journal: Seq<u8>,
    pub arena: Seq<u8>,
}

pub(crate) proof fn certificates_follow_region_copy<Key, Root, Objects>(
    original: JournalRegions,
    rebuilt: JournalRegions,
    roots: Map<Key, Root>,
    objects: Objects,
    recovers: spec_fn(Seq<u8>, Seq<u8>, Map<Key, Root>, Objects) -> bool,
)
    requires
        rebuilt.journal =~= original.journal,
        rebuilt.arena =~= original.arena,
        recovers(original.journal, original.arena, roots, objects),
    ensures recovers(rebuilt.journal, rebuilt.arena, roots, objects),
{
    assert(rebuilt.journal == original.journal);
    assert(rebuilt.arena == original.arena);
}

/// Compose logical region equality with the same artifact choice used by
/// ordinary hosted volume open. An incomplete staging image carries no
/// recovery certificate, so selecting it cannot satisfy this theorem.
pub(crate) proof fn recover_copied_journal<Key, Root, Objects>(
    cut: Cut,
    names: Names,
    selected: RecoveryArtifact,
    original: JournalRegions,
    rebuilt: JournalRegions,
    roots: Map<Key, Root>,
    objects: Objects,
    recovers: spec_fn(Seq<u8>, Seq<u8>, Map<Key, Root>, Objects) -> bool,
)
    requires
        recovered_names(cut, names),
        (selected is Active) == !(names.active is Missing),
        (selected is Previous) == (names.active is Missing && !(names.previous is Missing)),
        rebuilt.journal =~= original.journal,
        rebuilt.arena =~= original.arena,
        recovers(original.journal, original.arena, roots, objects),
    ensures
        match selected_image(names, selected) {
            Image::Original => recovers(original.journal, original.arena, roots, objects),
            Image::Rebuilt => recovers(rebuilt.journal, rebuilt.arena, roots, objects),
            _ => false,
        },
{
    certificates_follow_region_copy(original, rebuilt, roots, objects, recovers);
    select_complete_image(cut, names, selected);
}

/// A reopened file observation binds a media identity to its exact raw bytes.
pub(crate) struct VolumeImage {
    pub identity: int,
    pub bytes: Seq<u8>,
}

pub(crate) struct StableReclaim {
    pub original: VolumeImage,
    pub rebuilt: VolumeImage,
}

pub(crate) open spec fn reopened_selected(
    names: Names,
    selected: RecoveryArtifact,
    stable: StableReclaim,
    reopened: VolumeImage,
) -> bool {
    match selected_image(names, selected) {
        Image::Original => reopened.identity==stable.original.identity
            && reopened.bytes==stable.original.bytes,
        Image::Rebuilt => reopened.identity==stable.rebuilt.identity
            && reopened.bytes==stable.rebuilt.bytes,
        _ => false,
    }
}

/// Connect stable image selection to journal replay. Decode the logical
/// regions from the exact bytes of the opened backing, even though reclaim
/// may change their physical positions.
pub(crate) proof fn recover_reopened_journal<Key, Root, Objects>(
    cut: Cut,
    names: Names,
    selected: RecoveryArtifact,
    stable: StableReclaim,
    reopened: VolumeImage,
    decode: spec_fn(Seq<u8>) -> JournalRegions,
    roots: Map<Key, Root>,
    objects: Objects,
    recovers: spec_fn(Seq<u8>, Seq<u8>, Map<Key, Root>, Objects) -> bool,
)
    requires
        recovered_names(cut, names),
        (selected is Active) == !(names.active is Missing),
        (selected is Previous) == (names.active is Missing && !(names.previous is Missing)),
        reopened_selected(names, selected, stable, reopened),
        decode(stable.rebuilt.bytes).journal == decode(stable.original.bytes).journal,
        decode(stable.rebuilt.bytes).arena == decode(stable.original.bytes).arena,
        recovers(decode(stable.original.bytes).journal, decode(stable.original.bytes).arena, roots, objects),
    ensures
        reopened.identity==stable.original.identity || reopened.identity==stable.rebuilt.identity,
        recovers(decode(reopened.bytes).journal, decode(reopened.bytes).arena, roots, objects),
{
    recover_copied_journal(
        cut,names,selected,decode(stable.original.bytes),decode(stable.rebuilt.bytes),
        roots,objects,recovers,
    );
    match selected_image(names,selected) {
        Image::Original | Image::Rebuilt => {},
        _ => assert(false),
    }
}

/// Acknowledgment supplies both durable-name and committed-byte evidence
/// for the same container selected by the production sync sequence.
pub(crate) fn acknowledge_named_journal<S,E,N,D,Key,Root,Objects>(
    state:S, namespace:N, durable:D,
    Ghost(selected):Ghost<VolumeImage>,
    Ghost(identity):Ghost<spec_fn(S)->int>,
    Ghost(named):Ghost<spec_fn(int)->bool>,
    Ghost(stable_bytes):Ghost<spec_fn(int,Seq<u8>)->bool>,
    Ghost(decode):Ghost<spec_fn(Seq<u8>)->JournalRegions>,
    Ghost(roots):Ghost<Map<Key,Root>>,
    Ghost(objects):Ghost<Objects>,
    Ghost(recovers):Ghost<spec_fn(Seq<u8>,Seq<u8>,Map<Key,Root>,Objects)->bool>,
) -> (out:Result<(),E>)
    where N:FnOnce(S)->Result<S,E>, D:FnOnce(S)->Result<(),E>,
    requires namespace.requires((state,)),
        forall|prepared:S| #[trigger] namespace.ensures((state,),Ok(prepared))
            ==> identity(prepared)==selected.identity && named(identity(prepared))
                && durable.requires((prepared,)),
        forall|prepared:S| #[trigger] durable.ensures((prepared,),Ok(()))
            && identity(prepared)==selected.identity
            ==> stable_bytes(identity(prepared),selected.bytes)
                && recovers(decode(selected.bytes).journal,decode(selected.bytes).arena,roots,objects),
    ensures out.is_ok() ==> named(selected.identity)
        && stable_bytes(selected.identity,selected.bytes)
        && recovers(decode(selected.bytes).journal,decode(selected.bytes).arena,roots,objects),
{
    let out=sync_published(state,namespace,durable);
    proof {
        if let Ok(value)=out {
            assert(value==());
            let prepared=choose|prepared:S| #[trigger] namespace.ensures((state,),Ok(prepared))
                && #[trigger] durable.ensures((prepared,),out);
            assert(identity(prepared)==selected.identity);
        }
    }
    out
}

/// Bind the successful synchronization to the exact handle and its
/// prepublication bytes. A failed namespace operation still carries this
/// evidence because it may have moved the staged file before reporting failure.
pub(crate) fn publish_stable_rebuild<T,E,S,L,P>(
    file:&T, sync:S, lock:L, publish:P,
    Ghost(staged):Ghost<VolumeImage>,
    Ghost(stable_after_sync):Ghost<spec_fn(&T,VolumeImage)->bool>,
) -> (out:Result<(),SwapError<E>>)
    where S:FnOnce(&T)->Result<(),E>, L:FnOnce(&T)->Result<(),E>, P:FnOnce(&T)->Result<(),E>,
    requires sync.requires((file,)), lock.requires((file,)), publish.requires((file,)),
        sync.ensures((file,),Ok(())) ==> stable_after_sync(file,staged),
    ensures
        match out {
            Ok(()) => stable_after_sync(file,staged) && publish.ensures((file,),Ok(())),
            Err(SwapError::Publish(error)) =>
                stable_after_sync(file,staged) && publish.ensures((file,),Err(error)),
            Err(SwapError::Prepare(_)) => true,
        },
{
    publish_prepared(file,sync,lock,publish)
}

/// Recovery can restart while the original remains at its predecessor name.
/// Once an active name is present, only a complete image may occupy it.
pub(crate) open spec fn can_resume(names: Names) -> bool {
    names.active.complete() || (names.active is Missing && names.previous is Original)
}

/// Allowed crash outcomes of recovery itself. The filesystem must preserve
/// the predecessor until an active name is confirmed. Cleanup may remove
/// siblings only after that confirmation.
pub(crate) open spec fn recovery_restart(before: Names, after: Names) -> bool {
    if before.active is Missing {
        (after.active is Missing && after.previous==before.previous)
            || after.active==before.previous
    } else {
        after.active==before.active
    }
}

/// Namespace state after a recovery promotion was interrupted. Unix links
/// without consuming the predecessor. Windows moves the predecessor within
/// the same volume. An interrupted move may preserve the old name or install
/// the active name. These are filesystem contracts to establish for a
/// deployment, including when the system call returns an error after its
/// namespace effect.
pub(crate) enum RecoveryNameOperation {
    UnixLink,
    WindowsMove,
}

pub(crate) open spec fn interrupted_recovery_promotion(
    operation: RecoveryNameOperation, before: Names, after: Names,
) -> bool {
    match operation {
        RecoveryNameOperation::UnixLink =>
            after.previous==before.previous
                && (after.active is Missing || after.active==before.previous),
        RecoveryNameOperation::WindowsMove =>
            (after.previous==before.previous && after.active is Missing)
                || (after.previous is Missing && after.active==before.previous),
    }
}

/// The reopen protocol can retry either native promotion without exhausting
/// its last complete candidate. Cleanup is a later, separately fenced step.
pub(crate) proof fn restart_after_native_promotion(
    operation: RecoveryNameOperation, before: Names, after: Names,
)
    requires before.active is Missing, before.previous is Original,
        interrupted_recovery_promotion(operation,before,after),
    ensures recovery_restart(before,after), can_resume(after),
{
    match operation {
        RecoveryNameOperation::UnixLink => {},
        RecoveryNameOperation::WindowsMove => {},
    }
}

pub(crate) proof fn resume_after_cut(cut: Cut, names: Names)
    requires recovered_names(cut, names),
    ensures can_resume(names),
{
    match cut {
        Cut::BuildStaging | Cut::UnixReplace | Cut::ActiveNameSynced => {},
        Cut::WindowsDetachOrRestore | Cut::WindowsInstall => {},
    }
}

/// A finite sequence of crashes during reopen cannot exhaust the recovery
/// candidates, provided each restart obeys the namespace recovery contract.
pub(crate) proof fn repeated_recovery_preserves_candidate(trace: Seq<Names>)
    requires 0<trace.len(), can_resume(trace[0]),
        forall|i:int| 0<i<trace.len() ==> #[trigger] recovery_restart(trace[i-1],trace[i]),
    ensures can_resume(trace.last()),
    decreases trace.len(),
{
    if trace.len()>1 {
        let prefix=trace.drop_last();
        assert(prefix[0]==trace[0]);
        assert forall|i:int| 0<i<prefix.len() implies
            #[trigger] recovery_restart(prefix[i-1],prefix[i]) by {
            assert(prefix[i-1]==trace[i-1]);
            assert(prefix[i]==trace[i]);
        }
        repeated_recovery_preserves_candidate(prefix);
        let index=trace.len() as int-1;
        assert(recovery_restart(trace[index-1],trace[index]));
        assert(prefix.last()==trace[index-1]);
    }
}

/// The shared selector consumes the restart invariant directly, including
/// when an interrupted promotion left the predecessor as the only candidate.
pub(crate) fn select_during_recovery(
    Ghost(names): Ghost<Names>,active:bool,previous:bool,staging:bool,
) -> (selected:RecoveryArtifact)
    requires can_resume(names),
        active == !(names.active is Missing),
        previous == (!active && !(names.previous is Missing)),
    ensures selected_image(names,selected).complete(),
        (selected is Active) == active,
        (selected is Previous) == (!active && previous),
{
    select_artifact(active,previous,staging)
}

/// At any cut during deletion, each sibling independently survives or is
/// absent. Cleanup is permitted only with a confirmed complete active image.
pub(crate) open spec fn cleanup_cut(confirmed: Names, observed: Names) -> bool {
    confirmed.active.complete()
        && observed.active == confirmed.active
        && (observed.previous == confirmed.previous || observed.previous is Missing)
        && (observed.staging == confirmed.staging || observed.staging is Missing)
}

/// Carry exact backing identity and the acknowledged certificate across
/// either deletion, including a crash between the two directory updates.
pub(crate) proof fn recover_after_cleanup<Key, Root, Objects>(
    confirmed: Names,
    observed: Names,
    stable: StableReclaim,
    reopened: VolumeImage,
    decode: spec_fn(Seq<u8>) -> JournalRegions,
    roots: Map<Key, Root>,
    objects: Objects,
    recovers: spec_fn(Seq<u8>, Seq<u8>, Map<Key, Root>, Objects) -> bool,
)
    requires
        cleanup_cut(confirmed, observed),
        reopened_selected(observed, RecoveryArtifact::Active, stable, reopened),
        decode(stable.rebuilt.bytes).journal == decode(stable.original.bytes).journal,
        decode(stable.rebuilt.bytes).arena == decode(stable.original.bytes).arena,
        recovers(decode(stable.original.bytes).journal, decode(stable.original.bytes).arena, roots, objects),
    ensures
        recovery_restart(confirmed, observed),
        can_resume(observed),
        recovers(decode(reopened.bytes).journal, decode(reopened.bytes).arena, roots, objects),
{
    recover_reopened_journal(
        Cut::ActiveNameSynced, observed, RecoveryArtifact::Active, stable,
        reopened, decode, roots, objects, recovers,
    );
}

/// Discharge the actual cleanup routine's removal precondition with a
/// certificate for the synchronized active file.
pub(crate) fn cleanup_certified<T,E,B,S,A,R,K,Root,Objects>(
    file:&T,before:B,sync:S,after:A,remove:R,
    Ghost(confirmed):Ghost<Names>,Ghost(stable):Ghost<StableReclaim>,Ghost(active):Ghost<VolumeImage>,
    Ghost(decode):Ghost<spec_fn(Seq<u8>)->JournalRegions>,
    Ghost(roots):Ghost<Map<K,Root>>,Ghost(objects):Ghost<Objects>,
    Ghost(recovers):Ghost<spec_fn(Seq<u8>,Seq<u8>,Map<K,Root>,Objects)->bool>,
) -> (out:Result<(),CleanupError<E>>)
    where B:FnOnce(&T)->Result<(),E>, S:FnOnce(&T)->Result<(),E>,
        A:FnOnce(&T)->Result<(),E>, R:FnOnce()->Result<(),E>,
    requires before.requires((file,)), sync.requires((file,)), after.requires((file,)),
        confirmed.active.complete(),
        sync.ensures((file,),Ok(())) && after.ensures((file,),Ok(())) ==>
            reopened_selected(confirmed,RecoveryArtifact::Active,stable,active),
        decode(stable.rebuilt.bytes).journal==decode(stable.original.bytes).journal,
        decode(stable.rebuilt.bytes).arena==decode(stable.original.bytes).arena,
        recovers(decode(stable.original.bytes).journal,decode(stable.original.bytes).arena,roots,objects),
        recovers(decode(active.bytes).journal,decode(active.bytes).arena,roots,objects)
            ==> remove.requires(()),
    ensures !(out matches Err(CleanupError::BeforeRemoval(_))) ==>
        recovers(decode(active.bytes).journal,decode(active.bytes).arena,roots,objects),
{
    proof {
        if sync.ensures((file,),Ok(())) && after.ensures((file,),Ok(())) {
            assert(reopened_selected(confirmed,RecoveryArtifact::Active,stable,active));
            assert(cleanup_cut(confirmed,confirmed));
            recover_after_cleanup(confirmed,confirmed,stable,active,decode,roots,objects,recovers);
            assert(remove.requires(()));
        }
    }
    let result=cleanup_confirmed(file,before,sync,after,remove);
    proof {
        if !(result matches Err(CleanupError::BeforeRemoval(_))) {
            assert(sync.ensures((file,),Ok(())) && after.ensures((file,),Ok(())));
            assert(reopened_selected(confirmed,RecoveryArtifact::Active,stable,active));
            assert(cleanup_cut(confirmed,confirmed));
            recover_after_cleanup(confirmed,confirmed,stable,active,decode,roots,objects,recovers);
        }
    }
    result
}

/// Successful recovery promotion inherits both the observed predecessor
/// identity and the active name binding on the same retained file handle.
pub(crate) fn promote_certified_predecessor<T,E,L,C,P,A>(
    file:T, lock:L, check_source:C, promote:P, check_active:A,
    Ghost(stable):Ghost<VolumeImage>,
    Ghost(view):Ghost<spec_fn(&T)->VolumeImage>,
    Ghost(active_matches):Ghost<spec_fn(&T)->bool>,
) -> (out:Result<T,E>)
    where L:FnOnce(&T)->Result<(),E>, C:FnOnce(&T)->Result<(),E>,
        P:FnOnce(&T)->Result<(),E>, A:FnOnce(&T)->Result<(),E>,
    requires lock.requires((&file,)),
        lock.ensures((&file,),Ok(())) ==> check_source.requires((&file,)),
        lock.ensures((&file,),Ok(())) && view(&file)==stable
            ==> promote.requires((&file,)),
        lock.ensures((&file,),Ok(())) && view(&file)==stable
            && promote.ensures((&file,),Ok(())) ==> check_active.requires((&file,)),
        check_source.ensures((&file,),Ok(())) ==> view(&file).identity==stable.identity
            && view(&file).bytes==stable.bytes,
        check_active.ensures((&file,),Ok(())) ==> active_matches(&file),
    ensures out matches Ok(retained) ==> retained==file && active_matches(&retained)
        && view(&retained).identity==stable.identity && view(&retained).bytes==stable.bytes,
{
    promote_locked(file,lock,check_source,promote,check_active)
}

/// After arbitrarily many interrupted recovery attempts, a successful open
/// still decodes the certificate for the originally acknowledged state.
pub(crate) proof fn recover_journal_after_restarts<Key, Root, Objects>(
    initial_cut: Cut,
    trace: Seq<Names>,
    selected: RecoveryArtifact,
    stable: StableReclaim,
    reopened: VolumeImage,
    decode: spec_fn(Seq<u8>) -> JournalRegions,
    roots: Map<Key, Root>,
    objects: Objects,
    recovers: spec_fn(Seq<u8>, Seq<u8>, Map<Key, Root>, Objects) -> bool,
)
    requires
        0<trace.len(),
        recovered_names(initial_cut,trace[0]),
        forall|i:int| 0<i<trace.len() ==> #[trigger] recovery_restart(trace[i-1],trace[i]),
        (selected is Active) == !(trace.last().active is Missing),
        (selected is Previous) == (trace.last().active is Missing && !(trace.last().previous is Missing)),
        reopened_selected(trace.last(),selected,stable,reopened),
        decode(stable.rebuilt.bytes).journal == decode(stable.original.bytes).journal,
        decode(stable.rebuilt.bytes).arena == decode(stable.original.bytes).arena,
        recovers(decode(stable.original.bytes).journal,decode(stable.original.bytes).arena,roots,objects),
    ensures
        can_resume(trace.last()),
        selected_image(trace.last(),selected).complete(),
        recovers(decode(reopened.bytes).journal,decode(reopened.bytes).arena,roots,objects),
{
    resume_after_cut(initial_cut,trace[0]);
    repeated_recovery_preserves_candidate(trace);
    let names=trace.last();
    certificates_follow_region_copy(
        decode(stable.original.bytes),decode(stable.rebuilt.bytes),roots,objects,recovers,
    );
    if names.active is Missing {
        assert(selected is Previous);
    } else {
        assert(selected is Active);
    }
    match selected_image(names,selected) {
        Image::Original | Image::Rebuilt => {},
        _ => assert(false),
    }
}

/// Carry a successful production sync into recovery after any finite trace
/// of interrupted reopens, with the acknowledged image as its origin.
pub(crate) fn acknowledge_and_recover_journal<S,E,N,D,Name,Region,Key,Root,Objects>(
    state:S, namespace:N, durable:D,
    Ghost(initial_cut):Ghost<Cut>, Ghost(trace):Ghost<Seq<Names>>,
    Ghost(selection):Ghost<RecoveryArtifact>, Ghost(stable):Ghost<StableReclaim>,
    Ghost(reopened):Ghost<VolumeImage>,
    Ghost(identity):Ghost<spec_fn(S)->int>,
    Ghost(named):Ghost<spec_fn(int)->bool>,
    Ghost(stable_bytes):Ghost<spec_fn(int,Seq<u8>)->bool>,
    Ghost(decode_regions):Ghost<spec_fn(Seq<u8>)->Map<Name,Seq<u8>>>,
    Ghost(source):Ghost<Map<Name,Region>>, Ghost(visited):Ghost<Seq<(Name,Region)>>,
    Ghost(bytes_of):Ghost<spec_fn(Region)->Seq<u8>>,
    Ghost(rebuilt_extents):Ghost<Map<Name,Option<(u64,u64)>>>,
    Ghost(journal_region):Ghost<Name>, Ghost(arena_region):Ghost<Name>,
    Ghost(decode):Ghost<spec_fn(Seq<u8>)->JournalRegions>,
    Ghost(roots):Ghost<Map<Key,Root>>,
    Ghost(objects):Ghost<Objects>,
    Ghost(recovers):Ghost<spec_fn(Seq<u8>,Seq<u8>,Map<Key,Root>,Objects)->bool>,
) -> (out:Result<(),E>)
    where N:FnOnce(S)->Result<S,E>, D:FnOnce(S)->Result<(),E>,
    requires namespace.requires((state,)),
        forall|prepared:S| #[trigger] namespace.ensures((state,),Ok(prepared))
            ==> identity(prepared)==stable.original.identity && named(identity(prepared))
                && durable.requires((prepared,)),
        forall|prepared:S| #[trigger] durable.ensures((prepared,),Ok(()))
            && identity(prepared)==stable.original.identity
            ==> stable_bytes(identity(prepared),stable.original.bytes)
                && recovers(
                    decode(stable.original.bytes).journal,decode(stable.original.bytes).arena,roots,objects,
                ),
        0<trace.len(),
        named(stable.original.identity) && stable_bytes(stable.original.identity,stable.original.bytes)
            ==> recovered_names(initial_cut,trace[0]),
        forall|i:int| 0<i<trace.len() ==> #[trigger] recovery_restart(trace[i-1],trace[i]),
        (selection is Active)==!(trace.last().active is Missing),
        (selection is Previous)==(trace.last().active is Missing && !(trace.last().previous is Missing)),
        reopened_selected(trace.last(),selection,stable,reopened),
        decode_regions(stable.original.bytes).contains_key(journal_region),
        decode_regions(stable.original.bytes).contains_key(arena_region),
        visited.to_set()==source.kv_pairs(),
        decode_regions(stable.original.bytes)==region_projection(source,bytes_of),
        rebuilt_extents.dom()==source.dom(),
        forall|row:(Name,Region)| #[trigger] visited.contains(row) ==>
            readback_region(stable.rebuilt.bytes,rebuilt_extents[row.0])==bytes_of(row.1),
        decode_regions(stable.rebuilt.bytes)
            ==rebuilt_extents.map_values(|extent:Option<(u64,u64)>| readback_region(stable.rebuilt.bytes,extent)),
        forall|bytes:Seq<u8>| (bytes==stable.original.bytes || bytes==stable.rebuilt.bytes)
            ==> (#[trigger] decode(bytes)).journal==decode_regions(bytes)[journal_region]
                && decode(bytes).arena==decode_regions(bytes)[arena_region],
    ensures out.is_ok() ==> selected_image(trace.last(),selection).complete()
        && recovers(decode(reopened.bytes).journal,decode(reopened.bytes).arena,roots,objects),
{
    let out=acknowledge_named_journal::<S,E,N,D,Key,Root,Objects>(
        state,namespace,durable,Ghost(stable.original),Ghost(identity),Ghost(named),
        Ghost(stable_bytes),Ghost(decode),Ghost(roots),Ghost(objects),Ghost(recovers),
    );
    proof {
        if out.is_ok() {
            let original=decode_regions(stable.original.bytes);
            let rebuilt=decode_regions(stable.rebuilt.bytes);
            assert forall|name:Name| original.contains_key(name) implies
                #[trigger] rebuilt[name]==#[trigger] original[name] by {
                let row=(name,source[name]);
                assert(source.kv_pairs().contains(row));
                assert(visited.to_set().contains(row));
                assert(visited.contains(row));
            }
            assert(rebuilt =~= original);
            assert(decode(stable.rebuilt.bytes).journal==decode(stable.original.bytes).journal);
            assert(decode(stable.rebuilt.bytes).arena==decode(stable.original.bytes).arena);
            recover_journal_after_restarts(
                initial_cut,trace,selection,stable,reopened,decode,roots,objects,recovers,
            );
        }
    }
    out
}

/// A complete map preserves presence separately from an empty byte stream.
/// The optional WAL and the representation pointer and its selected files
/// are observable inputs of production recovery, in addition to the arena
/// and root journal.
pub(crate) proof fn recovery_certificate_from_complete_region_copy<Name, Key, Root, Objects>(
    original: Map<Name,Seq<u8>>,
    rebuilt: Map<Name,Seq<u8>>,
    roots: Map<Key,Root>,
    objects: Objects,
    recovers: spec_fn(Map<Name,Seq<u8>>,Map<Key,Root>,Objects)->bool,
)
    requires
        rebuilt.dom() =~= original.dom(),
        forall|name:Name| original.contains_key(name) ==>
            #[trigger] rebuilt[name] =~= #[trigger] original[name],
        recovers(original,roots,objects),
    ensures
        rebuilt == original,
        recovers(rebuilt,roots,objects),
{
    assert forall|name:Name| original.contains_key(name) implies
        #[trigger] rebuilt[name] == #[trigger] original[name] by {
        assert(rebuilt[name] =~= original[name]);
    }
    assert(rebuilt =~= original);
}

/// A successful reopen after repeated interruptions restores every logical
/// region in the acknowledged certificate, including optional recovery inputs.
pub(crate) fn select_certified_regions_after_restarts<Name,Key,Root,Objects>(
    Ghost(initial_cut): Ghost<Cut>,
    Ghost(trace): Ghost<Seq<Names>>,
    Ghost(stable): Ghost<StableReclaim>,
    Ghost(active_image): Ghost<VolumeImage>,
    Ghost(previous_image): Ghost<VolumeImage>,
    Ghost(decode): Ghost<spec_fn(Seq<u8>)->Map<Name,Seq<u8>>>,
    Ghost(roots): Ghost<Map<Key,Root>>,
    Ghost(objects): Ghost<Objects>,
    Ghost(recovers): Ghost<spec_fn(Map<Name,Seq<u8>>,Map<Key,Root>,Objects)->bool>,
    active: bool, previous: bool, staging: bool,
) -> (selected: RecoveryArtifact)
    requires
        0<trace.len(),
        recovered_names(initial_cut,trace[0]),
        forall|i:int| 0<i<trace.len() ==> #[trigger] recovery_restart(trace[i-1],trace[i]),
        active == !(trace.last().active is Missing),
        previous == (!active && !(trace.last().previous is Missing)),
        active ==> reopened_selected(trace.last(),RecoveryArtifact::Active,stable,active_image),
        previous ==> reopened_selected(trace.last(),RecoveryArtifact::Previous,stable,previous_image),
        decode(stable.rebuilt.bytes).dom() =~= decode(stable.original.bytes).dom(),
        forall|name:Name| decode(stable.original.bytes).contains_key(name) ==>
            #[trigger] decode(stable.rebuilt.bytes)[name] =~= #[trigger] decode(stable.original.bytes)[name],
        recovers(decode(stable.original.bytes),roots,objects),
    ensures
        selected is Active || selected is Previous,
        selected is Active ==> decode(active_image.bytes)==decode(stable.original.bytes)
            && recovers(decode(active_image.bytes),roots,objects),
        selected is Previous ==> decode(previous_image.bytes)==decode(stable.original.bytes)
            && recovers(decode(previous_image.bytes),roots,objects),
{
    proof {
        resume_after_cut(initial_cut,trace[0]);
        repeated_recovery_preserves_candidate(trace);
        recovery_certificate_from_complete_region_copy(
            decode(stable.original.bytes),decode(stable.rebuilt.bytes),roots,objects,recovers,
        );
    }
    let selected=select_during_recovery(Ghost(trace.last()),active,previous,staging);
    proof {
        match selected {
            RecoveryArtifact::Active | RecoveryArtifact::Previous => {
                match selected_image(trace.last(),selected) {
                    Image::Original | Image::Rebuilt => {},
                    _ => assert(false),
                }
            },
            _ => assert(false),
        }
    }
    selected
}

/// An indexed read of one recovered legacy extent transfers the certified
/// logical bytes from the rebuilt image into the supplied read window.
fn read_reclaimed_window_from_media<M:crate::hosted_volume_reclaim_region::ExtentInput>(
    media:&M, physical:u64, length:u64, offset:u64, end:u64, buffer:&mut [u8],
    Ghost(copied):Ghost<Seq<u8>>,
) -> (out:Result<(),crate::hosted_volume_reclaim_region::CopyExtentError<M::Error>>)
    requires
        0<length, offset<=end<=length, old(buffer).len()==end as int-offset,
        physical as int+length<=media.image().len(),
        copied==media.image().subrange(physical as int,physical as int+length),
    ensures out.is_ok() ==> final(buffer)@==copied.subrange(offset as int,end as int),
{
    use crate::hosted_volume_reclaim_region::{Extent, read_extent};
    let ghost original=buffer@;
    let out=read_extent(media,0,length,physical,offset,end,buffer);
    proof {
        if out.is_ok() {
            let rows=Map::<u64,Extent>::empty().insert(0,Extent{
                logical_end:length,physical_offset:physical,
            });
            read_reclaimed_window(rows,media.image(),copied,physical,length,offset,end,original);
        }
    }
    out
}

/// Feed the sequential recovery cursor from the certified rebuilt extent.
fn read_reclaimed_at_recovery_cursor<M:crate::hosted_volume_reclaim_region::ExtentInput>(
    media:&M,physical:u64,length:u64,cursor:&mut u64,buffer:&mut [u8],
    Ghost(copied):Ghost<Seq<u8>>,
) -> (out:Result<usize,()>)
    requires 0<length,
        *old(cursor) as int+old(buffer).len()<=length,
        physical as int+length<=media.image().len(),
        copied==media.image().subrange(physical as int,physical as int+length),
    ensures out matches Ok(count) ==> count==old(buffer).len()
        && *final(cursor) as int==*old(cursor) as int+count
        && final(buffer)@==copied.subrange(*old(cursor) as int,*final(cursor) as int),
        out.is_err() ==> *final(cursor)==*old(cursor),
{
    let start=*cursor;
    let count=buffer.len();
    let end=start+count as u64;
    let result=read_reclaimed_window_from_media(media,physical,length,start,end,buffer,Ghost(copied));
    if result.is_err() { return Err(()); }
    let consume=|offset:u64| -> (out:Result<usize,()>)
        ensures out==if offset==start {Ok(count)} else {Err(())},
    {
        if offset==start { Ok(count) } else { Err(()) }
    };
    let out=crate::hosted_volume_read_cursor::read(cursor,consume,|| ());
    if let Ok(n)=out {
        assert(consume.ensures((start,),Ok(n)));
        assert(n==count);
        assert(*cursor==end);
    }
    out
}

/// Read a journal and arena range through the rebuilt image's exact
/// certified extent for each region. Both reads use the same selected media.
fn read_reclaimed_journal_and_arena<M:crate::hosted_volume_reclaim_region::ExtentInput>(
    media:&M, journal:(u64,u64,u64,u64), arena:(u64,u64,u64,u64),
    journal_out:&mut [u8], arena_out:&mut [u8],
    Ghost(bytes):Ghost<JournalRegions>,
) -> (out:Result<(),crate::hosted_volume_reclaim_region::CopyExtentError<M::Error>>)
    requires
        0<journal.1, journal.2<=journal.3<=journal.1,
        old(journal_out).len()==journal.3 as int-journal.2,
        journal.0 as int+journal.1<=media.image().len(),
        bytes.journal==media.image().subrange(journal.0 as int,journal.0 as int+journal.1),
        0<arena.1, arena.2<=arena.3<=arena.1,
        old(arena_out).len()==arena.3 as int-arena.2,
        arena.0 as int+arena.1<=media.image().len(),
        bytes.arena==media.image().subrange(arena.0 as int,arena.0 as int+arena.1),
    ensures out.is_ok() ==>
        final(journal_out)@==bytes.journal.subrange(journal.2 as int,journal.3 as int)
            && final(arena_out)@==bytes.arena.subrange(arena.2 as int,arena.3 as int),
{
    read_reclaimed_window_from_media(media,journal.0,journal.1,journal.2,journal.3,
        journal_out,Ghost(bytes.journal))?;
    read_reclaimed_window_from_media(media,arena.0,arena.1,arena.2,arena.3,
        arena_out,Ghost(bytes.arena))
}

/// Consume the actual production overlay fold with a certified ordered
/// selection. A byte is read from the final covering extent or retained
/// from the already reconstructed base and zero-fill layers.
fn read_recovered_overlay<M:crate::hosted_volume_reclaim_region::ExtentInput>(
    media:&M,rows:&[crate::hosted_volume_reclaim_region::ReadExtent],
    offset:u64,end:u64,buffer:&mut [u8],
) -> (out:Result<(),crate::hosted_volume_reclaim_region::CopyExtentError<M::Error>>)
    requires offset<=end, end as int-offset<=old(buffer).len(),
        forall|i:int| 0<=i<rows.len() ==> (#[trigger] rows@[i]).start<=rows@[i].stop
            && rows@[i].physical as int+rows@[i].stop-rows@[i].start<=media.image().len(),
    ensures out.is_ok() ==> forall|at:int| 0<=at<end as int-offset ==>
        #[trigger] final(buffer)@[at] == crate::hosted_volume_reclaim_region::overlay_byte_at(
            media.image(),rows@,rows.len() as nat,old(buffer)@[at],offset as int+at),
{
    use crate::hosted_volume_reclaim_region::{apply_overlay,painted_byte_matches_layers};
    let ghost base=buffer@;
    let out=apply_overlay(media,rows,offset,end,buffer);
    proof {
        if out.is_ok() {
            assert forall|at:int| 0<=at<end as int-offset implies
                #[trigger] buffer@[at]==crate::hosted_volume_reclaim_region::overlay_byte_at(
                    media.image(),rows@,rows.len() as nat,base[at],offset as int+at) by {
                painted_byte_matches_layers(media.image(),rows@,rows.len() as nat,base,offset,end,at);
            }
        }
    }
    out
}

/// For a faithful bounded map scan, the native overlay reader returns the
/// same bytes as if it applied every intersecting extent in the full map.
fn read_complete_recovered_overlay<M:crate::hosted_volume_reclaim_region::ExtentInput>(
    media:&M, selected:&[crate::hosted_volume_reclaim_region::ReadExtent],
    offset:u64,end:u64,buffer:&mut [u8],
    Ghost(rows):Ghost<Seq<crate::hosted_volume_reclaim_region::ReadExtent>>,
    Ghost(previous):Ghost<int>, Ghost(first):Ghost<u64>,
) -> (out:Result<(),crate::hosted_volume_reclaim_region::CopyExtentError<M::Error>>)
    requires offset<end, end as int-offset<=old(buffer).len(),
        -1<=previous<rows.len(),
        previous>=0 ==> rows[previous].start<=offset,
        forall|i:int| previous<i<rows.len() ==> (#[trigger] rows[i]).start>offset,
        forall|i:int,j:int| 0<=i<j<rows.len() ==> (#[trigger] rows[i]).stop<=(#[trigger] rows[j]).start,
        first==if previous>=0 && rows[previous].stop>offset {rows[previous].start} else {offset},
        selected@==rows.filter(|row:crate::hosted_volume_reclaim_region::ReadExtent| first<=row.start<end)
            .filter(|row:crate::hosted_volume_reclaim_region::ReadExtent| row.start<end && row.stop>offset),
        forall|i:int| 0<=i<selected.len() ==> (#[trigger] selected@[i]).start<=selected@[i].stop
            && selected@[i].physical as int+selected@[i].stop-selected@[i].start<=media.image().len(),
    ensures out.is_ok() ==> forall|at:int| 0<=at<end as int-offset ==>
        #[trigger] final(buffer)@[at] == ({
            let all=rows.filter(|row:crate::hosted_volume_reclaim_region::ReadExtent| row.start<end && row.stop>offset);
            crate::hosted_volume_reclaim_region::overlay_byte_at(
                media.image(),all,all.len() as nat,old(buffer)@[at],offset as int+at)
        }),
{
    proof {
        crate::hosted_volume_reclaim_region::complete_overlap_selection(rows,offset,end,previous,first);
    }
    read_recovered_overlay(media,selected,offset,end,buffer)
}

/// The native page and child-bound checks justify skipping an entire branch
/// for the selected base window, including after a logical truncation.
fn pruned_page_has_no_visible_child<R:Copy>(
    root:Option<R>,offset:u64,end:u64,base_limit:u64,
    parent:(u8,u64,u64,u64),child:(u8,u64,u64,u64),
) -> (out:Option<bool>)
    requires child.1<child.2,
    ensures out==Some(false) ==> exists|stop:u64|
        offset<stop<=end && stop<=base_limit && (stop==end || stop==base_limit)
            && !crate::hosted_paged_checkpoint_wire::ranges_intersect(child.1,child.2,offset,stop),
{
    use crate::hosted_paged_checkpoint_wire::{child_summary_matches,page_range_intersects};
    let (_,stop)=crate::hosted_volume_reclaim_region::paged_base_window(root,offset,end,base_limit)?;
    if !child_summary_matches(parent,child) { return None; }
    let visit=page_range_intersects(parent.1,parent.2,offset,stop);
    proof {
        if !visit {
            assert(!crate::hosted_paged_checkpoint_wire::ranges_intersect(child.1,child.2,offset,stop));
        }
    }
    Some(visit)
}

/// Copy one checked paged entry into the visible base window while preserving
/// bytes past the recovered truncation boundary.
fn read_visible_paged_entry<M:crate::hosted_volume_reclaim_region::ExtentInput,R:Copy>(
    media:&M,root:Option<R>,offset:u64,end:u64,base_limit:u64,
    entry:crate::hosted_volume_reclaim_region::ReadExtent,buffer:&mut [u8],
) -> (out:Result<(),crate::hosted_volume_reclaim_region::CopyExtentError<M::Error>>)
    requires offset<=end, end as int-offset<=old(buffer).len(),
        entry.start<=entry.stop,
        entry.physical as int+entry.stop-entry.start<=media.image().len(),
    ensures out.is_ok() ==> forall|at:int| 0<=at<end as int-offset ==>
        #[trigger] final(buffer)@[at] == (
            if root.is_some() && offset as int+at<base_limit
                && entry.start<=offset as int+at<entry.stop
            {media.image()[entry.physical as int+offset+at-entry.start]}
            else {old(buffer)@[at]}),
{
    use crate::hosted_volume_reclaim_region::{paged_base_window,read_extent,ReadExtent,painted_byte_matches_layers};
    let Some((_,base_end))=paged_base_window(root,offset,end,base_limit) else {return Ok(());};
    let stop=if entry.stop<base_end {entry.stop} else {base_end};
    let ghost initial=buffer@;
    let result=read_extent(media,entry.start,stop,entry.physical,offset,end,buffer);
    proof {
        if result.is_ok() {
            if stop<=entry.start {
                assert(buffer@==initial);
            } else {
                let clipped=ReadExtent{start:entry.start,stop,physical:entry.physical};
                let rows=seq![clipped];
                assert forall|at:int| 0<=at<end as int-offset implies
                    #[trigger] buffer@[at] == (
                        if root.is_some() && offset as int+at<base_limit
                            && entry.start<=offset as int+at<entry.stop
                        {media.image()[entry.physical as int+offset+at-entry.start]}
                        else {initial[at]}) by {
                    painted_byte_matches_layers(media.image(),rows,1,initial,offset,end,at);
                }
            }
        }
    }
    result
}

/// Compose the production copy decision and destination extent with full
/// readback from the stable rebuilt image for one visited region.
pub(crate) fn readback_copied_region<K,S,E,C>(
    key:&K, source:&S, length:u64, copy:C,
    Ghost(original):Ghost<Seq<u8>>, Ghost(rebuilt):Ghost<Seq<u8>>,
) -> (out:Result<Option<(u64,u64)>,E>)
    where C:FnOnce(&K,&S,u64)->Result<u64,E>,
    requires original.len()==length,
        length!=0 ==> copy.requires((key,source,length)),
        forall|at:u64| #[trigger] copy.ensures((key,source,length),Ok(at))
            ==> at as int+length<=rebuilt.len()
                && original==rebuilt.subrange(at as int,at as int+length),
    ensures match out {
        Ok(extent)=>readback_region(rebuilt,extent)==original,
        Err(_)=>true,
    },
{
    let out=copy_region(key,source,length,copy);
    if let Ok(Some((width,at)))=out {
        let mut region=legacy_region_state::<()>(0,std::collections::BTreeMap::new());
        install_reclaimed_extent(&mut region,width,at);
        proof {
            let before=Seq::new(width as nat,|_:int| 0u8);
            read_reclaimed_window(region.extents@,rebuilt,original,at,width,0,width,before);
            assert(original.subrange(0,width as int) =~= original);
        }
    } else {
        proof {
            if out==Ok(None) { assert(original =~= Seq::<u8>::empty()); }
        }
    }
    out
}

/// Reconstruct the same logical bytes through the native first-write
/// recovery installer from the record's decoded payload span.
pub(crate) fn first_replay_readback(
    length:u64,physical:u64,Ghost(image):Ghost<Seq<u8>>,
) -> (installed:bool)
    requires 0<length, physical as int+length<=image.len(),
    ensures installed ==> readback_region(image,Some((length,physical)))
        ==image.subrange(physical as int,physical as int+length),
        installed,
{
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    let mut region=legacy_region_state::<()>(0,std::collections::BTreeMap::new());
    let installed=crate::hosted_volume_region_create::install_first_recovered_extent(
        &mut region,0,length,physical,
    );
    proof {
        assert(installed);
        read_reclaimed_window(
            region.extents@,image,image.subrange(physical as int,physical as int+length),
            physical,length,0,length,Seq::new(length as nat,|_:int| 0u8),
        );
        assert(image.subrange(physical as int,physical as int+length).subrange(0,length as int)
            =~= image.subrange(physical as int,physical as int+length));
    }
    installed
}

/// A decoded legacy checkpoint row for a rebuilt region denotes exactly
/// the written singleton extent, or the empty region advertised by its name.
pub(crate) proof fn reclaimed_legacy_row_matches_installed_extent(
    bytes:Seq<u8>, at:usize, next:usize, name:Seq<u8>,
    length:u64, physical:u64, rows:Map<u64,crate::hosted_volume_reclaim_region::Extent>,
)
    requires
        crate::hosted_volume_region_create::snapshot_region_matches(bytes,at,next,name,length,rows),
        ({
            let start=at as int;
            let name_len=vstd::bytes::spec_u16_from_le_bytes(bytes.subrange(start,start+2));
            let shape=start+2+name_len;
            &&& shape+12<=bytes.len()
            &&& vstd::bytes::spec_u32_from_le_bytes(bytes.subrange(shape+8,shape+12))
                ==(if length==0 {0u32} else {1u32})
            &&& length>0 ==> crate::hosted_volume_region_create::extent_row(bytes,shape+12)
                == (0u64,length,physical)
        }),
    ensures rows==if length==0 { Map::empty() } else {
        Map::empty().insert(0,crate::hosted_volume_reclaim_region::Extent{
            logical_end:length,physical_offset:physical,
        })
    },
{
    use crate::hosted_volume_region_create::extent_row;
    use crate::hosted_volume_reclaim_region::Extent;
    let start=at as int;
    let name_len=vstd::bytes::spec_u16_from_le_bytes(bytes.subrange(start,start+2));
    let shape=start+2+name_len;
    let count=vstd::bytes::spec_u32_from_le_bytes(bytes.subrange(shape+8,shape+12));
    assert(crate::hosted_volume_region_create::snapshot_region_matches(bytes,at,next,name,length,rows));
    if length==0 {
        assert(count==0);
        assert(rows =~= Map::<u64,Extent>::empty());
    } else {
        assert(count==1);
        assert(0<=0< count);
        assert(extent_row(bytes,shape+12+24*0)==(0u64,length,physical));
        assert(rows.contains_key(0));
        assert forall|key:u64| #[trigger] rows.contains_key(key) implies key==0 by {
            let index=choose|index:int| 0<=index<1
                && (#[trigger] extent_row(bytes,shape+12+24*index)).0==key;
            assert(index==0);
        }
        assert(rows =~= Map::<u64,Extent>::empty().insert(0,Extent{
            logical_end:length,physical_offset:physical,
        }));
    }
}

/// Decode an empty region or read a copied extent at logical offset zero.
pub(crate) open spec fn readback_region(image:Seq<u8>,extent:Option<(u64,u64)>) -> Seq<u8> {
    match extent {
        None=>Seq::empty(),
        Some((width,at))=>crate::hosted_volume_reclaim_region::paint_extent(
            image,Seq::new(width as nat,|_:int| 0u8),0,width,at,0,width,
        ),
    }
}

/// Map state after the first count entries of a successful reclaim copy.
pub(crate) open spec fn copied_region_prefix<Name>(
    source: Map<Name,Seq<u8>>, entries: Seq<Name>, count: nat,
) -> Map<Name,Seq<u8>>
    recommends count <= entries.len(),
    decreases count,
{
    if count == 0 {
        Map::empty()
    } else {
        let name=entries[(count-1) as int];
        copied_region_prefix(source,entries,(count-1) as nat).insert(name,source[name])
    }
}

/// Creating and copying a visited region adds precisely that entry. Empty
/// source regions remain present and retain their empty contents.
pub(crate) proof fn copied_prefix_covers_visited_regions<Name>(
    source: Map<Name,Seq<u8>>, entries: Seq<Name>, count: nat,
)
    requires count<=entries.len(),
        forall|i:int| 0<=i<count ==> source.contains_key(#[trigger] entries[i]),
    ensures
        forall|name:Name| #[trigger] copied_region_prefix(source,entries,count).contains_key(name)
            <==> exists|i:int| 0<=i<count && #[trigger] entries[i]==name,
        forall|name:Name| #[trigger] copied_region_prefix(source,entries,count).contains_key(name)
            ==> copied_region_prefix(source,entries,count)[name]==source[name],
    decreases count,
{
    if count>0 {
        let n=(count-1) as nat;
        let last=entries[n as int];
        copied_prefix_covers_visited_regions(source,entries,n);
        let previous=copied_region_prefix(source,entries,n);
        let current=copied_region_prefix(source,entries,count);
        assert(current==previous.insert(last,source[last]));
        assert forall|name:Name| #[trigger] current.contains_key(name)
            <==> exists|i:int| 0<=i<count && #[trigger] entries[i]==name by {
            if current.contains_key(name) {
                if name==last {
                    assert(exists|i:int| 0<=i<count && #[trigger] entries[i]==name);
                } else {
                    assert(previous.contains_key(name));
                    let i=choose|i:int| 0<=i<n && #[trigger] entries[i]==name;
                    assert(0<=i<count && entries[i]==name);
                }
            } else if exists|i:int| 0<=i<count && #[trigger] entries[i]==name {
                let i=choose|i:int| 0<=i<count && #[trigger] entries[i]==name;
                if i==n { assert(name==last); }
                else { assert(previous.contains_key(name)); }
                assert(false);
            }
        }
        assert forall|name:Name| #[trigger] current.contains_key(name)
            implies current[name]==source[name] by {
            if name!=last {
                assert(previous.contains_key(name));
                assert(previous[name]==source[name]);
            }
        }
    }
}

pub(crate) proof fn complete_visit_copies_region_map<Name>(
    source: Map<Name,Seq<u8>>, entries: Seq<Name>,
)
    requires
        forall|i:int| 0<=i<entries.len() ==> source.contains_key(#[trigger] entries[i]),
        forall|name:Name| #[trigger] source.contains_key(name)
            ==> exists|i:int| 0<=i<entries.len() && #[trigger] entries[i]==name,
    ensures copied_region_prefix(source,entries,entries.len())==source,
{
    copied_prefix_covers_visited_regions(source,entries,entries.len());
    assert(copied_region_prefix(source,entries,entries.len()) =~= source);
}

/// Project exactly the engine-visible source region bytes, independently
/// of their physical layout in either container.
pub(crate) open spec fn region_projection<K,V>(
    rows:Map<K,V>, bytes:spec_fn(V)->Seq<u8>,
) -> Map<K,Seq<u8>> {
    rows.map_values(bytes)
}

/// Use the actual successful visitor trace to establish exact logical-image
/// coverage. The remaining native obligation is that the rebuilt container
/// projects the successful visits at their original region names.
pub(crate) proof fn visited_regions_reconstruct_source<K,V>(
    source:Map<K,V>, visited:Seq<(K,V)>, bytes:spec_fn(V)->Seq<u8>,
)
    requires visited.to_set()==source.kv_pairs(),
    ensures copied_region_prefix(
        region_projection(source,bytes),visited.map_values(|row:(K,V)| row.0),visited.len(),
    ) == region_projection(source,bytes),
{
    let names=visited.map_values(|row:(K,V)| row.0);
    let projected=region_projection(source,bytes);
    assert forall|i:int| 0<=i<names.len()
        implies projected.contains_key(#[trigger] names[i]) by {
        let row=visited[i];
        assert(visited.contains(row));
        assert(visited.to_set().contains(row));
        assert(source.kv_pairs().contains(row));
        assert(source.contains_key(row.0));
    }
    assert forall|name:K| #[trigger] projected.contains_key(name)
        implies exists|i:int| 0<=i<names.len() && #[trigger] names[i]==name by {
        let row=(name,source[name]);
        assert(source.kv_pairs().contains(row));
        assert(visited.to_set().contains(row));
        assert(visited.contains(row));
        let i=choose|i:int| 0<=i<visited.len() && #[trigger] visited[i]==row;
        assert(0<=i<names.len() && names[i]==name);
    }
    complete_visit_copies_region_map(projected,names);
}

}
