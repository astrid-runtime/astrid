//! Principal-scoped cache probes, duplicate miss positions and content traversal handoff.
use crate::{ObjectId, ObjectRecord, batch_slots as slots, child_range};
use std::sync::Arc;
use vstd::prelude::*;

verus! {

/// Allow the first recovery entry to survive a retry without granting a second.
fn retry_cannot_enter_recovery_twice(owner:&u64,id:ObjectId) -> (out:Result<Option<()>,u8>)
    ensures out == Err(1u8),
{
    use crate::read_admission::{Attempt,RecoveryScope,read_until_current};
    let probe = |scope:RecoveryScope,_:&u64,_:ObjectId|
        -> (out:Result<(RecoveryScope,Option<()>),u8>)
        ensures out == Ok((scope,None)),
    { Ok((scope,None)) };
    let read = |mut scope:RecoveryScope,_:&u64,_:ObjectId|
        -> (out:Result<(RecoveryScope,Attempt<()>),u8>)
        ensures if scope.entered() { out == Err(1u8) }
            else { out matches Ok((next,Attempt::Retry)) && next.entered() },
    {
        if scope.try_enter() { Ok((scope,Attempt::Retry)) } else { Err(1u8) }
    };
    let initial = RecoveryScope::new();
    read_until_current(owner,id,initial,probe,read)
}

/// A stale placement must take a new snapshot before its record can be returned.
fn retry_refreshes_the_captured_generation(
    owner:&u64,id:ObjectId,stale:u64,fresh:u64,record:ObjectId,
) -> (out:Result<Option<ObjectId>,u8>)
    requires stale != fresh,
    ensures out == Ok(Some(record)),
{
    use crate::read_admission::{Attempt,read_until_current};
    let probe = |s:u64,p:&u64,key:ObjectId| -> (out:Result<(u64,Option<ObjectId>),u8>)
        requires p == owner,key == id,
        ensures out == Ok((s,None)),
    { Ok((s,None)) };
    let read = |s:u64,p:&u64,key:ObjectId| -> (out:Result<(u64,Attempt<ObjectId>),u8>)
        requires p == owner,key == id,
        ensures out == if s == fresh {Ok((fresh,Attempt::Found(record)))} else {Ok((fresh,Attempt::Retry))},
    {
        if s == fresh {Ok((fresh,Attempt::Found(record)))} else {Ok((fresh,Attempt::Retry))}
    };
    let out = read_until_current(owner,id,stale,probe,read);
    proof {
        if out != Ok(Some(record)) {
            match out {
                Ok(Some(object)) => {
                    assert forall|before:u64,after:u64| !#[trigger]
                        probe.ensures((before,owner,id),Ok((after,Some(object)))) by {}
                    assert forall|before:u64,after:u64| !#[trigger]
                        read.ensures((before,owner,id),Ok((after,Attempt::Found(object)))) by {}
                },
                Ok(None) => {
                    assert forall|before:u64,after:u64| !#[trigger]
                        read.ensures((before,owner,id),Ok((after,Attempt::Missing))) by {}
                },
                Err(error) => {
                    assert forall|before:u64| !#[trigger]
                        read.ensures((before,owner,id),Err(error)) by {}
                    assert forall|before:u64| !#[trigger]
                        probe.ensures((before,owner,id),Err(error)) by {}
                },
            }
            assert(false);
        }
    }
    out
}

type PendingRow = (u64,ObjectId,ObjectRecord);

/// Reject a stale pending copy and return only the record from the fresh guarded view.
fn recapture_pending_after_generation_change<D>(
    owner:&u64,id:ObjectId,stale:u64,fresh:u64,
    older:&std::collections::BTreeMap<ObjectId,crate::overlay_object::Object<Arc<ObjectRecord>,crate::ArenaLocation,D>>,
    newer:&std::collections::BTreeMap<ObjectId,crate::overlay_object::Object<Arc<ObjectRecord>,crate::ArenaLocation,D>>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    members:&std::collections::BTreeMap<ObjectId,u64>,
) -> (out:Result<Option<(u64,ObjectId,ObjectRecord)>,u8>)
    requires stale != fresh,
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::std_specs::btree::btree_map_inv(older),vstd::std_specs::btree::btree_map_inv(newer),
        vstd::std_specs::btree::btree_map_inv(index),vstd::std_specs::btree::btree_map_inv(members),
        older@.contains_key(id),newer@.contains_key(id),
    ensures out matches Ok(Some((p,k,record))) ==>
        p == *owner && k == id && record.same_contents(&*newer@[id].record),
{
    use crate::read_admission::{Attempt,read_until_current};
    let probe = |generation:u64,p:&u64,key:ObjectId| -> (out:Result<(u64,Option<PendingRow>),u8>)
        requires p == owner,key == id,
        ensures out == Ok((generation,None)),
    { Ok((generation,None)) };
    let read = |generation:u64,p:&u64,key:ObjectId| -> (out:Result<(u64,Attempt<PendingRow>),u8>)
        requires p == owner,key == id,
        ensures out matches Ok((_,Attempt::Found((who,k,record)))) ==>
            generation == fresh && who == *owner && k == id && record.same_contents(&*newer@[id].record),
            generation != fresh ==> out == Ok((fresh,Attempt::Retry)),
    {
        let attempt = pending_attempt_preserves_owned_record(p,key,generation,fresh,
            if generation == fresh {newer} else {older},index,members,index)?;
        Ok((fresh,attempt))
    };
    let out = read_until_current(owner,id,stale,probe,read);
    proof {
        if let Ok(Some(row)) = &out {
            assert forall|before:u64,after:u64| !#[trigger]
                probe.ensures((before,owner,id),Ok((after,Some(*row)))) by {}
            let (before,after_probe,after_read,steps) = choose|before:u64,after_probe:u64,after_read:u64,steps:Seq<(u64,u64)>|
                probe.ensures((before,owner,id),Ok((after_probe,None)))
                && crate::read_admission::retry_trace(owner,id,stale,before,probe,read,steps)
                && read.ensures((after_probe,owner,id),Ok((after_read,Attempt::Found(*row))));
            assert(read.ensures((after_probe,owner,id),Ok((after_read,Attempt::Found(*row)))));
            assert(after_probe == fresh);
            assert(before == fresh);
            assert(steps.len() > 0);
        }
    }
    out
}

/// A cache hit preserves the supplied record and cannot bypass lifecycle recovery.
fn cached_read<T>(observed:u8,recovery:Result<(),u8>,cached:T) -> (out:Result<T,u8>)
    ensures out == match observed {
        crate::read_admission::LIFECYCLE_USABLE => Ok(cached),
        crate::read_admission::LIFECYCLE_CLOSED => Err(255u8),
        _ => match recovery { Ok(()) => Ok(cached), Err(error) => Err(error) },
    },
{
    let recover = || -> (out:Result<(),u8>) ensures out == recovery, { recovery };
    let probe = || -> (out:T) ensures out == cached, { cached };
    crate::read_admission::with_usable_cache(observed,255u8,recover,probe)
}

/// The production gate passes the caller's keys unchanged to the admitted cache probe.
fn keyed_cache_read<P:Copy,T,F>(owner:P,id:ObjectId,observed:u8,recovery:Result<(),u8>,probe:F,
    expected:Ghost<spec_fn(P,ObjectId)->Option<T>>) -> (out:Result<Option<T>,u8>)
    where F:FnOnce(&P,ObjectId)->Option<T>,
    requires forall|p:&P,k:ObjectId| #[trigger] probe.requires((p,k)),
        forall|p:&P,k:ObjectId,r:Option<T>| #[trigger] probe.ensures((p,k),r) ==> r == (expected@)(*p,k),
    ensures out == match observed {
        crate::read_admission::LIFECYCLE_USABLE => Ok((expected@)(owner,id)),
        crate::read_admission::LIFECYCLE_CLOSED => Err(255u8),
        _ => match recovery { Ok(()) => Ok((expected@)(owner,id)), Err(error) => Err(error) },
    },
{
    let recover = || -> (out:Result<(),u8>) ensures out == recovery, { recovery };
    crate::read_admission::probe_object(observed,255u8,&owner,id,recover,probe)
}

/// A ready cache hit reaches the durable owned result at the same owner and ID.
fn cached_owned_record<P:Copy,F>(
    owner:P,id:ObjectId,observed:u8,recovery:Result<(),u8>,probe:F,
    expected:Ghost<spec_fn(P,ObjectId)->Option<Arc<ObjectRecord>>>,
) -> (out:Result<Option<ObjectRecord>,u8>)
    where F:FnOnce(&P,ObjectId)->Option<Arc<ObjectRecord>>,
    requires forall|p:&P,k:ObjectId| #[trigger] probe.requires((p,k)),
        forall|p:&P,k:ObjectId,r:Option<Arc<ObjectRecord>>|
            #[trigger] probe.ensures((p,k),r) ==> r == (expected@)(*p,k),
    ensures match observed {
        crate::read_admission::LIFECYCLE_CLOSED => out == Err(255u8),
        _ => if observed != crate::read_admission::LIFECYCLE_USABLE && recovery is Err {
            out == Err(recovery.unwrap_err())
        } else {
            match (expected@)(owner,id) {
                Some(shared) => out matches Ok(Some(owned)) && owned.same_contents(&*shared),
                None => out == Ok(None),
            }
        },
    },
{
    let selected = keyed_cache_read(owner,id,observed,recovery,probe,expected);
    crate::read_admission::owned_read(selected)
}

fn publish_one<P,F,I>(owner:&P,ids:&[ObjectId],id:ObjectId,loaded:ObjectRecord,probe:F,insert:I,
    cache:Ghost<spec_fn(P,ObjectId)->Option<Arc<ObjectRecord>>>)
    -> (out:Vec<Option<Arc<ObjectRecord>>>)
    where F:Fn(&P,ObjectId)->Option<Arc<ObjectRecord>>,
        I:FnOnce(&P,ObjectId,ObjectRecord)->Arc<ObjectRecord>,
    requires vstd::laws_cmp::obeys_cmp::<ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        forall|key:ObjectId| #[trigger] probe.requires((owner,key)),
        forall|key:ObjectId,row:Option<Arc<ObjectRecord>>| #[trigger] probe.ensures((owner,key),row) ==> row == (cache@)(*owner,key),
        insert.requires((owner,id,loaded)),
    ensures out.len() == ids.len(), exists|kept:Arc<ObjectRecord>| #[trigger] insert.ensures((owner,id,loaded),kept)
        && forall|i:int| 0 <= i < ids.len() ==> #[trigger] out@[i] ==
            if ids@[i] == id && (cache@)(*owner,id).is_none() { Some(kept) } else { (cache@)(*owner,ids@[i]) },
{
    let mut batch = slots::prepare(owner,ids,probe);
    let ghost before = batch.records@;
    let ghost missing = batch.missing@;
    assert forall|j:int| #[trigger] slots::waiting(missing,id,j) implies j < batch.records.len() by {}
    slots::publish(&mut batch,owner,id,loaded,insert);
    proof {
        let kept = choose|kept:Arc<ObjectRecord>| #[trigger] insert.ensures((owner,id,loaded),kept)
            && forall|j:int| 0 <= j < before.len() ==> #[trigger] batch.records@[j] ==
                if slots::waiting(missing,id,j) { Some(kept) } else { before[j] };
        assert forall|j:int| 0 <= j < ids.len() implies #[trigger] batch.records@[j] ==
            if ids@[j] == id && (cache@)(*owner,id).is_none() { Some(kept) } else { (cache@)(*owner,ids@[j]) } by {
            assert(probe.ensures((owner,ids@[j]),before[j]));
            if slots::waiting(missing,id,j) { assert(ids@[j] == id); }
        }
    }
    batch.records
}

/// Join the two generation checks used on either side of the unlocked read.
fn projection_batch_permit(captured:u64,reader:u64,current:u64)
    -> (out:Option<slots::BatchPublication>)
    ensures out.is_some() == (captured == reader && reader == current),
        out matches Some(permit) ==> permit.generation() == captured
            && permit.generation() == reader && permit.generation() == current,
{
    slots::BatchRead::begin(captured,reader)?.confirm(current)
}

/// A competing generation or a missing object cannot publish a stale load.
fn readmission<P:Copy>(owner:P,key:ObjectId,observed:u64,current:u64,indexed:Option<ObjectId>,
    pending:Option<ObjectId>,loaded:ObjectRecord) -> (out:Option<(P,ObjectId,ObjectRecord)>)
    ensures out == if observed == current && (indexed == Some(key) || pending == Some(key)) {
        Some((owner,key,loaded))
    } else { None },
{
    let present = |id:ObjectId| -> (found:bool) ensures found == (indexed == Some(id) || pending == Some(id)) {
        (match indexed {Some(k) => k.same(&id),None => false}) ||
        (match pending {Some(k) => k.same(&id),None => false})
    };
    let publish = |p:&P,id:ObjectId,r:ObjectRecord| -> (row:(P,ObjectId,ObjectRecord)) ensures row == (*p,id,r) { (*p,id,r) };
    crate::read_admission::retain(&owner,key,observed,current,loaded,present,publish)
}

/// Revalidate against the guarded maps before publishing the exact owner, key and body.
fn indexed_readmission<P:Copy,L,W>(
    owner:P,key:ObjectId,observed:u64,current:u64,index:&std::collections::BTreeMap<ObjectId,L>,
    pending:&std::collections::BTreeMap<ObjectId,W>,loaded:ObjectRecord,
) -> (out:Option<(P,ObjectId,ObjectRecord)>)
    requires vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::std_specs::btree::btree_map_inv(index),vstd::std_specs::btree::btree_map_inv(pending),
    ensures out == if observed == current && (index@.contains_key(key) || pending@.contains_key(key)) {
        Some((owner,key,loaded))
    } else { None },
{
    let publish = |p:&P,id:ObjectId,r:ObjectRecord| -> (row:(P,ObjectId,ObjectRecord))
        ensures row == (*p,id,r), { (*p,id,r) };
    crate::read_admission::retain_indexed(&owner,key,(observed,current),loaded,index,pending,publish)
}

/// A snapshot with both sources offers the WAL body even if the arena reader
/// changed generation or would fail. A stale publication of either body retries.
fn snapshot<P:Copy>(principal:P,id:ObjectId,generation:u64,reader_generation:u64,current:u64,
    pending:Option<ObjectRecord>,location:Option<crate::ArenaLocation>,disk:ObjectRecord,
    disk_error:Option<u8>,membership:bool)
    -> (out:Result<crate::read_admission::Attempt<(P,ObjectId,ObjectRecord)>,u8>)
    ensures ({
        let retained = |r:ObjectRecord| if generation == current && membership {
            Ok(crate::read_admission::Attempt::Found((principal,id,r)))
        } else { Ok(crate::read_admission::Attempt::Retry) };
        out == match pending {
            Some(r) => retained(r),
            None => if location.is_none() {Ok(crate::read_admission::Attempt::Missing)}
                else if generation != reader_generation {Ok(crate::read_admission::Attempt::Retry)}
                else if let Some(e) = disk_error {Err(e)}
                else {retained(disk)},
        }
    }),
{
    use crate::read_admission;
    let read = |g:u64,key:ObjectId,loc:crate::ArenaLocation| -> (result:Result<Option<ObjectRecord>,u8>)
        requires g == generation && key == id && Some(loc) == location,
        ensures result == if g != reader_generation { Ok(None) }
            else if let Some(e) = disk_error { Err(e) } else { Ok(Some(disk)) },
    {
        let reader = read_admission::Reader {file:reader_generation,generation:reader_generation};
        reader.read(g,key,loc,|file:&u64,requested:ObjectId,placement:crate::ArenaLocation| -> (out:Result<ObjectRecord,u8>)
            requires *file == reader_generation && requested == id && Some(placement) == location,
            ensures out == (if let Some(e) = disk_error {Err(e)} else {Ok(disk)}),
            {if let Some(e) = disk_error {Err(e)} else {Ok(disk)}})
    };
    let keep = |p:&P,key:ObjectId,g:u64,r:ObjectRecord| -> (result:Result<Option<(P,ObjectId,ObjectRecord)>,u8>)
        ensures result == if g == current && membership {Ok(Some((*p,key,r)))} else {Ok(None)},
    {
        let present = |_:ObjectId| -> (yes:bool) ensures yes == membership {membership};
        let insert = |q:&P,k:ObjectId,loaded:ObjectRecord| -> (row:(P,ObjectId,ObjectRecord))
            ensures row == (*q,k,loaded) {(*q,k,loaded)};
        Ok(read_admission::retain(p,key,g,current,r,present,insert))
    };
    read_admission::attempt_snapshot(
        &principal, crate::ReadSnapshot {id,generation,pending,location},read,keep,
    )
}

fn positional_reader(file:u64,observed:u64,opened:u64,id:ObjectId,at:crate::ArenaLocation,fail:bool) {
    let r = crate::read_admission::Reader {file,generation:opened};
    let probe = |f:&u64,k:ObjectId,l:crate::ArenaLocation| -> (out:Result<(u64,ObjectId,crate::ArenaLocation),(u64,ObjectId)>)
        ensures out == (if fail {Err((*f,k))} else {Ok((*f,k,l))}),
    { if fail {Err((*f,k))} else {Ok((*f,k,l))} };
    let out = r.read(observed,id,at,probe);
    assert(out == (if observed != opened {Ok(None)} else if fail {Err((file,id))} else {Ok(Some((file,id,at)))}));
}

fn single_object_attempt_uses_the_captured_entry(
    id: ObjectId, before: u64, observed: u64, capture_fails: bool,
) -> (out: Result<(u64, ObjectId), u8>)
    ensures out == if capture_fails { Err(1u8) } else { Ok((observed, id)) },
{
    crate::read_admission::with_object_snapshot(
        id, before,
        |state: u64, requested: ObjectId| -> (captured: Result<(u64, ObjectId), u8>)
            requires state == before,
            ensures captured == if capture_fails { Err(1u8) } else { Ok((observed, requested)) },
        { if capture_fails { Err(1u8) } else { Ok((observed, requested)) } },
        |after: u64, entry: ObjectId| -> (read: Result<(u64, ObjectId), u8>)
            ensures read == Ok((after, entry)),
        { Ok((after, entry)) },
    )
}

/// Read both maps under the captured generation before admission.
fn indexed_snapshot<D>(owner:u64,id:ObjectId,generation:u64,reader_generation:u64,current:u64,
    pending:&std::collections::BTreeMap<ObjectId,crate::overlay_object::Object<Arc<ObjectRecord>,crate::ArenaLocation,D>>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,disk:ObjectRecord,member:bool)
    requires vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::std_specs::btree::btree_map_inv(pending),vstd::std_specs::btree::btree_map_inv(index),
{
    use crate::read_admission::Attempt;
    let s = crate::overlay_object::read_snapshot(pending,index,generation,id);
    assert(s.location == (if index@.contains_key(id) {Some(index@[id])} else {None}));
    let result = snapshot(owner,s.id,s.generation,reader_generation,current,s.pending,s.location,disk,None,member);
    if pending.contains_key(&id) {
        if generation == current && member {
            assert(result matches Ok(Attempt::Found((p,k,r))) && p == owner && k == id && r.same_contents(&*pending@[id].record));
        } else {assert(result == Ok(Attempt::Retry));}
    } else if !index.contains_key(&id) {assert(result == Ok(Attempt::Missing));}
    else if reader_generation != generation || current != generation || !member {assert(result == Ok(Attempt::Retry));}
    else {assert(result == Ok(Attempt::Found((owner,id,disk))));}
}

/// A captured pending record wins over the arena and is released only
/// after retention rechecks the current generation and indexed membership.
pub(super) fn pending_attempt_preserves_owned_record<D>(
    owner:&u64, id:ObjectId, generation:u64, current:u64,
    pending:&std::collections::BTreeMap<ObjectId,crate::overlay_object::Object<Arc<ObjectRecord>,crate::ArenaLocation,D>>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    current_pending:&std::collections::BTreeMap<ObjectId,u64>,
    current_index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
) -> (out:Result<crate::read_admission::Attempt<(u64,ObjectId,ObjectRecord)>,u8>)
    requires vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::std_specs::btree::btree_map_inv(pending),vstd::std_specs::btree::btree_map_inv(index),
        vstd::std_specs::btree::btree_map_inv(current_pending),vstd::std_specs::btree::btree_map_inv(current_index),
        pending@.contains_key(id),
    ensures
        (generation != current || (!current_pending@.contains_key(id) && !current_index@.contains_key(id)))
            ==> out == Ok(crate::read_admission::Attempt::Retry),
        out matches Ok(crate::read_admission::Attempt::Found((p,k,record))) ==>
            generation == current && (current_pending@.contains_key(id) || current_index@.contains_key(id)) &&
            p == *owner && k == id && record.same_contents(&*pending@[id].record),
{
    use crate::read_admission;
    let snapshot = read_admission::capture_guarded(Ok::<_,u8>((pending,index,generation)),id,
        |view:(&std::collections::BTreeMap<ObjectId,crate::overlay_object::Object<Arc<ObjectRecord>,crate::ArenaLocation,D>>,
            &std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,u64),requested:ObjectId|
            -> (s:crate::overlay_object::ReadSnapshot<ObjectId,crate::ArenaLocation>)
            requires view == (pending,index,generation), requested == id,
            ensures s.id == id && s.generation == generation
                && s.location == (if index@.contains_key(id) {Some(index@[id])} else {None})
                && (s.pending matches Some(r) && r.same_contents(&*pending@[id].record)),
        { crate::overlay_object::read_snapshot(view.0,view.1,view.2,requested) },
    )?;
    let no_disk = |_:u64,_:ObjectId,_:crate::ArenaLocation| -> (out:Result<Option<ObjectRecord>,u8>)
        ensures out == Err(1u8), { Err(1u8) };
    let retain = |owner:&u64,key:ObjectId,sampled:u64,record:ObjectRecord|
        -> (out:Result<Option<(u64,ObjectId,ObjectRecord)>,u8>)
        ensures if sampled == current && (current_pending@.contains_key(key) || current_index@.contains_key(key)) {
            out matches Ok(Some((p,k,owned))) && p == *owner && k == key && owned.same_contents(&record)
        } else { out == Ok(None) },
    {
        let kept = read_admission::retain_guarded(Ok::<_,u8>(current),owner,key,sampled,record,
            |observed:u64,p:&u64,id:ObjectId,generation:u64,r:ObjectRecord|
                -> (out:Option<(u64,ObjectId,Arc<ObjectRecord>)>)
                requires observed == current,
                ensures out.is_some() == (generation == current
                    && (current_pending@.contains_key(id) || current_index@.contains_key(id))),
                    out matches Some(row) ==> row.0 == *p && row.1 == id && *row.2 == r,
            {
                read_admission::retain_indexed(p,id,(generation,observed),r,current_index,current_pending,
                    |owner:&u64,key:ObjectId,record:ObjectRecord| -> (out:(u64,ObjectId,Arc<ObjectRecord>))
                        ensures out.0 == *owner && out.1 == key && *out.2 == record,
                    { (*owner,key,Arc::new(record)) },
                )
            },
        )?;
        match kept {
            Some((owner,key,shared)) => match read_admission::owned_read::<u8>(Ok(Some(shared))) {
                Ok(Some(owned)) => Ok(Some((owner,key,owned))),
                _ => Err(2u8),
            },
            None => Ok(None),
        }
    };
    assert(snapshot.pending is Some);
    let ghost captured = snapshot.pending.unwrap();
    let ghost placement = snapshot.location;
    let out = read_admission::attempt_snapshot(owner,snapshot,no_disk,retain);
    proof {
        if generation != current || (!current_pending@.contains_key(id) && !current_index@.contains_key(id)) {
            assert forall|r:ObjectRecord,e:u8| !#[trigger] retain.ensures((owner,id,generation,r),Err(e)) by {}
            assert(out == Ok(read_admission::Attempt::Retry));
        }
        if let Ok(read_admission::Attempt::Found(result)) = &out {
            let record = choose|r:ObjectRecord|
                #[trigger] read_admission::offered(id,generation,Some(captured),placement,no_disk,r) &&
                retain.ensures((owner,id,generation,r),Ok(Some(*result)));
            assert(record == captured);
            assert(result.2.same_contents(&captured));
            assert(captured.same_contents(&*pending@[id].record));
            assert(result.2.same_contents(&*pending@[id].record)) by {
                let old = pending@[id].record;
                assert forall|i:int| 0 <= i < result.2.contents().3.len() implies
                    (#[trigger] result.2.contents().3[i]).fields() == old.contents().3[i].fields() by {
                    assert(result.2.contents().3[i].fields() == captured.contents().3[i].fields());
                    assert(captured.contents().3[i].fields() == old.contents().3[i].fields());
                }
            }
        }
    }
    out
}

/// Bind the indexed attempt and its owned result to the authenticated media frame.
pub(super) fn indexed_attempt_preserves_authenticated_record<M,H,I>(
    owner: &u64, id: ObjectId, generation: u64, loc: crate::ArenaLocation,
    reader: &crate::read_admission::Reader<M>, format: crate::indexed_frame::Format,
    hash: H, identify: I,
) -> (out:Result<crate::read_admission::Attempt<ObjectRecord>,crate::indexed_frame::SingleError<M::Error>>)
    where M:crate::positional_read::Media,
        H:FnOnce([u8;8],u64,&[u8])->[u8;32], I:FnOnce(&ObjectRecord)->[u8;32],
    requires forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
    ensures
        reader.generation != generation ==> out == Ok(crate::read_admission::Attempt::Retry),
        out matches Ok(crate::read_admission::Attempt::Found(owned)) ==> exists|record:ObjectRecord, bytes:Vec<u8>|
            #[trigger] owned.same_contents(&record) &&
            #[trigger] crate::verified_record::record_at(bytes@,40,format.scheme,record) &&
            bytes@ == reader.file.image().subrange(loc.offset as int+52,loc.offset as int+52+loc.payload_len) &&
            (exists|digest:[u8;32]| #[trigger] identify.ensures((&record,),digest) && digest@ == id.digest()),
{
    use crate::{indexed_frame, read_admission, positional_read};
    let read = |sample:u64,key:ObjectId,at:crate::ArenaLocation|
        -> (out:Result<Option<ObjectRecord>,indexed_frame::SingleError<M::Error>>)
        ensures reader.generation != sample ==> out == Ok(None),
            out matches Ok(Some(record)) ==> (exists|bytes:Vec<u8>|
                #[trigger] crate::verified_record::record_at(bytes@,40,format.scheme,record) &&
                bytes@ == reader.file.image().subrange(at.offset as int+52,at.offset as int+52+at.payload_len))
                && (exists|digest:[u8;32]| #[trigger] identify.ensures((&record,),digest) && digest@ == key.digest()),
    {
        indexed_frame::read_current(reader,sample,at,key,format,hash,identify)
    };
    let retain = |_:&u64, _:ObjectId, _:u64, record:ObjectRecord|
        -> (out:Result<Option<ObjectRecord>,indexed_frame::SingleError<M::Error>>)
        ensures out matches Ok(Some(owned)) && owned.same_contents(&record),
    {
        read_admission::owned_read(Ok(Some(std::sync::Arc::new(record))))
    };
    read_admission::attempt_snapshot(
        owner, crate::ReadSnapshot {id,generation,pending:None,location:Some(loc)},read,retain,
    )
}

type CapturedEntry = crate::ReadSnapshot<ObjectId, crate::ArenaLocation>;
type CapturedEntryError<E> = crate::indexed_frame::SingleError<E>;

/// Read the authenticated frame at the location selected by the captured index.
pub(super) fn captured_index_selects_the_authenticated_record<D,M,H,I>(
    owner: &u64, id: ObjectId, generation: u64,
    pending: &std::collections::BTreeMap<ObjectId,
        crate::overlay_object::Object<Arc<ObjectRecord>,crate::ArenaLocation,D>>,
    index: &std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    reader: &crate::read_admission::Reader<M>, format: crate::indexed_frame::Format,
    hash: H, identify: I,
) -> (out: Result<crate::read_admission::Attempt<ObjectRecord>,crate::indexed_frame::SingleError<M::Error>>)
    where M:crate::positional_read::Media,
        H:FnOnce([u8;8],u64,&[u8])->[u8;32], I:FnOnce(&ObjectRecord)->[u8;32],
    requires
        vstd::laws_cmp::obeys_cmp::<ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::std_specs::btree::btree_map_inv(pending), vstd::std_specs::btree::btree_map_inv(index),
        !pending@.contains_key(id),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
    ensures
        !index@.contains_key(id) ==> out == Ok(crate::read_admission::Attempt::Missing),
        index@.contains_key(id) && reader.generation != generation
            ==> out == Ok(crate::read_admission::Attempt::Retry),
        out matches Ok(crate::read_admission::Attempt::Found(owned)) ==> index@.contains_key(id)
            && reader.generation == generation
            && exists|record:ObjectRecord, bytes:Vec<u8>|
                #[trigger] owned.same_contents(&record)
                && #[trigger] crate::verified_record::record_at(bytes@,40,format.scheme,record)
                && bytes@ == reader.file.image().subrange(index@[id].offset as int+52,
                    index@[id].offset as int+52+index@[id].payload_len)
                && (exists|digest:[u8;32]| #[trigger] identify.ensures((&record,),digest)
                    && digest@ == id.digest()),
{
    use crate::read_admission::{Attempt, with_object_snapshot};
    with_object_snapshot(
        id, generation,
        |sample: u64, requested: ObjectId| -> (captured: Result<(u64,CapturedEntry),CapturedEntryError<M::Error>>)
            requires sample == generation, requested == id,
            ensures captured matches Ok((after,s)) && after == generation
                && s.id == id && s.generation == generation && s.pending.is_none()
                && s.location == index@.get(id),
        {
            Ok((sample,crate::overlay_object::read_snapshot(pending,index,sample,requested)))
        },
        |after: u64, entry: CapturedEntry| -> (result: Result<Attempt<ObjectRecord>,CapturedEntryError<M::Error>>)
            requires after == generation, entry.id == id, entry.generation == generation,
                entry.pending.is_none(), entry.location == index@.get(id),
            ensures
                !index@.contains_key(id) ==> result == Ok(Attempt::Missing),
                index@.contains_key(id) && reader.generation != generation ==> result == Ok(Attempt::Retry),
                result matches Ok(Attempt::Found(owned)) ==> index@.contains_key(id)
                    && reader.generation == generation
                    && exists|record:ObjectRecord, bytes:Vec<u8>|
                        #[trigger] owned.same_contents(&record)
                        && #[trigger] crate::verified_record::record_at(bytes@,40,format.scheme,record)
                        && bytes@ == reader.file.image().subrange(index@[id].offset as int+52,
                            index@[id].offset as int+52+index@[id].payload_len)
                        && (exists|digest:[u8;32]| #[trigger] identify.ensures((&record,),digest)
                            && digest@ == id.digest()),
        {
            let Some(location) = entry.location else { return Ok(Attempt::Missing); };
            let result = indexed_attempt_preserves_authenticated_record(
                owner,entry.id,entry.generation,location,reader,format,hash,identify,
            );
            if let Ok(Attempt::Found(_)) = &result {
                assert(reader.generation == generation);
            }
            result
        },
    )
}

/// After the reader advances, authenticate bytes from the freshly sampled index location.
fn recapture_indexed_after_generation_change<D,M,H,I>(
    owner:&u64,id:ObjectId,stale:u64,
    pending:&std::collections::BTreeMap<ObjectId,
        crate::overlay_object::Object<Arc<ObjectRecord>,crate::ArenaLocation,D>>,
    older:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    newer:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    reader:&crate::read_admission::Reader<M>,format:crate::indexed_frame::Format,hash:H,identify:I,
) -> (out:Result<Option<ObjectRecord>,CapturedEntryError<M::Error>>)
    where M:crate::positional_read::Media,
        H:FnOnce([u8;8],u64,&[u8])->[u8;32]+Copy,I:FnOnce(&ObjectRecord)->[u8;32]+Copy,
    requires stale != reader.generation,
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::std_specs::btree::btree_map_inv(pending),vstd::std_specs::btree::btree_map_inv(older),
        vstd::std_specs::btree::btree_map_inv(newer),
        !pending@.contains_key(id),older@.contains_key(id),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out matches Ok(Some(owned)) ==> newer@.contains_key(id)
        && exists|record:ObjectRecord,bytes:Vec<u8>|
            #[trigger] owned.same_contents(&record)
            && #[trigger] crate::verified_record::record_at(bytes@,40,format.scheme,record)
            && bytes@ == reader.file.image().subrange(newer@[id].offset as int+52,
                newer@[id].offset as int+52+newer@[id].payload_len)
            && (exists|digest:[u8;32]| #[trigger] identify.ensures((&record,),digest)
                && digest@ == id.digest()),
{
    use crate::read_admission::{Attempt,read_until_current,retry_trace};
    let fresh = reader.generation();
    let probe = |generation:u64,p:&u64,key:ObjectId|
        -> (out:Result<(u64,Option<ObjectRecord>),CapturedEntryError<M::Error>>)
        requires p == owner,key == id,
        ensures out == Ok((generation,None)),
    { Ok((generation,None)) };
    let read = |generation:u64,p:&u64,key:ObjectId|
        -> (out:Result<(u64,Attempt<ObjectRecord>),CapturedEntryError<M::Error>>)
        requires p == owner,key == id,
        ensures generation != fresh ==> out == Ok((fresh,Attempt::Retry)),
            out matches Ok((_,Attempt::Found(owned))) ==> generation == fresh && newer@.contains_key(id)
                && exists|record:ObjectRecord,bytes:Vec<u8>|
                    #[trigger] owned.same_contents(&record)
                    && #[trigger] crate::verified_record::record_at(bytes@,40,format.scheme,record)
                    && bytes@ == reader.file.image().subrange(newer@[id].offset as int+52,
                        newer@[id].offset as int+52+newer@[id].payload_len)
                    && (exists|digest:[u8;32]| #[trigger] identify.ensures((&record,),digest)
                        && digest@ == id.digest()),
    {
        let placement = if generation == fresh {newer} else {older};
        let attempt = captured_index_selects_the_authenticated_record(
            p,key,generation,pending,placement,reader,format,hash,identify,
        )?;
        Ok((fresh,attempt))
    };
    let out = read_until_current(owner,id,stale,probe,read);
    proof {
        if let Ok(Some(owned)) = &out {
            assert forall|before:u64,after:u64| !#[trigger]
                probe.ensures((before,owner,id),Ok((after,Some(*owned)))) by {}
            let (before,sampled,after,steps) = choose|before:u64,sampled:u64,after:u64,steps:Seq<(u64,u64)>|
                probe.ensures((before,owner,id),Ok((sampled,None)))
                && retry_trace(owner,id,stale,before,probe,read,steps)
                && read.ensures((sampled,owner,id),Ok((after,Attempt::Found(*owned))));
            assert(read.ensures((sampled,owner,id),Ok((after,Attempt::Found(*owned)))));
            assert(sampled == fresh && before == fresh && steps.len() > 0);
        }
    }
    out
}

/// Follow an actual confirmed frame through both warm-cache gates. A reference-free
/// record requires no fallible reference allocation, so admission is an equivalence.
fn published<P:Ord+Copy>(owner:P,commit:&crate::read_admission::PublishedCommitPayload,current:u64,
    roots:&std::collections::BTreeMap<P,crate::RootState>,index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    checksum:[u8;32],scheme:crate::root_wire::Scheme,derived:[u8;32])
    -> (out:Option<(P,ObjectId,ObjectRecord)>)
    requires vstd::std_specs::btree::btree_map_inv(roots),vstd::std_specs::btree::btree_map_inv(index),
        vstd::laws_cmp::obeys_cmp::<P>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<P>(),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        crate::verified_record::leaf_body((*commit.payload)@,40),
    ensures ({
        let b = (*commit.payload)@;
        let id = commit.root.commit;
        &&& out.is_some() == (b.len() == commit.location.payload_len && checksum == commit.location.checksum &&
            crate::verified_record::tag(b,0,scheme) && id.digest() == b.subrange(8,40) && derived@ == id.digest() &&
            commit.arena_generation == current && roots@.contains_key(owner) && roots@[owner] == commit.root &&
            index@.contains_key(id) && index@[id] == commit.location)
        &&& out matches Some((p,key,r)) ==> p == owner && key == id && crate::verified_record::record_at(b,40,scheme,r)
    }),
{
    let hash = |_:u64,_:&[u8]| -> (sum:[u8;32]) ensures sum == checksum {checksum};
    let confirm = |b:&[u8],key:ObjectId| -> (out:Option<ObjectRecord>)
        requires crate::verified_record::leaf_body(b@,40),
        ensures out.is_some() == (crate::verified_record::tag(b@,0,scheme) && key.digest() == b@.subrange(8,40) &&
            derived@ == key.digest()), out matches Some(r) ==> crate::verified_record::record_at(b@,40,scheme,r),
    {
        let name = |_:&ObjectRecord| -> (v:[u8;32]) ensures v == derived {derived};
        crate::verified_record::confirmed(b,scheme,key,name).ok()
    };
    let candidate = commit.prepare(hash,confirm)?;
    let offer = |p:&P,key:ObjectId,r:ObjectRecord| -> (row:(P,ObjectId,ObjectRecord))
        ensures row == (*p,key,r) {(*p,key,r)};
    candidate.warm(&owner,current,roots,index,offer)
}

/// Read the newly installed physical record through a real principal partition.
fn resident_lookup(owner:u64,requester:u64,stored:ObjectId,request:ObjectId,record:Arc<ObjectRecord>,
    tick:u64,projection:u64) -> (out:Option<Arc<ObjectRecord>>)
    requires vstd::laws_cmp::obeys_cmp::<Arc<u64>>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_cmp::obeys_cmp::<(u64,ObjectId)>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
        vstd::std_specs::cmp::borrowed_key_ordering_matches::<Arc<u64>,u64>(),
    ensures out == if requester == owner && request == stored {Some(record)} else {None},
{
    use std::collections::{BTreeMap,BTreeSet};
    use crate::resident::{self,Partition,PrincipalEntry};
    let mut objects = BTreeMap::new();
    let mut partitions = BTreeMap::new();
    let mut entries = BTreeMap::new();
    let mut global = BTreeSet::new();
    let mut local = BTreeSet::new();
    let mut clock = tick;
    resident::install(&mut objects,stored,record,17,tick,owner);
    entries.insert(stored,PrincipalEntry {last_access:tick,projections:projection});
    global.insert((tick,stored)); local.insert((tick,stored));
    let key = Arc::new(owner);
    partitions.insert(Arc::clone(&key),Partition {entries,lru:local,charged_bytes:17});
    let peer = Arc::new(if owner == 0 {1u64} else {0u64});
    let other = Partition {entries:BTreeMap::new(),lru:BTreeSet::new(),charged_bytes:0};
    let ghost peer_before = other;
    partitions.insert(Arc::clone(&peer),other);
    assert(*peer != owner);
    assert(partitions@.contains_key(peer) && partitions@[peer] == peer_before);
    let ghost original_global = global@;
    let ghost original_local = partitions@[key].lru@;
    let check = |p:&u64| requires *p == requester, { };
    assert(partitions@.contains_key(key) && *key == owner && partitions@[key].entries@.contains_key(stored));
    if requester == owner && stored.same(&request) {assert(resident::member(partitions@,requester,request));}
    let out = resident::visit(&requester,request,&mut partitions,&mut objects,&mut clock,&mut global,check);
    assert(objects@[stored].record == record);
    if requester != *peer {
        assert(partitions@[peer] == peer_before);
    } else {
        assert(partitions@[peer].entries@ == peer_before.entries@);
    }
    let partition = partitions.get(&key).unwrap();
    assert(partition.charged_bytes == 17 && partition.entries@[stored].projections == projection);
    if requester == owner && stored.same(&request) {
        assert(global@ == original_global.remove((tick,stored)).insert((clock,stored)));
        assert(partition.lru@ == original_local.remove((tick,stored)).insert((clock,stored)));
        assert(objects@[stored].last_access == clock);
    } else {
        assert(global@ == original_global && partition.lru@ == original_local);
    }
    assert(clock == if requester == owner && request == stored {resident::next(tick)} else {tick});
    out
}

/// Demotion retains a sole member and leaves larger sets shared.
fn cache_demotion_keeps_the_remaining_member(
    shared:&std::collections::BTreeSet<Arc<u64>>, survivor:Arc<u64>,
) -> (out:Option<[Option<Arc<u64>>;3]>)
    requires vstd::std_specs::btree::btree_set_inv(shared),
        vstd::laws_cmp::obeys_cmp::<Arc<u64>>(), shared@.contains(survivor),
    ensures if shared@.len() == 1 {
        out matches Some(slots) && slots@[0] == Some(survivor)
    } else { out.is_none() },
{
    crate::resident::inline_after_removal(shared)
}

/// Retiring one cache member leaves the other principals attached.
fn shared_membership_retirement_preserves_peers(
    shared:&mut std::collections::BTreeSet<Arc<u64>>, retired:&u64, peer:Arc<u64>,
)
    requires vstd::std_specs::btree::btree_set_inv(old(shared)),
        vstd::laws_cmp::obeys_cmp::<Arc<u64>>(),vstd::laws_cmp::obeys_cmp::<&u64>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<Arc<u64>>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<&u64>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        vstd::std_specs::cmp::borrowed_key_ordering_matches::<Arc<u64>,u64>(),
        old(shared)@.contains(peer), *peer != *retired,
    ensures final(shared)@.contains(peer),
        forall|member:Arc<u64>| #[trigger] final(shared)@.contains(member) ==> *member != *retired,
{
    crate::resident::remove_shared_member(shared,retired);
}

/// Promotion keeps every old principal and excludes a distinct outsider.
fn promoted_members_preserve_existing_principals(
    first:Arc<u64>,second:Arc<u64>,third:Arc<u64>,new:Arc<u64>,outsider:Arc<u64>,
) -> (out:std::collections::BTreeSet<Arc<u64>>)
    requires vstd::laws_cmp::obeys_cmp::<Arc<u64>>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<Arc<u64>>(),
        outsider != first && outsider != second && outsider != third && outsider != new,
    ensures out@.contains(first),out@.contains(second),out@.contains(third),out@.contains(new),
        !out@.contains(outsider),
{
    let slots = [Some(Arc::clone(&first)),Some(Arc::clone(&second)),Some(Arc::clone(&third))];
    crate::resident::promote_members(slots,new)
}

/// An inline removal never modifies a different principal's slot.
fn inline_retirement_preserves_unrelated_slots(
    slots:[Option<Arc<u64>>;3],retired:&u64,
) -> (out:[Option<Arc<u64>>;3])
    ensures forall|i:int| 0 <= i < 3 && (#[trigger] slots@[i] matches Some(peer) &&
        *peer != *retired) ==> out@[i] == slots@[i],
{
    let compare = |stored:&u64,requested:&u64| -> (same:bool)
        ensures same == (*stored == *requested),
    { *stored == *requested };
    let out = crate::resident::remove_inline_member(slots,retired,compare);
    proof {
        if out@ != slots@ {
            let (index,selected) = choose|i:int,s:&u64| #![trigger slots@[i], compare.ensures((s,retired),true)]
                0 <= i < 3 && (slots@[i] matches Some(member) && *member == *s &&
                compare.ensures((s,retired),true) && out@ == slots@.update(i,None));
            assert(*selected == *retired);
        }
    }
    out
}

/// A peer and a vacant slot before a member are skipped during removal.
fn inline_retirement_selects_only_the_requested_slot(
    retired:Arc<u64>,peer:Arc<u64>,
) -> (out:Option<usize>)
    requires *retired != *peer,
    ensures out matches Some(index) ==> index == 2usize,
{
    let slots = [Some(Arc::clone(&peer)),None,Some(Arc::clone(&retired))];
    let compare = |stored:&u64,requested:&u64| -> (same:bool)
        ensures same == (*stored == *requested),
    { *stored == *requested };
    let out = crate::resident::inline_member(&slots,&*retired,compare);
    assert(slots@[0] == Some(peer));
    assert(slots@[1].is_none());
    assert(slots@[2] == Some(retired));
    proof {
        if let Some(index) = out {
            let selected = choose|s:&u64| slots@[index as int] matches Some(member) &&
                *member == *s && #[trigger] compare.ensures((s,&*retired),true);
            assert(*selected == *retired);
            assert(index != 0 && index != 1);
        }
    }
    out
}

/// A hole created by removal cannot hide a later duplicate.
fn inline_membership_does_not_duplicate_after_removal(
    principal:Arc<u64>, other:Arc<u64>,
) -> (result:crate::resident::InlineInsert)
    ensures result is AlreadyPresent,
{
    let slots = [None, Some(Arc::clone(&other)), Some(Arc::clone(&principal))];
    let compare = |old:&Arc<u64>,requested:&Arc<u64>| -> (same:bool)
        ensures same == (**old == **requested),
    { **old == **requested };
    let out = crate::resident::inline_insert(&slots,&principal,compare);
    assert(slots@[2] == Some(principal));
    proof {
        match out {
            crate::resident::InlineInsert::AlreadyPresent => {},
            crate::resident::InlineInsert::Vacant(_) => {
                let impossible = choose|s:&Arc<u64>| slots@[2] == Some(*s) &&
                    compare.ensures((s,&principal),false);
                assert(*impossible == principal);
            },
            crate::resident::InlineInsert::Promote => {
                assert(slots@[0].is_some());
            },
        }
    }
    out
}

/// A finite global budget charges the exact post-admission association cost.
fn accepted_attachment_updates_global_account(
    resident:u64, association_bytes:u64, associations:u64, weight:u64, limit:u64,
) -> (out:Option<(u64,u64)>)
    requires association_bytes <= resident,
    ensures if resident as int + weight as int <= limit {
        out matches Some((bytes,count)) &&
            bytes as int == association_bytes as int + weight as int &&
            count == if associations == u64::MAX {u64::MAX} else {(associations + 1) as u64}
    } else { out.is_none() },
{
    if crate::resident::fits_charge(resident,weight,Some(limit)) {
        Some(crate::resident::charge_association(association_bytes,associations,weight))
    } else { None }
}

/// Both membership directions receive the exact same principal key.
fn attachment_keeps_both_principal_keys(
    owner:Arc<u64>, id:ObjectId, weight:u64, tick:u64,
) -> (out:((Arc<u64>,ObjectId,u64,u64),Arc<u64>))
    ensures out == ((owner,id,weight,tick),owner),
{
    crate::resident::attach(owner,id,weight,tick,(),
        |owner:Arc<u64>,id:ObjectId,weight:u64,tick:u64,_:()|
            -> (receipt:(Arc<u64>,ObjectId,u64,u64))
            ensures receipt == (owner,id,weight,tick),
        { (owner,id,weight,tick) },
        |owner:Arc<u64>| -> (receipt:Arc<u64>) ensures receipt == owner, { owner },
    )
}

/// A new finite-budget attachment charges exactly its admitted record weight.
fn admitted_attachment_records_the_selected_object(
    partition:&mut crate::resident::Partition<u64>,
    id:ObjectId, weight:u64, tick:u64, limit:u64,
) -> (out:bool)
    requires vstd::std_specs::btree::btree_map_inv(&old(partition).entries),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
    ensures if out {
        final(partition).charged_bytes as int == old(partition).charged_bytes as int + weight as int &&
        final(partition).charged_bytes <= limit &&
        final(partition).entries@ == old(partition).entries@.insert(id,crate::resident::PrincipalEntry {last_access:tick,projections:0u64}) &&
        final(partition).lru == old(partition).lru
    } else {
        old(partition).charged_bytes as int + weight as int > limit && *final(partition) == *old(partition)
    },
{
    if !crate::resident::fits_charge(partition.charged_bytes,weight,Some(limit)) {
        return false;
    }
    crate::resident::charge_attachment(partition,id,weight,tick,0u64);
    true
}

/// A new attachment must fit both live charges after the respective evictions.
fn attachment_fits_both_charges(
    resident_bytes:u64, association_bytes:u64, global_limit:u64,
    principal_bytes:u64, record_bytes:u64, principal_limit:u64,
) -> (out:bool)
    ensures out == (resident_bytes as int + association_bytes as int <= global_limit &&
        principal_bytes as int + record_bytes as int <= principal_limit),
{
    crate::resident::fits_charge(resident_bytes,association_bytes,Some(global_limit)) &&
        crate::resident::fits_charge(principal_bytes,record_bytes,Some(principal_limit))
}

/// Compose the already attached resident-cache route with the durable owned reply.
pub(super) fn attached_cache_read_preserves_record(
    owner:u64,requester:u64,stored:ObjectId,request:ObjectId,record:Arc<ObjectRecord>,
    observed:u8,recovery:Result<(),u8>,tick:u64,projection:u64,
) -> (out:Result<Option<ObjectRecord>,u8>)
    requires vstd::laws_cmp::obeys_cmp::<Arc<u64>>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<Arc<u64>>(),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_cmp::obeys_cmp::<(u64,ObjectId)>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<(u64,ObjectId)>(),
        vstd::std_specs::cmp::borrowed_key_ordering_matches::<Arc<u64>,u64>(),
    ensures match observed {
        crate::read_admission::LIFECYCLE_CLOSED => out == Err(255u8),
        _ => if observed != crate::read_admission::LIFECYCLE_USABLE && recovery is Err {
            out == Err(recovery.unwrap_err())
        } else if requester == owner && request == stored {
            out matches Ok(Some(owned)) && owned.same_contents(&*record)
        } else { out == Ok(None) },
    },
{
    let probe = |p:&u64,id:ObjectId| -> (result:Option<Arc<ObjectRecord>>)
        ensures result == if *p == owner && id == stored {Some(record)} else {None},
    {
        resident_lookup(owner,*p,stored,id,record,tick,projection)
    };
    cached_owned_record(requester,request,observed,recovery,probe,
        Ghost(|p:u64,id:ObjectId| if p == owner && id == stored {Some(record)} else {None}),
    )
}

spec fn cached_bytes(result:Option<Option<Vec<u8>>>) -> Option<Option<Seq<u8>>> {
    match result { Some(Some(v)) => Some(Some(v@)), Some(None) => Some(None), None => None }
}

/// A replacement in an arbitrary sampled table preserves every other byte key.
fn update_row(rows:&mut std::collections::BTreeMap<Vec<u8>,crate::hot_lookup::CachedValue>,
    key:Vec<u8>,value:crate::hot_lookup::CachedValue,request:&Vec<u8>) -> (out:Option<Option<Vec<u8>>>)
    requires vstd::std_specs::btree::btree_map_inv(old(rows)),vstd::laws_cmp::obeys_cmp::<Vec<u8>>(),
        vstd::laws_cmp::obeys_cmp_deep_eq::<Vec<u8>>(),
    ensures cached_bytes(out) == if request@ == key@ {Some(value.bytes_view())}
        else {old(rows).deep_view().get(request@)},
{
    crate::hot_lookup::store_row(rows,key,value);
    match crate::hot_lookup::row(rows,request) {
        Some(v) => Some(v.to_vec()),
        None => None,
    }
}

/// The runtime point-cache may return a cached absence. An unavailable sample,
/// missing owner, stale root or different composite key must remain a miss.
fn hot_point(owner:u64,requester:u64,recorded:Option<crate::RootState>,published:Option<crate::RootState>,
    before:bool,after:bool,namespace:&[u8],logical:&[u8],stored:&[u8],value:&crate::hot_lookup::CachedValue)
    -> (out:Option<Option<Vec<u8>>>)
    requires vstd::laws_cmp::obeys_cmp::<Vec<u8>>(),vstd::laws_cmp::obeys_cmp_deep_eq::<Vec<u8>>(),
    ensures cached_bytes(out) == if before && after && owner == requester && recorded == published &&
        stored@ == namespace@ + seq![0u8] + logical@ {Some(value.bytes_view())} else {None},
{
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    let mut owners = std::collections::BTreeMap::new();
    owners.insert(owner,recorded);
    let mut rows = std::collections::BTreeMap::new();
    let mut stored_key = Vec::with_capacity(stored.len());
    stored_key.extend_from_slice(stored);
    assert(stored_key@ =~= stored@);
    proof {
        vstd::std_specs::btree::lemma_btree_map_deepview_dom(rows);
        assert(rows@.dom() =~= Set::<Vec<u8>>::empty());
        assert(rows.deep_view().dom() =~= Set::<Seq<u8>>::empty());
        assert(rows.deep_view() =~= Map::<Seq<u8>,Option<Seq<u8>>>::empty());
    }
    let copy = crate::hot_lookup::CachedValue::clone(value);
    assert(copy == *value);
    crate::hot_lookup::store_row(&mut rows,stored_key,copy);
    assert(rows.deep_view().get(stored@) == Some(value.bytes_view()));
    assert(rows.deep_view().dom() =~= set![stored@]);
    let select = |p:&u64| -> (r:Option<crate::ready_root::ReadyKvRoot>)
        ensures r matches Some(sample) && sample.sampled() == (if *p == owner {published} else {None}),
        {Some(crate::ready_root::ReadyKvRoot::new(if *p == owner {published} else {None}))};
    let sample = |p:&u64| -> (out:Option<Option<crate::RootState>>)
        ensures out == if before && after {Some(if *p == owner {published} else {None})} else {None},
    {
        Some(crate::ready_root::ReadyKvRoot::sample_ready(p,
            || -> (ready:bool) ensures ready == before {before},select,
            || -> (ready:bool) ensures ready == after {after})?.get())
    };
    let address = crate::encoding::composite(namespace,logical);
    let read = |p:&u64,root:Option<crate::RootState>,address:&Vec<u8>| -> (out:Option<Option<Vec<u8>>>)
        ensures cached_bytes(out) == if *p == owner && recorded == root && address@ == stored@ {
            Some(value.bytes_view()) } else {None},
    {
        crate::hot_lookup::lookup(&owners,p,root,address,
            |sample:&Option<crate::RootState>,wanted:Option<crate::RootState>,key:&Vec<u8>| -> (r:Option<Option<Vec<u8>>>)
                ensures cached_bytes(r) == if *sample == wanted && key@ == stored@ {Some(value.bytes_view())} else {None},
            {
                crate::hot_lookup::at_root(*sample,wanted,key,|k:&Vec<u8>| -> (v:Option<Option<Vec<u8>>>)
                    ensures cached_bytes(v) == if k@ == stored@ {Some(value.bytes_view())} else {None},
                    {match crate::hot_lookup::row(&rows,k) {Some(v) => Some(v.to_vec()),None => None}})
            })
    };
    match crate::hot_lookup::plan_point(requester,address,sample,read) {
        crate::hot_lookup::PointReadPlan::Cached(value) => Some(value),
        crate::hot_lookup::PointReadPlan::Blocking(subject,key) => {
            assert(subject == requester);
            assert(key@ == namespace@ + seq![0u8] + logical@);
            None
        },
    }
}

/// Combine both lifecycle observations with the lookup used by the live
/// ArcSwap reader. A successful nonempty sample observes the selected slot.
fn published_sample<P:Ord,S,F:Fn(&S)->crate::RootState>(snapshot:Option<&std::collections::BTreeMap<P,S>>,owner:&P,
    before:bool,after:bool,observe:F) -> (out:Option<crate::ready_root::ReadyKvRoot>)
    requires snapshot matches Some(slots) ==> vstd::std_specs::btree::btree_map_inv(slots),
        vstd::laws_cmp::obeys_cmp::<P>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<P>(),
        forall|s:&S| #[trigger] observe.requires((s,)),
    ensures out.is_some() == (before && after && snapshot.is_some()),
        out matches Some(sample) ==> sample.sampled().is_some() == snapshot.unwrap()@.contains_key(*owner) &&
            (sample.sampled() matches Some(root) ==> observe.ensures((&snapshot.unwrap()@[*owner],),root)),
{
    let load = |p:&P| -> (r:Option<crate::ready_root::ReadyKvRoot>)
        ensures r.is_some() == snapshot.is_some(), r matches Some(sample) ==> sample.sampled().is_some() == snapshot.unwrap()@.contains_key(*p) &&
            (sample.sampled() matches Some(root) ==> observe.ensures((&snapshot.unwrap()@[*p],),root)),
    {
        let slots = snapshot?;
        Some(crate::ready_root::ReadyKvRoot::new(crate::root_transition::sample(slots,p,|slot:&S| -> (root:crate::RootState)
            ensures observe.ensures((slot,),root), {observe(slot)})))
    };
    crate::ready_root::ReadyKvRoot::sample_ready(owner,
        || -> (ok:bool) ensures ok == before, {before},load,
        || -> (ok:bool) ensures ok == after, {after})
}

/// A slot token denotes an allocation; the native comparison uses Arc::ptr_eq.
fn extended_slots<P:Ord>(slots:&std::collections::BTreeMap<P,u64>,candidate:std::collections::BTreeMap<P,u64>,
    owner:&P,key:P,fresh:u64) -> (out:Option<std::collections::BTreeMap<P,u64>>)
    requires vstd::std_specs::btree::btree_map_inv(slots),vstd::std_specs::btree::btree_map_inv(&candidate),
        vstd::laws_cmp::obeys_cmp::<P>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<P>(),
    ensures out.is_some() == (key == *owner && !slots@.contains_key(*owner) && candidate@ == slots@),
        out matches Some(table) ==> table@ == slots@.insert(*owner,fresh),
{
    let same = |a:&u64,b:&u64| -> (ok:bool) ensures ok == (*a == *b), {*a == *b};
    let result = crate::journal_closure::extend(slots,candidate,owner,key,fresh,same);
    proof {
        if let Some(table) = &result {
            assert(candidate@ =~= slots@);
            assert(table@ =~= slots@.insert(*owner,fresh));
        }
    }
    result
}

/// Follow an unpublished candidate through the installation callback and
/// the first reader of that snapshot, before any in-place slot update.
fn installed_sample<P:Ord,S,F:Fn(&S)->crate::RootState+Copy>(roots:&std::collections::BTreeMap<P,crate::RootState>,
    slots:std::collections::BTreeMap<P,S>,owner:&P,read:F,value:Ghost<spec_fn(S)->crate::RootState>)
    -> (out:Result<Option<crate::RootState>,()>)
    requires vstd::std_specs::btree::btree_map_inv(roots),vstd::std_specs::btree::btree_map_inv(&slots),
        vstd::laws_cmp::obeys_cmp::<P>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<P>(),
        forall|s:&S| #[trigger] read.requires((s,)),
        forall|s:&S,r:crate::RootState| #[trigger] read.ensures((s,),r) ==> r == (value@)(*s),
    ensures match out {
        Ok(sample) => slots@.dom() == roots@.dom() && sample == roots@.get(*owner) &&
            forall|p:P| #[trigger] roots@.contains_key(p) ==> (value@)(slots@[p]) == roots@[p],
        Err(()) => slots@.dom()!=roots@.dom() || exists|p:P| roots@.contains_key(p) && slots@.contains_key(p) &&
            #[trigger] (value@)(slots@[p])!=roots@[p],
    },
{
    let write = |candidate:std::collections::BTreeMap<P,S>| -> (selected:std::collections::BTreeMap<P,S>)
        ensures selected == candidate, {candidate};
    let Some(selected) = crate::journal_closure::install(roots,slots,read,write) else {return Err(());};
    let sample = published_sample(Some(&selected),owner,true,true,read).unwrap().get();
    Ok(sample)
}

/// Recover no row from another root, even when a limit discards multiple FIFO entries.
fn trim_point<F>(previous:Arc<crate::hot_snapshot::OwnerSnapshot>,wanted:Option<crate::RootState>,
    take:F,limit:usize,key:&Vec<u8>) -> (out:Option<Option<Vec<u8>>>)
    where F:FnOnce(Arc<crate::hot_snapshot::OwnerSnapshot>)->crate::hot_snapshot::OwnerSnapshot,
    requires vstd::std_specs::btree::btree_map_inv(&previous.entries),
        vstd::laws_cmp::obeys_cmp::<Vec<u8>>(),vstd::laws_cmp::obeys_cmp_deep_eq::<Vec<u8>>(),
        previous.root == wanted ==> take.requires((previous,)),
        forall|s:crate::hot_snapshot::OwnerSnapshot| #[trigger] take.ensures((previous,),s) ==> s.same_image(&previous),
    ensures out.is_some() ==> previous.root == wanted &&
        cached_bytes(out) == previous.entries.deep_view().get(key@),
        previous.root == wanted && previous.resident_bytes <= limit ==>
            cached_bytes(out) == previous.entries.deep_view().get(key@),
{
    let mut next = crate::hot_snapshot::OwnerSnapshot::for_root(previous,wanted,take);
    assert(next.root == wanted);
    let ghost before = next;
    next.trim(|s:&crate::hot_snapshot::OwnerSnapshot| -> (over:bool)
        ensures over == (s.resident_bytes > limit), {s.resident_bytes > limit});
    assert(next.root == wanted && next.resident_bytes <= before.resident_bytes);
    assert(next.insertion_order@.len() == 0 || next.resident_bytes <= limit);
    match crate::hot_lookup::row(&next.entries,key) {
        Some(v) => Some(v.to_vec()),
        None => None,
    }
}

/// Even an arbitrary FIFO head can discard only its named byte key after replacement.
fn replace_then_pop(snapshot:&mut crate::hot_snapshot::OwnerSnapshot,
    key:&Vec<u8>,value:crate::hot_lookup::CachedValue,request:&Vec<u8>)
    -> (out:Option<Option<Vec<u8>>>)
    requires vstd::std_specs::btree::btree_map_inv(&old(snapshot).entries),
        vstd::laws_cmp::obeys_cmp::<Vec<u8>>(),vstd::laws_cmp::obeys_cmp_deep_eq::<Vec<u8>>(),
    ensures final(snapshot).root == old(snapshot).root,
        cached_bytes(out) == if old(snapshot).insertion_order@.len() > 0 && old(snapshot).insertion_order@[0]@ == request@ {None}
            else if request@ == key@ {Some(value.bytes_view())} else {old(snapshot).entries.deep_view().get(request@)},
{
    let charge = crate::hot_snapshot::OwnerSnapshot::entry_bytes(key,&value);
    assert(charge as int == crate::hot_snapshot::OwnerSnapshot::charge(key@,value.bytes_view()));
    let ghost prior = snapshot.entries.deep_view();
    let duplicate = snapshot.replace_row(key,value,charge);
    assert(duplicate == prior.contains_key(key@));
    let ghost next_charge = vstd::math::min(usize::MAX as int,charge as int +
        if duplicate {vstd::math::max(0,old(snapshot).resident_bytes as int -
            crate::hot_snapshot::OwnerSnapshot::charge(key@,prior[key@]))} else {old(snapshot).resident_bytes as int});
    assert(snapshot.resident_bytes as int == next_charge);
    let ghost table = snapshot.entries.deep_view();
    let removed = snapshot.remove_oldest();
    assert(removed == (old(snapshot).insertion_order@.len() > 0));
    if removed {
        let ghost head = old(snapshot).insertion_order@[0]@;
        assert(snapshot.insertion_order@ == old(snapshot).insertion_order@.skip(1));
        assert(snapshot.resident_bytes as int == if table.contains_key(head) {
            vstd::math::max(0,next_charge-crate::hot_snapshot::OwnerSnapshot::charge(head,table[head]))
        } else {next_charge});
    } else {assert(snapshot.resident_bytes as int == next_charge);}
    match crate::hot_lookup::row(&snapshot.entries,request) {
        Some(v) => Some(v.to_vec()),
        None => None,
    }
}

fn fill_point<C>(owner:u64,namespace:&[u8],logical:&[u8],
    sample:Result<Option<crate::RootState>,u64>,value:Result<Option<Vec<u8>>,u64>,cache:C)
    -> (out:Result<Option<Vec<u8>>,u64>)
    where C:FnOnce(&u64,Vec<u8>,Option<crate::RootState>,&Option<Vec<u8>>),
    requires forall|k:Vec<u8>| #[trigger] k@ == namespace@ + seq![0u8] + logical@ ==>
        (sample matches Ok(root) && value matches Ok(v) ==> cache.requires((&owner,k,root,&v))),
    ensures match (sample,value) {
        (Err(e),_) | (Ok(_),Err(e)) => out == Err(e),
        (Ok(root),Ok(value)) => out == Ok(value) && exists|k:Vec<u8>| k@ == namespace@ + seq![0u8] + logical@ &&
            #[trigger] cache.ensures((&owner,k,root,&value),()),
    },
{
    let address = crate::encoding::composite(namespace,logical);
    let read = crate::hot_lookup::PointRead::load(owner,address,
        |p:u64,k:&Vec<u8>| -> (r:Result<(Option<crate::RootState>,Option<Vec<u8>>),u64>)
            requires p == owner && k@ == namespace@ + seq![0u8] + logical@,
            ensures r == match (sample,value) {
                (Err(e),_) | (Ok(_),Err(e)) => Err(e),
                (Ok(root),Ok(value)) => Ok((root,value)),
            },
        {
            crate::root_capture::with_header(
                p,
                |subject:u64| -> (out:Result<(u64,Option<crate::RootState>),u64>)
                    ensures out == match sample {
                        Ok(root) => Ok((subject,root)),
                        Err(error) => Err(error),
                    },
                { match sample { Ok(root) => Ok((subject,root)), Err(error) => Err(error) } },
                |header:&(u64,Option<crate::RootState>)| -> (out:Result<(Option<crate::RootState>,Option<Vec<u8>>),u64>)
                    requires sample matches Ok(root) && *header == (owner,root),
                    ensures out == match value { Ok(value) => Ok((header.1,value)), Err(error) => Err(error) },
                {
                    crate::hot_lookup::observe_point(
                        header,k.as_slice(),
                        |captured:&(u64,Option<crate::RootState>)| -> (root:Option<crate::RootState>)
                            ensures root == captured.1, { captured.1 },
                        |captured:&(u64,Option<crate::RootState>),key:&[u8]|
                            -> (out:Result<Option<Vec<u8>>,u64>)
                            requires *captured == *header && key@ == namespace@ + seq![0u8] + logical@,
                            ensures out == value,
                        { value },
                    )
                },
            )
        })?;
    let value = read.retain(cache);
    assert(cache.ensures((&owner,address,sample.unwrap(),&value),()));
    Ok(value)
}

fn load_visits<R,E,F>(plan:&[child_range::Visit],read:F, table:Ghost<spec_fn(ObjectId)->Option<R>>,
    error:Ghost<E>) -> (out:Result<Vec<(child_range::Visit,R)>,child_range::LoadError<E>>)
    where F:FnOnce(Vec<ObjectId>)->Result<Vec<Option<R>>,E>,
    requires forall|ids:Vec<ObjectId>| #[trigger] read.requires((ids,)),
        forall|ids:Vec<ObjectId>,rows:Vec<Option<R>>| #[trigger] read.ensures((ids,),Ok(rows)) ==>
            (forall|j:int| 0 <= j < rows.len() && j < ids.len() ==> #[trigger] rows@[j] == (table@)(ids@[j])),
        forall|ids:Vec<ObjectId>,e:E| #[trigger] read.ensures((ids,),Err(e)) ==> e == error@,
    ensures out matches Ok(pairs) ==> pairs.len() == plan.len() &&
        forall|j:int| 0 <= j < plan.len() ==> #[trigger] pairs@[j].0 == plan@[j] &&
            (table@)(plan@[j].object) == Some(pairs@[j].1),
        out matches Err(child_range::LoadError::Source(e)) ==> e == error@,
        out matches Err(child_range::LoadError::Length(id)) ==> plan.len() > 0 && id == plan@[0].object,
        out matches Err(child_range::LoadError::Missing(id)) ==> exists|i:int| 0 <= i < plan.len() &&
            #[trigger] plan@[i].object == id && (table@)(id).is_none() &&
            forall|j:int| 0 <= j < i ==> (table@)(#[trigger] plan@[j].object).is_some(),
{
    let out = child_range::load(plan,read);
    proof {
        if let Ok(pairs) = &out {
            if plan.len() > 0 {
                let (ids,rows) = choose|ids:Vec<ObjectId>,rows:Vec<Option<R>>| ids@ == child_range::keys(plan@) &&
                    #[trigger] read.ensures((ids,),Ok(rows)) && rows.len() == pairs.len() &&
                    forall|i:int| 0 <= i < pairs.len() ==> #[trigger] pairs@[i].0 == plan@[i] && rows@[i] == Some(pairs@[i].1);
                assert forall|j:int| 0 <= j < plan.len() implies #[trigger] pairs@[j].0 == plan@[j] &&
                    (table@)(plan@[j].object) == Some(pairs@[j].1) by {
                    assert(ids@[j] == plan@[j].object);
                    assert(pairs@[j].0 == plan@[j]);
                    assert(rows@[j] == Some(pairs@[j].1));
                }
            }
        } else if let Err(child_range::LoadError::Missing(id)) = &out {
            let (ids,rows,i) = choose|ids:Vec<ObjectId>,rows:Vec<Option<R>>,i:int|
                ids@ == child_range::keys(plan@) && #[trigger] read.ensures((ids,),Ok(rows)) && rows.len() == plan.len()
                && 0 <= i < plan.len() && #[trigger] plan@[i].object == *id && rows@[i].is_none()
                && forall|j:int| 0 <= j < i ==> (#[trigger] rows@[j]).is_some();
            assert(ids@[i] == *id);
            assert forall|j:int| 0 <= j < i implies (table@)(#[trigger] plan@[j].object).is_some() by {
                assert(ids@[j] == plan@[j].object);
                assert(rows@[j].is_some());
            }
        }
    }
    out
}

/// A backend supplying every requested row in order cannot cause a batch refusal.
fn complete<R,E,F>(plan:&[child_range::Visit],read:F)
    -> (out:Result<Vec<(child_range::Visit,R)>,child_range::LoadError<E>>)
    where F:FnOnce(Vec<ObjectId>)->Result<Vec<Option<R>>,E>,
    requires forall|ids:Vec<ObjectId>| #[trigger] read.requires((ids,)),
        forall|ids:Vec<ObjectId>,result:Result<Vec<Option<R>>,E>| #[trigger] read.ensures((ids,),result) ==>
            (result matches Ok(rows) && rows.len() == ids.len() &&
             forall|i:int| 0 <= i < rows.len() ==> (#[trigger] rows@[i]).is_some()),
    ensures out.is_ok(),
{
    child_range::load(plan,read)
}
}
