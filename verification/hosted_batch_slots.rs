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

/// Decode captured arena locations against the same physical image as the retained catalog.
fn read_retained_batch_arena<M,H,I>(
    locations:&[(ObjectId,crate::ArenaLocation)],media:&M,target:u64,
    format:crate::indexed_frame::Format,hash:H,identify:I,
    index:Ghost<Map<ObjectId,crate::ArenaLocation>>,catalog:Ghost<Map<ObjectId,ObjectRecord>>,
) -> (out:Result<std::collections::BTreeMap<ObjectId,ObjectRecord>,()>)
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&ObjectRecord)->[u8;32]+Copy,
    requires locations@.map(|_,row:(ObjectId,crate::ArenaLocation)|row.0).no_duplicates(),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        forall|m:[u8;8],n:u64,p:&[u8]| #[trigger] hash.requires((m,n,p)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
        crate::hosted_journal_history::backed_by_arena(media.image(),index@,format.scheme,catalog@),
        forall|i:int| 0 <= i < locations.len() ==> index@.get((#[trigger] locations@[i]).0) == Some(locations@[i].1),
    ensures out matches Ok(rows) ==> vstd::std_specs::btree::btree_map_inv(&rows)
        && rows@.dom() == crate::journal_preload::selected(locations@)
        && (forall|id:ObjectId| #[trigger] rows@.contains_key(id) && catalog@.contains_key(id)
            ==> rows@[id].same_contents(&catalog@[id])),
{
    let empty = std::collections::BTreeMap::new();
    assert(empty@.dom() =~= Set::empty());
    let (rows,_) = crate::hosted_journal_history::read_arena_batch(empty,locations,media,target,format,hash,identify)?;
    use crate::journal_preload::selected;
    assert(rows@.dom() =~= selected(locations@));
    assert forall|id:ObjectId| #[trigger] rows@.contains_key(id) && catalog@.contains_key(id)
        implies rows@[id].same_contents(&catalog@[id]) by {
        let i = choose|i:int| 0 <= i < locations.len() && (#[trigger] locations@[i]).0 == id;
        let at = locations@[i];
        assert(index@.get(id) == Some(at.1));
        crate::hosted_journal_history::same_media_record(media.image(),at,format.scheme,rows@[id],catalog@[id]);
    }
    Ok(rows)
}

/// Pending precedence preserves agreement for keys in the retained catalog.
proof fn overlay_retained(
    indexed:Map<ObjectId,ObjectRecord>,pending:Seq<(ObjectId,ObjectRecord)>,
    retained:Map<ObjectId,ObjectRecord>,
)
    requires forall|id:ObjectId| #[trigger] indexed.contains_key(id) && retained.contains_key(id)
            ==> indexed[id].same_contents(&retained[id]),
        forall|i:int| 0 <= i < pending.len() && retained.contains_key((#[trigger] pending[i]).0)
            ==> pending[i].1.same_contents(&retained[pending[i].0]),
    ensures forall|id:ObjectId| #[trigger] slots::overlay(indexed,pending).contains_key(id)
            && retained.contains_key(id) ==> slots::overlay(indexed,pending)[id].same_contents(&retained[id]),
    decreases pending.len(),
{
    if pending.len() > 0 {
        let prior = pending.drop_last();
        assert forall|i:int| 0 <= i < prior.len() && retained.contains_key((#[trigger] prior[i]).0)
            implies prior[i].1.same_contents(&retained[prior[i].0]) by {
            assert(prior[i] == pending[i]);
        }
        overlay_retained(indexed,prior,retained);
        let last = pending.last();
        assert(last == pending[pending.len() as int-1]);
        assert forall|id:ObjectId| #[trigger] slots::overlay(indexed,pending).contains_key(id)
            && retained.contains_key(id) implies
            slots::overlay(indexed,pending)[id].same_contents(&retained[id]) by {
            if id != last.0 {
                assert(slots::overlay(indexed,prior).contains_key(id));
            }
        }
    }
}

/// Publish only generation-confirmed pending or arena records, retaining each
/// requested occurrence and the record already present in a cached slot.
fn publish_retained_batch<Offer>(
    owner:&u64,ids:&[ObjectId],batch:&mut slots::Batch<ObjectRecord>,
    mut indexed:std::collections::BTreeMap<ObjectId,ObjectRecord>,
    pending:Vec<(ObjectId,ObjectRecord)>,catalog:Ghost<Map<ObjectId,ObjectRecord>>,
    read:slots::BatchRead,current:u64,offer:Offer,
) -> (out:bool)
    where Offer:Fn(&u64,ObjectId,Arc<ObjectRecord>)+Copy,
    requires vstd::std_specs::btree::btree_map_inv(&indexed),
        vstd::std_specs::btree::btree_map_inv(&old(batch).missing),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        slots::indexed(old(batch).missing@,ids@), old(batch).records.len() == ids.len(),
        forall|id:ObjectId| #[trigger] indexed@.contains_key(id) && catalog@.contains_key(id) ==>
            indexed@[id].same_contents(&catalog@[id]),
        forall|i:int| 0 <= i < pending.len() && catalog@.contains_key((#[trigger] pending@[i]).0)
            ==> pending@[i].1.same_contents(&catalog@[pending@[i].0]),
        forall|i:int| 0 <= i < ids.len() && catalog@.contains_key(ids@[i])
            && (#[trigger] old(batch).records@[i]).is_some() ==>
            old(batch).records@[i].unwrap().same_contents(&catalog@[ids@[i]]),
        forall|p:&u64,id:ObjectId,row:Arc<ObjectRecord>| #[trigger] offer.requires((p,id,row)),
    ensures out == (read.captured() == current),
        !out ==> *final(batch) == *old(batch),
        final(batch).records.len() == ids.len(), final(batch).missing == old(batch).missing,
        forall|i:int| 0 <= i < ids.len() && catalog@.contains_key(ids@[i])
            && (#[trigger] final(batch).records@[i]).is_some() ==>
            final(batch).records@[i].unwrap().same_contents(&catalog@[ids@[i]]),
{
    let ghost before = indexed@;
    let ghost pending_rows = pending@;
    slots::merge_pending(&mut indexed,pending,Ghost(pending_rows));
    proof { overlay_retained(before,pending_rows,catalog@); }
    let confirmation = slots::confirm_guarded(Ok::<u64,()>(current),read,
        |held:&u64| -> (out:u64) ensures out == *held, { *held });
    let Ok(Some((_held,permit))) = confirmation else {return false;};
    let ghost merged = indexed@;
    let rows = slots::publication_rows(indexed,Ghost(merged));
    let insert = |p:&u64,id:ObjectId,record:ObjectRecord| -> (shared:Arc<ObjectRecord>)
        ensures *shared == record, offer.ensures((p,id,shared),()),
    {
        slots::retain_fetched(record,
            |shared:Arc<ObjectRecord>| ensures offer.ensures((p,id,shared),()), {
                offer(p,id,shared);
            },
        )
    };
    let ghost witness = |id:ObjectId,record:Arc<ObjectRecord>| !catalog@.contains_key(id)
        || record.same_contents(&catalog@[id]);
    assert forall|i:int,record:Arc<ObjectRecord>| 0 <= i < rows.len()
        && #[trigger] insert.ensures((owner,rows@[i].0,rows@[i].1),record)
        implies witness(rows@[i].0,record) by {
        let row = rows@[i];
        assert(merged.contains_key(row.0) && merged[row.0] == row.1);
    }
    slots::publish_all(permit,batch,owner,ids,rows,insert,Ghost((rows@,witness)));
    true
}

/// Follow a batch miss from the sampled pending/index tables through the
/// grouped reader and the same generation ticket used for publication.
fn retained_batch_attempt<M,H,I,Offer,D>(
    owner:&u64,ids:&[ObjectId],batch:&mut slots::Batch<ObjectRecord>,
    pending:&std::collections::BTreeMap<ObjectId,crate::overlay_object::Object<
        Arc<ObjectRecord>,crate::ArenaLocation,D>>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    reader:&crate::read_admission::Reader<M>,catalog:Ghost<Map<ObjectId,ObjectRecord>>,
    captured:u64,current:u64,target:u64,format:crate::indexed_frame::Format,
    hash:H,identify:I,offer:Offer,
) -> (out:Result<bool,()>)
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&ObjectRecord)->[u8;32]+Copy,Offer:Fn(&u64,ObjectId,Arc<ObjectRecord>)+Copy,
    requires vstd::std_specs::btree::btree_map_inv(index),
        vstd::std_specs::btree::btree_map_inv(pending),
        vstd::std_specs::btree::btree_map_inv(&old(batch).missing),
        slots::indexed(old(batch).missing@,ids@),old(batch).records.len() == ids.len(),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        crate::hosted_journal_history::backed_by_arena(reader.file.image(),index@,format.scheme,catalog@),
        forall|id:ObjectId| #[trigger] pending@.contains_key(id) && catalog@.contains_key(id)
            ==> pending@[id].record.same_contents(&catalog@[id]),
        forall|i:int| 0 <= i < ids.len() && catalog@.contains_key(ids@[i])
            && (#[trigger] old(batch).records@[i]).is_some() ==>
            old(batch).records@[i].unwrap().same_contents(&catalog@[ids@[i]]),
        forall|m:[u8;8],n:u64,p:&[u8]| #[trigger] hash.requires((m,n,p)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
        forall|p:&u64,id:ObjectId,row:Arc<ObjectRecord>| #[trigger] offer.requires((p,id,row)),
    ensures captured != reader.generation ==> out == Ok(false),
        out matches Ok(published) ==> published == (captured == reader.generation && captured == current),
        out != Ok(true) ==> *final(batch) == *old(batch),
        final(batch).records.len() == ids.len(),final(batch).missing == old(batch).missing,
        forall|i:int| 0 <= i < ids.len() && catalog@.contains_key(ids@[i])
            && (#[trigger] final(batch).records@[i]).is_some() ==>
            final(batch).records@[i].unwrap().same_contents(&catalog@[ids@[i]]),
{
    let select_pending = |id:ObjectId| -> (out:Option<ObjectRecord>)
        ensures out.is_some() == pending@.contains_key(id),
            out matches Some(row) ==> pending@.contains_key(id) && row.same_contents(&*pending@[id].record)
                && (catalog@.contains_key(id) ==> row.same_contents(&catalog@[id])),
    {
        let entry = pending.get(&id)?;
        let row = entry.record.owned_record();
        proof {
            if catalog@.contains_key(id) {
                assert(entry.record.same_contents(&catalog@[id]));
                let f = row.contents().3;
                let g = entry.record.contents().3;
                let h = catalog@[id].contents().3;
                assert forall|j:int| 0 <= j < f.len() implies
                    (#[trigger] f[j]).fields() == (#[trigger] h[j]).fields() by {
                    assert(f[j].fields() == g[j].fields());
                    assert(g[j].fields() == h[j].fields());
                }
            }
        }
        Some(row)
    };
    let select_location = |id:ObjectId| -> (out:Option<crate::ArenaLocation>)
        ensures out == index@.get(id),
    {
        index.get(&id).copied()
    };
    let snapshot = slots::capture_guarded(
        Ok::<u64,()>(captured),&batch.missing,
        |held:u64,missing:&std::collections::BTreeMap<ObjectId,Vec<usize>>|
            -> (out:slots::BatchSnapshot<ObjectRecord,crate::ArenaLocation>)
            requires missing == &batch.missing,
                vstd::std_specs::btree::btree_map_inv(missing),
            ensures out.generation == held,
                out.misses.locations@.map(|_,row:(ObjectId,crate::ArenaLocation)|row.0).no_duplicates(),
                forall|i:int| 0 <= i < out.misses.locations.len() ==>
                    index@.get((#[trigger] out.misses.locations@[i]).0) == Some(out.misses.locations@[i].1),
                forall|i:int| 0 <= i < out.misses.pending.len() && catalog@.contains_key((#[trigger] out.misses.pending@[i]).0)
                    ==> out.misses.pending@[i].1.same_contents(&catalog@[out.misses.pending@[i].0]),
        {
            let misses = slots::capture_misses(missing,select_pending,select_location);
            assert forall|i:int| 0 <= i < misses.locations.len() implies
                index@.get((#[trigger] misses.locations@[i]).0) == Some(misses.locations@[i].1) by {};
            assert forall|i:int| 0 <= i < misses.pending.len() && catalog@.contains_key((#[trigger] misses.pending@[i]).0)
                implies misses.pending@[i].1.same_contents(&catalog@[misses.pending@[i].0]) by {
                let (id,row) = misses.pending@[i];
                assert(select_pending.ensures((id,),Some(row)));
            }
            slots::BatchSnapshot { misses,generation:held }
        },
    )?;
    let misses = snapshot.misses;
    let Some(read) = slots::BatchRead::begin(snapshot.generation,reader.generation()) else {return Ok(false);};
    let decoded = read_retained_batch_arena(
        &misses.locations,&reader.file,target,format,hash,identify,Ghost(index@),catalog,
    )?;
    Ok(publish_retained_batch(owner,ids,batch,decoded,misses.pending,catalog,read,current,offer))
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

#[path = "hosted_cache_reads.rs"]
pub(super) mod cache_reads;
pub(crate) use cache_reads::{attached_cache_read_preserves_record,cold_projection_table,installed_sample};

#[path = "hosted_cache_membership.rs"]
mod cache_membership;
