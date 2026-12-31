//! Retained reads with caller-owned buffers and the ordinary fallible fallback.
use super::*;
verus! {
pub(crate) fn read_retained_frame<M,H,I>(
    recovered:&Loaded<u64>, reader:&crate::read_admission::Reader<M>, generation:u64,
    index:&BTreeMap<ObjectId,ArenaLocation>,id:ObjectId, format:crate::indexed_frame::Format,
    hash:H,identify:I,resources:&mut crate::indexed_frame::PreparedReads,
) -> (out:Result<Option<ObjectRecord>,crate::indexed_frame::SingleError<M::Error>>)
    where M:positional_read::Media,H:FnOnce([u8;8],u64,&[u8])->[u8;32],
        I:FnOnce(&ObjectRecord)->[u8;32],
    requires retained(recovered,reader.file.image(),index@,format.scheme),
        recovered.records@.contains_key(id), btree_map_inv(index),
        obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
        index@.contains_key(id),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out matches Ok(None) ==> reader.generation != generation,
        reader.generation != generation ==> out == Ok(None)
            && final(resources).sizes()==old(resources).sizes(),
        reader.generation==generation ==> final(resources).sizes()==
            if old(resources).sizes().len()==0 {old(resources).sizes()} else {old(resources).sizes().drop_last()},
        out matches Ok(Some(read)) ==> generation == reader.generation && read.same_contents(&recovered.records@[id]),
        out matches Err(error) ==> crate::indexed_frame::single_refused(&reader.file,(id,index@[id]),format,hash,identify,
            if old(resources).sizes().len()==0 {0nat} else {old(resources).sizes().last().0},
            if old(resources).sizes().len()==0 {0nat} else {old(resources).sizes().last().1},Err(error)),
{
    let loc = *index.get(&id).unwrap();
    let out = crate::indexed_frame::read_current_pooled(reader,generation,(id,loc),format,hash,identify,resources);
    proof {
        if let Ok(Some(read)) = &out {
            let bytes = choose|bytes:Vec<u8>| bytes.len() == loc.payload_len &&
                #[trigger] positional_read::authenticated(&reader.file,loc.offset,format.magic,
                    format.version,format.limit,hash,bytes,loc.checksum) &&
                crate::verified_record::tag(bytes@,0,format.scheme) &&
                id.digest() == bytes@.subrange(8,40) &&
                crate::verified_record::record_at(bytes@,40,format.scheme,*read);
            assert(bytes.len() >= 40);
            crate::hosted_journal_history::certify_media_record(reader.file.image(),(id,loc),format.scheme,*read);
            reread_retained_record(recovered,reader.file.image(),index@,format.scheme,id,read);
        }
    }
    out
}

pub(crate) fn read_retained_snapshot<M,H,I>(
    recovered:&Loaded<u64>, reader:&crate::read_admission::Reader<M>,
    index:&BTreeMap<ObjectId,ArenaLocation>,owner:&u64,
    snapshot:crate::ReadSnapshot<ObjectId,ArenaLocation>, current:u64,
    format:crate::indexed_frame::Format,hash:H,identify:I,resources:crate::indexed_frame::PreparedReads,
) -> (out:Result<(crate::indexed_frame::PreparedReads,crate::read_admission::Attempt<std::sync::Arc<ObjectRecord>>),
    crate::indexed_frame::SingleError<M::Error>>)
    where M:positional_read::Media,H:FnOnce([u8;8],u64,&[u8])->[u8;32],
        I:FnOnce(&ObjectRecord)->[u8;32],
    requires retained(recovered,reader.file.image(),index@,format.scheme),
        btree_map_inv(index), obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
        snapshot.pending.is_none(), recovered.records@.contains_key(snapshot.id),
        index@.contains_key(snapshot.id), snapshot.location == Some(index@[snapshot.id]),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out matches Ok((_,crate::read_admission::Attempt::Found(record))) ==>
        snapshot.generation == current && snapshot.generation == reader.generation
        && record.same_contents(&recovered.records@[snapshot.id]),
        snapshot.generation != reader.generation ==> out matches Ok((_,crate::read_admission::Attempt::Retry)),
        !(out matches Ok((_,crate::read_admission::Attempt::Missing))),
        out matches Ok((remaining,_)) ==> remaining.sizes()==if snapshot.generation!=reader.generation || resources.sizes().len()==0 {resources.sizes()} else {resources.sizes().drop_last()},
        out matches Err(error) ==> crate::indexed_frame::single_refused(&reader.file,(snapshot.id,index@[snapshot.id]),format,hash,identify,
            if resources.sizes().len()==0 {0nat} else {resources.sizes().last().0},
            if resources.sizes().len()==0 {0nat} else {resources.sizes().last().1},Err(error)),
        out matches Ok((_,crate::read_admission::Attempt::Retry)) ==> snapshot.generation!=reader.generation || snapshot.generation!=current,
{
    let id = snapshot.id;
    let pending = BTreeMap::<ObjectId,()>::new();
    let read = |initial:crate::indexed_frame::PreparedReads,generation:u64,object:ObjectId,loc:ArenaLocation|
        -> (out:Result<(crate::indexed_frame::PreparedReads,Option<ObjectRecord>),crate::indexed_frame::SingleError<M::Error>>)
        requires object == id, loc == index@[id],
        ensures generation != reader.generation ==> out matches Ok((_,None)),
            out matches Ok((_,None)) ==> generation!=reader.generation,
            out matches Ok((remaining,_)) ==> remaining.sizes()==if generation!=reader.generation || initial.sizes().len()==0 {initial.sizes()} else {initial.sizes().drop_last()},
            out matches Err(error) ==> crate::indexed_frame::single_refused(&reader.file,(id,loc),format,hash,identify,
                if initial.sizes().len()==0 {0nat} else {initial.sizes().last().0},
                if initial.sizes().len()==0 {0nat} else {initial.sizes().last().1},Err(error)),
            out matches Ok((_,Some(found))) ==>
                generation == reader.generation && found.same_contents(&recovered.records@[id]),
    {
        let mut resources=initial;
        let record=read_retained_frame(recovered,reader,generation,index,object,format,hash,identify,&mut resources)?;
        Ok((resources,record))
    };
    let keep = |_owner:&u64,object:ObjectId,generation:u64,record:ObjectRecord|
        -> (out:Result<Option<std::sync::Arc<ObjectRecord>>,crate::indexed_frame::SingleError<M::Error>>)
        ensures out.is_ok(), out matches Ok(None) ==> generation!=current || !index@.contains_key(object),
            out matches Ok(Some(kept)) ==> generation == current && *kept == record,
    {
        Ok(crate::read_admission::retain_indexed(
            _owner,object,(generation,current),record,index,&pending,
            |_:&u64,_:ObjectId,row:ObjectRecord| -> (kept:std::sync::Arc<ObjectRecord>)
                ensures *kept == row,
            { std::sync::Arc::new(row) },
        ))
    };
    crate::read_admission::attempt_snapshot_state(owner,resources,snapshot,read,keep)
}

pub(crate) fn capture_retained_snapshot<M,H,I>(
    recovered:&Loaded<u64>, reader:&crate::read_admission::Reader<M>,
    index:&BTreeMap<ObjectId,ArenaLocation>,owner:&u64,id:ObjectId,
    generation:u64,current:u64,format:crate::indexed_frame::Format,hash:H,identify:I,resources:crate::indexed_frame::PreparedReads,
) -> (out:Result<(crate::indexed_frame::PreparedReads,crate::read_admission::Attempt<std::sync::Arc<ObjectRecord>>),
    crate::indexed_frame::SingleError<M::Error>>)
    where M:positional_read::Media,H:FnOnce([u8;8],u64,&[u8])->[u8;32],
        I:FnOnce(&ObjectRecord)->[u8;32],
    requires retained(recovered,reader.file.image(),index@,format.scheme),
        btree_map_inv(index), obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
        recovered.records@.contains_key(id), index@.contains_key(id),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out matches Ok((_,crate::read_admission::Attempt::Found(record))) ==>
        generation == current && generation == reader.generation
        && record.same_contents(&recovered.records@[id]),
        generation != reader.generation ==> out matches Ok((_,crate::read_admission::Attempt::Retry)),
        !(out matches Ok((_,crate::read_admission::Attempt::Missing))),
        out matches Ok((remaining,_)) ==> remaining.sizes()==if generation!=reader.generation || resources.sizes().len()==0 {resources.sizes()} else {resources.sizes().drop_last()},
        out matches Err(error) ==> crate::indexed_frame::single_refused(&reader.file,(id,index@[id]),format,hash,identify,
            if resources.sizes().len()==0 {0nat} else {resources.sizes().last().0},
            if resources.sizes().len()==0 {0nat} else {resources.sizes().last().1},Err(error)),
        out matches Ok((_,crate::read_admission::Attempt::Retry)) ==> generation!=reader.generation || generation!=current,
{
    let pending = BTreeMap::<ObjectId,crate::overlay_object::Object<
        std::sync::Arc<ObjectRecord>,ArenaLocation,()>>::new();
    let capture = |resources:crate::indexed_frame::PreparedReads, requested: ObjectId|
        -> (out: Result<(crate::indexed_frame::PreparedReads,crate::ReadSnapshot<ObjectId,ArenaLocation>),crate::indexed_frame::SingleError<M::Error>>)
        requires requested == id, btree_map_inv(index),
            obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(), index@.contains_key(id),
        ensures out matches Ok((remaining,snapshot)) && remaining.sizes()==resources.sizes() && snapshot.id == requested
            && snapshot.generation == generation && snapshot.pending.is_none()
            && snapshot.location == Some(index@[requested]),
    {
        let snapshot = crate::read_admission::capture_guarded(
            Ok::<_,crate::indexed_frame::SingleError<M::Error>>(index),
            requested,
            |guard: &BTreeMap<ObjectId,ArenaLocation>, object: ObjectId|
                -> (out: crate::ReadSnapshot<ObjectId,ArenaLocation>)
                requires guard == index, object == requested, requested == id,
                    btree_map_inv(index), obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
                ensures out.id == object && out.generation == generation && out.pending.is_none()
                    && out.location == Some(index@[object]),
            {
                crate::overlay_object::read_snapshot(&pending,guard,generation,object)
            },
        )?;
        Ok((resources,snapshot))
    };
    let read = |resources:crate::indexed_frame::PreparedReads, snapshot: crate::ReadSnapshot<ObjectId,ArenaLocation>|
        -> (out: Result<(crate::indexed_frame::PreparedReads,crate::read_admission::Attempt<std::sync::Arc<ObjectRecord>>),
            crate::indexed_frame::SingleError<M::Error>>)
        requires retained(recovered,reader.file.image(),index@,format.scheme),
            btree_map_inv(index), obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
            recovered.records@.contains_key(id), index@.contains_key(id),
            forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
            forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
            snapshot.id == id, snapshot.generation == generation,
            snapshot.pending.is_none(), snapshot.location == Some(index@[id]),
        ensures out matches Ok((_,crate::read_admission::Attempt::Found(record))) ==>
            generation == current && generation == reader.generation
                && record.same_contents(&recovered.records@[id]),
            generation != reader.generation ==> out matches Ok((_,crate::read_admission::Attempt::Retry)),
        !(out matches Ok((_,crate::read_admission::Attempt::Missing))),
        out matches Ok((remaining,_)) ==> remaining.sizes()==if generation!=reader.generation || resources.sizes().len()==0 {resources.sizes()} else {resources.sizes().drop_last()},
        out matches Err(error) ==> crate::indexed_frame::single_refused(&reader.file,(id,index@[id]),format,hash,identify,
            if resources.sizes().len()==0 {0nat} else {resources.sizes().last().0},
            if resources.sizes().len()==0 {0nat} else {resources.sizes().last().1},Err(error)),
        out matches Ok((_,crate::read_admission::Attempt::Retry)) ==> generation!=reader.generation || generation!=current,
    {
        read_retained_snapshot(recovered,reader,index,owner,snapshot,current,format,hash,identify,resources)
    };
    crate::read_admission::with_object_snapshot(id,resources,capture,read)
}

pub(crate) fn read_retained_with_cache<M,H,I,Probe,Recover,Closed>(
    recovered:&Loaded<u64>,reader:&crate::read_admission::Reader<M>,
    index:&BTreeMap<ObjectId,ArenaLocation>,owner:&u64,id:ObjectId,
    format:crate::indexed_frame::Format,hash:H,identify:I,
    observed:u8, recover:Recover, cache:Probe, closed:Closed,resources:crate::indexed_frame::PreparedReads,
) -> (out:Result<(crate::indexed_frame::PreparedReads,Option<std::sync::Arc<ObjectRecord>>),crate::indexed_frame::SingleError<M::Error>>)
    where M:positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&ObjectRecord)->[u8;32]+Copy,
        Probe:Fn(&u64,ObjectId)->Option<std::sync::Arc<ObjectRecord>>+Copy,
        Recover:Fn()->Result<(),crate::indexed_frame::SingleError<M::Error>>+Copy,
        Closed:Fn()->crate::indexed_frame::SingleError<M::Error>,
    requires retained(recovered,reader.file.image(),index@,format.scheme),
        btree_map_inv(index), obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
        recovered.records@.contains_key(id), index@.contains_key(id),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
        recover.requires(()), closed.requires(()), cache.requires((owner,id)),
        forall|row:std::sync::Arc<ObjectRecord>| #[trigger] cache.ensures((owner,id),Some(row))
            ==> row.same_contents(&recovered.records@[id]),
    ensures out matches Ok((_,Some(row))) ==> row.same_contents(&recovered.records@[id]),
        out matches Ok((remaining,_)) ==> remaining.sizes()==resources.sizes() || remaining.sizes()==if resources.sizes().len()==0 {resources.sizes()} else {resources.sizes().drop_last()},
        out matches Ok((remaining,_)) ==> (observed==crate::read_admission::LIFECYCLE_USABLE
            && (forall|row:std::sync::Arc<ObjectRecord>| !#[trigger] cache.ensures((owner,id),Some(row))))
            ==> remaining.sizes()==
                if resources.sizes().len()==0 {resources.sizes()} else {resources.sizes().drop_last()},
        !(out matches Ok((_,None))),
        out matches Err(error) ==> observed==crate::read_admission::LIFECYCLE_CLOSED
            || (observed!=crate::read_admission::LIFECYCLE_USABLE && recover.ensures((),Err(error)))
            || crate::indexed_frame::single_refused(&reader.file,(id,index@[id]),format,hash,identify,
                if resources.sizes().len()==0 {0nat} else {resources.sizes().last().0},
                if resources.sizes().len()==0 {0nat} else {resources.sizes().last().1},Err(error)),
{
    let probe = |resources:crate::indexed_frame::PreparedReads,p:&u64,object:ObjectId| -> (out:Result<
        (crate::indexed_frame::PreparedReads,Option<std::sync::Arc<ObjectRecord>>),crate::indexed_frame::SingleError<M::Error>>)
        requires p == owner, object == id,
        ensures out matches Ok((remaining,result)) ==> remaining.sizes()==resources.sizes()
            && cache.ensures((p,object),result),
            out matches Err(error) ==> observed==crate::read_admission::LIFECYCLE_CLOSED
                || (observed!=crate::read_admission::LIFECYCLE_USABLE && recover.ensures((),Err(error))),
            out matches Ok((_,Some(row))) ==> row.same_contents(&recovered.records@[id]),
    {
        let result = crate::read_admission::probe_object(observed,closed(),p,object,recover,cache)?;
        Ok((resources,result))
    };
    let read = |resources:crate::indexed_frame::PreparedReads,p:&u64,object:ObjectId| -> (out:Result<
        (crate::indexed_frame::PreparedReads,crate::read_admission::Attempt<std::sync::Arc<ObjectRecord>>),
        crate::indexed_frame::SingleError<M::Error>>)
        requires object == id,
        ensures out matches Ok((remaining,_)) ==> remaining.sizes()==if resources.sizes().len()==0 {resources.sizes()} else {resources.sizes().drop_last()},
            !(out matches Ok((_,crate::read_admission::Attempt::Retry))),
            !(out matches Ok((_,crate::read_admission::Attempt::Missing))),
            out matches Err(error) ==> crate::indexed_frame::single_refused(&reader.file,(id,index@[id]),format,hash,identify,
                if resources.sizes().len()==0 {0nat} else {resources.sizes().last().0},
                if resources.sizes().len()==0 {0nat} else {resources.sizes().last().1},Err(error)),
            out matches Ok((_,crate::read_admission::Attempt::Found(row))) ==>
            row.same_contents(&recovered.records@[id]),
    {
        let current = reader.generation();
        capture_retained_snapshot(
            recovered,reader,index,p,object,current,current,format,hash,identify,resources,
        )
    };
    let result=crate::read_admission::read_until_current_state(owner,id,resources,probe,read);
    proof {
        assert forall|before:crate::indexed_frame::PreparedReads,steps:Seq<(crate::indexed_frame::PreparedReads,crate::indexed_frame::PreparedReads)>|
            crate::read_admission::retry_trace(owner,id,resources,before,probe,read,steps)
            implies steps.len()==0 && before==resources by {
            if steps.len()>0 {
                let first=steps[0];
                assert(read.ensures((first.0,owner,id),Ok((first.1,crate::read_admission::Attempt::Retry))));
                assert(false);
            }
        }
        if observed==crate::read_admission::LIFECYCLE_USABLE
            && (forall|row:std::sync::Arc<ObjectRecord>| !#[trigger] cache.ensures((owner,id),Some(row))) {
            if let Ok((remaining,Some(row)))=&result {
                assert forall|before:crate::indexed_frame::PreparedReads,after:crate::indexed_frame::PreparedReads|
                    !#[trigger] probe.ensures((before,owner,id),Ok((after,Some(*row)))) by {
                    assert(!cache.ensures((owner,id),Some(*row)));
                }
                assert(exists|before:crate::indexed_frame::PreparedReads,after_probe:crate::indexed_frame::PreparedReads,
                    after_read:crate::indexed_frame::PreparedReads,
                    steps:Seq<(crate::indexed_frame::PreparedReads,crate::indexed_frame::PreparedReads)>|
                    probe.ensures((before,owner,id),Ok((after_probe,None)))
                    && crate::read_admission::retry_trace(owner,id,resources,before,probe,read,steps)
                    && after_read==*remaining
                    && read.ensures((after_probe,owner,id),Ok((after_read,crate::read_admission::Attempt::Found(*row)))));
                let (before,after_probe,after_read,steps)=choose|before:crate::indexed_frame::PreparedReads,
                    after_probe:crate::indexed_frame::PreparedReads,after_read:crate::indexed_frame::PreparedReads,
                    steps:Seq<(crate::indexed_frame::PreparedReads,crate::indexed_frame::PreparedReads)>|
                    probe.ensures((before,owner,id),Ok((after_probe,None)))
                    && crate::read_admission::retry_trace(owner,id,resources,before,probe,read,steps)
                    && after_read==*remaining
                    && read.ensures((after_probe,owner,id),Ok((after_read,crate::read_admission::Attempt::Found(*row))));
                assert(crate::read_admission::retry_trace(owner,id,resources,before,probe,read,steps));
                if steps.len()>0 {
                    reveal(crate::read_admission::retry_trace);
                    let first=steps[0];
                    assert(read.ensures((first.0,owner,id),Ok((first.1,crate::read_admission::Attempt::Retry))));
                    assert(false);
                }
                reveal(crate::read_admission::retry_trace);
                assert(steps.len()==0 && before==resources);
                assert(after_probe.sizes()==resources.sizes());
                assert(remaining.sizes()==if resources.sizes().len()==0 {resources.sizes()} else {resources.sizes().drop_last()});
            }
        }
    }
    result
}

/// The first point read over a recovered arena uses the captured cold path.
pub(crate) fn cold_read_retained<M,H,I>(
    recovered:&Loaded<u64>,reader:&crate::read_admission::Reader<M>,
    index:&BTreeMap<ObjectId,ArenaLocation>,owner:&u64,id:ObjectId,
    format:crate::indexed_frame::Format,hash:H,identify:I,resources:crate::indexed_frame::PreparedReads,
) -> (out:Result<(crate::indexed_frame::PreparedReads,Option<std::sync::Arc<ObjectRecord>>),crate::indexed_frame::SingleError<M::Error>>)
    where M:positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&ObjectRecord)->[u8;32]+Copy,
    requires retained(recovered,reader.file.image(),index@,format.scheme),
        btree_map_inv(index), obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
        recovered.records@.contains_key(id), index@.contains_key(id),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
    ensures (exists|source:ObjectRecord|
            crate::hosted_workspace_references::cold_file_content::prepared_read::readable_source(
                &reader.file,id,index@[id],format,hash,identify,source)
            && resources.sizes().len()>0 && resources.sizes().last().0>=index@[id].payload_len
            && resources.sizes().last().1>=source.contents().3.len())
            && (forall|at:u64,e:M::Error| at<reader.file.image().len() ==> !#[trigger] reader.file.io_error(at,e))
            ==> out.is_ok(),
        out matches Ok((remaining,_)) ==> remaining.sizes()==
            if resources.sizes().len()==0 {resources.sizes()} else {resources.sizes().drop_last()},
        out matches Ok((_,Some(row))) ==> row.same_contents(&recovered.records@[id]),
        !(out matches Ok((_,None))),
        out matches Err(error) ==> crate::indexed_frame::single_refused(&reader.file,(id,index@[id]),format,hash,identify,
            if resources.sizes().len()==0 {0nat} else {resources.sizes().last().0},
            if resources.sizes().len()==0 {0nat} else {resources.sizes().last().1},Err(error)),
{
    let result=read_retained_with_cache(recovered,reader,index,owner,id,format,hash,identify,
        crate::read_admission::LIFECYCLE_USABLE,
        || Ok(()),
        |_: &u64, _: ObjectId| -> (out: Option<std::sync::Arc<ObjectRecord>>)
            ensures out.is_none(),
        { None },
        || crate::indexed_frame::SingleError::Placement,resources,
    );
    proof {
        if let Err(error)=&result {
            if (exists|source:ObjectRecord|
                crate::hosted_workspace_references::cold_file_content::prepared_read::readable_source(
                    &reader.file,id,index@[id],format,hash,identify,source)
                && resources.sizes().len()>0 && resources.sizes().last().0>=index@[id].payload_len
                && resources.sizes().last().1>=source.contents().3.len())
                && (forall|at:u64,e:M::Error| at<reader.file.image().len() ==> !#[trigger] reader.file.io_error(at,e)) {
                let source=choose|source:ObjectRecord|
                    crate::hosted_workspace_references::cold_file_content::prepared_read::readable_source(
                        &reader.file,id,index@[id],format,hash,identify,source)
                    && resources.sizes().len()>0 && resources.sizes().last().0>=index@[id].payload_len
                    && resources.sizes().last().1>=source.contents().3.len();
                crate::hosted_workspace_references::cold_file_content::prepared_read::no_single_refusal(
                    &reader.file,id,index@[id],format,hash,identify,
                    resources.sizes().last().0,resources.sizes().last().1,source,*error);
            }
        }
    }
    result
}

/// Load the scanned history through resource-carrying native frontier recovery.
#[verifier::spinoff_prover]
pub(crate) fn load_history<A:positional_read::Media,P:Ord,H,I,F>(resources:preload::stateful_batch::ColdResources,history:BTreeMap<P,(RootState,u64)>,at:u64,arena:&A,
    index:&BTreeMap<ObjectId,ArenaLocation>,batch:u64,limit:u64,scheme:root_wire::Scheme,hash:H,identify:I,project:F)
    -> (out:Option<(preload::stateful_batch::ColdResources,Loaded<P>)>)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,I:Fn(&ObjectRecord)->[u8;32]+Copy,F:FnOnce(&BTreeMap<P,(RootState,u64)>)->BTreeMap<P,RootState>,
    requires btree_map_inv(&history),btree_map_inv(index),obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        forall|m:[u8;8],n:u64,b:&[u8]| #[trigger] hash.requires((m,n,b)),forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
        forall|h:&BTreeMap<P,(RootState,u64)>| btree_map_inv(h) ==> #[trigger] project.requires((h,)),
        forall|h:&BTreeMap<P,(RootState,u64)>,t:BTreeMap<P,RootState>| #[trigger] project.ensures((h,),t) ==> btree_map_inv(&t),
    ensures ({
        let format=Format{magic:arena_frame::ARENA_MAGIC,version:arena_frame::FRAME_VERSION,scheme,limit};
        preload::stateful_batch::prepared_arena(resources,index@,arena,format,hash,identify)
        && (exists|staged:Map<ObjectId,ObjectRecord>,rank:Map<ObjectId,nat>|
            #[trigger] preload::stateful_batch::ranked_staged_graph(arena.image(),index@,format,history@,staged,rank))
        && (forall|candidate:BTreeMap<P,RootState>| #[trigger] project.ensures((&history,),candidate)
            ==> candidate@==history@.map_values(|entry:(RootState,u64)|entry.0))
        ==> out.is_some()
    }),
        out matches Some((remaining,v)) ==>
        remaining.reads.sizes().len()+v.records@.dom().len()>=resources.reads.sizes().len()
        && remaining.scratch.len()>=resources.scratch.len()
        && remaining.reads.sizes().len()<=resources.reads.sizes().len()
        && remaining.reads.sizes()==resources.reads.sizes().take(remaining.reads.sizes().len() as int),
        out matches Some((_,v)) ==> v.end==at && v.history@==history@ && retained(&v,arena.image(),index@,scheme)
        && preload::identified_by(v.records@,identify),
{
    let candidate=project(&history);
    let format=Format{magic:arena_frame::ARENA_MAGIC,version:arena_frame::FRAME_VERSION,scheme,limit};
    let (resources,roots,(records,known))=preload::stateful_batch::preload_closure(resources,index,&history,arena,batch,format,hash,identify,candidate)?;
    assert(format.scheme==scheme);
    assert(preload::backed_by_arena(arena.image(),index@,format.scheme,records@));
    let v=Loaded{roots,records,known,history:Ghost(history@),end:at,journal:Ghost(None)};
    proof {
        let h=v.history@;
        assert(v.roots@.dom()==h.dom());
        assert(forall|p:P| #[trigger] h.contains_key(p) ==> v.roots@[p]==h[p].0);
        assert(v.known@==v.records@.dom() && v.known@.subset_of(index@.dom()));
        assert(crate::journal_preload::closed_on(v.records@,v.known@));
        assert(preload::backed_by_arena(arena.image(),index@,scheme,v.records@));
        assert(forall|p:P| #[trigger] h.contains_key(p) ==> exists|s:Set<ObjectId>| #[trigger] journal_closure::admitted(&v.records,h[p].0.commit,s) && s.subset_of(v.known@));
        assert(forall|k:ObjectId| #[trigger] v.known@.contains(k) ==> exists|p:P,s:Set<ObjectId>| h.contains_key(p) && #[trigger] journal_closure::admitted(&v.records,h[p].0.commit,s) && s.contains(k));
    }
    assert(retained(&v,arena.image(),index@,scheme));
    Some((resources,v))
}
}
