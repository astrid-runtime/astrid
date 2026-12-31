//! Stage source chunks before packing their immutable tree nodes.
use super::*;
use super::staging::*;

verus! {
/// Construction certificate derived before publication, opaque to the large
/// cancellation composition. It records staged structure, never cold output.
#[verifier::opaque]
pub(crate) open spec fn constructed(
    records:Map<ObjectId,crate::ObjectRecord>,commit:ObjectId,file:ObjectId,
    name:&crate::ContentName,bytes:Seq<u8>,count:nat,
) -> bool {
    let depth=packing_depth(count);
    &&& forall|root:crate::RootState| root.commit==commit ==> owner_file(records,root,name,file)
    &&& records.contains_key(file)
    &&& exists|h:crate::file_wire::Header| h.wire()==records[file].contents().2
        && h.logical==bytes.len() && h.logical>0 && h.chunks==count
        && h.chunks<=child_range::tier_capacity(depth)
        && (depth==0 || child_range::tier_capacity((depth-1) as nat)<h.chunks)
        && records[file].contents().3.len()==1 && records[file].contents().3[0].fields().2 is Owns
        && complete(records,records[file].contents().3[0].fields().1,depth)
        && content_bytes(records,records[file].contents().3[0].fields().1,depth)==bytes
}

pub(crate) fn stage_source_chunks<F>(
    records:&mut std::collections::BTreeMap<ObjectId,crate::ObjectRecord>,
    version:ObjectFormatVersion,chunks:&[Vec<u8>],identify:F,
) -> (out:Option<Vec<ObjectId>>)
    where F:Fn(&crate::ObjectRecord)->ObjectId+Copy,
    requires vstd::std_specs::btree::btree_map_inv(old(records)),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<crate::ObjectRecord>(),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
    ensures vstd::std_specs::btree::btree_map_inv(final(records)),
        final(records)@.len()<=old(records)@.len()+chunks.len(),
        crate::journal_preload::closed_on(old(records)@,old(records)@.dom()) ==>
            crate::journal_preload::closed_on(final(records)@,final(records)@.dom()),
        forall|id:ObjectId| final(records)@.contains_key(id) && !old(records)@.contains_key(id) ==>
            identify.ensures((&(#[trigger] final(records)@[id]),),id) && final(records)@[id].contents().0 is Chunk,
        forall|id:ObjectId| final(records)@.contains_key(id) && !old(records)@.contains_key(id) ==>
            final(records)@[id].contents().3.len()==0 && exists|j:int| 0<=j<chunks.len()
                && final(records)@[id].contents().2==(#[trigger] chunks@[j])@,
        old(records)@.is_empty() ==> forall|id:ObjectId| final(records)@.contains_key(id) ==>
            identify.ensures((&(#[trigger] final(records)@[id]),),id),
        old(records)@.is_empty() ==> forall|id:ObjectId| final(records)@.contains_key(id) ==>
            ((#[trigger] final(records)@[id]).contents().0 is Chunk
                && final(records)@[id].contents().1==version.number() && final(records)@[id].contents().3.len()==0
                && final(records)@[id].contents().4==0 && final(records)@[id].contents().5 is Data),
        old(records)@.is_empty() ==> forall|id:ObjectId| final(records)@.contains_key(id) ==>
            exists|record:crate::ObjectRecord| #[trigger] identify.ensures((&record,),id) && record.contents().0 is Chunk,
        chunks.len()<=1 && old(records)@.is_empty() ==> out.is_some(),
        chunks.len()<=1 && (forall|row:crate::ObjectRecord,id:ObjectId| #[trigger] identify.ensures((&row,),id)
            && row.contents().0 is Chunk ==> !old(records)@.contains_key(id)) ==> out.is_some(),
        out.is_none() ==> exists|id:ObjectId,record:crate::ObjectRecord,at:int|
            0<=at<chunks.len() && #[trigger] identify.ensures((&record,),id)
            && final(records)@.contains_key(id) && final(records)@[id]!=record
            && record.contents()==(crate::ObjectKind::Chunk,version.number(),(#[trigger] chunks@[at])@,Seq::empty(),0,crate::ObjectClass::Data),
        out matches Some(ids) ==> forall|j:int| 0<=j<ids.len() ==> {
            let row=#[trigger] final(records)@[ids@[j]];
            &&& row.contents()==(crate::ObjectKind::Chunk,version.number(),chunks@[j]@,Seq::empty(),0,crate::ObjectClass::Data)
        },
        out matches Some(ids) ==> forall|j:int| 0<=j<ids.len() ==>
            identify.ensures((&(#[trigger] final(records)@[ids@[j]]),),ids@[j]),
        out matches Some(ids) ==> ids.len()==chunks.len(),
        out matches Some(ids) ==> forall|i:int| 0<=i<ids.len() ==>
            #[trigger] complete(final(records)@,ids@[i],0),
        out matches Some(ids) ==> forall|i:int| 0<=i<ids.len() ==>
            content_bytes(final(records)@,ids@[i],0)==(#[trigger] chunks@[i])@,
        forall|id:ObjectId| #[trigger] old(records)@.contains_key(id) ==>
            final(records)@.contains_key(id) && final(records)@[id]==old(records)@[id],
{
    let mut ids=Vec::<ObjectId>::new();
    let mut i=0usize;
    while i<chunks.len()
        invariant i<=chunks.len(),ids.len()==i,
            records@.len()<=old(records)@.len()+i,
            crate::journal_preload::closed_on(old(records)@,old(records)@.dom()) ==>
                crate::journal_preload::closed_on(records@,records@.dom()),
            vstd::std_specs::btree::btree_map_inv(records),
            vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
            vstd::laws_eq::obeys_concrete_eq::<crate::ObjectRecord>(),
            forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
            forall|j:int| 0<=j<i ==> (#[trigger] records@[ids@[j]]).contents()
                ==(crate::ObjectKind::Chunk,version.number(),chunks@[j]@,Seq::empty(),0,crate::ObjectClass::Data),
            forall|j:int| 0<=j<i ==> identify.ensures((&(#[trigger] records@[ids@[j]]),),ids@[j]),
            forall|j:int| 0<=j<i ==> #[trigger] complete(records@,ids@[j],0),
            forall|j:int| 0<=j<i ==> content_bytes(records@,ids@[j],0)==(#[trigger] chunks@[j])@,
            forall|id:ObjectId| #[trigger] old(records)@.contains_key(id) ==>
                records@.contains_key(id) && records@[id]==old(records)@[id],
            old(records)@.is_empty() ==> forall|id:ObjectId| records@.contains_key(id) ==>
                ((#[trigger] records@[id]).contents().0 is Chunk
                    && records@[id].contents().1==version.number() && records@[id].contents().3.len()==0
                    && records@[id].contents().4==0 && records@[id].contents().5 is Data),
            old(records)@.is_empty() ==> forall|id:ObjectId| records@.contains_key(id) ==>
                exists|record:crate::ObjectRecord| #[trigger] identify.ensures((&record,),id) && record.contents().0 is Chunk,
            old(records)@.is_empty() ==> forall|id:ObjectId| records@.contains_key(id) ==>
                identify.ensures((&(#[trigger] records@[id]),),id),
            forall|id:ObjectId| records@.contains_key(id) && !old(records)@.contains_key(id) ==>
                identify.ensures((&(#[trigger] records@[id]),),id) && records@[id].contents().0 is Chunk,
            forall|id:ObjectId| records@.contains_key(id) && !old(records)@.contains_key(id) ==>
                records@[id].contents().3.len()==0 && exists|j:int| 0<=j<i
                    && records@[id].contents().2==(#[trigger] chunks@[j])@,
            i==0 ==> records@==old(records)@,
        decreases chunks.len()-i,
    {
        let ghost before=records@;
        let ghost previous_ids=ids@;
        let mut bytes=Vec::new();bytes.extend_from_slice(chunks[i].as_slice());
        assert(bytes@ =~= chunks@[i as int]@);
        let id=match stage_constructed_chunk(records,version,bytes,identify) {
            Ok(id)=>id,
            Err(error)=>{
                assert(!(chunks.len()<=1 && old(records)@.is_empty()));
                proof {
                    if chunks.len()<=1 && (forall|row:crate::ObjectRecord,key:ObjectId| #[trigger] identify.ensures((&row,),key)
                        && row.contents().0 is Chunk ==> !old(records)@.contains_key(key)) {
                        assert(i==0);
                        let candidate=choose|row:crate::ObjectRecord| #[trigger] identify.ensures((&row,),error)
                            && before[error]!=row && row.contents().0 is Chunk;
                        assert(!old(records)@.contains_key(error));
                        assert(false);
                    }
                    let record=choose|record:crate::ObjectRecord| #[trigger] identify.ensures((&record,),error)
                        && before[error]!=record
                        && record.contents()==(crate::ObjectKind::Chunk,version.number(),chunks@[i as int]@,Seq::empty(),0,crate::ObjectClass::Data);
                    assert(records@.contains_key(error));
                    assert(exists|id:ObjectId,row:crate::ObjectRecord,at:int|
                        0<=at<chunks.len() && #[trigger] identify.ensures((&row,),id)
                        && records@.contains_key(id) && records@[id]!=row
                        && row.contents()==(crate::ObjectKind::Chunk,version.number(),(#[trigger] chunks@[at])@,Seq::empty(),0,crate::ObjectClass::Data)) by {
                        assert(identify.ensures((&record,),error));
                    }
                }
                return None;
            },
        };
        proof {
            assert forall|j:int| 0<=j<i implies complete(records@,ids@[j],0)
                && content_bytes(records@,ids@[j],0)==(#[trigger] chunks@[j])@ by {
                extend_completed_tree(before,records@,ids@[j],0);
            }
            completed_chunk(records@,id);
            let inserted=choose|row:crate::ObjectRecord| #[trigger] identify.ensures((&row,),id)
                && records@==before.insert(id,row);
            assert(inserted.contents().0 is Chunk);
            if crate::journal_preload::closed_on(old(records)@,old(records)@.dom()) {
                reveal_with_fuel(crate::closure_walk::children,1);
                assert(inserted.contents().3.len()==0);
                insert_closed(before,records@,id,inserted);
            }

            assert(inserted.contents().2==chunks@[i as int]@ && inserted.contents().3.len()==0);
            assert forall|key:ObjectId| records@.contains_key(key) && !old(records)@.contains_key(key) implies
                records@[key].contents().3.len()==0 && exists|j:int| 0<=j<i+1
                    && records@[key].contents().2==(#[trigger] chunks@[j])@ by {
                if key==id {
                    assert(records@[key]==inserted);
                    assert(exists|j:int| 0<=j<i+1 && records@[key].contents().2==(#[trigger] chunks@[j])@) by {
                        assert(records@[key].contents().2==chunks@[i as int]@);
                    }
                } else {assert(records@[key]==before[key]);}
            }
            assert forall|key:ObjectId| records@.contains_key(key) && !old(records)@.contains_key(key) implies
                identify.ensures((&(#[trigger] records@[key]),),key) && records@[key].contents().0 is Chunk by {
                if key==id {assert(records@[key]==inserted);}
                else {assert(records@[key]==before[key]);}
            }
            if old(records)@.is_empty() {
                let record=choose|record:crate::ObjectRecord| #[trigger] identify.ensures((&record,),id)
                    && records@==before.insert(id,record);
                assert(record.contents().0 is Chunk);
                assert(record==records@[id]);
                assert forall|key:ObjectId| records@.contains_key(key) implies
                    identify.ensures((&(#[trigger] records@[key]),),key) by {
                    if key==id {assert(identify.ensures((&record,),key));}
                    else {assert(records@[key]==before[key]);}
                }
                assert forall|key:ObjectId| records@.contains_key(key) implies
                    ((#[trigger] records@[key]).contents().0 is Chunk
                        && records@[key].contents().1==version.number() && records@[key].contents().3.len()==0
                        && records@[key].contents().4==0 && records@[key].contents().5 is Data) by {
                    if key!=id {assert(records@[key]==before[key]);}
                }
                assert forall|key:ObjectId| records@.contains_key(key) implies exists|row:crate::ObjectRecord|
                    #[trigger] identify.ensures((&row,),key) && row.contents().0 is Chunk by {
                    if key==id {assert(identify.ensures((&record,),key));}
                }
            }
        }
        ids.push(id);
        proof {
            assert forall|j:int| 0<=j<ids.len() implies (#[trigger] records@[ids@[j]]).contents()
                ==(crate::ObjectKind::Chunk,version.number(),chunks@[j]@,Seq::empty(),0,crate::ObjectClass::Data) by {
                if j<i {
                    assert(ids@[j]==previous_ids[j]);
                    complete_member(before,previous_ids[j],0);
                    assert(before.contains_key(previous_ids[j]));
                    assert(records@[ids@[j]]==before[ids@[j]]);
                }
                else {assert(j==i && ids@[j]==id);}
            }

            assert forall|j:int| 0<=j<ids.len() implies #[trigger] complete(records@,ids@[j],0) by {
                if j<i {
                    assert(ids@[j]==previous_ids[j]);
                    extend_completed_tree(before,records@,previous_ids[j],0);
                }
                else {assert(ids@[j]==id);completed_chunk(records@,id);}
            }
            assert forall|j:int| 0<=j<ids.len() implies
                content_bytes(records@,ids@[j],0)==(#[trigger] chunks@[j])@ by {
                if j<i {
                    assert(ids@[j]==previous_ids[j]);
                    extend_completed_tree(before,records@,previous_ids[j],0);
                }
                else {assert(ids@[j]==id);}
            }
        }
        i+=1;
    }
    Some(ids)
}
#[verifier::spinoff_prover]
proof fn partition_prefix(source:Seq<u8>,ends:Seq<usize>,chunks:Seq<Vec<u8>>,n:int)
    requires chunks.len()==ends.len(),0<=n<=chunks.len(),
        forall|i:int| 0<=i<ends.len() ==> 0<(#[trigger] ends[i])<=source.len()
            && (i>0 ==> ends[i-1]<ends[i]),
        forall|i:int| 0<=i<chunks.len() ==> (#[trigger] chunks[i])@
            ==source.subrange(if i==0 {0} else {ends[i-1] as int},ends[i] as int),
    ensures concatenated(chunks.map(|i:int,v:Vec<u8>| v@),n)
        ==source.take(if n==0 {0} else {ends[n-1] as int}),
    decreases n,
{
    if n>0 {
        partition_prefix(source,ends,chunks,n-1);
        reveal_with_fuel(concatenated,1);
        let start=if n==1 {0int} else {ends[n-2] as int};
        assert(source.take(start)+source.subrange(start,ends[n-1] as int) =~= source.take(ends[n-1] as int));
    }
}

/// Materialize the byte partition produced by a chunker from its contiguous
/// source offsets. No chunk payload is independently supplied by an adapter.
#[verifier::spinoff_prover]
pub(crate) fn partition_source(source:&[u8],ends:&[usize]) -> (chunks:Vec<Vec<u8>>)
    requires (source.len()==0 && ends.len()==0) || (ends.len()>0 && ends@[ends.len() as int-1]==source.len()),
        forall|i:int| 0<=i<ends.len() ==> 0<(#[trigger] ends@[i])<=source.len()
            && (i>0 ==> ends@[i-1]<ends@[i]),
    ensures chunks.len()==ends.len(),
        forall|i:int| 0<=i<chunks.len() ==> (#[trigger] chunks@[i])@
            ==source@.subrange(if i==0 {0} else {ends@[i-1] as int},ends@[i] as int),
        concatenated(chunks@.map(|i:int,v:Vec<u8>| v@),chunks.len() as int)==source@,
{
    let mut chunks=Vec::<Vec<u8>>::new();
    let mut i=0usize;
    let mut start=0usize;
    while i<ends.len()
        invariant i<=ends.len(),chunks.len()==i,
            start==if i==0 {0usize} else {ends@[i as int-1]},start<=source.len(),
            forall|j:int| 0<=j<chunks.len() ==> (#[trigger] chunks@[j])@
                ==source@.subrange(if j==0 {0} else {ends@[j-1] as int},ends@[j] as int),
            forall|j:int| 0<=j<ends.len() ==> 0<(#[trigger] ends@[j])<=source.len()
                && (j>0 ==> ends@[j-1]<ends@[j]),
        decreases ends.len()-i,
    {
        let end=ends[i];
        let mut bytes=Vec::new();bytes.extend_from_slice(&source[start..end]);
        chunks.push(bytes);
        start=end;i+=1;
    }
    proof {partition_prefix(source@,ends@,chunks@,chunks.len() as int);}
    chunks
}

/// Stage every contiguous source partition from the original source itself.
/// The caller supplies chunk boundaries, but cannot substitute chunk payloads.
pub(crate) fn stage_partitioned_source<F>(
    records:&mut std::collections::BTreeMap<ObjectId,crate::ObjectRecord>,
    version:ObjectFormatVersion,source:&[u8],ends:&[usize],identify:F,
) -> (out:Option<(Vec<ObjectId>,Vec<Vec<u8>>)>)
    where F:Fn(&crate::ObjectRecord)->ObjectId+Copy,
    requires vstd::std_specs::btree::btree_map_inv(old(records)),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<crate::ObjectRecord>(),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
        (source.len()==0 && ends.len()==0) || (ends.len()>0 && ends@[ends.len() as int-1]==source.len()),
        forall|i:int| 0<=i<ends.len() ==> 0<(#[trigger] ends@[i])<=source.len()
            && (i>0 ==> ends@[i-1]<ends@[i]),
    ensures vstd::std_specs::btree::btree_map_inv(final(records)),
        final(records)@.len()<=old(records)@.len()+ends.len(),
        crate::journal_preload::closed_on(old(records)@,old(records)@.dom()) ==>
            crate::journal_preload::closed_on(final(records)@,final(records)@.dom()),
        forall|id:ObjectId| final(records)@.contains_key(id) && !old(records)@.contains_key(id) ==>
            identify.ensures((&(#[trigger] final(records)@[id]),),id) && final(records)@[id].contents().0 is Chunk,
        forall|id:ObjectId| final(records)@.contains_key(id) && !old(records)@.contains_key(id) ==>
            final(records)@[id].contents().3.len()==0 && final(records)@[id].contents().2.len()<=source.len(),
        old(records)@.is_empty() ==> forall|id:ObjectId| final(records)@.contains_key(id) ==>
            identify.ensures((&(#[trigger] final(records)@[id]),),id),
        old(records)@.is_empty() ==> forall|id:ObjectId| final(records)@.contains_key(id) ==>
            ((#[trigger] final(records)@[id]).contents().0 is Chunk
                && final(records)@[id].contents().1==version.number() && final(records)@[id].contents().3.len()==0
                && final(records)@[id].contents().4==0 && final(records)@[id].contents().5 is Data),
        old(records)@.is_empty() ==> forall|id:ObjectId| final(records)@.contains_key(id) ==>
            exists|record:crate::ObjectRecord| #[trigger] identify.ensures((&record,),id) && record.contents().0 is Chunk,
        ends.len()<=1 && old(records)@.is_empty() ==> out.is_some(),
        ends.len()<=1 && (forall|row:crate::ObjectRecord,id:ObjectId| #[trigger] identify.ensures((&row,),id)
            && row.contents().0 is Chunk ==> !old(records)@.contains_key(id)) ==> out.is_some(),
        out.is_none() ==> exists|id:ObjectId,record:crate::ObjectRecord,at:int|
            0<=at<ends.len() && #[trigger] identify.ensures((&record,),id)
            && final(records)@.contains_key(id) && final(records)@[id]!=record
            && record.contents()==(crate::ObjectKind::Chunk,version.number(),
                source@.subrange(if at==0 {0} else {ends@[at-1] as int},(#[trigger] ends@[at]) as int),
                Seq::empty(),0,crate::ObjectClass::Data),
        out matches Some((ids,chunks)) ==> forall|j:int| 0<=j<ids.len() ==>
            identify.ensures((&(#[trigger] final(records)@[ids@[j]]),),ids@[j]),
        out matches Some((ids,chunks)) ==> forall|j:int| 0<=j<ids.len() ==>
            (#[trigger] final(records)@[ids@[j]]).contents()
                ==(crate::ObjectKind::Chunk,version.number(),chunks@[j]@,Seq::empty(),0,crate::ObjectClass::Data),
        out matches Some((ids,chunks)) ==> ids.len()==chunks.len() && chunks.len()==ends.len()
            && concatenated(chunks@.map(|i:int,v:Vec<u8>| v@),chunks.len() as int)==source@,
        out matches Some((ids,chunks)) ==> forall|i:int| 0<=i<ids.len() ==>
            #[trigger] complete(final(records)@,ids@[i],0),
        out matches Some((ids,chunks)) ==> forall|i:int| 0<=i<ids.len() ==>
            content_bytes(final(records)@,ids@[i],0)==(#[trigger] chunks@[i])@,
        forall|id:ObjectId| #[trigger] old(records)@.contains_key(id) ==>
            final(records)@.contains_key(id) && final(records)@[id]==old(records)@[id],
{
    let chunks=partition_source(source,ends);
    let ids=match stage_source_chunks(records,version,chunks.as_slice(),identify) {
        Some(ids)=>ids,
        None=>{
            proof {
                let (id,record,at)=choose|id:ObjectId,record:crate::ObjectRecord,at:int|
                    0<=at<chunks.len() && #[trigger] identify.ensures((&record,),id)
                    && records@.contains_key(id) && records@[id]!=record
                    && record.contents()==(crate::ObjectKind::Chunk,version.number(),
                        (#[trigger] chunks@[at])@,Seq::empty(),0,crate::ObjectClass::Data);
                assert(chunks@[at]@==source@.subrange(if at==0 {0} else {ends@[at-1] as int},ends@[at] as int));
            }
            return None;
        },
    };
    proof {
        assert forall|id:ObjectId| records@.contains_key(id) && !old(records)@.contains_key(id) implies
            records@[id].contents().2.len()<=source.len() by {
            let j=choose|j:int| 0<=j<chunks.len() && records@[id].contents().2==(#[trigger] chunks@[j])@;
            assert(chunks@[j]@==source@.subrange(if j==0 {0} else {ends@[j-1] as int},ends@[j] as int));
        }
        assert(ids.len()==chunks.len());
        assert forall|i:int| 0<=i<ids.len() implies complete(final(records)@,ids@[i],0)
            && content_bytes(final(records)@,ids@[i],0)==(#[trigger] chunks@[i])@ by {}
    }
    Some((ids,chunks))
}

/// Feed the actual checked overwrite emitter into source partitioning and
/// immutable chunk staging; no independent original or replacement chunk bytes.
pub(crate) fn stage_overwrite_chunks<F>(
    records:&mut std::collections::BTreeMap<ObjectId,crate::ObjectRecord>,
    version:ObjectFormatVersion,original:&[u8],patch:&[u8],offset:usize,ends:&[usize],identify:F,
) -> (out:Option<(Vec<ObjectId>,Vec<Vec<u8>>)>)
    where F:Fn(&crate::ObjectRecord)->ObjectId+Copy,
    requires vstd::std_specs::btree::btree_map_inv(old(records)),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<crate::ObjectRecord>(),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
        offset<original.len(),patch.len()>0,offset as int+patch.len()<=usize::MAX,
        ends.len()>0,ends@[ends.len() as int-1]==(if original.len()>offset as int+patch.len() {original.len() as int} else {offset as int+patch.len()}),
        forall|i:int| 0<=i<ends.len() ==> 0<(#[trigger] ends@[i])<=(if original.len()>offset as int+patch.len() {original.len() as int} else {offset as int+patch.len()})
            && (i>0 ==> ends@[i-1]<ends@[i]),
    ensures vstd::std_specs::btree::btree_map_inv(final(records)),
        final(records)@.len()<=old(records)@.len()+ends.len(),
        crate::journal_preload::closed_on(old(records)@,old(records)@.dom()) ==>
            crate::journal_preload::closed_on(final(records)@,final(records)@.dom()),
        forall|id:ObjectId| final(records)@.contains_key(id) && !old(records)@.contains_key(id) ==>
            identify.ensures((&(#[trigger] final(records)@[id]),),id) && final(records)@[id].contents().0 is Chunk,
        forall|id:ObjectId| final(records)@.contains_key(id) && !old(records)@.contains_key(id) ==>
            final(records)@[id].contents().3.len()==0 && final(records)@[id].contents().2.len()<=original.len()+patch.len(),
        old(records)@.is_empty() ==> forall|id:ObjectId| final(records)@.contains_key(id) ==>
            identify.ensures((&(#[trigger] final(records)@[id]),),id),
        old(records)@.is_empty() ==> forall|id:ObjectId| final(records)@.contains_key(id) ==>
            ((#[trigger] final(records)@[id]).contents().0 is Chunk
                && final(records)@[id].contents().1==version.number() && final(records)@[id].contents().3.len()==0
                && final(records)@[id].contents().4==0 && final(records)@[id].contents().5 is Data),
        old(records)@.is_empty() ==> forall|id:ObjectId| final(records)@.contains_key(id) ==>
            exists|record:crate::ObjectRecord| #[trigger] identify.ensures((&record,),id) && record.contents().0 is Chunk,
        ends.len()<=1 && old(records)@.is_empty() ==> out.is_some(),
        ends.len()<=1 && (forall|row:crate::ObjectRecord,id:ObjectId| #[trigger] identify.ensures((&row,),id)
            && row.contents().0 is Chunk ==> !old(records)@.contains_key(id)) ==> out.is_some(),
        out.is_none() ==> exists|id:ObjectId,record:crate::ObjectRecord,at:int|
            0<=at<ends.len() && #[trigger] identify.ensures((&record,),id)
            && final(records)@.contains_key(id) && final(records)@[id]!=record
            && record.contents()==(crate::ObjectKind::Chunk,version.number(),
                crate::lease_model::hosted_owner_overwrite::overwrite_bytes(original@,patch@,offset as int)
                    .subrange(if at==0 {0} else {ends@[at-1] as int},(#[trigger] ends@[at]) as int),
                Seq::empty(),0,crate::ObjectClass::Data),
        out matches Some((ids,chunks)) ==> forall|j:int| 0<=j<ids.len() ==>
            identify.ensures((&(#[trigger] final(records)@[ids@[j]]),),ids@[j]),
        out matches Some((ids,chunks)) ==> forall|j:int| 0<=j<ids.len() ==>
            (#[trigger] final(records)@[ids@[j]]).contents()
                ==(crate::ObjectKind::Chunk,version.number(),chunks@[j]@,Seq::empty(),0,crate::ObjectClass::Data),
        out matches Some((ids,chunks)) ==> ids.len()==chunks.len() && ids.len()==ends.len()
            && concatenated(chunks@.map(|i:int,v:Vec<u8>| v@),chunks.len() as int)
                ==crate::lease_model::hosted_owner_overwrite::overwrite_bytes(original@,patch@,offset as int),
        out matches Some((ids,chunks)) ==> forall|i:int| 0<=i<ids.len() ==>
            #[trigger] complete(final(records)@,ids@[i],0),
        out matches Some((ids,chunks)) ==> forall|i:int| 0<=i<ids.len() ==>
            content_bytes(final(records)@,ids@[i],0)==(#[trigger] chunks@[i])@,
        forall|id:ObjectId| #[trigger] old(records)@.contains_key(id) ==>
            final(records)@.contains_key(id) && final(records)@[id]==old(records)@[id],
{
    let source=crate::lease_model::hosted_owner_overwrite::owner_overwrite_stream(original,patch,offset,1);
    let out=stage_partitioned_source(records,version,source.as_slice(),ends,identify);
    proof {
        if out.is_none() {
            let (id,record,at)=choose|id:ObjectId,record:crate::ObjectRecord,at:int|
                0<=at<ends.len() && #[trigger] identify.ensures((&record,),id)
                && records@.contains_key(id) && records@[id]!=record
                && record.contents()==(crate::ObjectKind::Chunk,version.number(),
                    source@.subrange(if at==0 {0} else {ends@[at-1] as int},(#[trigger] ends@[at]) as int),
                    Seq::empty(),0,crate::ObjectClass::Data);
            assert(source@==crate::lease_model::hosted_owner_overwrite::overwrite_bytes(original@,patch@,offset as int));
        }
        if let Some((ids,chunks))=&out {
            assert(concatenated(chunks@.map(|i:int,v:Vec<u8>| v@),chunks.len() as int)==source@);
            assert forall|i:int| 0<=i<ids.len() implies complete(final(records)@,ids@[i],0)
                && content_bytes(final(records)@,ids@[i],0)==(#[trigger] chunks@[i])@ by {}
        }
    }
    out
}

/// A packing level's selected interval, copied without reordering identities or
/// accounting rows. Full fanout groups and the final partial group use this.
pub(crate) fn packing_group(ids:&[ObjectId],rows:&[(u64,u64)],start:usize,end:usize)
    -> (out:(Vec<ObjectId>,Vec<(u64,u64)>))
    requires ids.len()==rows.len(),start<end<=ids.len(),end-start<=child_range::FANOUT,
    ensures out.0@==ids@.subrange(start as int,end as int),
        out.1@==rows@.subrange(start as int,end as int),
{
    let mut selected=Vec::new();
    let mut selected_rows=Vec::new();
    let mut i=start;
    while i<end
        invariant start<=i<=end,end<=ids.len(),ids.len()==rows.len(),
            selected@==ids@.subrange(start as int,i as int),
            selected_rows@==rows@.subrange(start as int,i as int),
        decreases end-i,
    {
        selected.push(ids[i]);selected_rows.push(rows[i]);i+=1;
    }
    (selected,selected_rows)
}

/// Pack one source-order interval into its parent. No child identity, row or
/// byte position can be replaced independently of the selected interval.
pub(crate) fn stage_packing_group<F>(
    records:&mut std::collections::BTreeMap<ObjectId,crate::ObjectRecord>,version:ObjectFormatVersion,
    ids:&[ObjectId],rows:&[(u64,u64)],start:usize,end:usize,
    Ghost(parts):Ghost<Seq<Seq<u8>>>,Ghost(depth):Ghost<nat>,identify:F,
) -> (out:Option<(ObjectId,u64,u64)>)
    where F:FnOnce(&crate::ObjectRecord)->ObjectId,
    requires vstd::std_specs::btree::btree_map_inv(old(records)),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<crate::ObjectRecord>(),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
        ids.len()==rows.len(),ids.len()==parts.len(),start<end<=ids.len(),end-start<=child_range::FANOUT,
        depth>0,
        forall|i:int| start<=i<end ==> #[trigger] complete(old(records)@,ids@[i],(depth-1) as nat),
        forall|i:int| start<=i<end ==> content_bytes(old(records)@,ids@[i],(depth-1) as nat)==(#[trigger] parts[i]),
    ensures vstd::std_specs::btree::btree_map_inv(final(records)),
        out.is_none() ==> final(records)@==old(records)@,
        out.is_none() ==> row_totals(rows@.subrange(start as int,end as int),(end-start) as int).0>u64::MAX
            || row_totals(rows@.subrange(start as int,end as int),(end-start) as int).1>u64::MAX
            || exists|id:ObjectId,record:crate::ObjectRecord| old(records)@.contains_key(id)
                && #[trigger] identify.ensures((&record,),id) && old(records)@[id]!=record,
        out matches Some((tree,logical,chunks)) ==> complete(final(records)@,tree,depth)
            && content_bytes(final(records)@,tree,depth)==concatenated(parts.subrange(start as int,end as int),(end-start) as int)
            && logical==row_totals(rows@.subrange(start as int,end as int),(end-start) as int).0
            && chunks==row_totals(rows@.subrange(start as int,end as int),(end-start) as int).1,
        forall|id:ObjectId| #[trigger] old(records)@.contains_key(id) ==>
            final(records)@.contains_key(id) && final(records)@[id]==old(records)@[id],
{
    let (children,selected_rows)=packing_group(ids,rows,start,end);
    let ghost selected_parts=parts.subrange(start as int,end as int);
    proof {
        assert forall|i:int| 0<=i<children.len() implies
            complete(old(records)@,children@[i],(depth-1) as nat) by {
            assert(children@[i]==ids@[start as int+i]);
        }
        assert forall|i:int| 0<=i<children.len() implies
            content_bytes(old(records)@,children@[i],(depth-1) as nat)==(#[trigger] selected_parts[i]) by {
            assert(children@[i]==ids@[start as int+i]);
        }
    }
    stage_computed_tree(records,version,children.as_slice(),selected_rows.as_slice(),
        Ghost(selected_parts),Ghost(depth),identify)
}

proof fn concat_prefix(parts:Seq<Seq<u8>>,n:int)
    requires 0<=n<=parts.len(),
    ensures concatenated(parts,n)==concatenated(parts.take(n),n),
    decreases n,
{
    reveal_with_fuel(concatenated,1);
    if n>0 {
        concat_prefix(parts,n-1);
        concat_prefix(parts.take(n),n-1);
        assert(parts.take(n).take(n-1)==parts.take(n-1));
    }
}

proof fn concat_appended(parts:Seq<Seq<u8>>,bytes:Seq<u8>)
    ensures concatenated(parts.push(bytes),parts.len() as int+1)
        ==concatenated(parts,parts.len() as int)+bytes,
{
    reveal_with_fuel(concatenated,1);
    concat_prefix(parts.push(bytes),parts.len() as int);
    assert(parts.push(bytes).take(parts.len() as int)==parts);
}

/// Combining adjacent packed intervals preserves their original byte order.
/// Used when a completed group is appended to the next packing level.
pub(crate) proof fn concat_intervals(parts:Seq<Seq<u8>>,split:int,end:int)
    requires 0<=split<=end<=parts.len(),
    ensures concatenated(parts,end)==concatenated(parts,split)
        +concatenated(parts.subrange(split,end),end-split),
    decreases end-split,
{
    reveal_with_fuel(concatenated,1);
    if split<end {
        concat_intervals(parts,split,end-1);
        concat_prefix(parts.subrange(split,end),end-split-1);
        assert(parts.subrange(split,end).take(end-split-1) =~= parts.subrange(split,end-1));
        assert(parts.subrange(split,end)[end-split-1]==parts[end-1]);
    }
}

/// Pack all fanout groups of one level, carrying an ordered byte partition
/// upward. This is a level step; native incremental carry/finish correspondence
/// is a separate obligation of the complete packer.
pub(crate) fn pack_level<F>(
    records:&mut std::collections::BTreeMap<ObjectId,crate::ObjectRecord>,version:ObjectFormatVersion,
    ids:&[ObjectId],rows:&[(u64,u64)],Ghost(parts):Ghost<Seq<Seq<u8>>>,
    depth:u32,identify:F,
) -> (out:Option<(Vec<ObjectId>,Vec<(u64,u64)>,Ghost<Seq<Seq<u8>>>)>)
    where F:Fn(&crate::ObjectRecord)->ObjectId+Copy,
    requires vstd::std_specs::btree::btree_map_inv(old(records)),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<crate::ObjectRecord>(),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
        ids.len()==rows.len(),ids.len()==parts.len(),depth>0,
        forall|i:int| 0<=i<ids.len() ==> #[trigger] complete(old(records)@,ids@[i],(depth-1) as nat),
        forall|i:int| 0<=i<ids.len() ==> content_bytes(old(records)@,ids@[i],(depth-1) as nat)==(#[trigger] parts[i]),
    ensures vstd::std_specs::btree::btree_map_inv(final(records)),
        out.is_none() ==> (exists|start:int,end:int| 0<=start<end<=rows.len()
            && end-start<=child_range::FANOUT
            && ((#[trigger] row_totals(rows@.subrange(start,end),end-start)).0>u64::MAX
                || row_totals(rows@.subrange(start,end),end-start).1>u64::MAX))
            || exists|id:ObjectId,record:crate::ObjectRecord| final(records)@.contains_key(id)
                && #[trigger] identify.ensures((&record,),id) && final(records)@[id]!=record,
        out matches Some((next,counts,meanings)) ==> next.len()==(ids.len()+127)/128,
        out matches Some((next,counts,meanings)) ==> next.len()==counts.len() && next.len()==meanings@.len()
            && concatenated(meanings@,meanings@.len() as int)==concatenated(parts,parts.len() as int),
        out matches Some((next,counts,meanings)) ==> forall|i:int| 0<=i<next.len() ==>
            #[trigger] complete(final(records)@,next@[i],depth as nat),
        out matches Some((next,counts,meanings)) ==> forall|i:int| 0<=i<next.len() ==>
            content_bytes(final(records)@,next@[i],depth as nat)==(#[trigger] meanings@[i]),
        forall|id:ObjectId| #[trigger] old(records)@.contains_key(id) ==>
            final(records)@.contains_key(id) && final(records)@[id]==old(records)@[id],
{
    let mut next=Vec::<ObjectId>::new();
    let mut counts=Vec::<(u64,u64)>::new();
    let ghost mut meanings=Seq::<Seq<u8>>::empty();
    let mut start=0usize;
    while start<ids.len()
        invariant start<=ids.len(),ids.len()==rows.len(),ids.len()==parts.len(),depth>0,
            next.len()==counts.len(),next.len()==meanings.len(),
            next.len()==(start as int+127)/128,
            start<ids.len() ==> start as int==next.len()*128,
            concatenated(meanings,meanings.len() as int)==concatenated(parts,start as int),
            vstd::std_specs::btree::btree_map_inv(records),
            vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
            vstd::laws_eq::obeys_concrete_eq::<crate::ObjectRecord>(),
            forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
            forall|i:int| 0<=i<ids.len() ==> #[trigger] complete(records@,ids@[i],(depth-1) as nat),
            forall|i:int| 0<=i<ids.len() ==> content_bytes(records@,ids@[i],(depth-1) as nat)==(#[trigger] parts[i]),
            forall|i:int| 0<=i<next.len() ==> #[trigger] complete(records@,next@[i],depth as nat),
            forall|i:int| 0<=i<next.len() ==> content_bytes(records@,next@[i],depth as nat)==(#[trigger] meanings[i]),
            forall|id:ObjectId| #[trigger] old(records)@.contains_key(id) ==>
                records@.contains_key(id) && records@[id]==old(records)@[id],
        decreases ids.len()-start,
    {
        let end=start+((ids.len()-start).min(child_range::FANOUT));
        proof {
            assert(end as int==if ids.len()-start>=128 {start as int+128} else {ids.len() as int});
            assert((end as int+127)/128==next.len()+1) by (nonlinear_arith)
                requires start as int==next.len()*128,start<end<=start as int+128;
        }
        let ghost before=records@;
        let (tree,logical,chunks)=match stage_packing_group(records,version,ids,rows,start,end,
            Ghost(parts),Ghost(depth as nat),identify) {
            Some(tree)=>tree,
            None=>{
                proof {
                    if row_totals(rows@.subrange(start as int,end as int),(end-start) as int).0>u64::MAX
                        || row_totals(rows@.subrange(start as int,end as int),(end-start) as int).1>u64::MAX {
                        assert(exists|lo:int,hi:int| 0<=lo<hi<=rows.len() && hi-lo<=child_range::FANOUT
                            && ((#[trigger] row_totals(rows@.subrange(lo,hi),hi-lo)).0>u64::MAX
                                || row_totals(rows@.subrange(lo,hi),hi-lo).1>u64::MAX)) by {
                            assert(0<=start<end<=rows.len());
                        }
                    } else {
                        let (id,record)=choose|id:ObjectId,record:crate::ObjectRecord| before.contains_key(id)
                            && #[trigger] identify.ensures((&record,),id) && before[id]!=record;
                        assert(records@.contains_key(id));
                        assert(records@[id]==before[id]);
                    }
                }
                return None;
            },
        };
        proof {
            assert forall|i:int| 0<=i<ids.len() implies complete(records@,ids@[i],(depth-1) as nat)
                && content_bytes(records@,ids@[i],(depth-1) as nat)==(#[trigger] parts[i]) by {
                extend_completed_tree(before,records@,ids@[i],(depth-1) as nat);
            }
            assert forall|i:int| 0<=i<next.len() implies complete(records@,next@[i],depth as nat)
                && content_bytes(records@,next@[i],depth as nat)==(#[trigger] meanings[i]) by {
                extend_completed_tree(before,records@,next@[i],depth as nat);
            }
            concat_intervals(parts,start as int,end as int);
        }
        proof {
            assert forall|i:int| 0<=i<ids.len() implies #[trigger] complete(records@,ids@[i],(depth-1) as nat) by {
                extend_completed_tree(before,records@,ids@[i],(depth-1) as nat);
            }
            concat_appended(meanings,concatenated(parts.subrange(start as int,end as int),(end-start) as int));
        }
        let ghost prior_next=next@;
        next.push(tree);counts.push((logical,chunks));
        proof {
            meanings=meanings.push(concatenated(parts.subrange(start as int,end as int),(end-start) as int));
            assert forall|i:int| 0<=i<next.len() implies #[trigger] complete(records@,next@[i],depth as nat) by {
                if i<prior_next.len() {
                    assert(next@[i]==prior_next[i]);
                    extend_completed_tree(before,records@,prior_next[i],depth as nat);
                } else {assert(next@[i]==tree);}
            }
        }
        start=end;
    }
    Some((next,counts,Ghost(meanings)))
}

/// Number of complete fanout-reduction steps, independent of record identity.
pub(crate) open spec fn packing_depth(count:nat) -> nat
    decreases count,
{
    if count<=1 {0} else {1+packing_depth(((count+127)/128) as nat)}
}

proof fn ceil_fanout_bounds(n:nat)
    requires n>1,
    ensures 0<(n+127)/128<n,
        n<=((n+127)/128)*128,
        (((n+127)/128)-1)*128<n,
{
    vstd::arithmetic::div_mod::lemma_fundamental_div_mod(n as int+127,128);
    vstd::arithmetic::div_mod::lemma_mod_bound(n as int+127,128);
}

/// Fanout reduction chooses exactly the first tier that holds every chunk.
proof fn depth_capacity(count:u64)
    requires 0<count,
    ensures count<=child_range::tier_capacity(packing_depth(count as nat)),
        packing_depth(count as nat)>0 ==> child_range::tier_capacity((packing_depth(count as nat)-1) as nat)<count,
    decreases count,
{
    if count>1 {
        let next=(count as nat+127)/128;
        ceil_fanout_bounds(count as nat);
        assert(0<next<count);
        depth_capacity(next as u64);
        child_range::next_tier(packing_depth(next as nat));
    }
}

/// Iterate proved level steps until one constructed root remains. The depth
/// returned here is a consequence of packing; canonical tier correspondence is
/// checked separately against the native streaming construction.
pub(crate) fn pack_to_root<F>(
    records:&mut std::collections::BTreeMap<ObjectId,crate::ObjectRecord>,version:ObjectFormatVersion,
    mut ids:Vec<ObjectId>,mut rows:Vec<(u64,u64)>,Ghost(parts):Ghost<Seq<Seq<u8>>>,identify:F,
) -> (out:Option<(ObjectId,u32)>)
    where F:Fn(&crate::ObjectRecord)->ObjectId+Copy,
    requires vstd::std_specs::btree::btree_map_inv(old(records)),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<crate::ObjectRecord>(),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
        0<ids.len()==rows.len(),ids.len()==parts.len(),ids.len()<=u64::MAX,
        forall|i:int| 0<=i<ids.len() ==> #[trigger] complete(old(records)@,ids@[i],0),
        forall|i:int| 0<=i<ids.len() ==> content_bytes(old(records)@,ids@[i],0)==(#[trigger] parts[i]),
    ensures vstd::std_specs::btree::btree_map_inv(final(records)),
        parts.len()==1 ==> out.is_some() && final(records)@==old(records)@,
        out matches Some((root,depth)) ==> (ids.len()==1 ==> root==ids@[0] && depth==0),
        out matches Some((root,depth)) ==> depth==packing_depth(ids.len() as nat),
        out matches Some((root,depth)) ==> complete(final(records)@,root,depth as nat)
            && content_bytes(final(records)@,root,depth as nat)==concatenated(parts,parts.len() as int),
        forall|id:ObjectId| #[trigger] old(records)@.contains_key(id) ==>
            final(records)@.contains_key(id) && final(records)@[id]==old(records)@[id],
{
    if ids.len()==1 {
        proof {
            reveal_with_fuel(concatenated,2);
            reveal_with_fuel(packing_depth,1);
            assert(parts.len()==1);
            assert(concatenated(parts,1)==parts[0]);
        }
        return Some((ids[0],0));
    }
    let ghost initial_count=ids.len();
    proof {depth_capacity(ids.len() as u64);assert(packing_depth(initial_count as nat)<=10);}
    let mut depth=0u32;
    let ghost mut meanings=parts;
    while ids.len()>1
        invariant 0<ids.len()==rows.len(),ids.len()==meanings.len(),
            ids.len()<=u64::MAX,depth as nat<=packing_depth(initial_count as nat),
            packing_depth(initial_count as nat)<=10,
            initial_count>1,initial_count==parts.len(),
            depth as nat+packing_depth(ids.len() as nat)==packing_depth(initial_count as nat),
            concatenated(meanings,meanings.len() as int)==concatenated(parts,parts.len() as int),
            vstd::std_specs::btree::btree_map_inv(records),
            vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
            vstd::laws_eq::obeys_concrete_eq::<crate::ObjectRecord>(),
            forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
            forall|i:int| 0<=i<ids.len() ==> #[trigger] complete(records@,ids@[i],depth as nat),
            forall|i:int| 0<=i<ids.len() ==> content_bytes(records@,ids@[i],depth as nat)==(#[trigger] meanings[i]),
            forall|id:ObjectId| #[trigger] old(records)@.contains_key(id) ==>
                records@.contains_key(id) && records@[id]==old(records)@[id],
        decreases ids.len(),
    {
        let previous=ids.len();
        let next_depth=depth+1;
        assert(initial_count!=1);
        let (next,counts,Ghost(next_meanings))=match pack_level(records,version,ids.as_slice(),rows.as_slice(),
            Ghost(meanings),next_depth,identify) {
            Some(packed)=>packed,
            None=>{assert(initial_count!=1);return None;},
        };
        assert(0<next.len()<previous) by (nonlinear_arith)
            requires next.len()==(previous as int+127)/128,previous>1;
        ids=next;rows=counts;depth=next_depth;
        proof {meanings=next_meanings;}
    }
    proof {
        reveal_with_fuel(concatenated,1);
        assert(ids.len()==1);
        assert(complete(final(records)@,ids@[0],depth as nat));
        assert(meanings.len()==1);
        assert(concatenated(meanings,0)==Seq::<u8>::empty());
        assert(concatenated(meanings,1)==meanings[0]);
    }
    Some((ids[0],depth))
}

/// Derive leaf accounting rows directly from the staged source chunks.
pub(crate) fn source_chunk_rows(chunks:&[Vec<u8>]) -> (rows:Vec<(u64,u64)>)
    requires forall|i:int| 0<=i<chunks.len() ==> (#[trigger] chunks@[i]).len()<=u64::MAX,
    ensures rows.len()==chunks.len(),forall|i:int| 0<=i<rows.len() ==>
        (#[trigger] rows@[i])==(chunks@[i].len() as u64,1u64),
{
    let mut rows=Vec::<(u64,u64)>::new();
    let mut i=0usize;
    while i<chunks.len()
        invariant i<=chunks.len(),rows.len()==i,
            forall|j:int| 0<=j<i ==> (#[trigger] rows@[j])==(chunks@[j].len() as u64,1u64),
            forall|j:int| 0<=j<chunks.len() ==> (#[trigger] chunks@[j]).len()<=u64::MAX,
        decreases chunks.len()-i,
    {
        rows.push((chunks[i].len() as u64,1));i+=1;
    }
    rows
}

#[path = "packing/overwrite.rs"]
pub(crate) mod overwrite;
pub(crate) use overwrite::{file_identity_pair,stage_overwrite_file,stage_overwrite_owner,stage_and_encode_overwrite};

}
