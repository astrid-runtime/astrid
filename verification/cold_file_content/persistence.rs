//! Encode staged records with the production writer before arena publication.
use super::*;
use vstd::std_specs::iter::IteratorSpec;
use crate::{arena_frame,root_wire::Scheme};

verus! {
/// The source record is encoded and framed by the production primitives. Its
/// decoder meaning is derived from those emitted bytes, rather than supplied
/// as a staging callback's desired recovery result.
pub(crate) fn prepare_staged_record<H:FnOnce([u8;8],u64,&[u8])->[u8;32]>(
    record:&crate::ObjectRecord,id:ObjectId,scheme:Scheme,
    magic:[u8;8],version:u16,hash:H,
) -> (out:arena_frame::PreparedFrame)
    requires scheme.algorithm@ != seq![0u8,0u8],scheme.construction@ != seq![0u8,0u8],
        crate::ObjectRecord::labels_ordered(record.contents().3),
        forall|n:u64,p:&[u8]| #[trigger] hash.requires((magic,n,p)),
    ensures out.body()==crate::recovered_record::encoding(scheme,id,*record),
        crate::verified_record::record_at(out.body(),40,scheme,*record),
        crate::verified_record::tag(out.body(),0,scheme),
        out.body().subrange(8,40)==id.digest(),
        out.wire()==arena_frame::header_bytes(magic,version,out.body().len() as u64,out.sum())+out.body(),
{
    let payload=match crate::verified_record::encode(scheme,id,record) {
        Ok(bytes)=>bytes,Err(_)=>{assert(false);unreachable!()},
    };
    let _payload_length=payload.len();
    proof {crate::hosted_record_roundtrip::canonical_shape(payload@,*record,scheme,id);}
    match arena_frame::PreparedFrame::prepare(magic,version,payload,hash) {
        Some(frame)=>frame,None=>{assert(false);unreachable!()},
    }
}
/// Build the exact arena interval and returned location with the native batch
/// encoder. The appended record's media certificate follows from that output.
/// This only certifies encoded bytes; the caller still owes stable persistence.
pub(crate) fn append_staged_record<H:FnOnce([u8;8],u64,&[u8])->[u8;32]>(
    encoded:&mut Vec<u8>,record:&crate::ObjectRecord,id:ObjectId,scheme:Scheme,
    magic:[u8;8],version:u16,hash:H,
) -> (out:Option<crate::ArenaLocation>)
    requires scheme.algorithm@ != seq![0u8,0u8],scheme.construction@ != seq![0u8,0u8],
        crate::ObjectRecord::labels_ordered(record.contents().3),
        forall|n:u64,p:&[u8]| #[trigger] hash.requires((magic,n,p)),
    ensures out.is_some()==(old(encoded).len() as int+52+
            crate::recovered_record::encoding(scheme,id,*record).len()<=isize::MAX),
        out matches Some(location) ==>
        location.offset==old(encoded).len() &&
        location.payload_len==crate::recovered_record::encoding(scheme,id,*record).len() &&
        final(encoded)@==old(encoded)@+arena_frame::header_bytes(magic,version,location.payload_len,location.checksum)
            +crate::recovered_record::encoding(scheme,id,*record) &&
        arena_frame::hashed(hash,magic,crate::recovered_record::encoding(scheme,id,*record),location.checksum) &&
        final(encoded)@.take(old(encoded).len() as int)==old(encoded)@ &&
        crate::hosted_journal_history::media_record(final(encoded)@,(id,location),scheme,*record)
        && super::preload_success::framed_record(final(encoded)@,id,location,magic,version,scheme,*record),
        out.is_none() ==> final(encoded)@==old(encoded)@,
        final(encoded).len()>=old(encoded).len(),
        final(encoded)@.take(old(encoded).len() as int)==old(encoded)@,
{
    let payload=match crate::verified_record::encode(scheme,id,record) {
        Ok(bytes)=>bytes,Err(_)=>{assert(false);unreachable!()},
    };
    let _payload_length=payload.len();
    let location=arena_frame::extend_batch(encoded,0,magic,version,&payload,hash)?;
    proof {
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        assert(magic@.len()==8 && location.checksum@.len()==32);
        assert(arena_frame::header_bytes(magic,version,location.payload_len,location.checksum).len()==52);
        assert(encoded@.subrange(location.offset as int+52,
            location.offset as int+52+payload.len()) =~= payload@);
        assert(encoded@.take(old(encoded).len() as int) =~= old(encoded)@);
        staged_payload_backing(encoded@,id,location,scheme,payload@,*record);
        assert(encoded@.subrange(location.offset as int,encoded.len() as int) =~=
            arena_frame::header_bytes(magic,version,location.payload_len,location.checksum)+payload@);
        assert(payload.len()>=40);
        assert(super::preload_success::framed_record(encoded@,id,location,magic,version,scheme,*record));
    }
    Some(location)
}

/// Later appends retain an earlier record's certificate. Stable persistence of
/// this prefix is a separate media obligation, never inferred from a flush call.
pub(crate) proof fn preserve_staged_backing(
    before:Seq<u8>,after:Seq<u8>,id:ObjectId,location:crate::ArenaLocation,
    scheme:Scheme,record:crate::ObjectRecord,
)
    requires before.len()<=after.len(),after.take(before.len() as int)==before,
        crate::hosted_journal_history::media_record(before,(id,location),scheme,record),
    ensures crate::hosted_journal_history::media_record(after,(id,location),scheme,record),
{
    crate::hosted_journal_history::preserve_media_prefix(before,after,(id,location),scheme,record);
}
/// Prefix persistence preserves the complete framed interval, not only its
/// decoded payload. This carries writer-produced checksums into cold reads.
pub(crate) proof fn preserve_frame(before:Seq<u8>,after:Seq<u8>,id:ObjectId,loc:crate::ArenaLocation,
    magic:[u8;8],version:u16,scheme:Scheme,record:crate::ObjectRecord)
    requires before.len()<=after.len(),after.take(before.len() as int)==before,after.len()<=u64::MAX,
        super::preload_success::framed_record(before,id,loc,magic,version,scheme,record),
    ensures super::preload_success::framed_record(after,id,loc,magic,version,scheme,record),
{
    assert(after.subrange(loc.offset as int,loc.offset as int+52+loc.payload_len) =~=
        before.subrange(loc.offset as int,loc.offset as int+52+loc.payload_len));
}

/// Persisting the encoded prefix preserves each actual frame and its checksum.
#[verifier::spinoff_prover]
pub(crate) proof fn persisted_frame_map<H>(encoded:Seq<u8>,stable:Seq<u8>,
    index:Map<ObjectId,crate::ArenaLocation>,records:Map<ObjectId,crate::ObjectRecord>,
    magic:[u8;8],version:u16,scheme:Scheme,hash:H)
    where H:Fn([u8;8],u64,&[u8])->[u8;32],
    requires encoded.len()<=stable.len()<=u64::MAX,stable.take(encoded.len() as int)==encoded,
        forall|id:ObjectId| records.contains_key(id) ==> {
            let loc=#[trigger] index[id];
            &&& super::preload_success::framed_record(encoded,id,loc,magic,version,scheme,records[id])
            &&& arena_frame::hashed(hash,magic,crate::recovered_record::encoding(scheme,id,records[id]),loc.checksum)
        },
    ensures forall|id:ObjectId| records.contains_key(id) ==> {
        let loc=#[trigger] index[id];
        &&& super::preload_success::framed_record(stable,id,loc,magic,version,scheme,records[id])
        &&& arena_frame::hashed(hash,magic,crate::recovered_record::encoding(scheme,id,records[id]),loc.checksum)
    },
{
    assert forall|id:ObjectId| records.contains_key(id) implies {
        let loc=#[trigger] index[id];
        &&& super::preload_success::framed_record(stable,id,loc,magic,version,scheme,records[id])
        &&& arena_frame::hashed(hash,magic,crate::recovered_record::encoding(scheme,id,records[id]),loc.checksum)
    } by {
        preserve_frame(encoded,stable,id,index[id],magic,version,scheme,records[id]);
    }
}

/// Exact physical bytes occupied by the first `n` native encoded records.
pub(crate) open spec fn graph_wire_size(rows:Seq<(ObjectId,crate::ObjectRecord)>,scheme:Scheme,n:nat) -> int
    recommends n<=rows.len(),
    decreases n,
{
    if n==0 {0} else {graph_wire_size(rows,scheme,(n-1) as nat)
        +52+crate::recovered_record::encoding(scheme,rows[n-1].0,rows[n-1].1).len()}
}

proof fn graph_wire_prefix(rows:Seq<(ObjectId,crate::ObjectRecord)>,scheme:Scheme,n:nat,total:nat)
    requires n<=total<=rows.len(),
    ensures 0<=graph_wire_size(rows,scheme,n)<=graph_wire_size(rows,scheme,total),
    decreases total,
{
    if total>0 {
        if n<total {graph_wire_prefix(rows,scheme,n,(total-1) as nat);}
        else {graph_wire_prefix(rows,scheme,(total-1) as nat,(total-1) as nat);}
    }
}

/// Preserve every constructed record's backing while the remaining graph is
/// encoded. Repeated identities remain separate rows until index publication.
pub(crate) fn append_staged_graph<H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy>(
    encoded:&mut Vec<u8>,rows:&[(ObjectId,crate::ObjectRecord)],scheme:Scheme,
    magic:[u8;8],version:u16,hash:H,
) -> (out:Option<Vec<crate::ArenaLocation>>)
    requires scheme.algorithm@ != seq![0u8,0u8],scheme.construction@ != seq![0u8,0u8],
        forall|i:int| 0<=i<rows.len() ==>
            crate::ObjectRecord::labels_ordered((#[trigger] rows@[i]).1.contents().3),
        forall|n:u64,p:&[u8]| #[trigger] hash.requires((magic,n,p)),
    ensures old(encoded).len() as int+graph_wire_size(rows@,scheme,rows.len() as nat)<=isize::MAX
            ==> out.is_some(),
        out matches Some(locations) ==> locations.len()==rows.len() &&
        forall|i:int| 0<=i<rows.len() ==> crate::hosted_journal_history::media_record(
            final(encoded)@,(rows@[i].0,#[trigger] locations@[i]),scheme,rows@[i].1),
        out matches Some(locations) ==> forall|j:int| 0<=j<rows.len() ==>
            super::preload_success::framed_record(final(encoded)@,rows@[j].0,#[trigger] locations@[j],magic,version,scheme,rows@[j].1)
            && arena_frame::hashed(hash,magic,crate::recovered_record::encoding(scheme,rows@[j].0,rows@[j].1),locations@[j].checksum),
        out.is_some() ==> final(encoded).len() as int==old(encoded).len() as int+graph_wire_size(rows@,scheme,rows.len() as nat),
        final(encoded).len()>=old(encoded).len() &&
            final(encoded)@.take(old(encoded).len() as int)==old(encoded)@,
{
    let mut locations=Vec::new();
    let mut i=0usize;
    while i<rows.len()
        invariant i<=rows.len(),locations.len()==i,
            encoded.len() as int==old(encoded).len() as int+graph_wire_size(rows@,scheme,i as nat),
            encoded.len()>=old(encoded).len(),encoded@.take(old(encoded).len() as int)==old(encoded)@,
            scheme.algorithm@ != seq![0u8,0u8],scheme.construction@ != seq![0u8,0u8],
            forall|n:u64,p:&[u8]| #[trigger] hash.requires((magic,n,p)),
            forall|j:int| 0<=j<rows.len() ==>
                crate::ObjectRecord::labels_ordered((#[trigger] rows@[j]).1.contents().3),
            forall|j:int| 0<=j<i ==> super::preload_success::framed_record(encoded@,rows@[j].0,#[trigger] locations@[j],magic,version,scheme,rows@[j].1)
                && arena_frame::hashed(hash,magic,crate::recovered_record::encoding(scheme,rows@[j].0,rows@[j].1),locations@[j].checksum),
            forall|j:int| 0<=j<i ==> crate::hosted_journal_history::media_record(
                encoded@,(rows@[j].0,#[trigger] locations@[j]),scheme,rows@[j].1),
        decreases rows.len()-i,
    {
        let ghost before=encoded@;
        proof {graph_wire_prefix(rows@,scheme,(i+1) as nat,rows.len() as nat);}
        let location=match append_staged_record(encoded,&rows[i].1,rows[i].0,scheme,magic,version,hash) {
            Some(location)=>location,
            None=>{return None;},
        };
        proof {
            assert forall|j:int| 0<=j<i implies crate::hosted_journal_history::media_record(
                encoded@,(rows@[j].0,#[trigger] locations@[j]),scheme,rows@[j].1) by {
                preserve_staged_backing(before,encoded@,rows@[j].0,locations@[j],scheme,rows@[j].1);
            }
            assert forall|j:int| 0<=j<i implies super::preload_success::framed_record(encoded@,rows@[j].0,#[trigger] locations@[j],magic,version,scheme,rows@[j].1)
                && arena_frame::hashed(hash,magic,crate::recovered_record::encoding(scheme,rows@[j].0,rows@[j].1),locations@[j].checksum) by {
                preserve_frame(before,encoded@,rows@[j].0,locations@[j],magic,version,scheme,rows@[j].1);
            }
            assert(encoded@.take(old(encoded).len() as int) =~= old(encoded)@);
        }
        proof {
            vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
            assert(magic@.len()==8 && location.checksum@.len()==32);
            assert(arena_frame::header_bytes(magic,version,location.payload_len,location.checksum).len()==52);
            assert(encoded.len() as int==before.len()+52+crate::recovered_record::encoding(scheme,rows@[i as int].0,rows@[i as int].1).len());
            reveal_with_fuel(graph_wire_size,1);
            assert(graph_wire_size(rows@,scheme,(i+1) as nat)==graph_wire_size(rows@,scheme,i as nat)
                +52+crate::recovered_record::encoding(scheme,rows@[i as int].0,rows@[i as int].1).len());
            assert(encoded.len() as int==old(encoded).len() as int+graph_wire_size(rows@,scheme,(i+1) as nat));
        }
        locations.push(location);i+=1;
    }
    Some(locations)
}

/// Install the batch's certificates into the indexed staged-map relation.
/// Coverage comes from enumerating the staging map, and locations must be the
/// actual index's selected rows; neither premise mentions recovered bytes.
pub(crate) proof fn indexed_staged_graph(
    image:Seq<u8>,index:Map<ObjectId,crate::ArenaLocation>,scheme:Scheme,
    records:Map<ObjectId,crate::ObjectRecord>,rows:Seq<(ObjectId,crate::ObjectRecord)>,
    locations:Seq<crate::ArenaLocation>,
)
    requires locations.len()==rows.len(),
        forall|i:int| 0<=i<rows.len() ==> crate::hosted_journal_history::media_record(
            image,(rows[i].0,#[trigger] locations[i]),scheme,rows[i].1),
        forall|id:ObjectId| #[trigger] records.contains_key(id) ==> exists|i:int|
            0<=i<rows.len() && rows[i]==(id,records[id]) && index.contains_key(id) && index[id]==locations[i],
    ensures crate::hosted_journal_history::backed_by_arena(image,index,scheme,records),
{
    assert forall|id:ObjectId| records.contains_key(id) implies
        crate::hosted_journal_history::media_record(image,(id,index[id]),scheme,#[trigger] records[id]) by {
        let i=choose|i:int| 0<=i<rows.len() && rows[i]==(id,records[id])
            && index.contains_key(id) && index[id]==locations[i];
        assert(crate::hosted_journal_history::media_record(image,(rows[i].0,locations[i]),scheme,rows[i].1));
    }
}

/// Validate wire canonicality before assigning an arena location. This checks
/// reference order only; it does not compare staged and recovered content.
fn canonical_references(record:&crate::ObjectRecord) -> (yes:bool)
    ensures yes==crate::ObjectRecord::labels_ordered(record.contents().3),
{
    let refs=record.references();
    let mut i=1usize;
    while i<refs.len()
        invariant i>=1,refs@==record.contents().3,
            forall|j:int| 0<j<i && j<refs.len() ==>
                #[trigger] crate::ObjectRecord::label_before(refs@[j-1].fields().0,refs@[j].fields().0),
        decreases refs.len()-i,
    {
        if !refs[i-1].label_before(&refs[i]) {
            assert(!crate::ObjectRecord::label_before(refs@[i as int-1].fields().0,refs@[i as int].fields().0));
            assert(!crate::ObjectRecord::labels_ordered(record.contents().3));
            return false;
        }
        i+=1;
    }
    true
}

/// Fixed framing overhead for records with at most two short schema labels.
pub(crate) proof fn small_record_encoding(scheme:Scheme,id:ObjectId,row:crate::ObjectRecord)
    requires row.contents().3.len()<=2,
        forall|j:int| 0<=j<row.contents().3.len() ==> (#[trigger] row.contents().3[j]).fields().0.len()<=7,
    ensures crate::recovered_record::encoding(scheme,id,row).len()<=row.contents().2.len()+181,
{
    vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
    let refs=row.contents().3;
    reveal_with_fuel(crate::verified_record::reference_prefix,3);
    assert(id.digest().len()==32);
    if refs.len()>0 {assert(refs[0].fields().1.digest().len()==32);}
    if refs.len()>1 {assert(refs[1].fields().1.digest().len()==32);}
}

/// Sufficient arena capacity for the actual map iteration, independent of its
/// identifier order. Every emitted record fits its share of remaining space.
pub(crate) open spec fn staging_map_fits(
    initial:int,records:Map<ObjectId,crate::ObjectRecord>,scheme:Scheme,count:nat,
) -> bool {
    &&& 0<=initial<=isize::MAX
    &&& count==records.len()
    &&& forall|id:ObjectId| records.contains_key(id) ==> {
        &&& crate::ObjectRecord::labels_ordered(records[id].contents().3)
        &&& count*(52+crate::recovered_record::encoding(scheme,id,records[id]).len())<=isize::MAX-initial
    }
}

/// Index publication retains old keys and adds exactly the staged keys.
#[verifier::opaque]
pub(crate) open spec fn staged_index_domain(initial:Set<ObjectId>,index:Map<ObjectId,crate::ArenaLocation>,
    records:Map<ObjectId,crate::ObjectRecord>) -> bool {
    index.dom()==initial.union(records.dom())
}

/// Uniform canonical encoding capacity for a finite staging map.
#[verifier::opaque]
pub(crate) open spec fn record_encoding_bound(records:Map<ObjectId,crate::ObjectRecord>,scheme:Scheme,bound:nat) -> bool {
    forall|id:ObjectId| records.contains_key(id) ==> #[trigger] crate::recovered_record::encoding(scheme,id,records[id]).len()<=bound
}

/// Enumerate the actual staging map, encode each retained record, and publish
/// its returned location through the production index primitive. A partial
/// failure leaves only non-authoritative object/index staging behind. The
/// sufficient capacity relation guarantees progress without changing rejection
/// for malformed references or an oversized batch.
pub(crate) fn append_staging_map<H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy>(
    encoded:&mut Vec<u8>,records:&std::collections::BTreeMap<ObjectId,crate::ObjectRecord>,
    index:&mut std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    delta:&mut Vec<(ObjectId,crate::ArenaLocation)>,scheme:Scheme,
    magic:[u8;8],version:u16,hash:H,
) -> (out:Option<()>)
    requires vstd::std_specs::btree::btree_map_inv(records),
        vstd::std_specs::btree::btree_map_inv(old(index)),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        scheme.algorithm@ != seq![0u8,0u8],scheme.construction@ != seq![0u8,0u8],
        forall|n:u64,p:&[u8]| #[trigger] hash.requires((magic,n,p)),
    ensures vstd::std_specs::btree::btree_map_inv(final(index)),
        out.is_some() ==> forall|bound:nat| #[trigger] record_encoding_bound(records@,scheme,bound) ==>
            final(encoded).len()<=old(encoded).len() as int+records@.len()*(52+bound),
        out.is_some() ==> staged_index_domain(old(index)@.dom(),final(index)@,records@),
        out.is_some() ==> forall|id:ObjectId| records@.contains_key(id) ==> {
            let loc=#[trigger] final(index)@[id];
            &&& super::preload_success::framed_record(final(encoded)@,id,loc,magic,version,scheme,records@[id])
            &&& arena_frame::hashed(hash,magic,crate::recovered_record::encoding(scheme,id,records@[id]),loc.checksum)
        },
        staging_map_fits(old(encoded).len() as int,records@,scheme,records.len() as nat) ==> out.is_some(),
        out.is_some() ==> crate::hosted_journal_history::backed_by_arena(
            final(encoded)@,final(index)@,scheme,records@),
{
    let ghost initial=old(encoded).len() as int;
    let mut it=records.iter();
    let ghost all=it.remaining();
    let mut n=0usize;
    loop
        invariant initial==old(encoded).len() as int,
            vstd::std_specs::btree::btree_map_inv(records),
            vstd::std_specs::btree::btree_map_inv(index),
            vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
            scheme.algorithm@ != seq![0u8,0u8],scheme.construction@ != seq![0u8,0u8],
            forall|m:u64,p:&[u8]| #[trigger] hash.requires((magic,m,p)),
            index@.dom().subset_of(old(index)@.dom().union(records@.dom())),
            old(index)@.dom().subset_of(index@.dom()),
            n<=all.len(),all.len()==records.len(),all.unref().to_set()==records@.kv_pairs(),
            staging_map_fits(initial,records@,scheme,records.len() as nat) ==>
                records.len() as int*(encoded.len() as int-initial)<=n as int*(isize::MAX-initial),
            forall|bound:nat| #[trigger] record_encoding_bound(records@,scheme,bound) ==>
                encoded.len()<=initial+n as int*(52+bound),
            it.remaining()==all.skip(n as int),
            forall|j:int| 0<=j<n ==> {
                let loc=#[trigger] index@[*all[j].0];
                &&& super::preload_success::framed_record(encoded@,*all[j].0,loc,magic,version,scheme,*all[j].1)
                &&& arena_frame::hashed(hash,magic,crate::recovered_record::encoding(scheme,*all[j].0,*all[j].1),loc.checksum)
            },
            forall|j:int| 0<=j<n ==> index@.contains_key(#[trigger] *all[j].0),
            forall|j:int| 0<=j<n ==> #[trigger] crate::hosted_journal_history::media_record(encoded@,
                    (*all[j].0,index@[*all[j].0]),scheme,*all[j].1),
        decreases records.len()-n,
    {
        let Some((id,record))=it.next() else {
            assert(n==all.len());
            proof {
                assert forall|key:ObjectId| records@.contains_key(key) implies
                    crate::hosted_journal_history::media_record(encoded@,
                        (key,index@[key]),scheme,#[trigger] records@[key]) by {
                    let pair=(key,records@[key]);
                    assert(all.unref().to_set().contains(pair));
                    let j=all.unref().index_of(pair);
                    assert(all.unref()[j]==pair);
                }
            }
            proof {
                assert forall|key:ObjectId| records@.contains_key(key) implies {
                    let loc=#[trigger] index@[key];
                    &&& super::preload_success::framed_record(encoded@,key,loc,magic,version,scheme,records@[key])
                    &&& arena_frame::hashed(hash,magic,crate::recovered_record::encoding(scheme,key,records@[key]),loc.checksum)
                } by {
                    let pair=(key,records@[key]);
                    assert(all.unref().to_set().contains(pair));
                    let j=all.unref().index_of(pair);
                    assert(all.unref()[j]==pair);
                    assert(all[j].0==&key && *all[j].1==records@[key]);
                    assert(index@.contains_key(key));
                }
            }
            proof {
                assert forall|key:ObjectId| records@.contains_key(key) implies index@.contains_key(key) by {
                    let pair=(key,records@[key]);
                    assert(all.unref().to_set().contains(pair));
                    let j=all.unref().index_of(pair);
                    assert(all.unref()[j]==pair);
                }
                assert(index@.dom() =~= old(index)@.dom().union(records@.dom()));
                reveal(staged_index_domain);
            }
            return Some(());
        };
        assert(all[n as int]==(id,record));
        assert(all.unref()[n as int]==(*id,*record));
        assert(records@.kv_pairs().contains((*id,*record)));
        let ghost before=encoded@;
        let ghost previous=index@;
        let ghost done=n;
        proof {
            if staging_map_fits(initial,records@,scheme,records.len() as nat) {
                assert(records@.contains_key(*id) && records@[*id]==*record);
                assert(crate::ObjectRecord::labels_ordered(record.contents().3));
                assert(records.len()>0);
                assert(records.len() as int*(52+crate::recovered_record::encoding(scheme,*id,*record).len())
                    <=isize::MAX-initial);
                let count=records.len() as int;
                let used=encoded.len() as int-initial;
                let room=isize::MAX-initial;
                let frame=52+crate::recovered_record::encoding(scheme,*id,*record).len();
                assert(used+frame<=room) by(nonlinear_arith)
                    requires 0<count,0<=n<count,0<=room,count*used<=n*room,count*frame<=room;
                assert(encoded.len() as int+frame<=isize::MAX);
            }
        }
        if !canonical_references(record) {return None;}
        let ghost fits=staging_map_fits(initial,records@,scheme,records.len() as nat);
        let ghost previous_length=encoded.len() as int;
        assert(fits ==> previous_length+52+crate::recovered_record::encoding(scheme,*id,*record).len()<=isize::MAX);
        let location=match append_staged_record(encoded,record,*id,scheme,magic,version,hash) {
            Some(location)=>location,
            None=>{assert(!fits);return None;},
        };
        proof {
            if staging_map_fits(initial,records@,scheme,records.len() as nat) {
                vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
                assert(magic@.len()==8 && location.checksum@.len()==32);
                assert(arena_frame::header_bytes(magic,version,location.payload_len,location.checksum).len()==52);
                assert(encoded.len() as int==before.len()+52+crate::recovered_record::encoding(scheme,*id,*record).len());
                let count=records.len() as int;
                let used=before.len()-initial;
                let room=isize::MAX-initial;
                let frame=52+crate::recovered_record::encoding(scheme,*id,*record).len();
                assert(count*used<=n as int*room);
                assert(count*frame<=room);
                assert(count*(used+frame)<=(n+1) as int*room) by(nonlinear_arith)
                    requires count*used<=n as int*room,count*frame<=room;
                assert(records.len() as int*(encoded.len() as int-initial)
                    <=(n+1) as int*(isize::MAX-initial));
            }
        }
        proof {
            vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
            assert(arena_frame::header_bytes(magic,version,location.payload_len,location.checksum).len()==52);
            assert(encoded.len() as int==before.len()+52+crate::recovered_record::encoding(scheme,*id,*record).len());
            assert forall|bound:nat| #[trigger] record_encoding_bound(records@,scheme,bound) implies
                encoded.len()<=initial+(n+1) as int*(52+bound) by {
                reveal(record_encoding_bound);
                assert(records@.contains_key(*id) && records@[*id]==*record);
                assert(before.len()<=initial+n as int*(52+bound));
                let width=crate::recovered_record::encoding(scheme,*id,*record).len();
                assert(width<=bound);
                assert(encoded.len()<=initial+(n+1) as int*(52+bound)) by(nonlinear_arith)
                    requires before.len()<=initial+n as int*(52+bound),width<=bound,
                        encoded.len()==before.len()+52+width;
            }
        }
        crate::arena_index::publish(index,delta,*id,location);
        n+=1;
        proof {
            assert(n==done+1);
            assert forall|j:int| 0<=j<n implies index@.contains_key(*all[j].0) &&
                #[trigger] crate::hosted_journal_history::media_record(encoded@,
                    (*all[j].0,index@[*all[j].0]),scheme,*all[j].1) by {
                assert(all.unref()[j]==(*all[j].0,*all[j].1));
                assert(all.unref().to_set().contains(all.unref()[j]));
                assert(records@.kv_pairs().contains((*all[j].0,*all[j].1)));
                if *all[j].0==*id {
                    assert(*all[j].1==*record);
                } else {
                    assert(j<done);
                    assert(previous.contains_key(*all[j].0));
                    assert(crate::hosted_journal_history::media_record(before,
                        (*all[j].0,previous[*all[j].0]),scheme,*all[j].1));
                    preserve_staged_backing(before,encoded@,*all[j].0,previous[*all[j].0],scheme,*all[j].1);
                }
            }
        }
        proof {
            assert forall|j:int| 0<=j<n implies {
                let loc=#[trigger] index@[*all[j].0];
                &&& super::preload_success::framed_record(encoded@,*all[j].0,loc,magic,version,scheme,*all[j].1)
                &&& arena_frame::hashed(hash,magic,crate::recovered_record::encoding(scheme,*all[j].0,*all[j].1),loc.checksum)
            } by {
                assert(all.unref()[j]==(*all[j].0,*all[j].1));
                assert(all.unref().to_set().contains(all.unref()[j]));
                assert(records@.kv_pairs().contains((*all[j].0,*all[j].1)));
                assert(records@.contains_key(*all[j].0) && records@[*all[j].0]==*all[j].1);
                assert(records@.contains_key(*id) && records@[*id]==*record);
                if *all[j].0==*id {assert(*all[j].1==*record);}
                else {
                    assert(j<done);
                    assert(index@[*all[j].0]==previous[*all[j].0]);
                    preserve_frame(before,encoded@,*all[j].0,index@[*all[j].0],magic,version,scheme,*all[j].1);
                }
            }
        }
        assert(it.remaining() =~= all.skip(n as int));
    }
}

/// Encode a distinct staged graph and publish the returned placements through
/// the native index primitive. Supported size implies an actual successful
/// result, not merely a certificate conditional on a successful append.
pub(crate) fn encode_indexed_graph<H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy>(
    encoded:&mut Vec<u8>,rows:&[(ObjectId,crate::ObjectRecord)],scheme:Scheme,
    magic:[u8;8],version:u16,hash:H,
) -> (out:Option<std::collections::BTreeMap<ObjectId,crate::ArenaLocation>>)
    requires scheme.algorithm@!=seq![0u8,0u8],scheme.construction@!=seq![0u8,0u8],
        rows@.map(|_,row:(ObjectId,crate::ObjectRecord)| row.0).no_duplicates(),
        forall|i:int| 0<=i<rows.len() ==>
            crate::ObjectRecord::labels_ordered((#[trigger] rows@[i]).1.contents().3),
        forall|n:u64,p:&[u8]| #[trigger] hash.requires((magic,n,p)),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
    ensures old(encoded).len() as int+graph_wire_size(rows@,scheme,rows.len() as nat)<=isize::MAX
            ==> out.is_some(),
        out matches Some(index) ==> vstd::std_specs::btree::btree_map_inv(&index)
            && (forall|i:int| 0<=i<rows.len() ==> index@.contains_key((#[trigger] rows@[i]).0)
                && crate::hosted_journal_history::media_record(final(encoded)@,
                    (rows@[i].0,index@[rows@[i].0]),scheme,rows@[i].1)
                && super::preload_success::framed_record(final(encoded)@,rows@[i].0,index@[rows@[i].0],magic,version,scheme,rows@[i].1)
                && arena_frame::hashed(hash,magic,crate::recovered_record::encoding(scheme,rows@[i].0,rows@[i].1),index@[rows@[i].0].checksum)),
        out matches Some(index) ==> index@.dom()==rows@.map(|_,row:(ObjectId,crate::ObjectRecord)|row.0).to_set(),
{
    let locations=append_staged_graph(encoded,rows,scheme,magic,version,hash)?;
    let mut index=std::collections::BTreeMap::new();
    let mut delta=Vec::new();
    let mut i=0usize;
    while i<rows.len()
        invariant i<=rows.len(),locations.len()==rows.len(),
            vstd::std_specs::btree::btree_map_inv(&index),
            vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
            rows@.map(|_,row:(ObjectId,crate::ObjectRecord)| row.0).no_duplicates(),
            forall|j:int| 0<=j<rows.len() ==> crate::hosted_journal_history::media_record(
                encoded@,(rows@[j].0,#[trigger] locations@[j]),scheme,rows@[j].1),
            index@.dom()==rows@.take(i as int).map(|_,row:(ObjectId,crate::ObjectRecord)|row.0).to_set(),
            forall|j:int| 0<=j<rows.len() ==> super::preload_success::framed_record(encoded@,rows@[j].0,#[trigger] locations@[j],magic,version,scheme,rows@[j].1)
                && arena_frame::hashed(hash,magic,crate::recovered_record::encoding(scheme,rows@[j].0,rows@[j].1),locations@[j].checksum),
            forall|j:int| 0<=j<i ==> index@.contains_key((#[trigger] rows@[j]).0)
                && index@[rows@[j].0]==locations@[j],
        decreases rows.len()-i,
    {
        let ghost previous=index@;
        crate::arena_index::publish(&mut index,&mut delta,rows[i].0,locations[i]);
        proof {
            let prefix=rows@.take(i as int).map(|_,row:(ObjectId,crate::ObjectRecord)|row.0);
            let after=rows@.take(i as int+1).map(|_,row:(ObjectId,crate::ObjectRecord)|row.0);
            assert(after =~= prefix+seq![rows@[i as int].0]);
            vstd::seq_lib::seq_to_set_distributes_over_add(prefix,seq![rows@[i as int].0]);
            let one=seq![rows@[i as int].0];one.to_set_ensures();assert(one[0]==rows@[i as int].0);
            assert forall|id:ObjectId| one.to_set().contains(id)==(id==rows@[i as int].0) by {
                if one.contains(id) {let k=choose|k:int| 0<=k<one.len() && one[k]==id;assert(k==0);}
            }
            assert(after.to_set() =~= prefix.to_set().insert(rows@[i as int].0));
            assert forall|j:int| 0<=j<i+1 implies index@.contains_key((#[trigger] rows@[j]).0)
                && index@[rows@[j].0]==locations@[j] by {
                if j<i {
                    let ids=rows@.map(|_,row:(ObjectId,crate::ObjectRecord)| row.0);
                    assert(ids.no_duplicates());
                    assert(ids[j]==rows@[j].0 && ids[i as int]==rows@[i as int].0);
                    assert(ids[j]!=ids[i as int]);
                    assert(rows@[j].0!=rows@[i as int].0);
                    assert(previous.contains_key(rows@[j].0));
                }
            }
        }
        i+=1;
    }
    assert(rows@.take(i as int) =~= rows@);
    assert(index@.dom()==rows@.map(|_,row:(ObjectId,crate::ObjectRecord)|row.0).to_set());
    Some(index)
}

/// The native stable-media contract preserves the encoded prefix at cold
/// startup. Certificates transfer without assuming any recovered file bytes.
pub(crate) proof fn persisted_staging_map(
    encoded:Seq<u8>,stable:Seq<u8>,index:Map<ObjectId,crate::ArenaLocation>,scheme:Scheme,
    records:Map<ObjectId,crate::ObjectRecord>,
)
    requires encoded.len()<=stable.len(),stable.take(encoded.len() as int)==encoded,
        crate::hosted_journal_history::backed_by_arena(encoded,index,scheme,records),
    ensures crate::hosted_journal_history::backed_by_arena(stable,index,scheme,records),
{
    assert forall|id:ObjectId| records.contains_key(id) implies
        crate::hosted_journal_history::media_record(stable,(id,index[id]),scheme,#[trigger] records[id]) by {
        preserve_staged_backing(encoded,stable,id,index[id],scheme,records[id]);
    }
}

}
