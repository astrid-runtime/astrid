//! Derive cold-reader conditions from actual native graph encoding and persistence.
use vstd::prelude::*;
use crate::{ObjectId,ObjectRecord,ArenaLocation,indexed_frame::Format};
use std::collections::BTreeMap;
use crate::positional_read::Media;
verus! {
/// Encode the supplied staged records, publish their actual selected locations,
/// and persist exactly those bytes in the supported stable-media witness.
#[verifier::spinoff_prover]
#[verifier::rlimit(40)]
pub(crate) fn encode_readable<H,I>(rows:&[(ObjectId,ObjectRecord)],identity:u64,format:Format,hash:H,identify:I)
    -> (out:(super::media::StableBytes,BTreeMap<ObjectId,ArenaLocation>))
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,I:Fn(&ObjectRecord)->[u8;32]+Copy,
    requires vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        format.scheme.algorithm@!=seq![0u8,0u8],format.scheme.construction@!=seq![0u8,0u8],
        rows@.map(|_,row:(ObjectId,ObjectRecord)|row.0).no_duplicates(),
        super::persistence::graph_wire_size(rows@,format.scheme,rows.len() as nat)<=isize::MAX,
        forall|j:int| 0<=j<rows.len() ==> {
            let row=#[trigger] rows@[j];
            &&& ObjectRecord::labels_ordered(row.1.contents().3)
            &&& crate::recovered_record::encoding(format.scheme,row.0,row.1).len()<=format.limit
            &&& super::preload_success::pins_record(identify,row.0,row.1)
        },
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|n:u64,a:&[u8],b:&[u8],d:[u8;32],e:[u8;32]| a@==b@
            && #[trigger] hash.ensures((format.magic,n,a),d)
            && #[trigger] hash.ensures((format.magic,n,b),e) ==> d==e,
    ensures vstd::std_specs::btree::btree_map_inv(&out.1),
        out.1@.dom()==rows@.map(|_,row:(ObjectId,ObjectRecord)|row.0).to_set(),
        forall|j:int| 0<=j<rows.len() ==> {
            let row=#[trigger] rows@[j];
            &&& out.1@.contains_key(row.0)
            &&& super::prepared_read::readable_source(&out.0,row.0,out.1@[row.0],format,hash,identify,row.1)
        },
        forall|at:u64,e:()| !#[trigger] out.0.io_error(at,e),
{
    let mut bytes=Vec::new();
    let index=match super::persistence::encode_indexed_graph(&mut bytes,rows,format.scheme,format.magic,format.version,hash) {
        Some(index)=>index,None=>{assert(false);vstd::pervasive::unreached()},
    };
    let media=super::media::StableBytes::persist(bytes.as_slice(),identity);
    proof {
        assert forall|j:int| 0<=j<rows.len() implies {
            let row=#[trigger] rows@[j];
            &&& index@.contains_key(row.0)
            &&& super::prepared_read::readable_source(&media,row.0,index@[row.0],format,hash,identify,row.1)
        } by {
            let row=rows@[j];let loc=index@[row.0];
            assert(super::preload_success::framed_record(media.image(),row.0,loc,format.magic,format.version,format.scheme,row.1));
            assert(crate::arena_frame::hashed(hash,format.magic,crate::recovered_record::encoding(format.scheme,row.0,row.1),loc.checksum));
            assert(super::preload_success::stable_checksum(hash,format.magic,
                crate::recovered_record::encoding(format.scheme,row.0,row.1),loc.payload_len,loc.checksum));
        }
    }
    (media,index)
}

/// Allocate distinct read resources before startup, deriving reference storage
/// from the largest actual staged record rather than assuming decoder capacity.
pub(crate) fn prepare_graph_reads(rows:&[(ObjectId,ObjectRecord)],payload_size:usize,count:usize)
    -> (out:crate::indexed_frame::PreparedReads)
    requires rows.len()>0,
    ensures out.sizes().len()==count,
        forall|i:int,j:int| #![trigger out.sizes()[i],rows@[j]]
            0<=i<count && 0<=j<rows.len() ==> out.sizes()[i].0==payload_size
            && out.sizes()[i].1>=rows@[j].1.contents().3.len(),
{
    let mut largest=0usize;
    let mut i=1usize;
    while i<rows.len()
        invariant 1<=i<=rows.len(),largest<i,
            forall|j:int| 0<=j<i ==> (#[trigger] rows@[j]).1.contents().3.len()<=rows@[largest as int].1.contents().3.len(),
        decreases rows.len()-i,
    {
        if rows[i].1.references().len()>rows[largest].1.references().len() {largest=i;}
        i=i.saturating_add(1);
    }
    super::prepared_read::prepare_point_reads(&rows[largest].1,payload_size,count)
}

/// Move the actual staged records into construction order for physical encoding.
/// Ordered IDs name existing records; no payload or recovered value is supplied.
pub(crate) fn selected_rows(records:&BTreeMap<ObjectId,ObjectRecord>,ids:&[ObjectId])
    -> (rows:Vec<(ObjectId,ObjectRecord)>)
    requires vstd::std_specs::btree::btree_map_inv(records),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        forall|j:int| 0<=j<ids.len() ==> records@.contains_key(#[trigger] ids@[j]),
    ensures rows.len()==ids.len(),
        forall|j:int| 0<=j<ids.len() ==> (#[trigger] rows@[j]).0==ids@[j]
            && rows@[j].1.same_contents(&records@[ids@[j]]),
{
    let mut rows:Vec<(ObjectId,ObjectRecord)>=Vec::new();
    let mut i=0usize;
    while i<ids.len()
        invariant i<=ids.len(),rows.len()==i,
            vstd::std_specs::btree::btree_map_inv(records),
            vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
            forall|j:int| 0<=j<ids.len() ==> records@.contains_key(#[trigger] ids@[j]),
            forall|j:int| 0<=j<i ==> (#[trigger] rows@[j]).0==ids@[j]
                && rows@[j].1.same_contents(&records@[ids@[j]]),
        decreases ids.len()-i,
    {
        let id=ids[i];
        let record=records.get(&id).unwrap().owned_record();
        rows.push((id,record));
        i=i.saturating_add(1);
    }
    rows
}

/// Transfer the encoded rows themselves into the startup source certificate.
/// This moves records; it does not replace them with independently supplied data.
pub(crate) fn into_table(mut rows:Vec<(ObjectId,ObjectRecord)>)
    -> (table:BTreeMap<ObjectId,ObjectRecord>)
    requires vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        rows@.map(|_,row:(ObjectId,ObjectRecord)|row.0).no_duplicates(),
    ensures vstd::std_specs::btree::btree_map_inv(&table),
        table@.dom()==rows@.map(|_,row:(ObjectId,ObjectRecord)|row.0).to_set(),
        forall|j:int| 0<=j<rows.len() ==> table@.contains_key((#[trigger] rows@[j]).0)
            && table@[rows@[j].0]==rows@[j].1,
{
    let ghost original=rows@;
    let mut table=BTreeMap::new();
    while rows.len()>0
        invariant rows@==original.take(rows.len() as int),rows.len()<=original.len(),
            vstd::std_specs::btree::btree_map_inv(&table),
            vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
            original.map(|_,row:(ObjectId,ObjectRecord)|row.0).no_duplicates(),
            table@.dom()==original.skip(rows.len() as int).map(|_,row:(ObjectId,ObjectRecord)|row.0).to_set(),
            forall|j:int| rows.len()<=j<original.len() ==> table@.contains_key((#[trigger] original[j]).0)
                && table@[original[j].0]==original[j].1,
        decreases rows.len(),
    {
        let ghost prior=rows.len();
        let (id,record)=rows.pop().unwrap();
        table.insert(id,record);
        proof {
            let tail=original.skip(prior as int).map(|_,row:(ObjectId,ObjectRecord)|row.0);
            let after=original.skip(rows.len() as int).map(|_,row:(ObjectId,ObjectRecord)|row.0);
            assert(after =~= seq![id]+tail);
            vstd::seq_lib::seq_to_set_distributes_over_add(seq![id],tail);
            let one=seq![id];one.to_set_ensures();assert(one[0]==id);
            assert(one.to_set() =~= Set::empty().insert(id));
            assert forall|j:int| rows.len()<=j<original.len() implies table@.contains_key((#[trigger] original[j]).0)
                && table@[original[j].0]==original[j].1 by {
                if j>=prior {
                    let ids=original.map(|_,row:(ObjectId,ObjectRecord)|row.0);
                    assert(ids.no_duplicates());
                    assert(ids[j]==original[j].0);
                    assert(ids[prior as int-1]==id);
                    assert(j!=prior as int-1);
                    assert(ids[j]!=ids[prior as int-1]);
                }
            }
        }
    }
    assert(original.skip(0) =~= original);
    table
}
}
