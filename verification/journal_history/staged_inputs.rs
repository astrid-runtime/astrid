//! Derive startup read preparation from actual staged frame and resource facts.
use super::*;
use crate::{ObjectId,ObjectRecord,ArenaLocation,indexed_frame::Format};
use crate::hosted_workspace_references::cold_file_content::preload_success as physical;
verus! {
/// The encoder supplies frame/hash facts; buffer sizing and media reliability
/// remain explicit input conditions, independent of any recovered output.
#[verifier::spinoff_prover]
pub(crate) proof fn prepared_arena<M,H,I>(resources:stateful_batch::ColdResources,
    media:&M,index:Map<ObjectId,ArenaLocation>,records:Map<ObjectId,ObjectRecord>,
    format:Format,hash:H,identify:I,reference_bound:nat)
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&ObjectRecord)->[u8;32]+Copy,
    requires records.dom()==index.dom(),media.image().len()<=usize::MAX,media.image().len()<=u64::MAX,
        resources.scratch.len()>=media.image().len(),resources.reads.sizes().len()>=index.dom().len(),
        forall|at:u64,e:M::Error| at<media.image().len() ==> !#[trigger] media.io_error(at,e),
        forall|i:int| 0<=i<resources.reads.sizes().len() ==> (#[trigger] resources.reads.sizes()[i]).1>=reference_bound,
        forall|id:ObjectId| records.contains_key(id) ==> {
            let loc=#[trigger] index[id];
            &&& physical::framed_record(media.image(),id,loc,format.magic,format.version,format.scheme,records[id])
            &&& crate::arena_frame::hashed(hash,format.magic,crate::recovered_record::encoding(format.scheme,id,records[id]),loc.checksum)
            &&& loc.payload_len<=format.limit && records[id].contents().3.len()<=reference_bound
            &&& physical::pins_record(identify,id,records[id])
        },
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|n:u64,a:&[u8],b:&[u8],d:[u8;32],e:[u8;32]| a@==b@
            && #[trigger] hash.ensures((format.magic,n,a),d)
            && #[trigger] hash.ensures((format.magic,n,b),e) ==> d==e,
    ensures stateful_batch::prepared_arena(resources,index,media,format,hash,identify),
{
    reveal(stateful_batch::prepared_records);
    assert forall|id:ObjectId| records.contains_key(id) implies {
        let loc=#[trigger] index[id];
        &&& loc.payload_len<=format.limit && records[id].contents().3.len()<=reference_bound
        &&& physical::framed_record(media.image(),id,loc,format.magic,format.version,format.scheme,records[id])
        &&& physical::pins_record(identify,id,records[id])
        &&& physical::stable_checksum(hash,format.magic,
            crate::recovered_record::encoding(format.scheme,id,records[id]),loc.payload_len,loc.checksum)
    } by {
        let loc=index[id];
        assert(physical::stable_checksum(hash,format.magic,
            crate::recovered_record::encoding(format.scheme,id,records[id]),loc.payload_len,loc.checksum));
    }
    assert(stateful_batch::prepared_records(resources,index,media,format,hash,identify,records,reference_bound));
    assert(exists|staged:Map<ObjectId,ObjectRecord>,bound:nat|
        #[trigger] stateful_batch::prepared_records(resources,index,media,format,hash,identify,staged,bound)) by {
        assert(stateful_batch::prepared_records(resources,index,media,format,hash,identify,records,reference_bound));
    }
}
/// Identity comparison is stable across equal decoded fields. This boundary
/// says nothing about collisions between different canonical objects.
#[verifier::spinoff_prover]
pub(crate) proof fn identity_pins<I:Fn(&ObjectRecord)->[u8;32]+Copy>(identify:I,id:ObjectId,row:ObjectRecord)
    requires crate::hosted_journal_history::identified(identify,id,row),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
        forall|a:&ObjectRecord,b:&ObjectRecord,x:[u8;32],y:[u8;32]|
            crate::hosted_record_roundtrip::same_fields(*a,*b)
            && #[trigger] identify.ensures((a,),x) && #[trigger] identify.ensures((b,),y) ==> x==y,
    ensures physical::pins_record(identify,id,row),
{
    let expected=choose|digest:[u8;32]| #[trigger] identify.ensures((&row,),digest) && digest@==id.digest();
    assert forall|r:&ObjectRecord,digest:[u8;32]| crate::hosted_record_roundtrip::same_fields(*r,row)
        && #[trigger] identify.ensures((r,),digest) implies digest@==id.digest() by {
        assert(digest==expected);
    }
}

/// The same encoded rows used by closure preload also prepare the later point
/// reads. Checksum determinism and decoded-field identity remain explicit.
#[verifier::spinoff_prover]
pub(crate) proof fn readable_frames<M,H,I>(media:&M,index:Map<ObjectId,ArenaLocation>,records:Map<ObjectId,ObjectRecord>,
    format:Format,hash:H,identify:I,payload_bound:nat,reference_bound:nat)
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,I:Fn(&ObjectRecord)->[u8;32]+Copy,
    requires records.dom()==index.dom(),
        forall|id:ObjectId| records.contains_key(id) ==> {
            let loc=#[trigger] index[id];
            &&& physical::framed_record(media.image(),id,loc,format.magic,format.version,format.scheme,records[id])
            &&& crate::arena_frame::hashed(hash,format.magic,crate::recovered_record::encoding(format.scheme,id,records[id]),loc.checksum)
            &&& loc.payload_len<=format.limit && loc.payload_len<=payload_bound
            &&& records[id].contents().3.len()<=reference_bound && physical::pins_record(identify,id,records[id])
        },
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|n:u64,a:&[u8],b:&[u8],d:[u8;32],e:[u8;32]| a@==b@
            && #[trigger] hash.ensures((format.magic,n,a),d) && #[trigger] hash.ensures((format.magic,n,b),e) ==> d==e,
    ensures crate::hosted_workspace_references::cold_file_content::pooled::ready::readable_records(
        media,index,records,format,hash,identify,payload_bound,reference_bound),
{
    use crate::hosted_workspace_references::cold_file_content as content;
    reveal(content::pooled::ready::readable_records);
    assert forall|id:ObjectId| records.contains_key(id) implies index.contains_key(id)
        && #[trigger] content::prepared_read::readable_source(media,id,index[id],format,hash,identify,records[id])
        && index[id].payload_len<=payload_bound && records[id].contents().3.len()<=reference_bound by {
        let loc=index[id];
        assert(physical::stable_checksum(hash,format.magic,crate::recovered_record::encoding(format.scheme,id,records[id]),loc.payload_len,loc.checksum));
    }
}

/// Construction order and stored owning edges supply closure validation inputs.
#[verifier::spinoff_prover]
pub(crate) proof fn ranked_graph<P>(image:Seq<u8>,index:Map<ObjectId,ArenaLocation>,
    records:Map<ObjectId,ObjectRecord>,history:Map<P,(RootState,u64)>,rank:Map<ObjectId,nat>,format:Format)
    requires records.dom()==index.dom(),rank.dom()==records.dom(),
        crate::journal_preload::closed_on(records,records.dom()),
        crate::closure_walk::ranked(records.map_values(|r:ObjectRecord|crate::closure_walk::children(r.contents().3)),Set::empty(),rank),
        forall|p:P| history.contains_key(p) ==> records.contains_key((#[trigger] history[p]).0.commit)
            && records[history[p].0.commit].contents().0 is Commit,
        forall|id:ObjectId| records.contains_key(id) ==> physical::framed_record(
            image,id,#[trigger] index[id],format.magic,format.version,format.scheme,records[id]),
    ensures stateful_batch::ranked_staged_graph(image,index,format,history,records,rank),
{
    reveal(stateful_batch::ranked_staged_graph);
    reveal(stateful_batch::staged_graph);
}

}
