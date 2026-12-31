//! Carry owned decode resources through the production delivery trace.
use super::*;
verus! {
type State<S> = (S,WaveState);
type DecodeResult<'a,S> = Result<(State<S>,crate::ObjectRecord,&'a [u8]),()>;

/// Interpret the actual decode/accept prefix. Decoding cannot change the
/// resident table; acceptance installs only the selected decoded row.
#[verifier::spinoff_prover]
proof fn prefix<'a,S,D,A>(rows:Seq<ReadRow>,states:Seq<State<S>>,decoded:Seq<State<S>>,decode:D,accept:A,
    end:int,initial:Map<crate::ObjectId,crate::ObjectRecord>,seen:Set<crate::ObjectId>,
    valid:spec_fn(ReadRow,crate::ObjectRecord)->bool)
    where D:Fn(State<S>,crate::ObjectId,crate::ArenaLocation)->DecodeResult<'a,S>,
        A:Fn(State<S>,crate::ObjectId,crate::ArenaLocation,crate::ObjectRecord,&'a [u8])->Result<State<S>,()>,
    requires 0<=end<=rows.len(),crate::indexed_frame::delivered_state(rows,states,decoded,decode,accept),
        rows.map(|_,row:ReadRow|row.0).no_duplicates(),
        states.first().1.0@.dom().disjoint(crate::journal_preload::selected(rows)),
        btree_map_inv(&states.first().1.0),vstd::std_specs::btree::btree_set_inv(&states.first().1.1),
        crate::journal_preload::wave(initial,seen,states.first().1.0@,states.first().1.1@),
        forall|s:State<S>,id,loc,m:State<S>,record,p|
            #[trigger] decode.ensures((s,id,loc),Ok((m,record,p))) ==> m.1==s.1 && valid((id,loc),record),
        forall|s:State<S>,id,loc,record,p,t:State<S>|
            #[trigger] accept.ensures((s,id,loc,record,p),Ok(t)) ==> installed(s.1,id,record,t.1),
    ensures btree_map_inv(&states[end].1.0),vstd::std_specs::btree::btree_set_inv(&states[end].1.1),
        crate::journal_preload::wave(initial,seen.union(crate::journal_preload::selected(rows.take(end))),states[end].1.0@,states[end].1.1@),
        states.first().1.0@.submap_of(states[end].1.0@),
        forall|j:int| 0<=j<end ==> states[end].1.0@.contains_key((#[trigger] rows[j]).0)
            && valid(rows[j],states[end].1.0@[rows[j].0]),
    decreases end,
{
    use crate::journal_preload::selected;
    if end==0 {
        assert(selected(rows.take(0)) =~= Set::empty());
        assert(seen.union(Set::<crate::ObjectId>::empty()) =~= seen);
        assert(states[0]==states.first());
        assert(states.first().1.0@.submap_of(states[0].1.0@));
        return;
    }
    let i=end-1;
    prefix(rows,states,decoded,decode,accept,i,initial,seen,valid);
    let (id,loc)=rows[i];
    let (record,payload)=choose|record:crate::ObjectRecord,payload:&'a [u8]|
        decode.ensures((states[i],id,loc),Ok((decoded[i],record,payload)))
        && accept.ensures((decoded[i],id,loc,record,payload),Ok(states[end]));
    assert(decoded[i].1==states[i].1);
    assert(installed(states[i].1,id,record,states[end].1));
    let ids=rows.map(|_,row:ReadRow|row.0);
    let prior=rows.take(i).map(|_,row:ReadRow|row.0);
    assert(prior =~= ids.take(i));
    prior.to_set_ensures();ids.to_set_ensures();
    assert(ids[i]==id);
    assert(!prior.contains(id)) by {
        if prior.contains(id) {let j=choose|j:int| 0<=j<prior.len() && prior[j]==id;assert(ids[j]==ids[i]);}
    }
    assert(!prior.to_set().contains(id));
    assert(ids.contains(id));
    assert(!states.first().1.0@.contains_key(id));
    assert(!states[i].1.0@.contains_key(id));
    extend_wave(initial,seen.union(prior.to_set()),states[i].1.0@,states[i].1.1@,id,record);
    assert(rows.take(end).map(|_,row:ReadRow|row.0) =~= prior.push(id));
    prior.push(id).to_set_ensures();
    assert forall|key:crate::ObjectId| prior.push(id).to_set().contains(key)==prior.to_set().insert(id).contains(key) by {
        vstd::seq_lib::lemma_seq_contains_after_push(prior,id,key);
    }
    assert(prior.push(id).to_set() =~= prior.to_set().insert(id));
    assert(seen.union(prior.to_set().insert(id)) =~= seen.union(prior.to_set()).insert(id));
    assert forall|j:int| 0<=j<end implies states[end].1.0@.contains_key((#[trigger] rows[j]).0)
        && valid(rows[j],states[end].1.0@[rows[j].0]) by {
        if j<i {assert(ids[j]!=ids[i]);assert(states[end].1.0@[rows[j].0]==states[i].1.0@[rows[j].0]);}
        else {assert(rows[j]==(id,loc));assert(states[end].1.0@[id]==record);}
    }
}
/// An actual decoder transition, kept opaque across quantified trace boundaries.
pub(super) closed spec fn resource_step<'a,S,D>(decode:D,before:S,after:S,row:ReadRow) -> bool
    where D:Fn(S,crate::ObjectId,crate::ArenaLocation)->Result<(S,crate::ObjectRecord,&'a [u8]),()>,
{
    exists|record:crate::ObjectRecord,payload:&'a [u8]|
        #[trigger] decode.ensures((before,row.0,row.1),Ok((after,record,payload)))
}
proof fn certify_resource_step<'a,S,D>(decode:D,before:S,after:S,row:ReadRow,record:crate::ObjectRecord,payload:&'a [u8])
    where D:Fn(S,crate::ObjectId,crate::ArenaLocation)->Result<(S,crate::ObjectRecord,&'a [u8]),()>,
    requires decode.ensures((before,row.0,row.1),Ok((after,record,payload))),
    ensures resource_step(decode,before,after,row),
{ reveal(resource_step); }
/// Project resource transitions from the actual production delivery trace.
#[verifier::spinoff_prover]
proof fn resource_trace<'a,S,D,L,A>(rows:Seq<ReadRow>,states:Seq<State<S>>,decoded:Seq<State<S>>,decode:D,load:L,accept:A)
    where D:Fn(S,crate::ObjectId,crate::ArenaLocation)->Result<(S,crate::ObjectRecord,&'a [u8]),()>,
        L:Fn(State<S>,crate::ObjectId,crate::ArenaLocation)->DecodeResult<'a,S>,
        A:Fn(State<S>,crate::ObjectId,crate::ArenaLocation,crate::ObjectRecord,&'a [u8])->Result<State<S>,()>,
    requires crate::indexed_frame::delivered_state(rows,states,decoded,load,accept),
        forall|s:State<S>,id,loc,m:State<S>,record,payload|
            #[trigger] load.ensures((s,id,loc),Ok((m,record,payload))) ==> decode.ensures((s.0,id,loc),Ok((m.0,record,payload))),
        forall|s:State<S>,id,loc,record,payload,t:State<S>|
            #[trigger] accept.ensures((s,id,loc,record,payload),Ok(t)) ==> t.0==s.0,
    ensures states.len()==rows.len()+1,
        forall|i:int| #![trigger rows[i]] 0<=i<rows.len() ==> resource_step(decode,states[i].0,states[i+1].0,rows[i]),
{
    assert forall|i:int| #![trigger rows[i]] 0<=i<rows.len() implies resource_step(decode,states[i].0,states[i+1].0,rows[i]) by {
        let row=rows[i];
        let (record,payload)=choose|record:crate::ObjectRecord,payload:&'a [u8]|
            load.ensures((states[i],row.0,row.1),Ok((decoded[i],record,payload)))
            && accept.ensures((decoded[i],row.0,row.1,record,payload),Ok(states[i+1]));
        assert(decoded[i].0==states[i+1].0);
        assert(decode.ensures((states[i].0,row.0,row.1),Ok((states[i+1].0,record,payload))));
        certify_resource_step(decode,states[i].0,states[i+1].0,row,record,payload);
    }
}

/// Use the production delivery core with resourceful decoding and native accept.
#[verifier::spinoff_prover]
pub(super) fn read<'a,S,D>(initial:S,start:WaveState,rows:&[ReadRow],decode:D,
    Ghost(origin):Ghost<Map<crate::ObjectId,crate::ObjectRecord>>,Ghost(seen):Ghost<Set<crate::ObjectId>>,
    Ghost(valid):Ghost<spec_fn(ReadRow,crate::ObjectRecord)->bool>)
    -> (out:Result<(S,WaveState,Ghost<(Seq<State<S>>,Seq<State<S>>)>) ,()>)
    where D:Fn(S,crate::ObjectId,crate::ArenaLocation)->Result<(S,crate::ObjectRecord,&'a [u8]),()>,
    requires btree_map_inv(&start.0),vstd::std_specs::btree::btree_set_inv(&start.1),
        crate::journal_preload::wave(origin,seen,start.0@,start.1@),
        start.0@.dom().disjoint(crate::journal_preload::selected(rows@)),rows@.map(|_,row:ReadRow|row.0).no_duplicates(),
        obeys_cmp::<crate::ObjectId>(),obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|s:S,id:crate::ObjectId,loc:crate::ArenaLocation| #[trigger] decode.requires((s,id,loc)),
        forall|s:S,id:crate::ObjectId,loc:crate::ArenaLocation,last:S,record:crate::ObjectRecord,payload:&'a [u8]|
            #[trigger] decode.ensures((s,id,loc),Ok((last,record,payload))) ==> valid((id,loc),record),
    ensures out matches Err(error) ==> exists|i:int,states:Seq<State<S>>|
        0<=i<rows.len() && states.len()==i+1 && states.first()==(initial,start)
        && (forall|j:int| #![trigger rows@[j]] 0<=j<i ==>
            resource_step(decode,states[j].0,states[j+1].0,rows@[j]))
        && #[trigger] decode.ensures((states.last().0,rows@[i].0,rows@[i].1),Err(error)),
        out matches Ok((last,state,evidence)) ==> evidence@.0.first()==(initial,start)
        && evidence@.0.last()==(last,state) && evidence@.0.len()==rows.len()+1,
        out matches Ok((_,_,evidence)) ==> forall|i:int| #![trigger rows@[i]] 0<=i<rows.len() ==>
            resource_step(decode,evidence@.0[i].0,evidence@.0[i+1].0,rows@[i]),
        out matches Ok((_,state,_)) ==> btree_map_inv(&state.0) && vstd::std_specs::btree::btree_set_inv(&state.1)
        && crate::journal_preload::wave(origin,seen.union(crate::journal_preload::selected(rows@)),state.0@,state.1@)
        && start.0@.submap_of(state.0@)
        && forall|j:int| 0<=j<rows.len() ==> state.0@.contains_key((#[trigger] rows@[j]).0)
            && valid(rows@[j],state.0@[rows@[j].0]),
{
    let callback=&decode;
    let load=|state:State<S>,id:crate::ObjectId,loc:crate::ArenaLocation| -> (out:DecodeResult<'a,S>)
        ensures out matches Ok((after,record,payload)) ==> after.1==state.1 && valid((id,loc),record)
            && callback.ensures((state.0,id,loc),Ok((after.0,record,payload))),
            out matches Err(error) ==> callback.ensures((state.0,id,loc),Err(error)),
    {
        let (resource,wave)=state;
        let (resource,record,payload)=callback(resource,id,loc)?;
        Ok(((resource,wave),record,payload))
    };
    let accept=|state:State<S>,id:crate::ObjectId,_loc:crate::ArenaLocation,record:crate::ObjectRecord,_payload:&'a [u8]|
        -> (out:Result<State<S>,()>)
        requires btree_map_inv(&state.1.0),vstd::std_specs::btree::btree_set_inv(&state.1.1),
        ensures out matches Ok(after) && installed(state.1,id,record,after.1) && after.0==state.0,
    {
        let (resource,(mut table,mut next))=state;
        crate::journal_preload::accept(&mut table,&mut next,id,record);
        Ok((resource,(table,next)))
    };
    let begin=(initial,start);
    assert forall|i:int,states:Seq<State<S>>,decoded:Seq<State<S>>,middle:State<S>,record:crate::ObjectRecord,payload:&'a [u8]|
        0<=i<rows.len() && states.first()==begin
        && #[trigger] crate::indexed_frame::delivered_state(rows@.take(i),states,decoded,load,accept)
        && #[trigger] load.ensures((states.last(),rows@[i].0,rows@[i].1),Ok((middle,record,payload))) implies
        accept.requires((middle,rows@[i].0,rows@[i].1,record,payload)) by {
        let ids=rows@.map(|_,row:ReadRow|row.0);
        let part=rows@.take(i).map(|_,row:ReadRow|row.0);
        assert(part =~= ids.take(i));
        ids.to_set_ensures();part.to_set_ensures();
        assert forall|id:crate::ObjectId| part.contains(id) implies ids.contains(id) by {
            let j=choose|j:int| 0<=j<part.len() && part[j]==id;
            assert(ids[j]==id);
        }
        assert(part.to_set().subset_of(ids.to_set()));
        assert(states.first().1.0@.dom().disjoint(crate::journal_preload::selected(rows@.take(i))));
        prefix(rows@.take(i),states,decoded,load,accept,i,origin,seen,valid);
        assert(middle.1==states.last().1);
    }
    let (after,evidence)=match crate::indexed_frame::deliver_state(rows,begin,load,accept) {
        Ok(result)=>result,
        Err(error)=>{
            proof {
                let (i,states,decoded)=choose|i:int,states:Seq<State<S>>,decoded:Seq<State<S>>|
                    0<=i<rows.len() && states.first()==begin
                    && #[trigger] crate::indexed_frame::delivered_state(rows@.take(i),states,decoded,load,accept)
                    && (load.ensures((states.last(),rows@[i].0,rows@[i].1),Err(error))
                        || exists|middle:State<S>,record:crate::ObjectRecord,payload:&'a [u8]|
                            #[trigger] load.ensures((states.last(),rows@[i].0,rows@[i].1),Ok((middle,record,payload)))
                            && accept.ensures((middle,rows@[i].0,rows@[i].1,record,payload),Err(error)));
                assert(load.ensures((states.last(),rows@[i].0,rows@[i].1),Err(error)));
                assert(callback.ensures((states.last().0,rows@[i].0,rows@[i].1),Err(error)));
                resource_trace(rows@.take(i),states,decoded,callback,load,accept);
                assert forall|j:int| #![trigger rows@[j]] 0<=j<i implies
                    resource_step(decode,states[j].0,states[j+1].0,rows@[j]) by {
                    assert(rows@.take(i)[j]==rows@[j]);
                    reveal(resource_step);
                    let (record,payload)=choose|record:crate::ObjectRecord,payload:&'a [u8]|
                        #[trigger] callback.ensures((states[j].0,rows@[j].0,rows@[j].1),Ok((states[j+1].0,record,payload)));
                    assert(decode.ensures((states[j].0,rows@[j].0,rows@[j].1),Ok((states[j+1].0,record,payload))));
                    certify_resource_step(decode,states[j].0,states[j+1].0,rows@[j],record,payload);
                }
                assert(decode.ensures((states.last().0,rows@[i].0,rows@[i].1),Err(error)));
            }
            return Err(error);
        },
    };
    proof {
        resource_trace(rows@,evidence@.0,evidence@.1,callback,load,accept);
        assert forall|i:int| #![trigger rows@[i]] 0<=i<rows.len() implies
            resource_step(decode,evidence@.0[i].0,evidence@.0[i+1].0,rows@[i]) by {
            reveal(resource_step);
            let (record,payload)=choose|record:crate::ObjectRecord,payload:&'a [u8]|
                #[trigger] callback.ensures((evidence@.0[i].0,rows@[i].0,rows@[i].1),Ok((evidence@.0[i+1].0,record,payload)));
            assert(decode.ensures((evidence@.0[i].0,rows@[i].0,rows@[i].1),Ok((evidence@.0[i+1].0,record,payload))));
            certify_resource_step(decode,evidence@.0[i].0,evidence@.0[i+1].0,rows@[i],record,payload);
        }
        prefix(rows@,evidence@.0,evidence@.1,load,accept,rows.len() as int,origin,seen,valid);
        assert(rows@.take(rows.len() as int) =~= rows@);
    }
    Ok((after.0,after.1,evidence))
}

/// One slot is consumed per decoded row until the pool is empty.
pub(super) open spec fn after_reads(sizes:Seq<(nat,nat)>,count:nat) -> Seq<(nat,nat)> {
    sizes.take(if count<sizes.len() {sizes.len()-count} else {0})
}
#[verifier::spinoff_prover]
proof fn consumption<'a,D>(rows:Seq<ReadRow>,states:Seq<State<crate::indexed_frame::PreparedReads>>,decode:D,end:nat)
    where D:Fn(crate::indexed_frame::PreparedReads,crate::ObjectId,crate::ArenaLocation)
        ->Result<(crate::indexed_frame::PreparedReads,crate::ObjectRecord,&'a [u8]),()>,
    requires states.len()==rows.len()+1,end<=rows.len(),
        forall|i:int| #![trigger rows[i]] 0<=i<rows.len() ==> resource_step(decode,states[i].0,states[i+1].0,rows[i]),
        forall|before:crate::indexed_frame::PreparedReads,id,loc,after:crate::indexed_frame::PreparedReads,record,payload|
            #[trigger] decode.ensures((before,id,loc),Ok((after,record,payload))) ==> after.sizes()==after_reads(before.sizes(),1),
    ensures states[end as int].0.sizes()==after_reads(states.first().0.sizes(),end),
    decreases end,
{
    if end==0 {assert(after_reads(states.first().0.sizes(),0) =~= states[0].0.sizes());return;}
    consumption(rows,states,decode,(end-1) as nat);
    let i=end as int-1;
    reveal(resource_step);
    let (record,payload)=choose|record:crate::ObjectRecord,payload:&'a [u8]|
        #[trigger] decode.ensures((states[i].0,rows[i].0,rows[i].1),Ok((states[i+1].0,record,payload)));
    let original=states.first().0.sizes();
    assert(states[i+1].0.sizes()==after_reads(states[i].0.sizes(),1));
    assert(after_reads(after_reads(original,(end-1) as nat),1) =~= after_reads(original,end));
}

/// Preserve the actual decoder error and the reference storage it consumed.
pub(super) closed spec fn decode_refused<'a,H,I>(resources:crate::indexed_frame::PreparedReads,
    id:crate::ObjectId,loc:crate::ArenaLocation,span:&'a [u8],base:u64,format:crate::indexed_frame::Format,hash:H,identify:I) -> bool
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
{
    exists|references:Vec<crate::ObjectReference>,error:crate::indexed_frame::Error|
        references.len()==if resources.sizes().len()==0 {0nat} else {resources.sizes().last().1}
        && #[trigger] crate::indexed_frame::read_into::<H,I>.ensures(
            (span,base,(id,loc),format,hash,identify,references),Err(error))
}

/// Canonical physical bytes and actual remaining slots exclude a decoder refusal.
#[verifier::spinoff_prover]
pub(super) proof fn canonical_not_refused<'a,M,H,I>(
    media:&M,resources:crate::indexed_frame::PreparedReads,id:crate::ObjectId,loc:crate::ArenaLocation,
    span:&'a [u8],base:u64,format:crate::indexed_frame::Format,hash:H,identify:I,source:crate::ObjectRecord,
)
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires resources.sizes().len()>0,resources.sizes().last().1>=source.contents().3.len(),
        crate::hosted_workspace_references::cold_file_content::preload_success::framed_record(
            media.image(),id,loc,format.magic,format.version,format.scheme,source),
        loc.payload_len<=format.limit,
        crate::hosted_workspace_references::cold_file_content::preload_success::pins_record(identify,id,source),
        crate::hosted_workspace_references::cold_file_content::preload_success::stable_checksum(
            hash,format.magic,crate::recovered_record::encoding(format.scheme,id,source),loc.payload_len,loc.checksum),
        base<=loc.offset,loc.offset as int+52+loc.payload_len<=base as int+span.len(),
        crate::positional_read::interval(media,base,span.len() as u64,span),
    ensures !decode_refused(resources,id,loc,span,base,format,hash,identify),
{
    reveal(decode_refused);
    if decode_refused(resources,id,loc,span,base,format,hash,identify) {
        let (references,error)=choose|references:Vec<crate::ObjectReference>,error:crate::indexed_frame::Error|
            references.len()==if resources.sizes().len()==0 {0nat} else {resources.sizes().last().1}
            && #[trigger] crate::indexed_frame::read_into::<H,I>.ensures(
                (span,base,(id,loc),format,hash,identify,references),Err(error));
        crate::hosted_workspace_references::cold_file_content::prepared_span::canonical_result(
            media,span,base,id,loc,format,hash,identify,references,source,Err(error));
        assert(false);
    }
}

/// The ordinary installer cannot fail on supported staged rows with reserved slots.
#[verifier::spinoff_prover]
pub(super) proof fn supported_install_not_refused<'a,M,H,I>(
    media:&M,resources:crate::indexed_frame::PreparedReads,rows:&[ReadRow],span:&'a [u8],base:u64,
    format:crate::indexed_frame::Format,hash:H,identify:I,staged:Map<crate::ObjectId,crate::ObjectRecord>,
)
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires resources.sizes().len()>=rows.len(),
        forall|j:int,k:int| #![trigger rows@[j], resources.sizes()[k]]
            0<=j<rows.len() && 0<=k<resources.sizes().len() ==>
                resources.sizes()[k].1>=staged[rows@[j].0].contents().3.len(),
        crate::positional_read::interval(media,base,span.len() as u64,span),
        forall|j:int| 0<=j<rows.len() ==> {
            let row=#[trigger] rows@[j];
            &&& staged.contains_key(row.0)
            &&& base<=row.1.offset
            &&& row.1.offset as int+52+row.1.payload_len<=base as int+span.len()
            &&& row.1.payload_len<=format.limit
            &&& crate::hosted_workspace_references::cold_file_content::preload_success::framed_record(
                media.image(),row.0,row.1,format.magic,format.version,format.scheme,staged[row.0])
            &&& crate::hosted_workspace_references::cold_file_content::preload_success::pins_record(identify,row.0,staged[row.0])
            &&& crate::hosted_workspace_references::cold_file_content::preload_success::stable_checksum(
                hash,format.magic,crate::recovered_record::encoding(format.scheme,row.0,staged[row.0]),row.1.payload_len,row.1.checksum)
        },
    ensures !(exists|i:int,remaining:crate::indexed_frame::PreparedReads|
        0<=i<rows.len() && remaining.sizes()==after_reads(resources.sizes(),i as nat)
        && #[trigger] decode_refused(remaining,rows@[i].0,rows@[i].1,span,base,format,hash,identify)),
{
    if exists|i:int,remaining:crate::indexed_frame::PreparedReads|
        0<=i<rows.len() && remaining.sizes()==after_reads(resources.sizes(),i as nat)
        && #[trigger] decode_refused(remaining,rows@[i].0,rows@[i].1,span,base,format,hash,identify) {
        let (i,remaining)=choose|i:int,remaining:crate::indexed_frame::PreparedReads|
            0<=i<rows.len() && remaining.sizes()==after_reads(resources.sizes(),i as nat)
            && #[trigger] decode_refused(remaining,rows@[i].0,rows@[i].1,span,base,format,hash,identify);
        let row=rows@[i];
        assert(remaining.sizes().len()==resources.sizes().len()-i);
        assert(remaining.sizes().len()>0);
        let k=remaining.sizes().len() as int-1;
        assert(remaining.sizes()[k]==resources.sizes()[k]);
        assert(remaining.sizes().last().1>=staged[row.0].contents().3.len());
        canonical_not_refused(media,remaining,row.0,row.1,span,base,format,hash,identify,staged[row.0]);
        assert(false);
    }
}

/// Decode each actual span using owned reference slots.
#[verifier::spinoff_prover]
pub(super) fn install_buffer<'a,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,I:Fn(&crate::ObjectRecord)->[u8;32]+Copy>(
    resources:crate::indexed_frame::PreparedReads,s:WaveState,rows:&[ReadRow],span:&'a [u8],base:u64,format:crate::indexed_frame::Format,
    hash:H,identify:I,origin:Ghost<Map<crate::ObjectId,crate::ObjectRecord>>,image:Ghost<Seq<u8>>)
    -> (out:Result<(crate::indexed_frame::PreparedReads,WaveState),()>)
    requires span_state(origin@,s.0@.dom().difference(origin@.dom()),s),
        s.0@.dom().disjoint(crate::journal_preload::selected(rows@)),rows@.map(|_,r:ReadRow|r.0).no_duplicates(),
        span.len()>0 ==> base as int + span.len() <= image@.len() && span@ == image@.subrange(base as int,base as int+span.len()),
        obeys_cmp::<crate::ObjectId>(),obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|m:[u8;8],n:u64,p:&[u8]| #[trigger] hash.requires((m,n,p)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out.is_err() ==> exists|i:int,remaining:crate::indexed_frame::PreparedReads|
        0<=i<rows.len() && remaining.sizes()==after_reads(resources.sizes(),i as nat)
        && #[trigger] decode_refused(remaining,rows@[i].0,rows@[i].1,span,base,format,hash,identify),
        out matches Ok((remaining,_)) ==> remaining.sizes()==after_reads(resources.sizes(),rows.len() as nat),
        out matches Ok((_,v)) ==> span_state(origin@,s.0@.dom().difference(origin@.dom()).union(crate::journal_preload::selected(rows@)),v) && s.0@.submap_of(v.0@) &&
        forall|j:int| 0 <= j < rows.len() ==> { let row = #[trigger] rows@[j]; v.0@.contains_key(row.0) && media_record(image@,row,format.scheme,v.0@[row.0])
            && identified(identify,row.0,v.0@[row.0]) },
{
    let decode=|initial:crate::indexed_frame::PreparedReads,id:crate::ObjectId,loc:crate::ArenaLocation|
        -> (out:Result<(crate::indexed_frame::PreparedReads,crate::ObjectRecord,&'a [u8]),()>)
        ensures out matches Ok((after,_,_)) ==> after.sizes()==after_reads(initial.sizes(),1),
            out matches Ok((_,record,_)) ==> media_record(image@,(id,loc),format.scheme,record)
            && identified(identify,id,record),
            out.is_err() ==> decode_refused(initial,id,loc,span,base,format,hash,identify),
    {
        let mut resources=initial;
        let prepared=resources.take();
        proof {
            if initial.sizes().len()==0 {
                assert(after_reads(initial.sizes(),1) =~= initial.sizes());
            } else {
                assert(initial.sizes().drop_last() =~= initial.sizes().take(initial.sizes().len()-1));
            }
            assert(resources.sizes()==after_reads(initial.sizes(),1));
        }
        match crate::indexed_frame::read_into(span,base,(id,loc),format,hash,identify,prepared.references) {
            Ok((record,payload))=>{
                let ghost at=loc.offset as int+52;
                assert(crate::indexed_frame::fits(span@,base,loc));
                assert(payload@ =~= image@.subrange(at,at+loc.payload_len));
                assert(crate::verified_record::tag(payload@,0,format.scheme));
                assert(payload.len()==loc.payload_len);
                assert(40<=loc.payload_len<=usize::MAX);
                assert(crate::verified_record::record_at(payload@,40,format.scheme,record));
                assert(id.digest()==payload@.subrange(8,40));
                Ok((resources,record,payload))
            },
            Err(error)=>{
                proof {
                    reveal(decode_refused);
                    assert(prepared.references.len()==if initial.sizes().len()==0 {0nat} else {initial.sizes().last().1});
                    assert(crate::indexed_frame::read_into::<H,I>.ensures(
                        (span,base,(id,loc),format,hash,identify,prepared.references),Err(error)));
                }
                Err(())
            },
        }
    };
    let (remaining,state,trace)=match read(resources,s,rows,decode,origin,Ghost(s.0@.dom().difference(origin@.dom())),
        Ghost(|row:ReadRow,record:crate::ObjectRecord| media_record(image@,row,format.scheme,record) && identified(identify,row.0,record))) {
        Ok(result)=>result,
        Err(error)=>{
            proof {
                let (i,states)=choose|i:int,states:Seq<State<crate::indexed_frame::PreparedReads>>|
                    0<=i<rows.len() && states.len()==i+1 && states.first()==(resources,s)
                    && (forall|j:int| #![trigger rows@[j]] 0<=j<i ==>
                        resource_step(decode,states[j].0,states[j+1].0,rows@[j]))
                    && #[trigger] decode.ensures((states.last().0,rows@[i].0,rows@[i].1),Err(error));
                assert forall|j:int| #![trigger rows@.take(i)[j]] 0<=j<i implies
                    resource_step(decode,states[j].0,states[j+1].0,rows@.take(i)[j]) by {
                    assert(rows@.take(i)[j]==rows@[j]);
                }
                consumption(rows@.take(i),states,decode,i as nat);
                assert(states.last().0.sizes()==after_reads(resources.sizes(),i as nat));
                assert(decode_refused(states.last().0,rows@[i].0,rows@[i].1,span,base,format,hash,identify));
            }
            return Err(error);
        },
    };
    proof {consumption(rows@,trace@.0,decode,rows.len() as nat);}
    Ok((remaining,state))
}

}
