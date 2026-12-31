//! Preserve scratch and record buffers across the native ordered span dispatcher.
use super::*;
verus! {
pub(crate) struct ColdResources {
    pub(crate) scratch:Vec<u8>,
    pub(crate) reads:crate::indexed_frame::PreparedReads,
}
type BatchState=(ColdResources,WaveState);
proof fn dispatched_wave<V:Fn(BatchState,&[ReadRow],u64,u64)->Result<BatchState,()>>(
    rows:Seq<ReadRow>,end:int,start:BatchState,state:BatchState,limit:u64,visit:V)
    requires 0 <= end <= rows.len(),crate::indexed_frame::dispatched(rows,end,start,state,limit,visit),
        rows.map(|_,r:ReadRow|r.0).no_duplicates(),start.1.0@.dom().disjoint(crate::journal_preload::selected(rows)),
        span_state(start.1.0@,Set::empty(),start.1),
        forall|s:BatchState,p:&[ReadRow],base:u64,n:u64,t:BatchState| #[trigger] visit.ensures((s,p,base,n),Ok(t)) ==>
            span_state(start.1.0@,s.1.0@.dom().difference(start.1.0@.dom()).union(crate::journal_preload::selected(p@)),t.1),
    ensures span_state(start.1.0@,crate::journal_preload::selected(rows.take(end)),state.1),
    decreases end,
{
    use crate::indexed_frame::{batch,frame_end,dispatched};
    use crate::journal_preload::selected;
    if end==0 { assert(selected(rows.take(0)) =~= Set::empty()); return; }
    let (lo,prior,part,size) = choose|lo:int,prior:BatchState,part:&[ReadRow],size:u64|
        batch(rows,lo,end,limit) && part@ == rows.subrange(lo,end) &&
        size as int == frame_end(rows[end-1].1)-rows[lo].1.offset &&
        #[trigger] visit.ensures((prior,part,rows[lo].1.offset,size),Ok(state)) &&
        dispatched(rows,lo,start,prior,limit,visit);
    dispatched_wave(rows,lo,start,prior,limit,visit);
    split_ids(rows,lo,end);
    assert(prior.1.0@.dom().difference(start.1.0@.dom()) =~= selected(rows.take(lo)));
}


/// Sum actual per-span consumption without assuming a successful read.
#[verifier::spinoff_prover]
proof fn dispatched_resources<V:Fn(BatchState,&[ReadRow],u64,u64)->Result<BatchState,()>>(
    rows:Seq<ReadRow>,end:int,start:BatchState,state:BatchState,limit:u64,visit:V)
    requires 0<=end<=rows.len(),crate::indexed_frame::dispatched(rows,end,start,state,limit,visit),
        forall|before:BatchState,part:&[ReadRow],base:u64,size:u64,after:BatchState|
            #[trigger] visit.ensures((before,part,base,size),Ok(after)) ==>
                after.0.reads.sizes()==stateful_wave::after_reads(before.0.reads.sizes(),part.len() as nat)
                && after.0.scratch.len()>=before.0.scratch.len(),
    ensures state.0.reads.sizes()==stateful_wave::after_reads(start.0.reads.sizes(),end as nat),
        state.0.scratch.len()>=start.0.scratch.len(),
    decreases end,
{
    use crate::indexed_frame::{batch,frame_end,dispatched};
    if end==0 {
        assert(stateful_wave::after_reads(start.0.reads.sizes(),0) =~= start.0.reads.sizes());return;
    }
    let (lo,prior,part,size)=choose|lo:int,prior:BatchState,part:&[ReadRow],size:u64|
        batch(rows,lo,end,limit) && part@==rows.subrange(lo,end)
        && size as int==frame_end(rows[end-1].1)-rows[lo].1.offset
        && #[trigger] visit.ensures((prior,part,rows[lo].1.offset,size),Ok(state))
        && dispatched(rows,lo,start,prior,limit,visit);
    dispatched_resources(rows,lo,start,prior,limit,visit);
    let available=start.0.reads.sizes();
    assert(part.len()==end-lo);
    assert(stateful_wave::after_reads(stateful_wave::after_reads(available,lo as nat),(end-lo) as nat)
        =~= stateful_wave::after_reads(available,end as nat));
}

proof fn dispatched_record<V:Fn(BatchState,&[ReadRow],u64,u64)->Result<BatchState,()>, I:Fn(&crate::ObjectRecord)->[u8;32]>(
    rows:Seq<ReadRow>,j:int,end:int,start:BatchState,state:BatchState,limit:u64,visit:V,image:Seq<u8>,scheme:root_wire::Scheme,identify:I)
    requires 0 <= j < end <= rows.len(),crate::indexed_frame::dispatched(rows,end,start,state,limit,visit),
        forall|s:BatchState,p:&[ReadRow],base:u64,n:u64,t:BatchState| #[trigger] visit.ensures((s,p,base,n),Ok(t)) ==>
            s.1.0@.submap_of(t.1.0@) && forall|i:int| 0 <= i < p.len() ==> {
                let row = #[trigger] p@[i];
                t.1.0@.contains_key(row.0) && media_record(image,row,scheme,t.1.0@[row.0])
                    && identified(identify,row.0,t.1.0@[row.0])
            },
    ensures state.1.0@.contains_key(rows[j].0) && media_record(image,rows[j],scheme,state.1.0@[rows[j].0])
        && identified(identify,rows[j].0,state.1.0@[rows[j].0]),
    decreases end,
{
    use crate::indexed_frame::{batch,frame_end,dispatched};
    let (lo,prior,part,size) = choose|lo:int,prior:BatchState,part:&[ReadRow],size:u64|
        batch(rows,lo,end,limit) && part@ == rows.subrange(lo,end) &&
        size as int == frame_end(rows[end-1].1)-rows[lo].1.offset &&
        #[trigger] visit.ensures((prior,part,rows[lo].1.offset,size),Ok(state)) &&
        dispatched(rows,lo,start,prior,limit,visit);
    if j < lo {
        dispatched_record(rows,j,lo,start,prior,limit,visit,image,scheme,identify);
        assert(prior.1.0@.submap_of(state.1.0@));
        assert(prior.1.0@.contains_key(rows[j].0));
        assert(state.1.0@.contains_key(rows[j].0));
        assert(prior.1.0@[rows[j].0] == state.1.0@[rows[j].0]);
    } else {
        assert(part@[j-lo]==rows[j]);
    }
}


/// Sized entries remain sized after actual reads remove a suffix.
pub(crate) open spec fn sized(resources:ColdResources,payload:nat,references:nat,scratch:nat) -> bool {
    &&& resources.scratch.len()>=scratch
    &&& forall|i:int| 0<=i<resources.reads.sizes().len() ==> {
        let size=#[trigger] resources.reads.sizes()[i];
        size.0>=payload && size.1>=references
    }
}
#[verifier::spinoff_prover]
proof fn preserve_sizes(before:ColdResources,after:ColdResources,count:nat,payload:nat,references:nat,scratch:nat)
    requires sized(before,payload,references,scratch),
        after.reads.sizes()==stateful_wave::after_reads(before.reads.sizes(),count),
        after.scratch.len()>=before.scratch.len(),
    ensures sized(after,payload,references,scratch),
{
    assert forall|i:int| 0<=i<after.reads.sizes().len() implies {
        let size=#[trigger] after.reads.sizes()[i];size.0>=payload && size.1>=references
    } by {
        assert(after.reads.sizes()[i]==before.reads.sizes()[i]);
    }
}

/// A budgeted resident table reserves enough entries for every distinct new row.
#[verifier::spinoff_prover]
proof fn requested_reserve(table:Map<crate::ObjectId,crate::ObjectRecord>,rows:Seq<ReadRow>,
    domain:Set<crate::ObjectId>,available:nat,spare:nat)
    requires table.dom().subset_of(domain),available+table.dom().len()>=domain.len()+spare,
        table.dom().disjoint(crate::journal_preload::selected(rows)),
        rows.map(|_,row:ReadRow|row.0).no_duplicates(),
        forall|i:int| 0<=i<rows.len() ==> domain.contains((#[trigger] rows[i]).0),
    ensures available>=rows.len()+spare,
{
    let ids=rows.map(|_,row:ReadRow|row.0);
    ids.to_set_ensures();ids.unique_seq_to_set();
    assert forall|key:crate::ObjectId| ids.to_set().contains(key) implies domain.difference(table.dom()).contains(key) by {
        let i=choose|i:int| 0<=i<ids.len() && ids[i]==key;
        assert(rows[i].0==key);
    }
    assert(ids.to_set().subset_of(domain.difference(table.dom())));
    vstd::set_lib::lemma_len_subset(ids.to_set(),domain.difference(table.dom()));
    vstd::set_lib::lemma_len_subset(table.dom(),domain);
    assert(domain.difference(table.dom()).disjoint(table.dom()));
    assert(domain.difference(table.dom()).union(table.dom()) =~= domain);
    vstd::set_lib::lemma_set_disjoint_lens(domain.difference(table.dom()),table.dom());
}

/// A disjoint successful wave preserves the caller's reserved read count.
#[verifier::spinoff_prover]
proof fn wave_budget(before:ColdResources,after:ColdResources,table:Map<crate::ObjectId,crate::ObjectRecord>,
    loaded:Map<crate::ObjectId,crate::ObjectRecord>,rows:Seq<ReadRow>,next:Set<crate::ObjectId>,total:nat,spare:nat)
    requires crate::journal_preload::wave(table,crate::journal_preload::selected(rows),loaded,next),
        table.dom().disjoint(crate::journal_preload::selected(rows)),rows.map(|_,row:ReadRow|row.0).no_duplicates(),
        before.reads.sizes().len()>=rows.len(),
        before.reads.sizes().len()+table.dom().len()>=total+spare,
        after.reads.sizes()==stateful_wave::after_reads(before.reads.sizes(),rows.len() as nat),
    ensures after.reads.sizes().len()+loaded.dom().len()>=total+spare,
{
    let ids=rows.map(|_,row:ReadRow|row.0);
    ids.unique_seq_to_set();
    assert(crate::journal_preload::selected(rows)==ids.to_set());
    vstd::set_lib::lemma_set_disjoint_lens(table.dom(),ids.to_set());
    assert(loaded.dom()==table.dom().union(ids.to_set()));
    assert(after.reads.sizes().len()+rows.len()==before.reads.sizes().len());
}

/// Reasons the actual positional span or its indexed installer can refuse.
pub(super) open spec fn span_refused<M,H,I>(resources:ColdResources,rows:Seq<ReadRow>,media:&M,
    base:u64,len:u64,format:crate::indexed_frame::Format,hash:H,identify:I) -> bool
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
{
    ||| resources.scratch.len()<len || len>usize::MAX
    ||| base as int+len>media.image().len() || base as int+len>u64::MAX
    ||| exists|e:M::Error| #[trigger] crate::positional_read::failed_within(media,base,len as nat,e)
    ||| exists|span:&[u8],i:int,remaining:crate::indexed_frame::PreparedReads|
        crate::positional_read::interval(media,base,len,span) && 0<=i<rows.len()
        && remaining.sizes()==stateful_wave::after_reads(resources.reads.sizes(),i as nat)
        && #[trigger] stateful_wave::decode_refused(remaining,rows[i].0,rows[i].1,span,base,format,hash,identify)
}

/// Supported physical intervals and prepared storage exclude native span failures.
#[verifier::spinoff_prover]
pub(super) proof fn supported_span_not_refused<M,H,I>(resources:ColdResources,rows:&[ReadRow],media:&M,
    base:u64,len:u64,format:crate::indexed_frame::Format,hash:H,identify:I,
    staged:Map<crate::ObjectId,crate::ObjectRecord>)
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires resources.scratch.len()>=len,len<=usize::MAX,
        base as int+len<=media.image().len(),base as int+len<=u64::MAX,
        resources.reads.sizes().len()>=rows.len(),
        forall|at:u64,e:M::Error| at<media.image().len() ==> !#[trigger] media.io_error(at,e),
        forall|j:int,k:int| #![trigger rows@[j],resources.reads.sizes()[k]]
            0<=j<rows.len() && 0<=k<resources.reads.sizes().len() ==>
                resources.reads.sizes()[k].1>=staged[rows@[j].0].contents().3.len(),
        forall|j:int| 0<=j<rows.len() ==> {
            let row=#[trigger] rows@[j];
            &&& staged.contains_key(row.0) && base<=row.1.offset
            &&& row.1.offset as int+52+row.1.payload_len<=base as int+len
            &&& row.1.payload_len<=format.limit
            &&& crate::hosted_workspace_references::cold_file_content::preload_success::framed_record(
                media.image(),row.0,row.1,format.magic,format.version,format.scheme,staged[row.0])
            &&& crate::hosted_workspace_references::cold_file_content::preload_success::pins_record(identify,row.0,staged[row.0])
            &&& crate::hosted_workspace_references::cold_file_content::preload_success::stable_checksum(
                hash,format.magic,crate::recovered_record::encoding(format.scheme,row.0,staged[row.0]),row.1.payload_len,row.1.checksum)
        },
    ensures !span_refused(resources,rows@,media,base,len,format,hash,identify),
{
    assert forall|e:M::Error| !#[trigger] crate::positional_read::failed_within(media,base,len as nat,e) by {
        if crate::positional_read::failed_within(media,base,len as nat,e) {
            let at=choose|at:u64| base<=at<base as int+len && #[trigger] media.io_error(at,e);
            assert(!media.io_error(at,e));
        }
    }
    if exists|span:&[u8],i:int,remaining:crate::indexed_frame::PreparedReads|
        crate::positional_read::interval(media,base,len,span) && 0<=i<rows.len()
        && remaining.sizes()==stateful_wave::after_reads(resources.reads.sizes(),i as nat)
        && #[trigger] stateful_wave::decode_refused(remaining,rows@[i].0,rows@[i].1,span,base,format,hash,identify) {
        let (span,i,remaining)=choose|span:&[u8],i:int,remaining:crate::indexed_frame::PreparedReads|
            crate::positional_read::interval(media,base,len,span) && 0<=i<rows.len()
            && remaining.sizes()==stateful_wave::after_reads(resources.reads.sizes(),i as nat)
            && #[trigger] stateful_wave::decode_refused(remaining,rows@[i].0,rows@[i].1,span,base,format,hash,identify);
        stateful_wave::supported_install_not_refused(media,resources.reads,rows,span,base,format,hash,identify,staged);
        assert(false);
    }
}

/// Contiguous native batches preserve physical containment for each selected row.
#[verifier::spinoff_prover]
proof fn batch_contained(rows:Seq<ReadRow>,lo:int,hi:int,limit:u64)
    requires crate::indexed_frame::batch(rows,lo,hi,limit),
    ensures forall|i:int| lo<=i<hi ==> rows[lo].1.offset<=(#[trigger] rows[i]).1.offset
        && crate::indexed_frame::frame_end(rows[i].1)<=crate::indexed_frame::frame_end(rows[hi-1].1),
    decreases hi-lo,
{
    if hi>lo+1 {
        batch_contained(rows,lo,hi-1,limit);
        assert(rows[hi-1].1.offset==crate::indexed_frame::frame_end(rows[hi-2].1));
    }
    assert forall|i:int| lo<=i<hi implies rows[lo].1.offset<=(#[trigger] rows[i]).1.offset
        && crate::indexed_frame::frame_end(rows[i].1)<=crate::indexed_frame::frame_end(rows[hi-1].1) by {
        if i<hi-1 {assert(crate::indexed_frame::frame_end(rows[i].1)<=rows[hi-1].1.offset);}
    }
}

/// Preserve resources across the actual coalesced positional spans.
#[verifier::spinoff_prover]
#[verifier::rlimit(20)]
pub(super) fn read_arena_batch<M,H,I>(
    resources:ColdResources,t:PreloadTable,r:&[ReadRow],media:&M,target:u64,format:crate::indexed_frame::Format,hash:H,identify:I,
) -> (out:Result<BatchState,()>)
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires btree_map_inv(&t),t@.dom().disjoint(crate::journal_preload::selected(r@)),
        r@.map(|_,row:ReadRow|row.0).no_duplicates(),
        obeys_cmp::<crate::ObjectId>(),obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|m:[u8;8],n:u64,p:&[u8]| #[trigger] hash.requires((m,n,p)),
        forall|row:&crate::ObjectRecord| #[trigger] identify.requires((row,)),
    ensures out.is_err() ==> exists|ordered:Vec<ReadRow>,lo:int,state:BatchState|
        ordered@.to_multiset()==r@.to_multiset() && ordered.len()==r.len()
        && 0<=lo<ordered.len()
        && state.0.reads.sizes()==stateful_wave::after_reads(resources.reads.sizes(),lo as nat)
        && state.0.scratch.len()>=resources.scratch.len()
        && (ordered@[lo].1.payload_len>format.limit
            || (exists|j:int| lo<=j<ordered.len() && #[trigger] crate::indexed_frame::frame_end(ordered@[j].1)>u64::MAX)
            || (exists|hi:int,part:&[ReadRow],len:u64|
                #[trigger] crate::indexed_frame::batch(ordered@,lo,hi,format.limit)
                && part@==ordered@.subrange(lo,hi)
                && len as int==crate::indexed_frame::frame_end(ordered@[hi-1].1)-ordered@[lo].1.offset
                && #[trigger] span_refused(state.0,part@,media,ordered@[lo].1.offset,len,format,hash,identify))),
        out matches Ok((remaining,_)) ==> remaining.reads.sizes()==stateful_wave::after_reads(resources.reads.sizes(),r.len() as nat)
        && remaining.scratch.len()>=resources.scratch.len(),
        out matches Ok((_,(u,n))) ==> btree_map_inv(&u) && vstd::std_specs::btree::btree_set_inv(&n)
        && crate::journal_preload::wave(t@,crate::journal_preload::selected(r@),u@,n@)
        && forall|j:int| 0 <= j < r.len() ==> media_record(media.image(),#[trigger] r@[j],format.scheme,u@[r@[j].0])
            && identified(identify,r@[j].0,u@[r@[j].0]),
{
    use crate::journal_preload::selected;
    let limit = format.limit;
    let ordered = crate::indexed_frame::ordered(r);
    proof { permute_frontier(r@,ordered@); }
    let next = PendingIds::new();
    assert(next@ =~= Set::empty());
    assert(t@.dom().union(Set::empty()) =~= t@.dom());
    assert(t@.submap_of(t@));
    assert(Set::empty().union(selected(ordered@)) =~= selected(ordered@));
    let origin = Ghost(t@);
    let start = (resources,(t,next));
    assert(span_state(origin@,Set::empty(),start.1));
    let visit = |s:BatchState,p:&[ReadRow],base:u64,len:u64| -> (out:Result<BatchState,()>)
        requires span_state(origin@,s.1.0@.dom().difference(origin@.dom()),s.1),
            s.1.0@.dom().disjoint(selected(p@)),p@.map(|_,r:ReadRow|r.0).no_duplicates(),
        ensures out.is_err() ==> span_refused(s.0,p@,media,base,len,format,hash,identify),
            out matches Ok(v) ==> v.0.reads.sizes()==stateful_wave::after_reads(s.0.reads.sizes(),p.len() as nat)
            && v.0.scratch.len()>=s.0.scratch.len(),
            out matches Ok(v) ==> span_state(origin@,s.1.0@.dom().difference(origin@.dom()).union(selected(p@)),v.1) && s.1.0@.submap_of(v.1.0@) &&
            forall|j:int| 0 <= j < p.len() ==> { let row = #[trigger] p@[j]; v.1.0@.contains_key(row.0) && media_record(media.image(),row,format.scheme,v.1.0@[row.0])
                && identified(identify,row.0,v.1.0@[row.0]) },
    {
        let (ColdResources {mut scratch,reads},wave)=s;
        let consume=|span:&[u8],at:u64| -> (out:Result<(crate::indexed_frame::PreparedReads,WaveState),()>)
            requires at==base,crate::positional_read::interval(media,base,len,span),
            ensures out.is_err() ==> exists|i:int,remaining:crate::indexed_frame::PreparedReads|
                0<=i<p.len() && remaining.sizes()==stateful_wave::after_reads(reads.sizes(),i as nat)
                && #[trigger] stateful_wave::decode_refused(remaining,p@[i].0,p@[i].1,span,at,format,hash,identify),
                out matches Ok((remaining,_)) ==> remaining.sizes()==stateful_wave::after_reads(reads.sizes(),p.len() as nat),
                out matches Ok((_,v)) ==> span_state(origin@,wave.0@.dom().difference(origin@.dom()).union(selected(p@)),v)
                && wave.0@.submap_of(v.0@)
                && forall|j:int| 0<=j<p.len() ==> {let row=#[trigger] p@[j];v.0@.contains_key(row.0)
                    && media_record(media.image(),row,format.scheme,v.0@[row.0]) && identified(identify,row.0,v.0@[row.0])},
        {stateful_wave::install_buffer(reads,wave,p,span,at,format,hash,identify,origin,Ghost(media.image()))};
        match crate::positional_read::with_span_using(media,base,len,&mut scratch,consume) {
            Ok((reads,wave))=>Ok((ColdResources {scratch,reads},wave)),
            Err(error)=>{
                proof {
                    if let crate::positional_read::SpanError::Consumer(e)=error {
                        let (span,at)=choose|span:&[u8],at:u64|
                            crate::positional_read::interval(media,base,len,span) && at==base
                            && #[trigger] consume.ensures((span,at),Err(e));
                        let (i,remaining)=choose|i:int,remaining:crate::indexed_frame::PreparedReads|
                            0<=i<p.len() && remaining.sizes()==stateful_wave::after_reads(reads.sizes(),i as nat)
                            && #[trigger] stateful_wave::decode_refused(remaining,p@[i].0,p@[i].1,span,at,format,hash,identify);
                        assert(span_refused(s.0,p@,media,base,len,format,hash,identify));
                    }
                }
                Err(())
            },
        }
    };
    assert forall|lo:int,hi:int,s:BatchState,p:&[ReadRow],n:u64| #[trigger] crate::indexed_frame::batch(ordered@,lo,hi,limit) &&
        #[trigger] crate::indexed_frame::dispatched(ordered@,lo,start,s,limit,visit) && p@ == ordered@.subrange(lo,hi) &&
        n as int == crate::indexed_frame::frame_end(ordered@[hi-1].1)-ordered@[lo].1.offset implies
        #[trigger] visit.requires((s,p,ordered@[lo].1.offset,n)) by {
        dispatched_wave(ordered@,lo,start,s,limit,visit);
        split_ids(ordered@,lo,hi);
        assert(s.1.0@.dom().difference(t@.dom()) =~= selected(ordered@.take(lo)));
    }
    match crate::indexed_frame::dispatch(&ordered,target,limit,start,visit) {
        Ok(v) => {
            proof {
                dispatched_resources(ordered@,ordered.len() as int,start,v,limit,visit);
                dispatched_wave(ordered@,ordered.len() as int,start,v,limit,visit);
            }
            assert(ordered@.take(ordered.len() as int) =~= ordered@);
            proof {
                r@.to_multiset_ensures();
                ordered@.to_multiset_ensures();
                assert forall|j:int| 0 <= j < r.len() implies media_record(media.image(),#[trigger] r@[j],format.scheme,v.1.0@[r@[j].0])
                    && identified(identify,r@[j].0,v.1.0@[r@[j].0]) by {
                    let row = r@[j];
                    assert(r@.contains(row));
                    assert(ordered@.to_multiset().count(row)>0);
                    assert(ordered@.contains(row));
                    let i = choose|i:int| 0 <= i < ordered.len() && ordered@[i]==row;
                    dispatched_record(ordered@,i,ordered.len() as int,start,v,limit,visit,media.image(),format.scheme,identify);
                }
            }
            Ok(v)
        },
        Err(error) => {
            proof {
                let (lo,state)=choose|lo:int,state:BatchState| 0<=lo<ordered.len()
                    && #[trigger] crate::indexed_frame::dispatched(ordered@,lo,start,state,limit,visit)
                    && match error {
                        crate::indexed_frame::DispatchError::Limit(loc)=>loc==ordered@[lo].1 && loc.payload_len>limit,
                        crate::indexed_frame::DispatchError::Overflow=>exists|i:int| lo<=i<ordered.len()
                            && #[trigger] crate::indexed_frame::frame_end(ordered@[i].1)>u64::MAX,
                        crate::indexed_frame::DispatchError::Visit(e)=>crate::indexed_frame::visit_failed(ordered@,lo,state,limit,visit,e),
                    };
                dispatched_resources(ordered@,lo,start,state,limit,visit);
                if let crate::indexed_frame::DispatchError::Visit(e)=error {
                    let (hi,part,addr,len)=choose|hi:int,part:&[ReadRow],addr:u64,len:u64|
                        #[trigger] crate::indexed_frame::batch(ordered@,lo,hi,limit) && addr==ordered@[lo].1.offset
                        && part@==ordered@.subrange(lo,hi)
                        && len as int==crate::indexed_frame::frame_end(ordered@[hi-1].1)-ordered@[lo].1.offset
                        && #[trigger] visit.ensures((state,part,addr,len),Err(e));
                    assert(span_refused(state.0,part@,media,ordered@[lo].1.offset,len,format,hash,identify));
                }
            }
            Err(())
        },
    }
}
/// Interpret the actual batch result without performing another runtime read.
#[verifier::spinoff_prover]
pub(super) proof fn supported_batch_result<M,H,I>(
    resources:ColdResources,t:PreloadTable,rows:&[ReadRow],media:&M,target:u64,
    format:crate::indexed_frame::Format,hash:H,identify:I,
    staged:Map<crate::ObjectId,crate::ObjectRecord>,reference_bound:nat,result:Result<BatchState,()>,
)
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires btree_map_inv(&t),t@.dom().disjoint(crate::journal_preload::selected(rows@)),
        rows@.map(|_,row:ReadRow|row.0).no_duplicates(),
        obeys_cmp::<crate::ObjectId>(),obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|m:[u8;8],n:u64,p:&[u8]| #[trigger] hash.requires((m,n,p)),
        forall|record:&crate::ObjectRecord| #[trigger] identify.requires((record,)),
        media.image().len()<=usize::MAX,media.image().len()<=u64::MAX,
        resources.scratch.len()>=media.image().len(),resources.reads.sizes().len()>=rows.len(),
        forall|i:int| 0<=i<resources.reads.sizes().len() ==> (#[trigger] resources.reads.sizes()[i]).1>=reference_bound,
        forall|at:u64,e:M::Error| at<media.image().len() ==> !#[trigger] media.io_error(at,e),
        forall|i:int| 0<=i<rows.len() ==> {
            let row=#[trigger] rows@[i];
            &&& staged.contains_key(row.0) && row.1.payload_len<=format.limit
            &&& staged[row.0].contents().3.len()<=reference_bound
            &&& crate::hosted_workspace_references::cold_file_content::preload_success::framed_record(
                media.image(),row.0,row.1,format.magic,format.version,format.scheme,staged[row.0])
            &&& crate::hosted_workspace_references::cold_file_content::preload_success::pins_record(identify,row.0,staged[row.0])
            &&& crate::hosted_workspace_references::cold_file_content::preload_success::stable_checksum(
                hash,format.magic,crate::recovered_record::encoding(format.scheme,row.0,staged[row.0]),row.1.payload_len,row.1.checksum)
        },
        read_arena_batch::<M,H,I>.ensures((resources,t,rows,media,target,format,hash,identify),result),
    ensures result.is_ok(),
{
    if result.is_err() {
                let (ordered,lo,state)=choose|ordered:Vec<ReadRow>,lo:int,state:BatchState|
                    ordered@.to_multiset()==rows@.to_multiset() && ordered.len()==rows.len()
                    && 0<=lo<ordered.len()
                    && state.0.reads.sizes()==stateful_wave::after_reads(resources.reads.sizes(),lo as nat)
                    && state.0.scratch.len()>=resources.scratch.len()
                    && (ordered@[lo].1.payload_len>format.limit
                        || (exists|j:int| lo<=j<ordered.len() && #[trigger] crate::indexed_frame::frame_end(ordered@[j].1)>u64::MAX)
                        || (exists|hi:int,part:&[ReadRow],len:u64|
                            #[trigger] crate::indexed_frame::batch(ordered@,lo,hi,format.limit)
                            && part@==ordered@.subrange(lo,hi)
                            && len as int==crate::indexed_frame::frame_end(ordered@[hi-1].1)-ordered@[lo].1.offset
                            && #[trigger] span_refused(state.0,part@,media,ordered@[lo].1.offset,len,format,hash,identify)));
                rows@.to_multiset_ensures();ordered@.to_multiset_ensures();
                assert forall|i:int| 0<=i<ordered.len() implies {
                    let row=#[trigger] ordered@[i];
                    &&& staged.contains_key(row.0) && row.1.payload_len<=format.limit
                    &&& staged[row.0].contents().3.len()<=reference_bound
                    &&& crate::hosted_workspace_references::cold_file_content::preload_success::framed_record(
                        media.image(),row.0,row.1,format.magic,format.version,format.scheme,staged[row.0])
                    &&& crate::hosted_workspace_references::cold_file_content::preload_success::pins_record(identify,row.0,staged[row.0])
                    &&& crate::hosted_workspace_references::cold_file_content::preload_success::stable_checksum(
                        hash,format.magic,crate::recovered_record::encoding(format.scheme,row.0,staged[row.0]),row.1.payload_len,row.1.checksum)
                } by {
                    let row=ordered@[i];
                    assert(ordered@.contains(row));
                    assert(rows@.to_multiset().count(row)>0);
                    assert(rows@.contains(row));
                    let j=choose|j:int| 0<=j<rows.len() && rows@[j]==row;
                }
                assert forall|j:int| lo<=j<ordered.len() implies #[trigger] crate::indexed_frame::frame_end(ordered@[j].1)<=u64::MAX by {};
                let (hi,part,len)=choose|hi:int,part:&[ReadRow],len:u64|
                    #[trigger] crate::indexed_frame::batch(ordered@,lo,hi,format.limit)
                    && part@==ordered@.subrange(lo,hi)
                    && len as int==crate::indexed_frame::frame_end(ordered@[hi-1].1)-ordered@[lo].1.offset
                    && #[trigger] span_refused(state.0,part@,media,ordered@[lo].1.offset,len,format,hash,identify);
                let base=ordered@[lo].1.offset;
                batch_contained(ordered@,lo,hi,format.limit);
                assert(base as int+len<=media.image().len());
                assert(state.0.reads.sizes().len()==resources.reads.sizes().len()-lo);
                assert(state.0.reads.sizes().len()>=part.len());
                assert forall|j:int,k:int| #![trigger part@[j],state.0.reads.sizes()[k]]
                    0<=j<part.len() && 0<=k<state.0.reads.sizes().len() implies
                    state.0.reads.sizes()[k].1>=staged[part@[j].0].contents().3.len() by {
                    assert(part@[j]==ordered@[lo+j]);
                    assert(state.0.reads.sizes()[k]==resources.reads.sizes()[k]);
                }
                assert forall|j:int| 0<=j<part.len() implies {
                    let row=#[trigger] part@[j];
                    &&& staged.contains_key(row.0) && base<=row.1.offset
                    &&& row.1.offset as int+52+row.1.payload_len<=base as int+len
                    &&& row.1.payload_len<=format.limit
                    &&& crate::hosted_workspace_references::cold_file_content::preload_success::framed_record(
                        media.image(),row.0,row.1,format.magic,format.version,format.scheme,staged[row.0])
                    &&& crate::hosted_workspace_references::cold_file_content::preload_success::pins_record(identify,row.0,staged[row.0])
                    &&& crate::hosted_workspace_references::cold_file_content::preload_success::stable_checksum(
                        hash,format.magic,crate::recovered_record::encoding(format.scheme,row.0,staged[row.0]),row.1.payload_len,row.1.checksum)
                } by {assert(part@[j]==ordered@[lo+j]);}
                supported_span_not_refused(state.0,part,media,base,len,format,hash,identify,staged);
                assert(false);
    }
}

/// Supported staged rows succeed through the ordinary native batch implementation.
#[verifier::spinoff_prover]
pub(super) fn supported_read_arena_batch<M,H,I>(
    resources:ColdResources,t:PreloadTable,rows:&[ReadRow],media:&M,target:u64,
    format:crate::indexed_frame::Format,hash:H,identify:I,
    Ghost(staged):Ghost<Map<crate::ObjectId,crate::ObjectRecord>>,Ghost(reference_bound):Ghost<nat>,
) -> (out:BatchState)
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires btree_map_inv(&t),t@.dom().disjoint(crate::journal_preload::selected(rows@)),
        rows@.map(|_,row:ReadRow|row.0).no_duplicates(),
        obeys_cmp::<crate::ObjectId>(),obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|m:[u8;8],n:u64,p:&[u8]| #[trigger] hash.requires((m,n,p)),
        forall|record:&crate::ObjectRecord| #[trigger] identify.requires((record,)),
        media.image().len()<=usize::MAX,media.image().len()<=u64::MAX,
        resources.scratch.len()>=media.image().len(),resources.reads.sizes().len()>=rows.len(),
        forall|i:int| 0<=i<resources.reads.sizes().len() ==> (#[trigger] resources.reads.sizes()[i]).1>=reference_bound,
        forall|at:u64,e:M::Error| at<media.image().len() ==> !#[trigger] media.io_error(at,e),
        forall|i:int| 0<=i<rows.len() ==> {
            let row=#[trigger] rows@[i];
            &&& staged.contains_key(row.0) && row.1.payload_len<=format.limit
            &&& staged[row.0].contents().3.len()<=reference_bound
            &&& crate::hosted_workspace_references::cold_file_content::preload_success::framed_record(
                media.image(),row.0,row.1,format.magic,format.version,format.scheme,staged[row.0])
            &&& crate::hosted_workspace_references::cold_file_content::preload_success::pins_record(identify,row.0,staged[row.0])
            &&& crate::hosted_workspace_references::cold_file_content::preload_success::stable_checksum(
                hash,format.magic,crate::recovered_record::encoding(format.scheme,row.0,staged[row.0]),row.1.payload_len,row.1.checksum)
        },
    ensures out.0.reads.sizes()==stateful_wave::after_reads(resources.reads.sizes(),rows.len() as nat),
        out.0.scratch.len()>=resources.scratch.len(),
        btree_map_inv(&out.1.0) && vstd::std_specs::btree::btree_set_inv(&out.1.1),
        crate::journal_preload::wave(t@,crate::journal_preload::selected(rows@),out.1.0@,out.1.1@),
        forall|j:int| 0<=j<rows.len() ==> media_record(media.image(),#[trigger] rows@[j],format.scheme,out.1.0@[rows@[j].0])
            && identified(identify,rows@[j].0,out.1.0@[rows@[j].0]),
{
    let result=read_arena_batch(resources,t,rows,media,target,format,hash,identify);
    proof {supported_batch_result(resources,t,rows,media,target,format,hash,identify,staged,reference_bound,result);}
    match result {
        Ok(result)=>result,
        Err(_)=>{assert(false);vstd::pervasive::unreached()},
    }
}

/// Canonical staged encoding identifies the fields actually decoded into a wave.
#[verifier::spinoff_prover]
pub(super) proof fn staged_media_fields(image:Seq<u8>,row:ReadRow,format:crate::indexed_frame::Format,
    source:crate::ObjectRecord,decoded:crate::ObjectRecord)
    requires crate::hosted_workspace_references::cold_file_content::preload_success::framed_record(
        image,row.0,row.1,format.magic,format.version,format.scheme,source),
        media_record(image,row,format.scheme,decoded),
    ensures crate::hosted_record_roundtrip::same_fields(decoded,source),
{
    let raw=crate::recovered_record::encoding(format.scheme,row.0,source);
    let frame=image.subrange(row.1.offset as int,row.1.offset as int+52+row.1.payload_len);
    crate::hosted_workspace_references::cold_file_content::preload_success::frame_opened(
        frame,row.0,row.1,format.magic,format.version,format.scheme,source);
    assert(image.subrange(row.1.offset as int+52,row.1.offset as int+52+row.1.payload_len) =~= raw);
    crate::hosted_record_roundtrip::unique_record(raw,format.scheme,decoded,source);
}

/// A validated owning-frontier request inherits staged frame and resource bounds.
#[verifier::spinoff_prover]
pub(super) proof fn supported_frontier_request<M,H,I>(
    resources:ColdResources,t:PreloadTable,rows:&[ReadRow],media:&M,target:u64,
    index:Map<crate::ObjectId,crate::ArenaLocation>,format:crate::indexed_frame::Format,hash:H,identify:I,
    staged:Map<crate::ObjectId,crate::ObjectRecord>,reference_bound:nat,result:Result<BatchState,()>,
)
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires btree_map_inv(&t),t@.dom().subset_of(index.dom()),index.dom()==staged.dom(),
        t@.dom().disjoint(crate::journal_preload::selected(rows@)),rows@.map(|_,row:ReadRow|row.0).no_duplicates(),
        forall|i:int| 0<=i<rows.len() ==> index.contains_key(#[trigger] rows@[i].0) && index[rows@[i].0]==rows@[i].1,
        resources.reads.sizes().len()+t@.dom().len()>=staged.dom().len(),
        media.image().len()<=usize::MAX,media.image().len()<=u64::MAX,resources.scratch.len()>=media.image().len(),
        forall|i:int| 0<=i<resources.reads.sizes().len() ==> (#[trigger] resources.reads.sizes()[i]).1>=reference_bound,
        obeys_cmp::<crate::ObjectId>(),obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|m:[u8;8],n:u64,p:&[u8]| #[trigger] hash.requires((m,n,p)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
        forall|at:u64,e:M::Error| at<media.image().len() ==> !#[trigger] media.io_error(at,e),
        forall|id:crate::ObjectId| staged.contains_key(id) ==> {
            let loc=#[trigger] index[id];
            &&& loc.payload_len<=format.limit && staged[id].contents().3.len()<=reference_bound
            &&& crate::hosted_workspace_references::cold_file_content::preload_success::framed_record(
                media.image(),id,loc,format.magic,format.version,format.scheme,staged[id])
            &&& crate::hosted_workspace_references::cold_file_content::preload_success::pins_record(identify,id,staged[id])
            &&& crate::hosted_workspace_references::cold_file_content::preload_success::stable_checksum(
                hash,format.magic,crate::recovered_record::encoding(format.scheme,id,staged[id]),loc.payload_len,loc.checksum)
        },
        read_arena_batch::<M,H,I>.ensures((resources,t,rows,media,target,format,hash,identify),result),
    ensures result.is_ok(),
{
    requested_reserve(t@,rows@,staged.dom(),resources.reads.sizes().len(),0);
    assert forall|i:int| 0<=i<rows.len() implies {
        let row=#[trigger] rows@[i];
        &&& staged.contains_key(row.0) && row.1.payload_len<=format.limit
        &&& staged[row.0].contents().3.len()<=reference_bound
        &&& crate::hosted_workspace_references::cold_file_content::preload_success::framed_record(
            media.image(),row.0,row.1,format.magic,format.version,format.scheme,staged[row.0])
        &&& crate::hosted_workspace_references::cold_file_content::preload_success::pins_record(identify,row.0,staged[row.0])
        &&& crate::hosted_workspace_references::cold_file_content::preload_success::stable_checksum(
            hash,format.magic,crate::recovered_record::encoding(format.scheme,row.0,staged[row.0]),row.1.payload_len,row.1.checksum)
    } by {assert(index[rows@[i].0]==rows@[i].1);}
    supported_batch_result(resources,t,rows,media,target,format,hash,identify,staged,reference_bound,result);
}

/// A discovered owning reference cannot leave a closed canonical staged graph.
#[verifier::spinoff_prover]
pub(super) proof fn staged_discovered_indexed<P:Ord>(
    image:Seq<u8>,index:Map<crate::ObjectId,crate::ArenaLocation>,format:crate::indexed_frame::Format,
    staged:Map<crate::ObjectId,crate::ObjectRecord>,table:Map<crate::ObjectId,crate::ObjectRecord>,
    history:Map<P,(RootState,u64)>,roots:Set<crate::ObjectId>,id:crate::ObjectId,
)
    requires staged.dom()==index.dom(),table.dom().subset_of(index.dom()),
        arena_preload::backed_by_arena(image,index,format.scheme,table),
        crate::journal_preload::closed_on(staged,staged.dom()),
        forall|p:P| history.contains_key(p) ==> staged.contains_key((#[trigger] history[p]).0.commit),
        forall|k:crate::ObjectId| roots.contains(k) ==> exists|p:P|
            history.contains_key(p) && (#[trigger] history[p]).0.commit==k,
        forall|k:crate::ObjectId| staged.contains_key(k) ==>
            crate::hosted_workspace_references::cold_file_content::preload_success::framed_record(
                image,k,#[trigger] index[k],format.magic,format.version,format.scheme,staged[k]),
        crate::journal_preload::discovered(roots,table,id),
    ensures index.contains_key(id),
{
    if roots.contains(id) {
        let p=choose|p:P| history.contains_key(p) && (#[trigger] history[p]).0.commit==id;
    } else {
        let parent=choose|parent:crate::ObjectId| table.contains_key(parent)
            && #[trigger] crate::journal_preload::outgoing(table,parent).contains(id);
        staged_media_fields(image,(parent,index[parent]),format,staged[parent],table[parent]);
        crate::hosted_workspace_references::cold_file_content::prepared_preload::same_owned_targets(
            table[parent].contents().3,staged[parent].contents().3);
        assert(crate::journal_preload::outgoing(table,parent)==crate::journal_preload::outgoing(staged,parent));
        assert(staged.contains_key(parent));
        assert(crate::journal_preload::outgoing(staged,parent).contains(id));
        assert(crate::journal_preload::outgoing(staged,parent).subset_of(staged.dom()));
        assert(staged.dom().contains(id));
        assert(staged.contains_key(id));
    }
}

/// Native closure validation succeeds from physically decoded staged records.
#[verifier::spinoff_prover]
pub(super) proof fn supported_validation_result<P:Ord>(history:&BTreeMap<P,(RootState,u64)>,table:&PreloadTable,
    image:Seq<u8>,index:Map<crate::ObjectId,crate::ArenaLocation>,format:crate::indexed_frame::Format,
    staged:Map<crate::ObjectId,crate::ObjectRecord>,rank:Map<crate::ObjectId,nat>,
    result:Result<PendingIds,crate::journal_closure::Failure>)
    requires btree_map_inv(history),btree_map_inv(table),obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),
        obeys_cmp::<crate::ObjectId>(),obeys_cmp_concrete_eq::<crate::ObjectId>(),
        table@.dom().subset_of(staged.dom()),staged.dom()==index.dom(),rank.dom()==staged.dom(),
        arena_preload::backed_by_arena(image,index,format.scheme,table@),
        crate::journal_preload::closed_on(table@,table@.dom()),
        crate::closure_walk::ranked(staged.map_values(|r:crate::ObjectRecord|crate::closure_walk::children(r.contents().3)),Set::empty(),rank),
        forall|p:P| history@.contains_key(p) ==> table@.contains_key((#[trigger] history@[p]).0.commit)
            && staged[history@[p].0.commit].contents().0 is Commit,
        forall|id:crate::ObjectId| staged.contains_key(id) ==>
            crate::hosted_workspace_references::cold_file_content::preload_success::framed_record(
                image,id,#[trigger] index[id],format.magic,format.version,format.scheme,staged[id]),
        crate::journal_closure::validate::<P>.ensures((history,table),result),
    ensures result.is_ok(),
{
    assert forall|id:crate::ObjectId| table@.contains_key(id) implies
        #[trigger] crate::hosted_record_roundtrip::same_fields(table@[id],staged[id]) by {
        staged_media_fields(image,(id,index[id]),format,staged[id],table@[id]);
    }
    let decoded_rank=crate::hosted_workspace_references::cold_file_content::prepared_preload::decoded_rank(staged,table@,rank);
    assert forall|p:P| history@.contains_key(p) implies table@.contains_key((#[trigger] history@[p]).0.commit)
        && table@[history@[p].0.commit].contents().0 is Commit by {
        assert(crate::hosted_record_roundtrip::same_fields(table@[history@[p].0.commit],staged[history@[p].0.commit]));
    }
    crate::hosted_workspace_references::cold_file_content::prepared_preload::validate_result(history,table,decoded_rank,result);
}

/// Staged owning closure and source roots, before any cold recovery output.
#[verifier::opaque]
pub(crate) open spec fn staged_graph<P>(image:Seq<u8>,index:Map<crate::ObjectId,crate::ArenaLocation>,
    format:crate::indexed_frame::Format,history:Map<P,(RootState,u64)>,staged:Map<crate::ObjectId,crate::ObjectRecord>) -> bool {
    &&& staged.dom()==index.dom()
    &&& crate::journal_preload::closed_on(staged,staged.dom())
    &&& forall|p:P| history.contains_key(p) ==> staged.contains_key((#[trigger] history[p]).0.commit)
    &&& forall|id:crate::ObjectId| staged.contains_key(id) ==>
        crate::hosted_workspace_references::cold_file_content::preload_success::framed_record(
            image,id,#[trigger] index[id],format.magic,format.version,format.scheme,staged[id])
}

/// A staged owning graph has an explicit descending construction order.
#[verifier::opaque]
pub(crate) open spec fn ranked_staged_graph<P>(image:Seq<u8>,index:Map<crate::ObjectId,crate::ArenaLocation>,
    format:crate::indexed_frame::Format,history:Map<P,(RootState,u64)>,
    staged:Map<crate::ObjectId,crate::ObjectRecord>,rank:Map<crate::ObjectId,nat>) -> bool {
    &&& staged_graph(image,index,format,history,staged)
    &&& rank.dom()==staged.dom()
    &&& crate::closure_walk::ranked(staged.map_values(|r:crate::ObjectRecord|crate::closure_walk::children(r.contents().3)),Set::empty(),rank)
    &&& forall|p:P| history.contains_key(p) ==> staged[(#[trigger] history[p]).0.commit].contents().0 is Commit
}

/// Canonical staged frame facts and populated reference storage before recovery.
#[verifier::opaque]
pub(crate) open spec fn prepared_records<M,H,I>(resources:ColdResources,
    index:Map<crate::ObjectId,crate::ArenaLocation>,media:&M,format:crate::indexed_frame::Format,hash:H,identify:I,
    staged:Map<crate::ObjectId,crate::ObjectRecord>,reference_bound:nat) -> bool
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
{
        staged.dom()==index.dom()
        && (forall|i:int| 0<=i<resources.reads.sizes().len() ==> (#[trigger] resources.reads.sizes()[i]).1>=reference_bound)
        && forall|id:crate::ObjectId| staged.contains_key(id) ==> {
            let loc=#[trigger] index[id];
            &&& loc.payload_len<=format.limit && staged[id].contents().3.len()<=reference_bound
            &&& crate::hosted_workspace_references::cold_file_content::preload_success::framed_record(
                media.image(),id,loc,format.magic,format.version,format.scheme,staged[id])
            &&& crate::hosted_workspace_references::cold_file_content::preload_success::pins_record(identify,id,staged[id])
            &&& crate::hosted_workspace_references::cold_file_content::preload_success::stable_checksum(
                hash,format.magic,crate::recovered_record::encoding(format.scheme,id,staged[id]),loc.payload_len,loc.checksum)
        }
}

/// Explicit prepared-media conditions, independent of the recovery outcome.
pub(crate) open spec fn prepared_arena<M,H,I>(resources:ColdResources,
    index:Map<crate::ObjectId,crate::ArenaLocation>,media:&M,format:crate::indexed_frame::Format,hash:H,identify:I) -> bool
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
{
    &&& media.image().len()<=usize::MAX && media.image().len()<=u64::MAX
    &&& resources.scratch.len()>=media.image().len()
    &&& resources.reads.sizes().len()>=index.dom().len()
    &&& forall|at:u64,e:M::Error| at<media.image().len() ==> !#[trigger] media.io_error(at,e)
    &&& exists|staged:Map<crate::ObjectId,crate::ObjectRecord>,reference_bound:nat|
        #[trigger] prepared_records(resources,index,media,format,hash,identify,staged,reference_bound)
}

/// Expand the actual owning frontier while carrying the remaining read resources.
#[verifier::spinoff_prover]
#[verifier::rlimit(20)]
pub(crate) fn preload_closure<P:Ord,M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,I:Fn(&crate::ObjectRecord)->[u8;32]+Copy>(
    resources:ColdResources,index:&BTreeMap<crate::ObjectId,crate::ArenaLocation>,history:&BTreeMap<P,(RootState,u64)>,media:&M,target:u64,format:crate::indexed_frame::Format,hash:H,identify:I,candidate:BTreeMap<P,RootState>) -> (out:Option<(ColdResources,BTreeMap<P,RootState>,WaveState)>)
    requires btree_map_inv(&candidate),btree_map_inv(index),btree_map_inv(history),obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),
        obeys_cmp::<crate::ObjectId>(),obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|m:[u8;8],n:u64,p:&[u8]| #[trigger] hash.requires((m,n,p)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
    ensures prepared_arena(resources,index@,media,format,hash,identify)
        && (exists|staged:Map<crate::ObjectId,crate::ObjectRecord>,rank:Map<crate::ObjectId,nat>|
            #[trigger] ranked_staged_graph(media.image(),index@,format,history@,staged,rank))
        && candidate@==history@.map_values(|entry:(RootState,u64)|entry.0) ==> out.is_some(),
        out matches Some((remaining,_,(table,_))) ==> remaining.reads.sizes().len()+table@.dom().len()>=resources.reads.sizes().len()
        && remaining.scratch.len()>=resources.scratch.len()
        && remaining.reads.sizes().len()<=resources.reads.sizes().len()
        && remaining.reads.sizes()==resources.reads.sizes().take(remaining.reads.sizes().len() as int),
        out matches Some((_,roots,(table,known))) ==> btree_map_inv(&roots) && btree_map_inv(&table) && roots@.dom() == history@.dom() &&
        (forall|p:P| #[trigger] history@.contains_key(p) ==> roots@[p] == history@[p].0) && known@ == table@.dom() && known@.subset_of(index@.dom()) &&
        (forall|k:crate::ObjectId| #[trigger] known@.contains(k) ==> exists|p:P,s:Set<crate::ObjectId>|
            history@.contains_key(p) && #[trigger] crate::journal_closure::admitted(&table,history@[p].0.commit,s) && s.contains(k)) &&
        crate::journal_preload::closed_on(table@,table@.dom()) &&
        arena_preload::backed_by_arena(media.image(),index@,format.scheme,table@) && arena_preload::identified_by(table@,identify) &&
        (forall|p:P| #[trigger] history@.contains_key(p) ==> exists|s:Set<crate::ObjectId>|
            #[trigger] crate::journal_closure::admitted(&table,history@[p].0.commit,s) && s.subset_of(known@)),
{
    let ghost initial_slots=resources.reads.sizes().len();
    let ghost initial_scratch=resources.scratch.len();
    let initial_sizes=Ghost(resources.reads.sizes());
    let initial_resources=Ghost(resources);
    let ghost valid=|r:ColdResources,t:Map<crate::ObjectId,crate::ObjectRecord>|
        r.reads.sizes().len()+t.dom().len()>=initial_slots && r.scratch.len()>=initial_scratch
            && r.reads.sizes().len()<=initial_sizes@.len()
            && r.reads.sizes()==initial_sizes@.take(r.reads.sizes().len() as int)
            && t.dom().subset_of(index@.dom())
            && arena_preload::backed_by_arena(media.image(),index@,format.scheme,t)
            && arena_preload::identified_by(t,identify);
    use crate::journal_preload::{preload_state,closed_on,selected,wave,outgoing,Error};
    let roots = crate::journal_closure::commits(history);
    let read = |resources:ColdResources,t:PreloadTable,r:&[ReadRow]| -> (out:Result<(ColdResources,PreloadTable,PendingIds),()>)
        requires valid(resources,t@),btree_map_inv(&t), t@.dom().disjoint(selected(r@)),r@.map(|_,row:ReadRow|row.0).no_duplicates(),
            forall|i:int| 0<=i<r.len() ==> index@.contains_key(#[trigger] r@[i].0) && index@[r@[i].0]==r@[i].1,
        ensures out.is_err() ==> !prepared_arena(initial_resources@,index@,media,format,hash,identify),
            out.is_err() ==> read_arena_batch::<M,H,I>.ensures(
                (resources,t,r,media,target,format,hash,identify),Err(())),
            out matches Ok((remaining,u,_)) ==> valid(remaining,u@),
            out matches Ok((_,u,n)) ==> btree_map_inv(&u) && vstd::std_specs::btree::btree_set_inv(&n) &&
            wave(t@,selected(r@),u@,n@) &&
            forall|j:int| 0 <= j < r.len() ==> media_record(media.image(),#[trigger] r@[j],format.scheme,u@[r@[j].0])
                && identified(identify,r@[j].0,u@[r@[j].0]),
    {
        let (remaining,(table,next))=match read_arena_batch(resources,t,r,media,target,format,hash,identify) {
            Ok(result)=>result,
            Err(error)=>{
                assert(read_arena_batch::<M,H,I>.ensures((resources,t,r,media,target,format,hash,identify),Err(error)));
                proof {
                    if prepared_arena(initial_resources@,index@,media,format,hash,identify) {
                        let (staged,reference_bound)=choose|staged:Map<crate::ObjectId,crate::ObjectRecord>,reference_bound:nat|
                            #[trigger] prepared_records(initial_resources@,index@,media,format,hash,identify,staged,reference_bound);
                        reveal(prepared_records);
                        assert forall|i:int| 0<=i<resources.reads.sizes().len() implies
                            (#[trigger] resources.reads.sizes()[i]).1>=reference_bound by {
                            assert(resources.reads.sizes()[i]==initial_sizes@[i]);
                        }
                        supported_frontier_request(resources,t,r,media,target,index@,format,hash,identify,staged,reference_bound,Err(error));
                        assert(false);
                    }
                }
                return Err(error);
            },
        };
        proof {
            let ids=r@.map(|_,row:ReadRow|row.0);ids.unique_seq_to_set();
            vstd::set_lib::lemma_set_disjoint_lens(t@.dom(),ids.to_set());
            assert(table@.dom().len()==t@.dom().len()+r.len());
            if resources.reads.sizes().len()>=r.len() {
                wave_budget(resources,remaining,t@,table@,r@,next@,initial_slots,0);
            }
            assert(remaining.reads.sizes().len()<=resources.reads.sizes().len());
            assert(resources.reads.sizes()==initial_sizes@.take(resources.reads.sizes().len() as int));
            let prior_sizes=resources.reads.sizes();
            let remaining_sizes=remaining.reads.sizes();
            assert(remaining_sizes.len()<=initial_sizes@.len());
            assert forall|i:int| 0<=i<remaining_sizes.len() implies
                #[trigger] remaining_sizes[i]==initial_sizes@[i] by {
                assert(remaining_sizes[i]==prior_sizes[i]);
                assert(prior_sizes[i]==initial_sizes@[i]);
            }
            assert(remaining_sizes =~= initial_sizes@.take(remaining_sizes.len() as int));
            assert forall|k:crate::ObjectId| table@.contains_key(k) implies
                index@.contains_key(k) && media_record(media.image(),(k,index@[k]),format.scheme,table@[k])
                && identified(identify,k,table@[k]) by {
                if t@.contains_key(k) {
                    assert(table@[k]==t@[k]);
                } else {
                    assert(selected(r@).contains(k));
                    ids.to_set_ensures();
                    let j=choose|j:int| 0<=j<r.len() && ids[j]==k;
                    assert(r@[j].0==k && r@[j].1==index@[k]);
                }
            }
            assert(valid(remaining,table@));
        }
        Ok((remaining,table,next))
    };
    assert(resources.reads.sizes().take(resources.reads.sizes().len() as int) =~= resources.reads.sizes());
    assert(valid(resources,Map::empty()));
    match preload_state(index,roots,resources,read,Ghost(valid)) {
        Ok((resources,table)) => {
            assert(table@.dom().union(Set::empty()) =~= table@.dom());
            assert(crate::journal_preload::covered(roots@,table@,Set::empty()));
            assert forall|k:crate::ObjectId| table@.contains_key(k) implies
                #[trigger] media_record(media.image(),(k,index@[k]),format.scheme,table@[k])
                && identified(identify,k,table@[k]) by {
                assert(crate::journal_preload::state_record((k,index@[k]),table@[k],read));
                let (before,prior,batch,last,after,next,j) = choose|before:ColdResources,prior:PreloadTable,batch:&[ReadRow],last:ColdResources,after:PreloadTable,next:PendingIds,j:int|
                    0 <= j < batch.len() && #[trigger] batch@[j] == (k,index@[k]) && after@.contains_key(k) && after@[k]==table@[k] &&
                    #[trigger] read.ensures((before,prior,batch),Ok((last,after,next)));
                assert(media_record(media.image(),batch@[j],format.scheme,after@[k]));
            }
            assert forall|p:P| #[trigger] history@.contains_key(p) implies table@.contains_key(history@[p].0.commit) by {};
            assert(roots@.subset_of(table@.dom()));
            assert(table@.dom().subset_of(index@.dom()));
            assert forall|k:crate::ObjectId| table@.contains_key(k) implies #[trigger] outgoing(table@,k).subset_of(table@.dom()) by {};
            assert forall|scope:Set<crate::ObjectId>| roots@.subset_of(scope) && #[trigger] closed_on(table@,scope)
                implies table@.dom().subset_of(scope) by {};
            match crate::journal_closure::validate(history,&table) {
                Ok(known) => { proof {
                    let graph = crate::closure_load::Preload(&table).edges();
                    assert forall|k:crate::ObjectId| #[trigger] roots@.contains(k) implies known@.contains(k) by {
                        let p = choose|p:P| history@.contains_key(p) && #[trigger] history@[p].0.commit == k;
                        let nodes = choose|nodes:Set<crate::ObjectId>|
                            #[trigger] crate::journal_closure::admitted(&table,history@[p].0.commit,nodes) && nodes.subset_of(known@);
                        assert(nodes.contains(k));
                    }
                    assert forall|k:crate::ObjectId| table@.contains_key(k) && known@.contains(k) implies
                        #[trigger] outgoing(table@,k).subset_of(known@) by {
                        let (p,nodes) = choose|p:P,nodes:Set<crate::ObjectId>| history@.contains_key(p) &&
                            #[trigger] crate::journal_closure::admitted(&table,history@[p].0.commit,nodes) && nodes.contains(k);
                        let whole = choose|s:Set<crate::ObjectId>| #[trigger] crate::journal_closure::admitted(&table,history@[p].0.commit,s) && s.subset_of(known@);
                        assert(nodes.subset_of(whole));
                        assert(graph.contains_key(k) && graph[k]==outgoing(table@,k));
                        assert forall|child:crate::ObjectId| #[trigger] outgoing(table@,k).contains(child) implies known@.contains(child) by {
                            assert(graph[k].contains(child) && whole.contains(k));
                            assert(whole.contains(child));
                        }
                    }
                    assert(closed_on(table@,known@));
                    assert(roots@.subset_of(known@) && table@.dom().subset_of(known@));
                    assert forall|k:crate::ObjectId| #[trigger] known@.contains(k) implies
                        table@.contains_key(k) && media_record(media.image(),(k,index@[k]),format.scheme,table@[k]) by {
                        let (p,s) = choose|p:P,s:Set<crate::ObjectId>| history@.contains_key(p) &&
                            #[trigger] crate::journal_closure::admitted(&table,history@[p].0.commit,s) && s.contains(k);
                    }
                    assert(known@ =~= table@.dom());
                }
                    let Some(projected) = crate::hosted_recovered_roots::project_recovered_roots(history,candidate) else {
                        assert(candidate@ != history@.map_values(|entry:(RootState,u64)| entry.0));
                        return None;
                    };
                    Some((resources,projected,(table,known)))
                },
                Err(e) => {
                    assert(exists|p:P| history@.contains_key(p) &&
                        #[trigger] crate::journal_closure::refused(&table,history@[p].0.commit,history@[p].1,e));
                    proof {
                        if exists|staged:Map<crate::ObjectId,crate::ObjectRecord>,rank:Map<crate::ObjectId,nat>|
                            #[trigger] ranked_staged_graph(media.image(),index@,format,history@,staged,rank) {
                            let (staged,rank)=choose|staged:Map<crate::ObjectId,crate::ObjectRecord>,rank:Map<crate::ObjectId,nat>|
                                #[trigger] ranked_staged_graph(media.image(),index@,format,history@,staged,rank);
                            reveal(ranked_staged_graph);reveal(staged_graph);
                            assert(crate::journal_closure::validate::<P>.ensures((history,&table),Err(e)));
                            supported_validation_result(history,&table,media.image(),index@,format,staged,rank,Err(e));
                            assert(false);
                        }
                    }
                    None
                },
            }

        },
        Err(Error::Missing(id)) => { proof {
            assert(!index@.contains_key(id));
            if exists|staged:Map<crate::ObjectId,crate::ObjectRecord>,rank:Map<crate::ObjectId,nat>|
                #[trigger] ranked_staged_graph(media.image(),index@,format,history@,staged,rank) {
                let (staged,rank)=choose|staged:Map<crate::ObjectId,crate::ObjectRecord>,rank:Map<crate::ObjectId,nat>|
                    #[trigger] ranked_staged_graph(media.image(),index@,format,history@,staged,rank);
                reveal(ranked_staged_graph);
                assert(exists|source:Map<crate::ObjectId,crate::ObjectRecord>|
                    #[trigger] staged_graph(media.image(),index@,format,history@,source));
            }
            if exists|staged:Map<crate::ObjectId,crate::ObjectRecord>|
                #[trigger] staged_graph(media.image(),index@,format,history@,staged) {
                let staged=choose|staged:Map<crate::ObjectId,crate::ObjectRecord>|
                    #[trigger] staged_graph(media.image(),index@,format,history@,staged);
                let (remaining,prior,frontier)=choose|remaining:ColdResources,prior:Map<crate::ObjectId,crate::ObjectRecord>,frontier:Set<crate::ObjectId>|
                    #![trigger valid(remaining,prior),crate::journal_preload::pending_failure(roots@,index@,prior,frontier)]
                    valid(remaining,prior) && crate::journal_preload::pending_failure(roots@,index@,prior,frontier)
                    && crate::journal_preload::discovered(roots@,prior,id);
                reveal(staged_graph);
                staged_discovered_indexed(media.image(),index@,format,staged,prior,history@,roots@,id);
                assert(false);
            }
            assert(exists|t:Map<crate::ObjectId,crate::ObjectRecord>,f:Set<crate::ObjectId>|
                #[trigger] crate::journal_preload::pending_failure(roots@,index@,t,f) &&
                f.contains(id) && !t.contains_key(id) && (roots@.contains(id) ||
                    exists|parent:crate::ObjectId| t.contains_key(parent) && #[trigger] outgoing(t,parent).contains(id)));
        } None },
        Err(Error::Read(e)) => {
            assert(crate::journal_preload::state_failure(roots@,index@,read,e));
            proof {
                crate::journal_preload::unpack_valid_read_failure(index@,read,valid,e);
                let (remaining,prior,requested)=choose|remaining:ColdResources,prior:PreloadTable,requested:&[ReadRow]|
                    valid(remaining,prior@) && btree_map_inv(&prior) && prior@.dom().disjoint(selected(requested@))
                    && requested@.map(|_,row:ReadRow|row.0).no_duplicates()
                    && (forall|i:int| 0<=i<requested.len() ==> index@.contains_key(#[trigger] requested@[i].0)
                        && index@[requested@[i].0]==requested@[i].1)
                    && #[trigger] read.ensures((remaining,prior,requested),Err(e));
                assert(!prepared_arena(initial_resources@,index@,media,format,hash,identify));
            }
            None
        },
    }
}
}
