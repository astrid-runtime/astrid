//! Bind frame authentication and principal history to the same physical scan.
use crate::{RootState,arena_frame::{ROOT_MAGIC,FRAME_VERSION},frame_repair::FrameReader,
    frame_scan::{self,Call,Stop,Visitor},journal_apply::{self,VisitError},journal_visitor::RootHistory,root_wire};
use std::collections::BTreeMap;
use vstd::std_specs::btree::btree_map_inv;
use vstd::{prelude::*,laws_cmp::{obeys_cmp,obeys_cmp_concrete_eq}};

verus! {
pub(crate) open spec fn reconstructs<P,D,C,H>(calls:Seq<Call>,states:Seq<Map<P,(RootState,u64)>>,
    table:Map<P,(RootState,u64)>,image:Seq<u8>,end:u64,limit:u64,scheme:root_wire::Scheme,decode:D,recode:C,hash:H) -> bool
    where D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32],
{
    &&& frame_scan::traversed(calls,0,end as int,image,ROOT_MAGIC,FRAME_VERSION,limit,hash)
    &&& states.len()==calls.len()+1 && states[0]==Map::<P,(RootState,u64)>::empty() && states.last()==table
    &&& forall|i:int| 0<=i<calls.len() ==> #[trigger] journal_apply::step(calls[i].1,calls[i].0,scheme,states[i],states[i+1],decode,recode)
}

pub(crate) closed spec fn recovered<P,D,C,H>(table:Map<P,(RootState,u64)>,image:Seq<u8>,end:u64,limit:u64,
    scheme:root_wire::Scheme,decode:D,recode:C,hash:H) -> bool
    where D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32],
{
    exists|calls,states| #[trigger] reconstructs(calls,states,table,image,end,limit,scheme,decode,recode,hash)
}

pub(crate) proof fn successful_trace<P,D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32]>(
    table:Map<P,(RootState,u64)>,image:Seq<u8>,end:u64,limit:u64,scheme:root_wire::Scheme,decode:D,recode:C,hash:H)
    -> (w:(Seq<Call>,Seq<Map<P,(RootState,u64)>>))
    requires recovered(table,image,end,limit,scheme,decode,recode,hash),
    ensures reconstructs(w.0,w.1,table,image,end,limit,scheme,decode,recode,hash),
{
    choose|calls,states| #[trigger] reconstructs(calls,states,table,image,end,limit,scheme,decode,recode,hash)
}

proof fn retained_owner_step<P,D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>>(
    before:Map<P,(RootState,u64)>,after:Map<P,(RootState,u64)>,owner:P,
    data:Seq<u8>,at:u64,scheme:root_wire::Scheme,decode:D,recode:C,
)
    requires before.contains_key(owner),journal_apply::step(data,at,scheme,before,after,decode,recode),
    ensures after.contains_key(owner), before[owner].0.generation.value()<=after[owner].0.generation.value(),
        after[owner]==before[owner] || (
            after[owner].1==at
            && after[owner].0.generation.value() as int==before[owner].0.generation.value() as int+1),
{
    use crate::{journal_payload::Record,journal_transition};
    let record=choose|r:Record| #[trigger] journal_apply::accepted(r,data,at,scheme,before,after,decode,recode)
        && journal_apply::dispatched(r,data,scheme);
    match record {
        Record::Snapshot(_) => assert(false),
        Record::Transition(row) => {
            let (name,key)=choose|name:&[u8],key:P|
                name@==row.principal@ && #[trigger] journal_transition::named(name,key,decode,recode) && {
                    let actual=if before.contains_key(key) {Some(before[key].0)} else {None};
                    &&& actual==row.expected
                    &&& row.replacement.generation.value()==match actual {
                        None=>0int,Some(root)=>root.generation.value() as int+1,
                    }
                    &&& after==before.insert(key,(row.replacement,at))
                };
            if key==owner {
                assert(after[owner].1==at);
            } else {
                assert(after[owner]==before[owner]);
            }
        },
    }
}

/// An owner present in a recovered prefix survives every later accepted
/// frame of the same image. Other owners' frames preserve its selection.
proof fn retained_owner_suffix<P,D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>>(
    calls:Seq<Call>, states:Seq<Map<P,(RootState,u64)>>, owner:P, first:int, last:int,
    scheme:root_wire::Scheme,decode:D,recode:C,
)
    requires states.len()==calls.len()+1, 0<=first<=last<states.len(),
        states[first].contains_key(owner),
        forall|i:int| 0<=i<calls.len() ==>
            #[trigger] journal_apply::step(calls[i].1,calls[i].0,scheme,states[i],states[i+1],decode,recode),
    ensures states[last].contains_key(owner),
        states[first][owner].0.generation.value()<=states[last][owner].0.generation.value(),
        states[first][owner].0.generation.value()==states[last][owner].0.generation.value()
            ==> states[first][owner]==states[last][owner],
        forall|i:int| first<=i<=last ==> (#[trigger] states[i]).contains_key(owner),
    decreases last-first,
{
    if first<last {
        let i=last-1;
        retained_owner_suffix(calls,states,owner,first,i,scheme,decode,recode);
        assert(journal_apply::step(calls[i].1,calls[i].0,scheme,states[i],states[i+1],decode,recode));
        retained_owner_step(states[i],states[i+1],owner,calls[i].1,calls[i].0,scheme,decode,recode);
        assert forall|j:int| first<=j<=last implies (#[trigger] states[j]).contains_key(owner) by {
            if j<last { assert(states[j].contains_key(owner)); }
        }
    }
}

/// Bind a retained acknowledgement at the point it was replayed even if
/// the final recovered owner row comes from a later root publication.
pub(crate) proof fn recover_after_owner_acknowledgement<P,D,C,H,W>(
    calls:Seq<Call>,states:Seq<Map<P,(RootState,u64)>>,
    table:Map<P,(RootState,u64)>,image:Seq<u8>,end:u64,limit:u64,
    scheme:root_wire::Scheme,decode:D,recode:C,hash:H,owner:P,index:int,
    ack:crate::commit_outcome::Acknowledged<crate::group_receipt::Publication<crate::ArenaLocation,W>>,
    frame:crate::ArenaLocation, namespace:u64, sequence:u64, rows:Map<RootState,Seq<u8>>,
)
    where D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32],
    requires
        reconstructs(calls,states,table,image,end,limit,scheme,decode,recode,hash),
        0<=index<calls.len(), calls[index].0==frame.offset, calls[index].1.len()==frame.payload_len,
        ack.binding().1==Some(crate::group_receipt::Publication::Journal(frame)),
        states[index+1].contains_key(owner),
        states[index+1][owner]==(ack.binding().0.binding().0,frame.offset),
        rows.contains_key(ack.binding().0.binding().0),
        crate::mount_watermark_codec::decoded_mount_watermark(rows[ack.binding().0.binding().0])
            ==Some((namespace,sequence)),
        forall|i:int| index+1<=i<calls.len() ==>
            #[trigger] watermark_preserved(rows,states[i][owner].0,states[i+1][owner].0,namespace),
        image.subrange(frame.offset as int,frame.offset as int+52+frame.payload_len)
            ==crate::arena_frame::header_bytes(ROOT_MAGIC,FRAME_VERSION,frame.payload_len,frame.checksum)+calls[index].1,
    ensures table.contains_key(owner),
        ack.binding().0.binding().0.generation.value()<=table[owner].0.generation.value(),
        ack.binding().0.binding().0.generation.value()==table[owner].0.generation.value()
            ==> table[owner]==(ack.binding().0.binding().0,frame.offset),
        frame_scan::authentic(image,frame.offset,calls[index].1,ROOT_MAGIC,FRAME_VERSION,limit,hash),
        forall|i:int| index+1<=i<states.len() ==> (#[trigger] states[i]).contains_key(owner),
        rows.contains_key(table[owner].0), exists|next:u64|
            #[trigger] crate::mount_watermark_codec::decoded_mount_watermark(rows[table[owner].0])
                ==Some((namespace,next)) && sequence<=next,
{
    retained_owner_suffix(calls,states,owner,index+1,calls.len() as int,scheme,decode,recode);
    assert(states[calls.len() as int]==table);
    assert(frame_scan::authentic(image,calls[index].0,calls[index].1,ROOT_MAGIC,FRAME_VERSION,limit,hash));
    retained_watermark_suffix(states,owner,index+1,calls.len() as int,namespace,sequence,rows);
}

pub(crate) open spec fn watermark_preserved(rows:Map<RootState,Seq<u8>>,before:RootState,after:RootState,namespace:u64) -> bool {
    use crate::mount_watermark_codec::decoded_mount_watermark;
    let observed=decoded_mount_watermark(rows[before]);
    if before!=after && rows.contains_key(before) && (observed matches Some((owner,_)) && owner==namespace) {
        let next=decoded_mount_watermark(rows[after]);
        rows.contains_key(after) && (next matches Some((owner,sequence)) && owner==namespace
            && observed.unwrap().1<=sequence)
    } else { true }
}

/// Watermark observations are tied to the exact owner root at each replay
/// position. An unchanged owner row needs no advance. Each later owner
/// publication has to supply a preserving or advancing projection witness.
proof fn retained_watermark_suffix<P>(
    states:Seq<Map<P,(RootState,u64)>>, owner:P, first:int,last:int,
    namespace:u64, sequence:u64, rows:Map<RootState,Seq<u8>>,
)
    requires 0<=first<=last<states.len(),
        forall|i:int| first<=i<=last ==> (#[trigger] states[i]).contains_key(owner),
        rows.contains_key(states[first][owner].0),
        crate::mount_watermark_codec::decoded_mount_watermark(rows[states[first][owner].0])
            ==Some((namespace,sequence)),
        forall|i:int| first<=i<last ==>
            #[trigger] watermark_preserved(rows,states[i][owner].0,states[i+1][owner].0,namespace),
    ensures rows.contains_key(states[last][owner].0), exists|next:u64|
        #[trigger] crate::mount_watermark_codec::decoded_mount_watermark(rows[states[last][owner].0])
            ==Some((namespace,next)) && sequence<=next,
    decreases last-first,
{
    use crate::mount_watermark_codec::decoded_mount_watermark;
    if first<last {
        let i=last-1;
        retained_watermark_suffix(states,owner,first,i,namespace,sequence,rows);
        let n=choose|n:u64| #[trigger] decoded_mount_watermark(rows[states[i][owner].0])==Some((namespace,n))
            && sequence<=n;
        assert(watermark_preserved(rows,states[i][owner].0,states[i+1][owner].0,namespace));
        if states[i][owner].0==states[last][owner].0 {
            assert(decoded_mount_watermark(rows[states[last][owner].0])==Some((namespace,n)));
        }
    }
}

/// An append cannot change the scan result for the bytes that preceded it.
#[verifier::spinoff_prover]
pub(crate) proof fn retained_history<P,D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32]>(
    table:Map<P,(RootState,u64)>,prior:Seq<u8>,extended:Seq<u8>,end:u64,limit:u64,
    scheme:root_wire::Scheme,decode:D,recode:C,hash:H)
    requires end as int==prior.len(),end<=extended.len(),extended.take(end as int)==prior,
        recovered(table,prior,end,limit,scheme,decode,recode,hash),
    ensures recovered(table,extended,end,limit,scheme,decode,recode,hash),
{
    let (calls,states)=successful_trace(table,prior,end,limit,scheme,decode,recode,hash);
    assert(frame_scan::traversed(calls,0,end as int,prior,ROOT_MAGIC,FRAME_VERSION,limit,hash));
    assert forall|i:int| 0<=i<calls.len() implies
        (#[trigger] calls[i]).0==frame_scan::boundary(calls,i as nat,0) &&
        frame_scan::authentic(extended,calls[i].0,calls[i].1,ROOT_MAGIC,FRAME_VERSION,limit,hash) by {
        assert(calls[i].0==frame_scan::boundary(calls,i as nat,0));
        assert(frame_scan::authentic(prior,calls[i].0,calls[i].1,ROOT_MAGIC,FRAME_VERSION,limit,hash));
        let at=calls[i].0 as int;
        let next=at+52+calls[i].1.len();
        assert(0<=at && next<=prior.len() && next<=end && end<=extended.len());
        assert(extended.subrange(0,end as int)==prior);
        assert forall|j:int| 0<=j<next-at implies (#[trigger] extended[at+j])==prior[at+j] by {
            assert(0<=at+j<end);
            vstd::seq_lib::lemma_seq_take_index(extended,end as int,at+j);
        }
        assert(extended.subrange(at,next) =~= prior.subrange(at,next));
        let (body,sum)=choose|body:&[u8],sum:[u8;32]| body@==calls[i].1 &&
            #[trigger] hash.ensures((ROOT_MAGIC,calls[i].1.len() as u64,body),sum) &&
            prior.subrange(at,next)==crate::arena_frame::header_bytes(ROOT_MAGIC,FRAME_VERSION,calls[i].1.len() as u64,sum)+calls[i].1;
        assert(extended.subrange(at,next)==crate::arena_frame::header_bytes(ROOT_MAGIC,FRAME_VERSION,calls[i].1.len() as u64,sum)+calls[i].1);
        assert(frame_scan::authentic(extended,calls[i].0,calls[i].1,ROOT_MAGIC,FRAME_VERSION,limit,hash));
    }
    assert(reconstructs(calls,states,table,extended,end,limit,scheme,decode,recode,hash));
    assert(recovered(table,extended,end,limit,scheme,decode,recode,hash));
}

/// Extend a recovered physical prefix by one authenticated, accepted journal
/// frame. The predecessor map is the result of scanning the entire prefix,
/// rather than an independently chosen state for the appended transition.
pub(crate) proof fn append_accepted<P,D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32]>(
    before:Map<P,(RootState,u64)>,after:Map<P,(RootState,u64)>,image:Seq<u8>,start:u64,end:u64,
    body:Seq<u8>,limit:u64,scheme:root_wire::Scheme,decode:D,recode:C,hash:H)
    requires recovered(before,image,start,limit,scheme,decode,recode,hash),
        end as int==start as int+52+body.len(),
        frame_scan::authentic(image,start,body,ROOT_MAGIC,FRAME_VERSION,limit,hash),
        journal_apply::step(body,start,scheme,before,after,decode,recode),
    ensures recovered(after,image,end,limit,scheme,decode,recode,hash),
{
    let (calls,states)=successful_trace(before,image,start,limit,scheme,decode,recode,hash);
    let extended=calls.push((start,body));
    let history=states.push(after);
    assert(frame_scan::boundary(calls,calls.len(),0)==start);
    assert(frame_scan::boundary(extended,extended.len(),0)==end);
    assert forall|i:int| 0<=i<extended.len() implies
        (#[trigger] extended[i]).0==frame_scan::boundary(extended,i as nat,0) &&
        frame_scan::authentic(image,extended[i].0,extended[i].1,ROOT_MAGIC,FRAME_VERSION,limit,hash) by {
        if i<calls.len() {
            assert(extended[i]==calls[i]);
            assert(frame_scan::boundary(extended,i as nat,0)==frame_scan::boundary(calls,i as nat,0));
        } else {
            assert(i==calls.len());
        }
    }
    assert forall|i:int| 0<=i<extended.len() implies
        #[trigger] journal_apply::step(extended[i].1,extended[i].0,scheme,history[i],history[i+1],decode,recode) by {
        if i<calls.len() {
            assert(extended[i]==calls[i]);
            assert(history[i]==states[i] && history[i+1]==states[i+1]);
        } else {
            assert(i==calls.len());
            assert(history[i]==before && history[i+1]==after);
        }
    }
    assert(reconstructs(extended,history,after,image,end,limit,scheme,decode,recode,hash));
    assert(recovered(after,image,end,limit,scheme,decode,recode,hash));
}

/// Build the retained scan prefix through the newly acknowledged frame.
/// The full flush may include subsequent frames from the same batch.
#[verifier::spinoff_prover]
pub(crate) proof fn acknowledged_flush_prefix<P,D,C,H,W>(
    before:Map<P,(RootState,u64)>,prior:Seq<u8>,flushed:Seq<u8>,
    start:u64,finish:u64,body:Seq<u8>,limit:u64,scheme:root_wire::Scheme,decode:D,recode:C,hash:H,
    receipt:crate::commit_outcome::Acknowledged<crate::group_receipt::Publication<crate::ArenaLocation,W>>,
    frame:crate::ArenaLocation,
) -> (calls:Seq<Call>)
    where D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32],
    requires
        receipt.binding().1==Some(crate::group_receipt::Publication::Journal(frame)),
        start==frame.offset,frame.payload_len==body.len(),
        start as int==prior.len(),finish as int==start as int+52+body.len(),finish<=flushed.len(),
        flushed.take(start as int)==prior,
        recovered(before,prior,start,limit,scheme,decode,recode,hash),
        frame_scan::authentic(flushed,start,body,ROOT_MAGIC,FRAME_VERSION,limit,hash),
        flushed.subrange(start as int,finish as int)
            ==crate::arena_frame::header_bytes(ROOT_MAGIC,FRAME_VERSION,frame.payload_len,frame.checksum)+body,
    ensures
        calls.len()>0,calls.last()==(frame.offset,body),
        frame_scan::traversed(calls,0,finish as int,flushed.take(finish as int),ROOT_MAGIC,FRAME_VERSION,limit,hash),
{
    let retained=flushed.take(finish as int);
    assert(retained.take(start as int) =~= prior);
    retained_history(before,prior,retained,start,limit,scheme,decode,recode,hash);
    let (old,states)=successful_trace(before,retained,start,limit,scheme,decode,recode,hash);
    assert(retained.subrange(start as int,finish as int) =~= flushed.subrange(start as int,finish as int));
    let (bytes,sum)=choose|bytes:&[u8],sum:[u8;32]| bytes@==body
        && #[trigger] hash.ensures((ROOT_MAGIC,body.len() as u64,bytes),sum)
        && flushed.subrange(start as int,finish as int)
            ==crate::arena_frame::header_bytes(ROOT_MAGIC,FRAME_VERSION,body.len() as u64,sum)+body;
    assert(frame_scan::authentic(retained,start,body,ROOT_MAGIC,FRAME_VERSION,limit,hash));
    let calls=old.push((start,body));
    assert(frame_scan::boundary(calls,calls.len(),0)==finish);
    assert forall|i:int| 0<=i<calls.len() implies
        (#[trigger] calls[i]).0==frame_scan::boundary(calls,i as nat,0)
        && frame_scan::authentic(retained,calls[i].0,calls[i].1,ROOT_MAGIC,FRAME_VERSION,limit,hash) by {
        if i<old.len() {
            assert(calls[i]==old[i]);
            assert(frame_scan::boundary(calls,i as nat,0)==frame_scan::boundary(old,i as nat,0));
        } else {
            assert(i==old.len());
            assert(frame_scan::boundary(calls,i as nat,0)==start);
        }
    }
    calls
}

/// Compose an old journal image with an appended frame, using the old scan
/// certificate rather than presupposing one on the new image.
pub(crate) proof fn extend_recovered_image<P,D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32]>(
    before:Map<P,(RootState,u64)>,after:Map<P,(RootState,u64)>,prior:Seq<u8>,extended:Seq<u8>,
    start:u64,end:u64,body:Seq<u8>,limit:u64,scheme:root_wire::Scheme,decode:D,recode:C,hash:H)
    requires start as int==prior.len(),start<=extended.len(),extended.take(start as int)==prior,
        recovered(before,prior,start,limit,scheme,decode,recode,hash),
        end as int==start as int+52+body.len(),
        frame_scan::authentic(extended,start,body,ROOT_MAGIC,FRAME_VERSION,limit,hash),
        journal_apply::step(body,start,scheme,before,after,decode,recode),
    ensures recovered(after,extended,end,limit,scheme,decode,recode,hash),
{
    retained_history(before,prior,extended,start,limit,scheme,decode,recode,hash);
    append_accepted(before,after,extended,start,end,body,limit,scheme,decode,recode,hash);
}

/// Replay a whole ordered batch of appended frames. Every intermediate image
/// retains the preceding bytes; every transition consumes the frame at that
/// image's exact old end. This is the journal-side obligation for a group,
/// before relating production writes and crash recovery to these images.
#[verifier::spinoff_prover]
pub(crate) proof fn extend_recovered_batch<P,D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32]>(
    states:Seq<Map<P,(RootState,u64)>>,images:Seq<Seq<u8>>,ends:Seq<u64>,bodies:Seq<Seq<u8>>,
    count:nat,limit:u64,scheme:root_wire::Scheme,decode:D,recode:C,hash:H)
    requires states.len()==bodies.len()+1,images.len()==states.len(),ends.len()==states.len(),
        count<=bodies.len(),ends[0] as int==images[0].len(),
        recovered(states[0],images[0],ends[0],limit,scheme,decode,recode,hash),
        forall|i:int| 0<=i<bodies.len() ==> {
            &&& (#[trigger] ends[i]) as int==images[i].len()
            &&& ends[i]<=images[i+1].len()
            &&& images[i+1].take(ends[i] as int)==images[i]
            &&& ends[i+1] as int==ends[i] as int+52+bodies[i].len()
            &&& frame_scan::authentic(images[i+1],ends[i],bodies[i],ROOT_MAGIC,FRAME_VERSION,limit,hash)
            &&& journal_apply::step(bodies[i],ends[i],scheme,states[i],states[i+1],decode,recode)
        },
    ensures recovered(states[count as int],images[count as int],ends[count as int],limit,scheme,decode,recode,hash),
    decreases count,
{
    if count>0 {
        assert forall|i:int| 0<=i<bodies.len() implies {
            &&& (#[trigger] ends[i]) as int==images[i].len()
            &&& ends[i]<=images[i+1].len()
            &&& images[i+1].take(ends[i] as int)==images[i]
            &&& ends[i+1] as int==ends[i] as int+52+bodies[i].len()
            &&& frame_scan::authentic(images[i+1],ends[i],bodies[i],ROOT_MAGIC,FRAME_VERSION,limit,hash)
            &&& journal_apply::step(bodies[i],ends[i],scheme,states[i],states[i+1],decode,recode)
        } by {}
        extend_recovered_batch(states,images,ends,bodies,(count-1) as nat,limit,scheme,decode,recode,hash);
        let i=(count-1) as int;
        extend_recovered_image(states[i],states[i+1],images[i],images[i+1],ends[i],ends[i+1],
            bodies[i],limit,scheme,decode,recode,hash);
    }
}

/// A framing error is reached only after replaying the entire authenticated prefix.
pub(crate) closed spec fn stopped<R:FrameReader,P,D,C,H>(reader:&R,at:u64,end:u64,error:crate::frame_repair::FrameError<R::Error>,
    limit:u64,scheme:root_wire::Scheme,decode:D,recode:C,hash:H) -> bool
    where D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32],
{
    &&& at<end && frame_scan::frame_failure(reader,at,end,ROOT_MAGIC,FRAME_VERSION,limit,hash,error)
    &&& exists|table| #[trigger] recovered(table,reader.image(),at,limit,scheme,decode,recode,hash)
}

pub(crate) proof fn stopped_at_recovered_boundary<R:FrameReader,P,D,C,H>(
    reader:&R,at:u64,end:u64,error:crate::frame_repair::FrameError<R::Error>,
    limit:u64,scheme:root_wire::Scheme,decode:D,recode:C,hash:H,
) -> (calls:Seq<Call>)
    where D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32],
    requires stopped(reader,at,end,error,limit,scheme,decode,recode,hash),
    ensures at<end,
        frame_scan::traversed(calls,0,at as int,reader.image(),ROOT_MAGIC,FRAME_VERSION,limit,hash),
        frame_scan::frame_failure(reader,at,end,ROOT_MAGIC,FRAME_VERSION,limit,hash,error),
{
    let table=choose|table| #[trigger] recovered(table,reader.image(),at,limit,scheme,decode,recode,hash);
    successful_trace(table,reader.image(),at,limit,scheme,decode,recode,hash).0
}

/// All earlier frames have advanced history. The final authenticated payload
/// was offered once and refused, leaving the previous root map intact.
pub(crate) closed spec fn refused<P,D,C,H>(calls:Seq<Call>,states:Seq<Map<P,(RootState,u64)>>,table:Map<P,(RootState,u64)>,
    image:Seq<u8>,end:u64,limit:u64,scheme:root_wire::Scheme,decode:D,recode:C,hash:H,error:VisitError) -> bool
    where D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32],
{
    let cursor=frame_scan::boundary(calls,calls.len(),0);
    &&& calls.len()>0 && cursor<=end && frame_scan::traversed(calls,0,cursor,image,ROOT_MAGIC,FRAME_VERSION,limit,hash)
    &&& states.len()==calls.len() && states[0]==Map::<P,(RootState,u64)>::empty() && states.last()==table
    &&& forall|i:int| 0<=i<calls.len()-1 ==> #[trigger] journal_apply::step(calls[i].1,calls[i].0,scheme,states[i],states[i+1],decode,recode)
    &&& journal_apply::refusal(calls.last().1,calls.last().0,scheme,table,decode,recode,error)
}

/// Expose the recorded refusal trace without opening the visitor representation.
pub(crate) proof fn refusal_trace<P,D,C,H>(
    calls:Seq<Call>,states:Seq<Map<P,(RootState,u64)>>,table:Map<P,(RootState,u64)>,
    image:Seq<u8>,end:u64,limit:u64,scheme:root_wire::Scheme,decode:D,recode:C,hash:H,error:VisitError,
)
    where D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32],
    requires refused(calls,states,table,image,end,limit,scheme,decode,recode,hash,error),
    ensures calls.len()>0,frame_scan::boundary(calls,calls.len(),0)<=end,
        frame_scan::traversed(calls,0,frame_scan::boundary(calls,calls.len(),0),image,ROOT_MAGIC,FRAME_VERSION,limit,hash),
        states.len()==calls.len(),states[0]==Map::<P,(RootState,u64)>::empty(),states.last()==table,
        forall|i:int| 0<=i<calls.len()-1 ==> #[trigger] journal_apply::step(calls[i].1,calls[i].0,scheme,states[i],states[i+1],decode,recode),
        journal_apply::refusal(calls.last().1,calls.last().0,scheme,table,decode,recode,error),
{}

pub(crate) enum ScanError<P,E> {
    Frame(u64,crate::frame_repair::FrameError<E>,BTreeMap<P,(RootState,u64)>),
    Visitor(VisitError),
}

pub(crate) fn recover<R:FrameReader,P:Ord,D,C,H>(reader:&mut R,end:u64,limit:u64,scheme:root_wire::Scheme,decode:D,recode:C,hash:H)
    -> (result:Result<BTreeMap<P,(RootState,u64)>,ScanError<P,R::Error>>)
    where D:Fn(&[u8])->Option<P>+Copy,C:Fn(&P)->Vec<u8>+Copy,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
    requires old(reader).position()==0,end<=old(reader).image().len(),obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),
        forall|b:&[u8]| #[trigger] decode.requires((b,)),forall|p:&P| #[trigger] recode.requires((p,)),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((ROOT_MAGIC,n,b)),
    ensures result matches Err(ScanError::Visitor(e)) ==> exists|calls,states,table|
            #[trigger] refused(calls,states,table,old(reader).image(),end,limit,scheme,decode,recode,hash,e),
        result matches Err(ScanError::Frame(at,e,t)) ==> btree_map_inv(&t) && stopped(final(reader),at,end,e,limit,scheme,decode,recode,hash) &&
            recovered(t@,old(reader).image(),at,limit,scheme,decode,recode,hash),
        final(reader).image()==old(reader).image(),final(reader).target()==old(reader).target(),
        result.is_ok() ==> final(reader).position()==end,
        result matches Ok(t) ==> btree_map_inv(&t) && recovered(t@,old(reader).image(),end,limit,scheme,decode,recode,hash),
{
    let mut visitor=RootHistory::new(scheme,decode,recode);
    match frame_scan::scan_root(reader,&mut visitor,end,limit,hash) {
        Err(Stop::Frame(at,e))=>{
            proof {
                visitor.certificate();
                let m=visitor.model();
                assert(m.calls.skip(0) =~= m.calls);
                assert(reconstructs(m.calls,m.states,m.table,reader.image(),at,limit,scheme,decode,recode,hash));
                assert(recovered(m.table,reader.image(),at,limit,scheme,decode,recode,hash));
                assert(stopped(reader,at,end,e,limit,scheme,decode,recode,hash));
            }
            let ghost m=visitor.model();
            let table=visitor.finish();
            assert(table@==m.table);
            Err(ScanError::Frame(at,e,table))
        },
        Err(Stop::Visitor(_,_,e))=>{
            proof {
                let m=visitor.model();
                assert(m.calls.skip(0) =~= m.calls);
                let prior=choose|p:RootHistory<P,D,C>| p.valid() && p.model().scheme==m.scheme &&
                    p.model().decode==m.decode && p.model().recode==m.recode && p.model().calls==m.calls.drop_last() &&
                    #[trigger] <RootHistory<P,D,C> as Visitor<R>>::refused(&visitor,&p,m.calls.last().1,e);
                prior.certificate();
                assert forall|i:int| 0<=i<m.calls.len()-1 implies #[trigger] journal_apply::step(m.calls[i].1,m.calls[i].0,scheme,
                    m.states[i],m.states[i+1],decode,recode) by {
                    assert(prior.model().calls[i]==m.calls[i]);
                }
                assert(refused(m.calls,m.states,m.table,old(reader).image(),end,limit,scheme,decode,recode,hash,e));
            }
            return Err(ScanError::Visitor(e));
        },
        Ok(())=>{
            proof {visitor.certificate();}
            let ghost m=visitor.model();
            let table=visitor.finish();
            assert(m.calls.skip(0) =~= m.calls);
            assert(reconstructs(m.calls,m.states,table@,reader.image(),end,limit,scheme,decode,recode,hash));
            assert(reconstructs(m.calls,m.states,table@,old(reader).image(),end,limit,scheme,decode,recode,hash));
            assert(exists|calls,states| #[trigger] reconstructs(calls,states,table@,old(reader).image(),end,limit,scheme,decode,recode,hash));
            assert(recovered(table@,old(reader).image(),end,limit,scheme,decode,recode,hash));
            Ok(table)
        },
    }
}

/// Physical boundaries grow strictly at every callback (including an empty payload).
pub(crate) proof fn within(calls:Seq<Call>,i:nat,n:nat)
    requires i<=n<=calls.len(),
        forall|j:int| 0<=j<calls.len() ==> (#[trigger] calls[j]).0==frame_scan::boundary(calls,j as nat,0),
    ensures frame_scan::boundary(calls,i,0)<=frame_scan::boundary(calls,n,0),
    decreases n-i,
{
    if i<n {
        within(calls,i,(n-1) as nat);
        assert(calls[n-1].0==frame_scan::boundary(calls,(n-1) as nat,0));
    }
}

proof fn retain_prefix<P,D,C,H>(table:Map<P,(RootState,u64)>,image:Seq<u8>,end:u64,limit:u64,scheme:root_wire::Scheme,
    decode:D,recode:C,hash:H)
    where D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32],
    requires end<=image.len(),recovered(table,image,end,limit,scheme,decode,recode,hash),
    ensures recovered(table,image.take(end as int),end,limit,scheme,decode,recode,hash),
{
    let (calls,states)=choose|calls:Seq<Call>,states:Seq<Map<P,(RootState,u64)>>| #[trigger] reconstructs(calls,states,table,image,end,limit,scheme,decode,recode,hash);
    let retained=image.take(end as int);
    assert forall|i:int| 0<=i<calls.len() implies (#[trigger] calls[i]).0==frame_scan::boundary(calls,i as nat,0) &&
        frame_scan::authentic(retained,calls[i].0,calls[i].1,ROOT_MAGIC,FRAME_VERSION,limit,hash) by {
        within(calls,(i+1) as nat,calls.len());
        let (at,body)=calls[i];
        let next=at as int+52+body.len();
        assert(retained.subrange(at as int,next) =~= image.subrange(at as int,next));
    }
    assert(reconstructs(calls,states,table,retained,end,limit,scheme,decode,recode,hash));
}

pub(crate) enum Live<P,E,ME> {
    Complete(BTreeMap<P,(RootState,u64)>),
    Repaired(u64,crate::frame_repair::TailError,BTreeMap<P,(RootState,u64)>),
    Frame(u64,crate::frame_repair::FrameError<E>),
    Visitor(VisitError),
    Media(u64,crate::frame_repair::TailError,crate::frame_repair::Error<ME>),
}

/// Model native aliasing with two views of the same measured file. A repair
/// publishes the accumulated map only after resize and flush both succeed.
pub(crate) fn recover_live<R:FrameReader,M:crate::frame_repair::Medium,P:Ord,D,C,H>(reader:&mut R,media:&mut M,
    end:u64,protected:u64,limit:u64,scheme:root_wire::Scheme,decode:D,recode:C,hash:H)
    -> (out:Live<P,R::Error,M::Error>)
    where D:Fn(&[u8])->Option<P>+Copy,C:Fn(&P)->Vec<u8>+Copy,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
    requires old(reader).target()==old(media).target(),old(reader).image()==old(media).bytes(),
        old(reader).position()==0,protected<=end==old(reader).image().len(),obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),
        forall|b:&[u8]| #[trigger] decode.requires((b,)),forall|p:&P| #[trigger] recode.requires((p,)),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((ROOT_MAGIC,n,b)),
    ensures final(reader).image()==old(reader).image(),
        final(media).syncs_file()==old(media).syncs_file(),final(media).target()==old(reader).target(),
        out matches Live::Complete(t) ==> btree_map_inv(&t) && *final(media)==*old(media) && recovered(t@,final(media).bytes(),end,limit,scheme,decode,recode,hash),
        out matches Live::Repaired(at,e,t) ==> btree_map_inv(&t) && protected<=at<end && !crate::frame_repair::has_later::<M>(old(media).bytes(),at,end,ROOT_MAGIC,limit) &&
            stopped(final(reader),at,end,crate::frame_repair::FrameError::Tail(e),limit,scheme,decode,recode,hash) &&
            (match e.classification() {
                crate::frame_repair::Damage::Incomplete=>final(media).calls()==old(media).calls().push(crate::frame_repair::Event::Resize(at)).push(crate::frame_repair::Event::Flush),
                crate::frame_repair::Damage::Suspect {known_interior}=>!known_interior && !crate::frame_repair::has_later::<M>(old(media).bytes(),at,end,ROOT_MAGIC,limit) &&
                    final(media).calls()==old(media).calls().push(crate::frame_repair::Event::Probe(at)).push(crate::frame_repair::Event::Resize(at)).push(crate::frame_repair::Event::Flush),
            }) && final(media).bytes()==old(reader).image().take(at as int) &&
            (final(media).syncs_file() ==> final(media).durable()==final(media).bytes()) &&
            recovered(t@,final(media).bytes(),at,limit,scheme,decode,recode,hash),
        out matches Live::Frame(at,e) ==> stopped(final(reader),at,end,e,limit,scheme,decode,recode,hash) &&
            final(media).bytes()==old(media).bytes() && final(media).durable()==old(media).durable(),
        out matches Live::Media(at,e,failure) ==> protected<=at<end &&
            stopped(final(reader),at,end,crate::frame_repair::FrameError::Tail(e),limit,scheme,decode,recode,hash) && (
                failure is Probe ==> final(media).bytes()==old(media).bytes() && final(media).durable()==old(media).durable()),
        out is Visitor ==> *final(media)==*old(media),
        out matches Live::Visitor(error) ==> exists|calls,states,table|
            #[trigger] refused(calls,states,table,old(reader).image(),end,limit,scheme,decode,recode,hash,error),
{
    hide(recovered);
    use crate::frame_repair::{FrameError,Outcome};
    match recover(reader,end,limit,scheme,decode,recode,hash) {
        Ok(table)=>Live::Complete(table),
        Err(ScanError::Visitor(e))=>Live::Visitor(e),
        Err(ScanError::Frame(at,FrameError::Tail(e),table))=>{
            match crate::frame_repair::repair(media,at,end,protected,e.damage(),ROOT_MAGIC,limit) {
                Ok(Outcome::Repaired)=>{
                    proof {
                        if e is HeaderShort {
                            let r=choose|r:R| r.target()==reader.target() && r.image()==reader.image() && r.position()==at &&
                                #[trigger] crate::frame_repair::classified(&r,reader,at,end,ROOT_MAGIC,FRAME_VERSION,limit,hash,Err(FrameError::Tail(e)));
                            assert(r.image()==old(media).bytes());
                        assert(end<at as int+52);
                            assert forall|next:u64| at<next implies !(#[trigger] crate::frame_probe::protects::<M>(r.image(),ROOT_MAGIC,end,limit,next)) by {};
                        assert(!crate::frame_repair::has_later::<M>(old(media).bytes(),at,end,ROOT_MAGIC,limit));
                        }
                        retain_prefix(table@,reader.image(),at,limit,scheme,decode,recode,hash);
                    }
                    Live::Repaired(at,e,table)
                },
                Ok(Outcome::Reject)=>Live::Frame(at,FrameError::Tail(e)),
                Err(failure)=>Live::Media(at,e,failure),
            }
        },
        Err(ScanError::Frame(at,e,_))=>Live::Frame(at,e),
    }
}

/// A container-backed region has only a staged prefix after its file-level
/// flush. Capture the matching region *after* repair, then persist the backing
/// container before exporting the recovered map as a durable result.
pub(crate) enum VolumeRecovery<P,E,ME,C:crate::frontier::JournalContainer> {
    Unmodified(BTreeMap<P,(RootState,u64)>),
    Persisted(u64,BTreeMap<P,(RootState,u64)>,C),
    Frame(u64,crate::frame_repair::FrameError<E>),
    Visitor(VisitError),
    Repair(u64,ME),
    Container(u64,C::Error),
}

pub(crate) closed spec fn container_failure<V:crate::frontier::JournalContainer>(target:(int,Seq<u8>),bytes:Seq<u8>,error:V::Error) -> bool {
    exists|v:V| (v.container_id(),v.region_id())==target && v.journal_image()==bytes && #[trigger] v.sync_failed(error)
}

pub(crate) fn persist_staged<M:crate::frame_repair::Medium,V:crate::frontier::JournalContainer,F:FnOnce(&M)->V>(
    media:&M,capture:F) -> (out:Result<V,V::Error>)
    requires capture.requires((media,)),
        forall|v:V| #[trigger] capture.ensures((media,),v) ==> (v.container_id(),v.region_id())==media.target() && v.journal_image()==media.bytes(),
    ensures out matches Ok(v) ==> (v.container_id(),v.region_id())==media.target() && v.durable_image()==media.bytes() &&
        exists|before:V| #[trigger] capture.ensures((media,),before) && v.sync_attempts()==before.sync_attempts().push(Ok(())),
        out matches Err(e) ==> container_failure::<V>(media.target(),media.bytes(),e),
{
    let backing=crate::frontier::Backing::<(),&M>::Volume(media);
    let take=|m:&&M| -> (v:V)
        requires *m==media,
        ensures capture.ensures((*m,),v),
        {capture(*m)};
    match backing.persist_repair(|_:&()| Ok(()),take) {
        Ok(Some(region))=>Ok(region),
        Ok(None)=>{assert(false);unreachable!()},
        Err(e)=>{
            let ghost before=choose|v:V| #[trigger] take.ensures((&media,),v) && v.sync_failed(e);
            assert(before.sync_failed(e));
            assert(container_failure::<V>(media.target(),media.bytes(),e));
            Err(e)
        },
    }
}

pub(crate) fn recover_volume<R:FrameReader,M:crate::frame_repair::Medium,P:Ord,D,C,H,V:crate::frontier::JournalContainer,F:FnOnce(&M)->V>(
    reader:&mut R,media:&mut M,end:u64,protected:u64,limit:u64,scheme:root_wire::Scheme,decode:D,recode:C,hash:H,capture:F)
    -> (out:VolumeRecovery<P,R::Error,crate::frame_repair::Error<M::Error>,V>)
    where D:Fn(&[u8])->Option<P>+Copy,C:Fn(&P)->Vec<u8>+Copy,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
    requires !old(media).syncs_file(),old(reader).target()==old(media).target(),old(reader).image()==old(media).bytes(),
        old(reader).position()==0,protected<=end==old(reader).image().len(),obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),
        forall|b:&[u8]| #[trigger] decode.requires((b,)),forall|p:&P| #[trigger] recode.requires((p,)),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((ROOT_MAGIC,n,b)),
        forall|m:&M| m.target()==old(media).target() && !m.syncs_file() ==> #[trigger] capture.requires((m,)),
        forall|m:&M,v:V| #[trigger] capture.ensures((m,),v) ==> (v.container_id(),v.region_id())==m.target() && v.journal_image()==m.bytes(),
    ensures final(media).target()==old(media).target(),
        out matches VolumeRecovery::Persisted(at,t,v) ==> btree_map_inv(&t) && final(media).target()==old(media).target() && final(media).bytes()==v.durable_image() && protected<=at<end && (v.container_id(),v.region_id())==old(reader).target() &&
            v.durable_image()==old(reader).image().take(at as int) && final(reader).image()==old(reader).image()
            && (exists|e:crate::frame_repair::TailError| #[trigger] stopped(
                final(reader),at,end,crate::frame_repair::FrameError::Tail(e),limit,scheme,decode,recode,hash))
            && recovered(t@,v.durable_image(),at,limit,scheme,decode,recode,hash),
        out matches VolumeRecovery::Unmodified(t) ==> btree_map_inv(&t) && *final(media)==*old(media) && recovered(t@,final(media).bytes(),end,limit,scheme,decode,recode,hash),
        out matches VolumeRecovery::Container(at,e) ==> protected<=at<end && final(media).bytes()==old(reader).image().take(at as int) &&
            container_failure::<V>(old(reader).target(),final(media).bytes(),e),
{
    hide(recovered);
    hide(container_failure);
    match recover_live(reader,media,end,protected,limit,scheme,decode,recode,hash) {
        Live::Complete(t)=>VolumeRecovery::Unmodified(t),
        Live::Repaired(at,tail,table)=>{
            assert(stopped(reader,at,end,crate::frame_repair::FrameError::Tail(tail),
                limit,scheme,decode,recode,hash));
            match persist_staged(media,capture) {
                Ok(region)=>VolumeRecovery::Persisted(at,table,region),
                Err(e)=>VolumeRecovery::Container(at,e),
            }
        },
        Live::Frame(at,e)=>VolumeRecovery::Frame(at,e),
        Live::Visitor(e)=>VolumeRecovery::Visitor(e),
        Live::Media(at,_,e)=>VolumeRecovery::Repair(at,e),
    }
}
}
