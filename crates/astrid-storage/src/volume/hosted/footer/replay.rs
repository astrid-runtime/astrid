//! Replay of the bounded record tail following a retained checkpoint.
#[cfg(verus_keep_ghost)]
use crate::hosted_volume_region_key::identical_journal_bytes;
#[cfg(not(verus_keep_ghost))]
use crate::volume::identical_journal_bytes;
use vstd::prelude::*;

verus! {

/// Admit only a commit record with a nonempty snapshot from the selected interval.
pub(in super::super) fn read_commit_snapshot<M,H,E,R,C,P>(
    media:&M,offset:u64,limit:u64,read:R,is_commit:C,payload:P,
) -> (out:Result<Option<(H,Vec<u8>)>,E>)
    where R:FnOnce(&M,u64,u64)->Result<Option<H>,E>, C:FnOnce(&H)->bool,
        P:FnOnce(&M,&H)->Result<Option<Vec<u8>>,E>,
    requires read.requires((media,offset,limit)),
        forall|header:H| #[trigger] read.ensures((media,offset,limit),Ok(Some(header)))
            ==> is_commit.requires((&header,)),
        forall|header:H| #[trigger] is_commit.ensures((&header,),true)
            ==> payload.requires((media,&header)),
    ensures match out {
        Ok(Some((header,bytes))) => read.ensures((media,offset,limit),Ok(Some(header)))
            && is_commit.ensures((&header,),true)
            && payload.ensures((media,&header),Ok(Some(bytes))) && bytes.len()>0,
        Ok(None) => read.ensures((media,offset,limit),Ok(None))
            || exists|header:H| #[trigger] read.ensures((media,offset,limit),Ok(Some(header)))
                && (is_commit.ensures((&header,),false)
                    || (is_commit.ensures((&header,),true) && (
                        payload.ensures((media,&header),Ok(None))
                        || exists|bytes:Vec<u8>| #[trigger] payload.ensures((media,&header),Ok(Some(bytes)))
                            && bytes.len()==0
                    ))),
        Err(error) => read.ensures((media,offset,limit),Err(error))
            || exists|header:H| #[trigger] read.ensures((media,offset,limit),Ok(Some(header)))
                && is_commit.ensures((&header,),true) && payload.ensures((media,&header),Err(error)),
    },
{
    let Some(header)=read(media,offset,limit)? else { return Ok(None); };
    if !is_commit(&header) { return Ok(None); }
    let Some(bytes)=payload(media,&header)? else { return Ok(None); };
    if bytes.is_empty() { return Ok(None); }
    Ok(Some((header,bytes)))
}

/// Decode checkpoint bytes using their admitted header's own start and sequence.
pub(in super::super) fn decode_bound_snapshot<N,V,E,D>(
    header:super::RecoveryHeader<N>,payload:&[u8],decode:D,
) -> (out:Result<(super::RecoveryHeader<N>,V),E>)
    where D:FnOnce(&[u8],u64,u64)->Result<V,E>,
    requires decode.requires((payload,header.start,header.sequence)),
    ensures match out {
        Ok((retained,value)) => retained==header
            && decode.ensures((payload,header.start,header.sequence),Ok(value)),
        Err(error) => decode.ensures((payload,header.start,header.sequence),Err(error)),
    },
{
    let value=decode(payload,header.start,header.sequence)?;
    Ok((header,value))
}

pub(in super::super) enum ScanApplyError<S,E> { Payload(S,E), Apply(E) }

type ScanApplyResult<S,P,E> = Result<(S,(u64,u64),P),ScanApplyError<S,E>>;

/// Load and apply the exact selected record before publishing scan progress.
pub(in super::super) fn apply_scan_record<S,H,P,E,L,A>(
    state:S,header:H,progress:&super::RecordProgress,committed:(u64,u64),is_commit:bool,load:L,apply:A,
) -> (out:ScanApplyResult<S,P,E>)
    where H:Copy, L:FnOnce(H)->Result<P,E>, A:FnOnce(S,H,&P)->Result<S,E>,
    requires load.requires((header,)),
        forall|payload:P| #[trigger] load.ensures((header,),Ok(payload))
            ==> apply.requires((state,header,&payload)),
    ensures match out {
        Ok((applied,frontier,payload))=>load.ensures((header,),Ok(payload))
            && apply.ensures((state,header,&payload),Ok(applied))
            && frontier==(if is_commit { (progress.end,progress.sequence) } else { committed }),
        Err(ScanApplyError::Payload(original,error))=>original==state && load.ensures((header,),Err(error)),
        Err(ScanApplyError::Apply(error))=>exists|payload:P| #[trigger] load.ensures((header,),Ok(payload))
            && apply.ensures((state,header,&payload),Err(error)),
    },
{
    let (applied,payload)=load_and_apply_record(state,header,load,apply)?;
    Ok((applied,super::advance_commit_frontier(committed,progress,is_commit),payload))
}

/// Apply only the payload returned for the selected header, including in
/// committed-prefix replay where there is no per-record frontier update.
pub(in super::super) fn load_and_apply_record<S,H,P,E,L,A>(
    state:S,header:H,load:L,apply:A,
) -> (out:Result<(S,P),ScanApplyError<S,E>>)
    where H:Copy, L:FnOnce(H)->Result<P,E>, A:FnOnce(S,H,&P)->Result<S,E>,
    requires load.requires((header,)),
        forall|payload:P| #[trigger] load.ensures((header,),Ok(payload))
            ==> apply.requires((state,header,&payload)),
    ensures match out {
        Ok((applied,payload))=>load.ensures((header,),Ok(payload))
            && apply.ensures((state,header,&payload),Ok(applied)),
        Err(ScanApplyError::Payload(original,error))=>original==state && load.ensures((header,),Err(error)),
        Err(ScanApplyError::Apply(error))=>exists|payload:P| #[trigger] load.ensures((header,),Ok(payload))
            && apply.ensures((state,header,&payload),Err(error)),
    },
{
    let payload=match load(header) {
        Ok(payload)=>payload,
        Err(error)=>return Err(ScanApplyError::Payload(state,error)),
    };
    assert(load.ensures((header,),Ok(payload)));
    let applied=match apply(state,header,&payload) {
        Ok(applied)=>applied,
        Err(error)=>return Err(ScanApplyError::Apply(error)),
    };
    Ok((applied,payload))
}

/// Select one snapshot decoder using the exact leading wire marker.
pub(in super::super) fn has_checkpoint_magic(payload:&[u8],magic:[u8;8]) -> (matched:bool)
    ensures matched==(payload.len()>=8 && payload@.take(8)==magic@),
{
    if payload.len()<8 { return false; }
    let prefix=&payload[..8];
    let marker=&magic[..];
    proof {
        assert(prefix@ =~= payload@.take(8));
        assert(marker@ =~= magic@);
    }
    identical_journal_bytes(prefix,marker)
}

/// Update checkpoint metadata from the payload of the applied scan record.
pub(in super::super) fn scanned_checkpoint<F,C>(
    previous:(F,u64,u64),is_commit:bool,payload:Option<&[u8]>,start:u64,end:u64,classify:C,
) -> (out:(F,u64,u64))
    where C:FnOnce(&[u8])->F,
    requires forall|bytes:&[u8]| payload==Some(bytes) && is_commit && bytes.len()>0
        ==> #[trigger] classify.requires((bytes,)),
    ensures match payload {
        Some(bytes) if is_commit && bytes.len()>0 =>
            out.1==start && out.2==end && classify.ensures((bytes,),out.0),
        _=>out==previous,
    },
{
    if !is_commit { return previous; }
    let Some(bytes)=payload else { return previous; };
    if bytes.is_empty() { return previous; }
    (classify(bytes),start,end)
}

/// Empty commits retain the accumulated namespace. A snapshot decodes from
/// its authenticated bytes at the exact Commit address and sequence.
pub(in super::super) fn apply_commit_payload<S,E,D>(
    current:&mut S,payload:Option<&[u8]>,offset:u64,sequence:u64,decode:D,
) -> (out:Result<(),E>)
    where D:FnOnce(&[u8],u64,u64)->Result<S,E>,
    requires forall|bytes:&[u8]| payload==Some(bytes) && bytes.len()>0
        ==> #[trigger] decode.requires((bytes,offset,sequence)),
    ensures match payload {
        None=>out==Ok(()) && *final(current)==*old(current),
        Some(bytes)=>if bytes.len()==0 {
            out==Ok(()) && *final(current)==*old(current)
        } else {
            match out {
                Ok(())=>decode.ensures((bytes,offset,sequence),Ok(*final(current))),
                Err(error)=>*final(current)==*old(current)
                    && decode.ensures((bytes,offset,sequence),Err(error)),
            }
        },
    },
{
    let Some(bytes)=payload else { return Ok(()); };
    if bytes.is_empty() { return Ok(()); }
    *current=decode(bytes,offset,sequence)?;
    Ok(())
}

pub(in super::super) enum TailReplayError<E> { Record(E), Commit, Boundary }

pub(in super::super) enum CheckpointTailError<E> {
    Checkpoint(super::CheckpointReplayError),
    Tail(E),
}

pub(in super::super) enum AuthenticatedReplayError<E> {
    Boundary(super::TailError),
    Payload(super::PayloadError<E>),
    Apply(E),
}

#[derive(Clone, Copy)]
pub(in super::super) struct TailRecordBounds {
    pub(in super::super) offset:u64,
    pub(in super::super) previous:u64,
    pub(in super::super) length:u64,
    pub(in super::super) sequence:u64,
    pub(in super::super) limit:u64,
    pub(in super::super) commits:bool,
}

pub(in super::super) struct AppliedRecord<N,S> {
    pub(in super::super) end:u64,
    pub(in super::super) sequence:u64,
    pub(in super::super) state:N,
    #[cfg_attr(not(verus_keep_ghost), expect(dead_code, reason = "Erased witness of the authenticated record payload"))]
    pub(in super::super) payload:Ghost<Option<Vec<u8>>>,
    #[cfg_attr(not(verus_keep_ghost), expect(dead_code, reason = "Erased witness of the verification result"))]
    pub(in super::super) receipt:Ghost<S>,
}

/// Authenticate the selected record before applying its exact payload to the
/// private candidate namespace. Failure returns no namespace for publication.
pub(in super::super) fn replay_authenticated_record<T,N,S,E,V,L,A>(
    record:&T,bounds:TailRecordBounds,state:N,verify:V,load:L,apply:A,
) -> (out:Result<AppliedRecord<N,S>,AuthenticatedReplayError<E>>)
    where V:FnOnce(&T)->Result<S,E>, L:FnOnce(&T)->Result<Option<Vec<u8>>,E>,
        A:FnOnce(N,&T,S,Option<Vec<u8>>)->Result<N,E>,
    requires verify.requires((record,)), load.requires((record,)),
        forall|receipt:S,payload:Option<Vec<u8>>| #[trigger] load.ensures((record,),Ok(payload))
            && #[trigger] verify.ensures((record,),Ok(receipt)) ==> apply.requires((state,record,receipt,payload)),
    ensures out matches Ok(result) ==> {
        &&& result.end as int==bounds.offset as int+bounds.length && result.end<=bounds.limit
        &&& result.sequence==bounds.sequence
        &&& bounds.sequence as int==(if bounds.previous==u64::MAX {u64::MAX as int} else {bounds.previous as int+1})
        &&& verify.ensures((record,),Ok(result.receipt@))
        &&& load.ensures((record,),Ok(result.payload@))
        &&& apply.ensures((state,record,result.receipt@,result.payload@),Ok(result.state))
        &&& (bounds.commits ==> match result.payload@ { Some(bytes)=>bytes.len()==0, None=>true })
    },
{
    let end=match super::step_tail(bounds.offset,bounds.previous,bounds.length,bounds.sequence,bounds.limit) {
        Ok(end)=>end, Err(error)=>return Err(AuthenticatedReplayError::Boundary(error)),
    };
    let (receipt,payload)=match super::tail_payload(record,bounds.commits,verify,load) {
        Ok(value)=>value, Err(error)=>return Err(AuthenticatedReplayError::Payload(error)),
    };
    assert(verify.ensures((record,),Ok(receipt)));
    let result=match apply(state,record,receipt,payload) {
        Ok(result)=>result, Err(error)=>return Err(AuthenticatedReplayError::Apply(error)),
    };
    assert(apply.ensures((state,record,receipt,payload),Ok(result)));
    Ok(AppliedRecord {end,sequence:bounds.sequence,state:result,payload:Ghost(payload),receipt:Ghost(receipt)})
}

/// Authenticate and advance an empty commit marker while retaining the
/// exact private namespace accumulated by the preceding replay steps.
#[cfg(verus_keep_ghost)]
fn replay_empty_commit<T,N,S,E,V,L,D>(
    record:&T,bounds:TailRecordBounds,state:N,verify:V,load:L,decode:D,
) -> (out:Result<AppliedRecord<N,S>,AuthenticatedReplayError<E>>)
    where V:FnOnce(&T)->Result<S,E>, L:FnOnce(&T)->Result<Option<Vec<u8>>,E>,
        D:Fn(&[u8],u64,u64)->Result<N,E>+Copy,
    requires bounds.commits, verify.requires((record,)), load.requires((record,)),
        forall|bytes:&[u8]| #[trigger] decode.requires((bytes,bounds.offset,bounds.sequence)),
    ensures out matches Ok(result) ==> result.state==state
        && result.end as int==bounds.offset as int+bounds.length && result.end<=bounds.limit
        && result.sequence==bounds.sequence
        && verify.ensures((record,),Ok(result.receipt@))
        && load.ensures((record,),Ok(result.payload@))
        && match result.payload@ { Some(bytes)=>bytes.len()==0, None=>true },
{
    let apply=|current:N,_record:&T,_receipt:S,payload:Option<Vec<u8>>| -> (result:Result<N,E>)
        ensures (match payload {Some(bytes)=>bytes.len()==0,None=>true})
            ==> result==Ok(current),
    {
        let mut next=current;
        let bytes=match &payload { Some(bytes)=>Some(bytes.as_slice()), None=>None };
        apply_commit_payload(&mut next,bytes,bounds.offset,bounds.sequence,decode)?;
        Ok(next)
    };
    replay_authenticated_record(record,bounds,state,verify,load,apply)
}

/// Carry the admitted footer's exact end and sequence through tail replay.
pub(in super::super) fn finish_checkpoint<N,E,R>(
    boundary:&super::Boundary,length:u64,sequence:u64,state:N,replay:R,
) -> (out:Result<(u64,N),CheckpointTailError<E>>)
    where R:FnOnce(N,u64,u64,u64,u64)->Result<N,E>,
    requires forall|next:u64| next as int==boundary.checkpoint as int+length && next<boundary.end
        ==> #[trigger] replay.requires((state,sequence,next,boundary.end,boundary.sequence)),
    ensures out matches Ok((next,recovered)) ==> next as int==boundary.checkpoint as int+length
        && next<=boundary.end
        && (next==boundary.end ==> recovered==state && sequence==boundary.sequence)
        && (next<boundary.end ==> replay.ensures((state,sequence,next,boundary.end,boundary.sequence),Ok(recovered))),
{
    let (next,needed)=match super::checkpoint_replay(boundary,length,sequence) {
        Ok(value)=>value, Err(error)=>return Err(CheckpointTailError::Checkpoint(error)),
    };
    if needed {
        match replay(state,sequence,next,boundary.end,boundary.sequence) {
            Ok(recovered)=>Ok((next,recovered)),
            Err(error)=>Err(CheckpointTailError::Tail(error)),
        }
    } else {
        Ok((next,state))
    }
}

/// Start tail replay at the end of the actual decoded checkpoint record.
pub(in super::super) fn finish_bound_snapshot<K,N,E,R>(
    boundary:&super::Boundary,header:&super::RecoveryHeader<K>,state:N,replay:R,
) -> (out:Result<(u64,N),CheckpointTailError<E>>)
    where R:FnOnce(N,u64,u64,u64,u64)->Result<N,E>,
    requires forall|next:u64| boundary.checkpoint==header.start && next as int==header.start as int+header.total_len && next<boundary.end
            ==> #[trigger] replay.requires((state,header.sequence,next,boundary.end,boundary.sequence)),
    ensures out matches Ok((next,recovered)) ==> next as int==header.start as int+header.total_len
        && next<=boundary.end
        && (next==boundary.end ==> recovered==state && header.sequence==boundary.sequence)
        && (next<boundary.end ==> replay.ensures(
            (state,header.sequence,next,boundary.end,boundary.sequence),Ok(recovered))),
{
    if boundary.checkpoint!=header.start {
        return Err(CheckpointTailError::Checkpoint(super::CheckpointReplayError::Extent));
    }
    finish_checkpoint(boundary,header.total_len,header.sequence,state,replay)
}

/// Every edge witnesses one successful callback from its exact predecessor.
pub(in super::super) open spec fn replay_trace<N,E,S:Fn(N,u64,u64,u64)->Result<(u64,u64,bool,N),E>>(
    rows:Seq<(u64,u64,bool,N)>,start:u64,initial:u64,namespace:N,limit:u64,step:S,
) -> bool {
    &&& rows.len()>0 && rows[0]==(start,initial,false,namespace)
    &&& forall|i:int| 0<=i<rows.len()-1 ==> {
        let (at,seq,_,state)=#[trigger] rows[i];
        let (next,_,_,_)=rows[i+1];
        &&& at<next<=limit
        &&& step.ensures((state,at,seq,limit),Ok(rows[i+1]))
    }
}

/// A retained checkpoint and matching replay observations determine a
/// unique state at the footer, even when readback uses different handles.
proof fn completed_replays_agree<N,E,F,L,R>(
    left:Seq<(u64,u64,bool,N)>,right:Seq<(u64,u64,bool,N)>,
    start:u64,initial:u64,namespace:N,limit:u64,read_left:L,read_right:R,
)
    where L:Fn(N,u64,u64,u64)->Result<(u64,u64,bool,N),E>,
        R:Fn(N,u64,u64,u64)->Result<(u64,u64,bool,N),F>,
    requires replay_trace(left,start,initial,namespace,limit,read_left),
        replay_trace(right,start,initial,namespace,limit,read_right),
        left.last().0==limit && right.last().0==limit,
        forall|state:N,at:u64,seq:u64,l:(u64,u64,bool,N),r:(u64,u64,bool,N)|
            #[trigger] read_left.ensures((state,at,seq,limit),Ok(l))
            && #[trigger] read_right.ensures((state,at,seq,limit),Ok(r)) ==> l==r,
    ensures left==right,
{
    let count=if left.len()<=right.len() { left.len() } else { right.len() } as int;
    assert forall|i:int| 0<=i<count implies #[trigger] left[i]==right[i] by {
        matching_replay_row(left,right,start,initial,namespace,limit,read_left,read_right,i);
    }
    if count<left.len() {
        assert(left[count-1]==right.last());
        assert(left[count-1].0<left[count].0<=limit);
    }
    if count<right.len() {
        assert(right[count-1]==left.last());
        assert(right[count-1].0<right[count].0<=limit);
    }
    assert(left =~= right);
}

proof fn matching_replay_row<N,E,F,L,R>(
    left:Seq<(u64,u64,bool,N)>,right:Seq<(u64,u64,bool,N)>,
    start:u64,initial:u64,namespace:N,limit:u64,read_left:L,read_right:R,index:int,
)
    where L:Fn(N,u64,u64,u64)->Result<(u64,u64,bool,N),E>,
        R:Fn(N,u64,u64,u64)->Result<(u64,u64,bool,N),F>,
    requires replay_trace(left,start,initial,namespace,limit,read_left),
        replay_trace(right,start,initial,namespace,limit,read_right),
        0<=index<left.len() && index<right.len(),
        forall|state:N,at:u64,seq:u64,l:(u64,u64,bool,N),r:(u64,u64,bool,N)|
            #[trigger] read_left.ensures((state,at,seq,limit),Ok(l))
            && #[trigger] read_right.ensures((state,at,seq,limit),Ok(r)) ==> l==r,
    ensures left[index]==right[index],
    decreases index,
{
    if index>0 {
        matching_replay_row(left,right,start,initial,namespace,limit,read_left,read_right,index-1);
        assert(left[index-1]==right[index-1]);
        let (at,seq,_,state)=left[index-1];
        assert(read_left.ensures((state,at,seq,limit),Ok(left[index])));
        assert(read_right.ensures((state,at,seq,limit),Ok(right[index])));
    }
}

/// Read and apply the tail in physical order, then check its final commit.
pub(in super::super) fn replay_tail<N,E,S>(start:u64,initial:u64,limit:u64,expected:u64,namespace:N,step:S)
    -> (out:Result<N,TailReplayError<E>>)
    where S:Fn(N,u64,u64,u64)->Result<(u64,u64,bool,N),E>,
    requires forall|state:N,at:u64,seq:u64| start<=at<limit ==> #[trigger] step.requires((state,at,seq,limit)),
    ensures out matches Ok(state) ==> start<limit
        && exists|rows:Seq<(u64,u64,bool,N)>| #[trigger] replay_trace(rows,start,initial,namespace,limit,step)
            && rows.len()>1 && rows.last()==(limit,expected,true,state),
{
    let (offset,sequence,last_was_commit,state)=replay_tail_to(start,initial,limit,namespace,step)?;
    if !last_was_commit {
        return Err(TailReplayError::Commit);
    }
    if !super::tail_complete(offset,sequence,limit,expected) {
        return Err(TailReplayError::Boundary);
    }
    proof {
        let rows=choose|rows:Seq<(u64,u64,bool,N)>|
            #[trigger] replay_trace(rows,start,initial,namespace,limit,step)
            && rows.last()==(offset,sequence,last_was_commit,state)
            && (rows.len()==1 ==> offset==start && !last_was_commit);
        assert(rows.len()>1);
        assert(rows[0].0<rows[1].0<=limit);
    }
    Ok(state)
}

/// Replay records to a physical cursor, which can precede the final Commit.
pub(in super::super) fn replay_tail_to<N,E,S>(start:u64,initial:u64,limit:u64,namespace:N,step:S)
    -> (out:Result<(u64,u64,bool,N),TailReplayError<E>>)
    where S:Fn(N,u64,u64,u64)->Result<(u64,u64,bool,N),E>,
    requires forall|state:N,at:u64,seq:u64| start<=at<limit ==> #[trigger] step.requires((state,at,seq,limit)),
    ensures out matches Ok((offset,sequence,last_was_commit,state)) ==>
        (start<=limit ==> offset==limit)
        && exists|rows:Seq<(u64,u64,bool,N)>|
            #[trigger] replay_trace(rows,start,initial,namespace,limit,step)
            && rows.last()==(offset,sequence,last_was_commit,state)
            && (rows.len()==1 ==> offset==start && !last_was_commit),
{
    let mut state=namespace;
    let mut offset=start;
    let mut sequence=initial;
    let mut last_was_commit=false;
    let ghost mut rows=seq![(start,initial,false,namespace)];
    while offset<limit
        invariant start<=offset, start<=limit ==> offset<=limit,
            forall|state:N,at:u64,seq:u64| start<=at<limit ==> #[trigger] step.requires((state,at,seq,limit)),
            replay_trace(rows,start,initial,namespace,limit,step),
            rows.last()==(offset,sequence,last_was_commit,state),
            rows.len()==1 ==> offset==start && !last_was_commit,
        decreases limit as int-offset,
    {
        assert(step.requires((state,offset,sequence,limit)));
        let ghost previous=state;
        let observed=step(state,offset,sequence,limit);
        let (next,next_sequence,commits,next_state)=match observed {
            Ok(record)=>record,
            Err(error)=>return Err(TailReplayError::Record(error)),
        };
        if next<=offset || next>limit {
            return Err(TailReplayError::Boundary);
        }
        proof {
            assert(observed==Ok((next,next_sequence,commits,next_state)));
            assert(step.ensures((previous,offset,sequence,limit),Ok((next,next_sequence,commits,next_state))));
            let old_rows=rows;
            rows=rows.push((next,next_sequence,commits,next_state));
            assert forall|i:int| 0<=i<rows.len()-1 implies {
                let (at,seq,_,state)=#[trigger] rows[i];
                &&& at<rows[i+1].0<=limit
                &&& step.ensures((state,at,seq,limit),Ok(rows[i+1]))
            } by {
                if i<old_rows.len()-1 {
                    assert(rows[i]==old_rows[i] && rows[i+1]==old_rows[i+1]);
                } else {
                    assert(rows[i]==old_rows.last());
                }
            }
        }
        state=next_state;
        offset=next;
        sequence=next_sequence;
        last_was_commit=commits;
    }
    assert(replay_trace(rows,start,initial,namespace,limit,step));
    assert(exists|trace:Seq<(u64,u64,bool,N)>|
        #[trigger] replay_trace(trace,start,initial,namespace,limit,step)
        && trace.last()==(offset,sequence,last_was_commit,state)
        && (trace.len()==1 ==> offset==start && !last_was_commit));
    Ok((offset,sequence,last_was_commit,state))
}

}
