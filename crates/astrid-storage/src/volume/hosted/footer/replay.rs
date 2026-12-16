//! Replay of the bounded record tail following a retained checkpoint.
use vstd::prelude::*;

verus! {

pub(in super::super) enum TailReplayError<E> { Record(E), Commit, Boundary }

pub(in super::super) enum CheckpointTailError<E> {
    Checkpoint(super::CheckpointReplayError),
    Tail(E),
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
    let mut state=namespace;
    let mut offset=start;
    let mut sequence=initial;
    let mut last_was_commit=false;
    let ghost mut rows=seq![(start,initial,false,namespace)];
    while offset<limit
        invariant start<=offset,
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
    if !last_was_commit {
        return Err(TailReplayError::Commit);
    }
    if !super::tail_complete(offset,sequence,limit,expected) {
        return Err(TailReplayError::Boundary);
    }
    assert(rows.len()>1);
    assert(rows[0].0<rows[1].0<=limit);
    assert(replay_trace(rows,start,initial,namespace,limit,step));
    Ok(state)
}

}
