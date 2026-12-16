//! Replay of the bounded record tail following a retained checkpoint.
use vstd::prelude::*;

verus! {

pub(in super::super) enum TailReplayError<E> { Record(E), Commit, Boundary }

/// Every edge witnesses one successful callback from its exact predecessor.
pub(in super::super) open spec fn replay_trace<E,S:Fn(u64,u64,u64)->Result<(u64,u64,bool),E>>(
    rows:Seq<(u64,u64,bool)>,start:u64,initial:u64,limit:u64,step:S,
) -> bool {
    &&& rows.len()>0 && rows[0]==(start,initial,false)
    &&& forall|i:int| 0<=i<rows.len()-1 ==> {
        let (at,seq,_)=#[trigger] rows[i];
        let (next,_,_)=rows[i+1];
        &&& at<next<=limit
        &&& step.ensures((at,seq,limit),Ok(rows[i+1]))
    }
}

/// Read and apply the tail in physical order, then check its final commit.
pub(in super::super) fn replay_tail<E,S>(start:u64,initial:u64,limit:u64,expected:u64,step:S)
    -> (out:Result<(),TailReplayError<E>>)
    where S:Fn(u64,u64,u64)->Result<(u64,u64,bool),E>,
    requires forall|at:u64,seq:u64| start<=at<limit ==> #[trigger] step.requires((at,seq,limit)),
    ensures out.is_ok() ==> start<limit
        && exists|rows:Seq<(u64,u64,bool)>| #[trigger] replay_trace(rows,start,initial,limit,step)
            && rows.len()>1 && rows.last()==(limit,expected,true),
{
    let mut offset=start;
    let mut sequence=initial;
    let mut last_was_commit=false;
    let ghost mut rows=seq![(start,initial,false)];
    while offset<limit
        invariant start<=offset,
            forall|at:u64,seq:u64| start<=at<limit ==> #[trigger] step.requires((at,seq,limit)),
            replay_trace(rows,start,initial,limit,step),
            rows.last()==(offset,sequence,last_was_commit),
            rows.len()==1 ==> offset==start && !last_was_commit,
        decreases limit as int-offset,
    {
        assert(step.requires((offset,sequence,limit)));
        let observed=step(offset,sequence,limit);
        let (next,next_sequence,commits)=match observed {
            Ok(record)=>record,
            Err(error)=>return Err(TailReplayError::Record(error)),
        };
        if next<=offset || next>limit {
            return Err(TailReplayError::Boundary);
        }
        proof {
            assert(observed==Ok((next,next_sequence,commits)));
            assert(step.ensures((offset,sequence,limit),Ok((next,next_sequence,commits))));
            let old_rows=rows;
            rows=rows.push((next,next_sequence,commits));
            assert forall|i:int| 0<=i<rows.len()-1 implies {
                let (at,seq,_)=#[trigger] rows[i];
                &&& at<rows[i+1].0<=limit
                &&& step.ensures((at,seq,limit),Ok(rows[i+1]))
            } by {
                if i<old_rows.len()-1 {
                    assert(rows[i]==old_rows[i] && rows[i+1]==old_rows[i+1]);
                } else {
                    assert(rows[i]==old_rows.last());
                }
            }
        }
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
    assert(replay_trace(rows,start,initial,limit,step));
    Ok(())
}

}
