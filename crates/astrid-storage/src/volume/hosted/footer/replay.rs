//! Replay of the bounded record tail following a retained checkpoint.
use vstd::prelude::*;

verus! {

pub(in super::super) enum TailReplayError<E> { Record(E), Commit, Boundary }

/// Read and apply the tail in physical order, then check its final commit.
pub(in super::super) fn replay_tail<E,S>(start:u64,initial:u64,limit:u64,expected:u64,step:S)
    -> (out:Result<(),TailReplayError<E>>)
    where S:Fn(u64,u64,u64)->Result<(u64,u64,bool),E>,
    requires forall|at:u64,seq:u64| start<=at<limit ==> #[trigger] step.requires((at,seq,limit)),
    ensures out.is_ok() ==> start<limit
        && exists|at:u64,seq:u64| start<=at<limit
            && #[trigger] step.ensures((at,seq,limit),Ok((limit,expected,true))),
{
    let mut offset=start;
    let mut sequence=initial;
    let mut last_was_commit=false;
    let ghost mut last=None::<(u64,u64)>;
    while offset<limit
        invariant start<=offset, offset==start ==> !last_was_commit,
            forall|at:u64,seq:u64| start<=at<limit ==> #[trigger] step.requires((at,seq,limit)),
            last_was_commit ==> exists|at:u64,seq:u64| last==Some((at,seq))
                && start<=at<limit && #[trigger] step.ensures((at,seq,limit),Ok((offset,sequence,true))),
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
            last=Some((offset,sequence));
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
    assert(offset>start);
    Ok(())
}

}
