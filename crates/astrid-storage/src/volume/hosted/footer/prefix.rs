//! Replay of the exact committed journal prefix during recovery.

use super::{TailError, step_tail};
use vstd::prelude::*;

verus! {

pub(in super::super) enum PrefixError<E> { Read(E), Truncated, Boundary(TailError), Apply(E), Overrun, Terminal }

pub(in super::super) open spec fn prefix_trace<T,S,E,R,A>(
    trace:Seq<(u64,u64,S)>,first:u64,initial:S,end:u64,read:R,apply:A,
) -> bool
    where R:Fn(u64,u64)->Result<Option<(T,u64,u64)>,E>, A:Fn(S,T)->Result<S,E>,
{
    &&& trace.len()>0 && trace[0]==(first,0,initial)
    &&& trace.last().0==end
    &&& forall|i:int| 0<=i<trace.len()-1 ==> {
        let (offset,sequence,state)=#[trigger] trace[i];
        let (next,next_sequence,next_state)=trace[i+1];
        &&& offset<next && next<=end
        &&& next_sequence as int==(if sequence==u64::MAX {u64::MAX as int} else {sequence as int+1})
        &&& exists|record:T,length:u64|
            #[trigger] read.ensures((offset,end),Ok(Some((record,length,next_sequence))))
            && offset as int+length==next && apply.ensures((state,record),Ok(next_state))
    }
}

pub(in super::super) open spec fn prefix_row<T,E,R>(
    read:R,offset:u64,end:u64,row:(T,u64,u64),
) -> bool where R:Fn(u64,u64)->Result<Option<(T,u64,u64)>,E> {
    read.ensures((offset,end),Ok(Some(row)))
}

pub(in super::super) open spec fn prefix_apply<T,S,E,A>(
    apply:A,state:S,record:T,next:S,
) -> bool where A:Fn(S,T)->Result<S,E> {
    apply.ensures((state,record),Ok(next))
}

/// Two successful replays through the same committed boundary agree when
/// the readers agree on each record and the state transition is deterministic.
pub(in super::super) proof fn committed_prefix_agrees<T,S,E,R,Q,A>(
    left:Seq<(u64,u64,S)>,right:Seq<(u64,u64,S)>,first:u64,initial:S,end:u64,
    read_left:R,read_right:Q,apply:A,
)
    where R:Fn(u64,u64)->Result<Option<(T,u64,u64)>,E>,
        Q:Fn(u64,u64)->Result<Option<(T,u64,u64)>,E>, A:Fn(S,T)->Result<S,E>,
    requires prefix_trace(left,first,initial,end,read_left,apply),
        prefix_trace(right,first,initial,end,read_right,apply),
        forall|at:u64,l:(T,u64,u64),r:(T,u64,u64)|
            #[trigger] prefix_row(read_left,at,end,l)
            && #[trigger] prefix_row(read_right,at,end,r) ==> l==r,
        forall|state:S,record:T,l:S,r:S|
            #[trigger] prefix_apply(apply,state,record,l)
            && #[trigger] prefix_apply(apply,state,record,r) ==> l==r,
    ensures left==right,
{
    let i=if left.len()<right.len() { left.len() } else { right.len() } as int;
    assert forall|j:int| 0<=j<i implies #[trigger] left[j]==right[j] by {
        committed_prefix_step(left,right,first,initial,end,read_left,read_right,apply,j);
    }
    if i<left.len() {
        assert(i==right.len() && i>0);
        assert(left[i-1]==right.last());
        assert(left[i-1].0<left[i].0 && left[i].0<=end);
    }
    if i<right.len() {
        assert(i==left.len() && i>0);
        assert(right[i-1]==left.last());
        assert(right[i-1].0<right[i].0 && right[i].0<=end);
    }
    assert(left =~= right);
}

proof fn committed_prefix_step<T,S,E,R,Q,A>(
    left:Seq<(u64,u64,S)>,right:Seq<(u64,u64,S)>,first:u64,initial:S,end:u64,
    read_left:R,read_right:Q,apply:A,i:int,
)
    where R:Fn(u64,u64)->Result<Option<(T,u64,u64)>,E>,
        Q:Fn(u64,u64)->Result<Option<(T,u64,u64)>,E>, A:Fn(S,T)->Result<S,E>,
    requires prefix_trace(left,first,initial,end,read_left,apply),
        prefix_trace(right,first,initial,end,read_right,apply),
        forall|at:u64,l:(T,u64,u64),r:(T,u64,u64)|
            #[trigger] prefix_row(read_left,at,end,l)
            && #[trigger] prefix_row(read_right,at,end,r) ==> l==r,
        forall|state:S,record:T,l:S,r:S|
            #[trigger] prefix_apply(apply,state,record,l)
            && #[trigger] prefix_apply(apply,state,record,r) ==> l==r,
        0<=i<left.len(), 0<=i<right.len(),
    ensures left[i]==right[i],
    decreases i,
{
    if i>0 {
        committed_prefix_step(left,right,first,initial,end,read_left,read_right,apply,i-1);
        let (at,_,old_state)=left[i-1];
        let (l_next,l_seq,l_state)=left[i];
        let (r_next,r_seq,r_state)=right[i];
        assert(right[i-1]==left[i-1]);
        let (l_record,l_len)=choose|record:T,len:u64|
            #[trigger] read_left.ensures((at,end),Ok(Some((record,len,l_seq))))
            && at as int+len==l_next && apply.ensures((old_state,record),Ok(l_state));
        let (r_record,r_len)=choose|record:T,len:u64|
            #[trigger] read_right.ensures((at,end),Ok(Some((record,len,r_seq))))
            && at as int+len==r_next && apply.ensures((old_state,record),Ok(r_state));
        assert(prefix_row(read_left,at,end,(l_record,l_len,l_seq)));
        assert(prefix_row(read_right,at,end,(r_record,r_len,r_seq)));
        assert((l_record,l_len,l_seq)==(r_record,r_len,r_seq));
        assert(prefix_apply(apply,old_state,l_record,l_state));
        assert(prefix_apply(apply,old_state,l_record,r_state));
        assert(l_state==r_state);
    }
    assert(left[i]==right[i]);
}

closed spec fn terminal_prefix_application<T,S,E,A>(
    terminal:Option<(u64,T,u64,S)>,state:S,apply:A,
) -> bool where A:Fn(S,T)->Result<S,E> {
    terminal matches Some((_,record,_,predecessor))
        && apply.ensures((predecessor,record),Ok(state))
}

type CommittedPrefix<S,T,E> = Result<(u64,S,Ghost<Option<(u64,T,u64,S)>>),PrefixError<E>>;

/// Replay each record in the committed interval into a private namespace.
pub(in super::super) fn replay_committed_prefix<T,S,E,R,A,C>(
    first:u64,end:u64,initial:S,read:R,apply:A,is_commit:C,
) -> (out:CommittedPrefix<S,T,E>)
    where R:Fn(u64,u64)->Result<Option<(T,u64,u64)>,E>, A:Fn(S,T)->Result<S,E>, C:Fn(&T)->bool,
    requires
        forall|offset:u64| offset<end ==> #[trigger] read.requires((offset,end)),
        forall|offset:u64,record:T,length:u64,sequence:u64| offset<end
            && #[trigger] read.ensures((offset,end),Ok(Some((record,length,sequence)))) ==> length>0,
        forall|record:&T| #[trigger] is_commit.requires((record,)),
        forall|state:S,record:T| #[trigger] apply.requires((state,record)),
    ensures
        out matches Ok((sequence,state,_)) ==> exists|trace:Seq<(u64,u64,S)>|
            #[trigger] prefix_trace(trace,first,initial,end,read,apply) && trace.last()==(end,sequence,state),
        out matches Ok((sequence,state,terminal)) ==> (first<end ==>
            (terminal@ matches Some((at,record,length,predecessor))
                && read.ensures((at,end),Ok(Some((record,length,sequence))))
                && at<end && at as int+length==end && is_commit.ensures((&record,),true)
                && apply.ensures((predecessor,record),Ok(state)))),
{
    let mut offset=first;
    let mut sequence=0u64;
    let mut state=initial;
    let ghost mut terminal=None::<(u64,T,u64,S)>;
    let ghost mut trace=seq![(first,0u64,initial)];
    while offset<end
        invariant
            offset<=end || offset==first,
            trace.len()>0, trace[0]==(first,0,initial), trace.last()==(offset,sequence,state),
            forall|at:u64| at<end ==> #[trigger] read.requires((at,end)),
            forall|at:u64,record:T,length:u64,seq:u64| at<end
                && #[trigger] read.ensures((at,end),Ok(Some((record,length,seq)))) ==> length>0,
            offset==end && first<end ==> (terminal matches Some((at,record,length,_))
                && read.ensures((at,end),Ok(Some((record,length,sequence))))
                && at<end && at as int+length==end && is_commit.ensures((&record,),true)
                && terminal_prefix_application(terminal,state,apply)),
            forall|record:&T| #[trigger] is_commit.requires((record,)),
            forall|s:S,r:T| #[trigger] apply.requires((s,r)),
            forall|i:int| 0<=i<trace.len()-1 ==> {
                let (start,previous,old_state)=#[trigger] trace[i];
                let (next,next_sequence,next_state)=trace[i+1];
                &&& start<next && next<=end
                &&& next_sequence as int==(if previous==u64::MAX {u64::MAX as int} else {previous as int+1})
                &&& exists|record:T,length:u64|
                    #[trigger] read.ensures((start,end),Ok(Some((record,length,next_sequence))))
                    && start as int+length==next && apply.ensures((old_state,record),Ok(next_state))
            },
        decreases end as int-offset,
    {
        let (record,length,observed)=match read(offset,end) {
            Ok(Some(row))=>row,
            Ok(None)=>return Err(PrefixError::Truncated),
            Err(error)=>return Err(PrefixError::Read(error)),
        };
        let next=match step_tail(offset,sequence,length,observed,end) {
            Ok(next)=>next,
            Err(error)=>return Err(PrefixError::Boundary(error)),
        };
        if next==end {
            let committed=is_commit(&record);
            assert(is_commit.ensures((&record,),committed));
            if !committed {
                return Err(PrefixError::Terminal);
            }
        }
        let ghost old_state=state;
        state=match apply(state,record) {
            Ok(state)=>state,
            Err(error)=>return Err(PrefixError::Apply(error)),
        };
        assert(exists|r:T,n:u64|
            #[trigger] read.ensures((offset,end),Ok(Some((r,n,observed))))
            && offset as int+n==next && apply.ensures((old_state,r),Ok(state)));
        proof {
            if next==end {
                terminal=Some((offset,record,length,old_state));
                reveal(terminal_prefix_application);
                assert(terminal_prefix_application(terminal,state,apply));
            }
            trace=trace.push((next,observed,state));
        }
        offset=next;
        sequence=observed;
    }
    if offset!=end {
        return Err(PrefixError::Overrun);
    }
    assert(prefix_trace(trace,first,initial,end,read,apply));
    assert(exists|rows:Seq<(u64,u64,S)>|
        #[trigger] prefix_trace(rows,first,initial,end,read,apply) && rows.last()==(end,sequence,state));
    reveal(terminal_prefix_application);
    Ok((sequence,state,Ghost(terminal)))
}

}
