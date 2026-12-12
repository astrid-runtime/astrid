//! Validate root descriptors in scanner order before publishing any of them.
use super::super::{ObjectId, closure_walk};
use super::{BTreeSet, BoundJournal};
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::{
    laws_cmp::{obeys_cmp, obeys_cmp_concrete_eq},
    std_specs::{btree::btree_set_inv, iter::IteratorSpec},
};

verus! {

pub(in super::super) enum Error<E,F> {
    Descriptor(E),
    Closure(closure_walk::Failure<ObjectId,F>),
}

type Selected<'a,P,E> = Result<(BoundJournal<'a,P>,bool),E>;
type Prepared<'a,P> = (BTreeSet<ObjectId>,Vec<BoundJournal<'a,P>>);

/// Each step consumes the next selected descriptor and adds exactly the least
/// closed set returned by its walk. Historical entries only advance the cache.
pub(in super::super) open spec fn prefix<'a,P:Ord,E>(
    steps:Seq<Selected<'a,P,E>>,graph:Map<ObjectId,Set<ObjectId>>,caches:Seq<Set<ObjectId>>,
    queue:Seq<BoundJournal<'a,P>>,n:nat,
) -> bool
    decreases n,
{
    &&& caches.len()==n+1
    &&& n<=steps.len()
    &&& if n==0 {queue.len()==0} else {
        let i=n-1;
        steps[i] matches Ok((root,historical)) && {
            let id=root.binding().3.commit;
            &&& exists|seen:Set<ObjectId>| #[trigger] closure_walk::closed(id,caches[i],graph,seen) &&
                caches[n as int]==caches[i].union(seen) &&
                forall|nodes:Set<ObjectId>| #[trigger] closure_walk::closed(id,caches[i],graph,nodes) ==> seen.subset_of(nodes)
            &&& if historical {prefix(steps,graph,caches.drop_last(),queue,(n-1) as nat)}
                else {queue.len()>0 && queue.last()==root && prefix(steps,graph,caches.drop_last(),queue.drop_last(),(n-1) as nat)}
        }
    }
}

pub(in super::super) open spec fn prepared<'a,P:Ord,E>(steps:Seq<Selected<'a,P,E>>,graph:Map<ObjectId,Set<ObjectId>>,
    initial:Set<ObjectId>,last:Set<ObjectId>,roots:Seq<BoundJournal<'a,P>>) -> bool {
    exists|path:Seq<Set<ObjectId>>| path.len()>0 && path.first()==initial && path.last()==last &&
        #[trigger] prefix(steps,graph,path,roots,steps.len())
}

/// The source observed immediately before each successful walk recognized the
/// submitted commit as a commit object, including for historical entries.
pub(in super::super) open spec fn checked<'a,P:Ord,E,S:closure_walk::Source<ObjectId>>(
    steps:Seq<Selected<'a,P,E>>,states:Seq<S>,n:nat,
) -> bool {
    &&& states.len()==n+1 && n<=steps.len()
    &&& forall|i:int| 0<=i<=n ==> (#[trigger] states[i]).valid() && states[i].edges()==states.first().edges()
    &&& forall|i:int| 0<=i<n ==> (#[trigger] steps[i] matches Ok((r,_)) && states[i].commit(r.binding().3.commit))
}

pub(in super::super) open spec fn checked_walks<'a,P:Ord,E,S:closure_walk::Source<ObjectId>>(
    steps:Seq<Selected<'a,P,E>>,start:S,end:S,
) -> bool {
    exists|states:Seq<S>| states.len()>0 && states.first()==start && states.last()==end &&
        #[trigger] checked(steps,states,steps.len())
}

pub(in super::super) open spec fn stopped<'a,P:Ord,E,S:closure_walk::Source<ObjectId>>(
    steps:Seq<Selected<'a,P,E>>,graph:Map<ObjectId,Set<ObjectId>>,initial:Set<ObjectId>,error:Error<E,S::Error>,
) -> bool {
    exists|i:nat,path:Seq<Set<ObjectId>>,roots:Seq<BoundJournal<'a,P>>| i<steps.len() && path.len()==i+1 &&
        path.first()==initial && #[trigger] prefix(steps,graph,path,roots,i) &&
        match error {
            Error::Descriptor(e)=>steps[i as int]==Err(e),
            Error::Closure(e)=>steps[i as int] matches Ok((root,_)) &&
                exists|source:S| source.valid() && source.edges()==graph &&
                    #[trigger] closure_walk::rejected(source,path.last(),root.binding().3.commit,e),
        }
}

/// The descriptor iterator resolves principal names and checks overlap lazily.
/// A failed descriptor or closure returns without publishing its private queue.
pub(in super::super) fn prepare<'a,P:Ord,E,I:Iterator<Item=Selected<'a,P,E>>,S:closure_walk::Source<ObjectId>>(
    descriptors:I,source:&mut S,known:BTreeSet<ObjectId>,
) -> (out:Result<Prepared<'a,P>,Error<E,S::Error>>)
    requires descriptors.obeys_prophetic_iter_laws(),descriptors.decrease().is_some(),
        old(source).valid(),btree_set_inv(&known),obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
    ensures final(source).edges()==old(source).edges(),final(source).valid(),
        out matches Err(e) ==> stopped::<P,E,S>(descriptors.remaining(),old(source).edges(),known@,e),
        out.is_ok() ==> checked_walks(descriptors.remaining(),*old(source),*final(source)),
        out matches Ok((cache,_)) ==> btree_set_inv(&cache),
        out matches Ok((cache,_)) ==> (closure_walk::certified(old(source).edges(),known@)
            ==> closure_walk::certified(old(source).edges(),cache@)),
        out matches Ok((cache,roots)) ==> prepared(descriptors.remaining(),old(source).edges(),known@,cache@,roots@),
{
    let ghost steps=descriptors.remaining();
    let ghost graph=old(source).edges();
    let ghost initial=known@;
    let ghost mut states=seq![*source];
    assert(checked(steps,states,0));
    let ghost mut path=seq![known@];
    let ghost mut n:nat=0;
    let mut roots=Vec::new();
    let mut cache=known;
    let mut iter=descriptors;
    loop
        invariant n<=steps.len(),iter.remaining()==steps.skip(n as int),
            iter.obeys_prophetic_iter_laws(),iter.decrease().is_some(),
            graph==old(source).edges(),steps==descriptors.remaining(),initial==known@,
            checked(steps,states,n),states.first()==*old(source),states.last()==*source,
            path.len()==n+1,source.valid(),source.edges()==graph,btree_set_inv(&cache),
            obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
            path.first()==initial,path.last()==cache@,prefix(steps,graph,path,roots@,n),
            closure_walk::certified(graph,initial) ==> closure_walk::certified(graph,cache@),
        decreases iter.decrease()->0,
    {
        let Some(step)=iter.next() else {
            assert(n==steps.len());
            assert(prefix(steps,graph,path,roots@,steps.len()));
            assert(exists|w:Seq<Set<ObjectId>>| w.len()>0 && w.first()==known@ && w.last()==cache@ &&
                #[trigger] prefix(steps,graph,w,roots@,steps.len()));
            assert(prepared(steps,graph,initial,cache@,roots@));
            assert(checked(steps,states,steps.len()));
            assert(checked_walks(steps,*old(source),*source));
            return Ok((cache,roots));
        };
        let (root,historical)=match step {Ok(pair)=>pair,Err(e)=>{
            assert(steps[n as int]==Err(e));
            assert(stopped::<P,E,S>(steps,graph,initial,Error::Descriptor(e)));
            return Err(Error::Descriptor(e));
        }};
        let ghost before=roots@;
        let ghost cached=cache@;
        let ghost graph_source=*source;
        if let Err(error)=root.stage_replay(source,&mut cache,historical,&mut roots) {
            assert(steps[n as int]==Ok((root,historical)));
            assert(closure_walk::rejected(graph_source,path.last(),root.binding().3.commit,error));
            assert(stopped::<P,E,S>(steps,graph,initial,Error::Closure(error)));
            return Err(Error::Closure(error));
        }
        proof {
            assert(steps[n as int]==Ok((root,historical)));
            let next=path.push(cache@);
            assert(next.drop_last() =~= path);
            assert(next[n as int]==cached);
            if !historical {assert(roots@.drop_last() =~= before);}
            assert(prefix(steps,graph,next,roots@,n+1));
            let observed=states.push(*source);
            assert(observed.first()==states.first());
            assert forall|i:int| 0<=i<=n+1 implies (#[trigger] observed[i]).valid() && observed[i].edges()==graph by {
                if i<=n {assert(observed[i]==states[i]);}
            }
            assert forall|i:int| 0<=i<n+1 implies (#[trigger] steps[i] matches Ok((r,_)) && observed[i].commit(r.binding().3.commit)) by {
                assert(observed[i]==states[i]);
                if i==n {assert(states[i]==graph_source);}
            }
            assert(checked(steps,observed,n+1));
            states=observed;
            path=next;
            n=n+1;
            assert(iter.remaining() =~= steps.skip(n as int));
        };
    }
}

}
