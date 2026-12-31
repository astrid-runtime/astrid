//! Connect validated descriptors to the exact journal bytes issued for their owners.
use super::*;
use crate::{closure_walk as walk,wal_root_history::{BoundJournal,batch,preparation}};
use std::collections::BTreeSet;

verus! {

spec fn current<'a,E>(steps:Seq<Result<(BoundJournal<'a,u64>,bool),E>>,n:nat) -> Seq<BoundJournal<'a,u64>>
    decreases n,
{
    if n==0 {Seq::empty()} else {
        let prior=current(steps,(n-1) as nat);
        match steps[n-1] {Ok((root,false))=>prior.push(root),_=>prior}
    }
}

/// Recover the roots actually submitted from the validation history. Both
/// historical and current roots must occur in the final validated cache.
proof fn summarize<'a,E>(steps:Seq<Result<(BoundJournal<'a,u64>,bool),E>>,graph:Map<ObjectId,Set<ObjectId>>,
    path:Seq<Set<ObjectId>>,roots:Seq<BoundJournal<'a,u64>>,n:nat)
    requires preparation::prefix(steps,graph,path,roots,n),
    ensures roots==current(steps,n),path.first().subset_of(path.last()),
        forall|i:int| 0<=i<n ==> (#[trigger] steps[i] matches Ok((root,_)) && path.last().contains(root.binding().3.commit)),
    decreases n,
{
    if n==0 {return;}
    let i=n-1;
    let (root,historical)=steps[i]->Ok_0;
    let before=path.drop_last();
    let prior=if historical {roots} else {roots.drop_last()};
    summarize(steps,graph,before,prior,(n-1) as nat);
    let id=root.binding().3.commit;
    let seen=choose|s:Set<ObjectId>| #[trigger] walk::closed(id,path[i],graph,s) && path[n as int]==path[i].union(s) &&
        forall|nodes:Set<ObjectId>| #[trigger] walk::closed(id,path[i],graph,nodes) ==> s.subset_of(nodes);
    assert(before.last()==path[i]);
    assert(before.first()==path.first());
    assert(path.last().contains(id));
    assert forall|j:int| 0<=j<n implies (#[trigger] steps[j] matches Ok((r,_)) && path.last().contains(r.binding().3.commit)) by {
        if j<i {assert(steps[j] matches Ok((r,_)) && before.last().contains(r.binding().3.commit));}
    }
    if !historical {assert(roots =~= prior.push(root));}
}

/// A cached commit still goes through the source's commit-kind check. After
/// that check, following more edges or reporting a cycle would contradict the
/// singleton closed set for a cached root.
pub(super) open spec fn readable<S:walk::Source<ObjectId>>(graph:Map<ObjectId,Set<ObjectId>>,id:ObjectId) -> bool {
    forall|s:S,e:S::Error| s.valid() && s.edges()==graph ==> ! #[trigger] s.root_failed(id,e)
}

pub(super) fn cached_pair<'a,S:walk::Source<ObjectId>>(objects:&mut S,known:BTreeSet<ObjectId>,
    older:BoundJournal<'a,u64>,active:BoundJournal<'a,u64>) -> (out:Vec<BoundJournal<'a,u64>>)
    requires old(objects).valid(),vstd::std_specs::btree::btree_set_inv(&known),
        obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        known@.contains(older.binding().3.commit),known@.contains(active.binding().3.commit),
        readable::<S>(old(objects).edges(),older.binding().3.commit),readable::<S>(old(objects).edges(),active.binding().3.commit),
    ensures out@==seq![active],
{
    let steps:Vec<Result<_,()>>=vec![Ok((older,true)),Ok((active,false))];
    let ghost graph=objects.edges();
    let prepared=preparation::prepare(steps.into_iter(),objects,known);
    match prepared {
        Ok((cache,roots))=>{
            let ghost path=choose|p:Seq<Set<ObjectId>>| p.len()>0 && p.first()==known@ && p.last()==cache@ &&
                #[trigger] preparation::prefix(steps@,graph,p,roots@,2);
            proof {summarize(steps@,graph,path,roots@,2);reveal_with_fuel(current,3);}
            assert(roots@ =~= seq![active]);
            roots
        },
        Err(e)=>{
            let ghost (i,path,roots)=choose|i:nat,p:Seq<Set<ObjectId>>,q:Seq<BoundJournal<'a,u64>>|
                i<2 && p.len()==i+1 && p.first()==known@ && #[trigger] preparation::prefix(steps@,graph,p,q,i) &&
                match e {
                    preparation::Error::Descriptor(err)=>steps@[i as int]==Err(err),
                    preparation::Error::Closure(err)=>steps@[i as int] matches Ok((r,_)) && exists|s:S|
                        s.valid() && s.edges()==graph && #[trigger] walk::rejected(s,p.last(),r.binding().3.commit,err),
                };
            proof {summarize(steps@,graph,path,roots,i);}
            let ghost (r,_)=steps@[i as int]->Ok_0;
            let ghost id=r.binding().3.commit;
            assert(i==0 || i==1);
            assert(path.last().contains(id));
            let ghost one=set![id];
            assert(walk::closed(id,path.last(),graph,one));
            if let preparation::Error::Closure(err)=e {
                let ghost s=choose|s:S| s.valid() && s.edges()==graph && #[trigger] walk::rejected(s,path.last(),id,err);
                match err {
                    walk::Failure::Root(f)=>{assert(!s.root_failed(id,f));},
                    walk::Failure::Source(k,_)=>{assert(one.contains(k));},
                    walk::Failure::Cycle(k)=>{assert(one.contains(k));},
                }
            }
            unreached()
        },
    }
}

enum Error<E,F,W> {Prepare(preparation::Error<E,F>),Write(QueueWriteError<W>)}

fn write<'a,E,S:walk::Source<ObjectId>,B:frame::BatchFile,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy>(
    steps:Vec<Result<(BoundJournal<'a,u64>,bool),E>>,objects:&mut S,known:BTreeSet<ObjectId>,
    history:&mut BTreeMap<u64,(crate::RootState,u64)>,scheme:Scheme,file:&mut B,hash:H,
    buffers:(Vec<u8>,Vec<ArenaLocation>),
) -> (out:Result<(BTreeSet<ObjectId>,Vec<ArenaLocation>),Error<E,S::Error,B::Error>>)
    requires old(objects).valid(),vstd::std_specs::btree::btree_set_inv(&known),
        obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),btree_map_inv(old(history)),
        old(file).image().len()<=u64::MAX,buffers.0.len()==0,buffers.1.len()==0,
        forall|n:u64,p:&[u8]| #[trigger] hash.requires((frame::ROOT_MAGIC,n,p)),
    ensures ({
        let graph=old(objects).edges();
        let roots=current(steps@,steps.len() as nat);
        let folded=batch::prefix(old(history)@,roots,roots.len(),scheme);
        &&& match out {
            Err(Error::Prepare(e))=>preparation::stopped::<u64,E,S>(steps@,graph,known@,e) &&
                final(history)@==old(history)@ && final(file).image()==old(file).image() && final(file).cursor()==old(file).cursor(),
            Err(Error::Write(_))=>final(history)@==folded.history,
            Ok((cache,rows))=>{
                &&& final(history)@==folded.history && folded.error.is_none() && rows.len()==folded.journals.len()
                &&& preparation::checked_walks(steps@,*old(objects),*final(objects))
                &&& known@.subset_of(cache@) && (walk::certified(graph,known@) ==> walk::certified(graph,cache@))
                &&& forall|i:int| 0<=i<steps.len() ==> (#[trigger] steps@[i] matches Ok((root,_)) && cache@.contains(root.binding().3.commit))
                &&& final(file).image().take(old(file).image().len() as int)==old(file).image()
                &&& forall|i:int| 0<=i<rows.len() ==> #[trigger] folded_journal(final(file).image(),
                    old(file).image().len() as int,rows@,i,folded.journals[i],hash,frame::ROOT_MAGIC,frame::FRAME_VERSION)
            },
        }
    }),
{
    let (cache,roots)=match preparation::prepare(steps.into_iter(),objects,known) {
        Ok(pair)=>pair,Err(e)=>return Err(Error::Prepare(e)),
    };
    proof {
        let path=choose|p:Seq<Set<ObjectId>>| p.len()>0 && p.first()==known@ && p.last()==cache@ &&
            #[trigger] preparation::prefix(steps@,old(objects).edges(),p,roots@,steps.len() as nat);
        summarize(steps@,old(objects).edges(),path,roots@,steps.len() as nat);
    }
    match write_queue(history,roots,scheme,file,hash,buffers) {
        Ok(rows)=>Ok((cache,rows)),Err(e)=>Err(Error::Write(e)),
    }
}

}
