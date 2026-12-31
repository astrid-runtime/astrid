//! Select one complete immutable KV projection for a captured component head.
use super::{ObjectId, checkpoint_totals::NodeTotals, overlay::OverlayMap};
use std::collections::BTreeMap;
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::{
    laws_cmp::{obeys_cmp, obeys_cmp_concrete_eq},
    std_specs::btree::btree_map_inv,
};

verus! {
#[derive(Debug)]
pub(super) struct Projection<B> {
    pub(super) head:Option<ObjectId>,
    pub(super) tree:Option<ObjectId>,
    pub(super) overlay:OverlayMap,
    pub(super) depth:u64,
    pub(super) delta_bytes:u64,
    pub(super) totals:NodeTotals,
    pub(super) boundary:Option<B>,
}

/// The projection fields used together by a native header's point reads.
pub(super) struct PointProjection<B> {
    pub(super) tree: Option<ObjectId>,
    pub(super) overlay: OverlayMap,
    pub(super) boundary: Option<B>,
}

impl<B: Copy> Projection<B> {
    pub(super) fn into_point_projection<Root: FnOnce(&B) -> Option<ObjectId>>(
        self, root: Root,
    ) -> (out: PointProjection<B>)
        requires self.boundary matches Some(certificate) ==> root.requires((&certificate,)),
        ensures out.tree == self.tree, out.overlay == self.overlay,
            match self.boundary {
                None => out.boundary.is_none(),
                Some(certificate) => exists|actual: Option<ObjectId>|
                    #[trigger] root.ensures((&certificate,), actual)
                    && out.boundary == if actual == self.tree { Some(certificate) } else { None },
            },
    {
        PointProjection {
            tree: self.tree,
            overlay: self.overlay,
            boundary: super::related_selection::checkpoint_certificate(self.tree, self.boundary, root),
        }
    }
}

impl<B> Projection<B> {
    fn matches(&self,id:ObjectId) -> (yes:bool)
        ensures yes == (self.head == Some(id)),
    { match self.head { Some(h) => h.same(&id),None => false } }
}

/// Rebind a retained projection only to the recovered component it describes.
pub(super) fn matches_handoff_head<B>(
    projection: &Projection<B>, live_head: Option<ObjectId>,
) -> (matches: bool)
    ensures matches == (projection.head == live_head),
{
    match live_head {
        Some(head) => projection.matches(head),
        None => projection.head.is_none(),
    }
}

pub(super) struct HandoffRefused;

/// Keep the exact sampled root with the component read from its owner graph.
pub(super) fn observe_handoff_root<P, B, E, Sample, Head>(
    owner: &P, projection: &Projection<B>, sample: Sample, head: Head,
) -> (out: Result<Option<super::RootState>, HandoffRefused>)
    where Sample: FnOnce(&P) -> Result<Option<super::RootState>, E>,
        Head: FnOnce(&P, super::RootState) -> Result<Option<ObjectId>, E>,
    requires sample.requires((owner,)),
        forall|root: super::RootState| #[trigger] sample.ensures((owner,), Ok(Some(root)))
            ==> head.requires((owner, root)),
    ensures match out {
        Ok(None) => sample.ensures((owner,), Ok(None))
            && projection.head.is_none() && projection.tree.is_none(),
        Ok(Some(root)) => sample.ensures((owner,), Ok(Some(root)))
            && head.ensures((owner, root), Ok(projection.head)),
        Err(_) => true,
    },
{
    let Ok(sampled) = sample(owner) else { return Err(HandoffRefused); };
    let live_head = match sampled {
        None if projection.tree.is_none() => None,
        None => return Err(HandoffRefused),
        Some(root) => {
            let Ok(component) = head(owner, root) else { return Err(HandoffRefused); };
            component
        },
    };
    if matches_handoff_head(projection, live_head) {
        Ok(sampled)
    } else {
        Err(HandoffRefused)
    }
}

impl<B:Copy> Projection<B> {
    pub(super) fn snapshot(&self) -> (out:Self)
        ensures out == *self,
    {
        Self {head:self.head,tree:self.tree,overlay:self.overlay.snapshot(),depth:self.depth,
            delta_bytes:self.delta_bytes,totals:self.totals,boundary:self.boundary}
    }
}

impl<B:Copy> Clone for Projection<B> {
    fn clone(&self) -> Self {self.snapshot()}
}

/// Start a validation cache with no owner projections.
pub(super) fn empty_table<P:Ord,B>() -> (out:BTreeMap<P,Projection<B>>)
    ensures btree_map_inv(&out),out@.is_empty(),
{
    BTreeMap::new()
}

/// Bind a checkpoint publication to the commit acknowledged by the engine.
pub(super) fn accepts_committed_checkpoint<B:Copy,Equal:FnOnce(&B,&B)->bool>(
    acknowledged:super::RootState, commit:ObjectId,
    projection:&Projection<B>, tree:Option<ObjectId>, certificate:B, equal:Equal,
) -> (accepted:bool)
    requires forall|a:&B,b:&B| #[trigger] equal.requires((a,b)),
        forall|a:&B,b:&B,result:bool| #[trigger] equal.ensures((a,b),result) ==> result == (*a == *b),
    ensures accepted == (acknowledged.commit==commit
        && projection.tree==tree && projection.boundary==Some(certificate)),
{
    acknowledged.commit.same(&commit)
        && accepts_checkpoint(projection,Some((tree,certificate)),equal)
}

/// A checkpoint validation may accompany only the projection it certified.
pub(super) fn accepts_checkpoint<B:Copy,Equal:FnOnce(&B,&B)->bool>(
    projection:&Projection<B>, checkpoint:Option<(Option<ObjectId>,B)>, equal:Equal,
) -> (accepted:bool)
    requires forall|a:&B,b:&B| #[trigger] equal.requires((a,b)),
        forall|a:&B,b:&B,result:bool| #[trigger] equal.ensures((a,b),result) ==> result == (*a == *b),
    ensures accepted == match checkpoint {
        None => true,
        Some((tree,certificate)) => projection.tree == tree && projection.boundary == Some(certificate),
    },
{
    let Some((tree,certificate)) = checkpoint else { return true; };
    let Some(boundary) = projection.boundary else { return false; };
    let same_tree = match (projection.tree,tree) {
        (Some(projected),Some(validated)) => projected.same(&validated),
        (None,None) => true,
        _ => false,
    };
    same_tree && equal(&boundary,&certificate)
}

/// Keep the projection guard while checking currency and acquiring the tree guard.
pub(super) fn checkpoint_guards<G,T,Current,Acquire>(
    projection_guard:Option<G>, current:Current, acquire_tree:Acquire,
) -> (out:Option<(G,T)>)
    where Current:FnOnce(&G)->bool, Acquire:FnOnce(&G)->Option<T>,
    requires projection_guard matches Some(guard) ==> current.requires((&guard,)),
        projection_guard matches Some(guard) ==>
            (current.ensures((&guard,),true) ==> acquire_tree.requires((&guard,))),
    ensures match out {
        Some((guard,tree)) => projection_guard==Some(guard) && current.ensures((&guard,),true)
            && acquire_tree.ensures((&guard,),Some(tree)),
        None => projection_guard.is_none() || (projection_guard matches Some(guard) &&
            (current.ensures((&guard,),false) ||
                (current.ensures((&guard,),true) && acquire_tree.ensures((&guard,),None)))),
    },
{
    let guard=projection_guard?;
    if !current(&guard) { return None; }
    let tree=acquire_tree(&guard)?;
    Some((guard,tree))
}

/// Install the projection under the owner selected by the publisher.
pub(super) fn install<P:Ord,B>(
    map: &mut BTreeMap<P,Projection<B>>, owner: P, projection: Projection<B>,
) -> (previous:Option<Projection<B>>)
    requires btree_map_inv(old(map)), obeys_cmp::<P>(), obeys_cmp_concrete_eq::<P>(),
    ensures btree_map_inv(final(map)),
        final(map)@ == old(map)@.insert(owner,projection),
        previous == old(map)@.get(owner),
{
    map.insert(owner,projection)
}

/// Remove only the selected owner's projection while the caller holds the table guard.
pub(super) fn forget<P:Ord,B>(map:&mut BTreeMap<P,Projection<B>>,owner:&P)
    requires btree_map_inv(old(map)),obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),
    ensures btree_map_inv(final(map)), final(map)@ == old(map)@.remove(*owner),
{
    map.remove(owner);
}

pub(super) fn capture<P:Ord,B:Copy>(map:&BTreeMap<P,Projection<B>>,owner:&P) -> (out:Option<Projection<B>>)
    requires btree_map_inv(map),obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),
    ensures out == map@.get(*owner),
{
    Some(map.get(owner)?.snapshot())
}

pub(super) fn current<P:Ord,B:Copy>(map:&BTreeMap<P,Projection<B>>,owner:&P,id:ObjectId)
    -> (out:Option<Projection<B>>)
    requires btree_map_inv(map),obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),
    ensures out == if map@.contains_key(*owner) && map@[*owner].head == Some(id) {
        Some(map@[*owner])
    } else { None },
{
    let item = map.get(owner)?;
    if item.matches(id) {Some(item.snapshot())} else {None}
}

pub(super) open spec fn at_component<P,G,T,E,L,Z,D>(owner:&P,root:super::RootState,graph:L,empty:Z,resolve:D,g:G,t:T) -> bool
    where L:FnOnce(&P,super::RootState)->Result<(G,Option<ObjectId>),E>,
        Z:FnOnce()->T,D:FnOnce(&P,ObjectId)->Result<T,E>,
{
    (graph.ensures((owner,root),Ok((g,None))) && empty.ensures((),t)) ||
    exists|id:ObjectId| #[trigger] graph.ensures((owner,root),Ok((g,Some(id)))) &&
        #[trigger] resolve.ensures((owner,id),Ok(t))
}

/// Select the projection using the component in this owner's captured graph.
pub(super) fn read_root<P,G,T,E,L,Z,D>(owner:&P,root:super::RootState,graph:L,empty:Z,resolve:D)
    -> (out:Result<(G,T),E>)
    where L:FnOnce(&P,super::RootState)->Result<(G,Option<ObjectId>),E>,
        Z:FnOnce()->T,D:FnOnce(&P,ObjectId)->Result<T,E>,
    requires graph.requires((owner,root)),empty.requires(()),
        forall|g:G,id:ObjectId| #[trigger] graph.ensures((owner,root),Ok((g,Some(id)))) ==> resolve.requires((owner,id)),
    ensures out matches Ok((g,t)) ==> at_component(owner,root,graph,empty,resolve,g,t),
        out matches Err(e) ==> graph.ensures((owner,root),Err(e)) ||
            exists|g:G,id:ObjectId| #[trigger] graph.ensures((owner,root),Ok((g,Some(id)))) &&
                resolve.ensures((owner,id),Err(e)),
{
    let (g,component)=graph(owner,root)?;
    let t=match component {
        Some(id)=>{
            assert(graph.ensures((owner,root),Ok((g,Some(id)))));
            resolve(owner,id)?
        },
        None=>empty(),
    };
    assert(at_component(owner,root,graph,empty,resolve,g,t));
    Ok((g,t))
}

type RootProjection<G,B,C> = (G,(Projection<B>,Option<C>));

/// Resolve the selected owner's component against the memo pinned for this read.
pub(super) fn read_root_with_memo<P,G,B,C,E,L,Z,D>(
    owner:&P,root:super::RootState,captured:Option<Projection<B>>,graph:L,empty:Z,resolve:D,
) -> (out:Result<RootProjection<G,B,C>,E>)
    where L:FnOnce(&P,super::RootState)->Result<(G,Option<ObjectId>),E>,
        Z:FnOnce()->(Projection<B>,Option<C>),
        D:FnOnce(&P,ObjectId,Option<Projection<B>>)->Result<(Projection<B>,Option<C>),E>,
    requires graph.requires((owner,root)),empty.requires(()),
        forall|g:G,id:ObjectId| #[trigger] graph.ensures((owner,root),Ok((g,Some(id))))
            ==> resolve.requires((owner,id,captured)),
        forall|p:Projection<B>,c:Option<C>| #[trigger] empty.ensures((),(p,c)) ==> p.head.is_none(),
        forall|id:ObjectId,p:Projection<B>,c:Option<C>|
            #[trigger] resolve.ensures((owner,id,captured),Ok((p,c))) ==> p.head == Some(id),
    ensures match out {
        Ok((g,(p,c))) => graph.ensures((owner,root),Ok((g,p.head))) && match p.head {
            None => empty.ensures((),(p,c)),
            Some(id) => resolve.ensures((owner,id,captured),Ok((p,c))),
        },
        Err(error) => graph.ensures((owner,root),Err(error))
            || exists|g:G,id:ObjectId| #[trigger] graph.ensures((owner,root),Ok((g,Some(id))))
                && resolve.ensures((owner,id,captured),Err(error)),
    },
{
    let decode = |principal:&P,id:ObjectId| -> (out:Result<(Projection<B>,Option<C>),E>)
        requires resolve.requires((principal,id,captured)),
        ensures resolve.ensures((principal,id,captured),out),
    { resolve(principal,id,captured) };
    let out = read_root(owner,root,graph,empty,decode);
    proof {
        if let Ok((g,(p,c))) = &out {
            assert(at_component(owner,root,graph,empty,decode,*g,(*p,*c)));
            if !(graph.ensures((owner,root),Ok((*g,None))) && empty.ensures((),(*p,*c))) {
                let id = choose|id:ObjectId| #[trigger] graph.ensures((owner,root),Ok((*g,Some(id))))
                    && #[trigger] decode.ensures((owner,id),Ok((*p,*c)));
                assert(resolve.ensures((owner,id,captured),Ok((*p,*c))));
            }
        } else if let Err(error) = &out {
            if !graph.ensures((owner,root),Err(*error)) {
                let (g,id) = choose|g:G,id:ObjectId| #[trigger] graph.ensures((owner,root),Ok((g,Some(id))))
                    && decode.ensures((owner,id),Err(*error));
                assert(resolve.ensures((owner,id,captured),Err(*error)));
            }
        }
    }
    out
}

/// Prefer the already captured projection, then query the current owner memo,
/// then decode the addressed component. Only decoding produces a certificate.
pub(super) fn resolve<P,B,C,E,L,D,M>(owner:&P,id:ObjectId,captured:Option<Projection<B>>,lookup:L,decode:D,mismatch:M)
    -> (out:Result<(Projection<B>,Option<C>),E>)
    where L:FnOnce(&P,ObjectId)->Option<Projection<B>>,D:FnOnce(&P,ObjectId)->Result<(Projection<B>,C),E>,
        M:FnOnce(ObjectId)->E,
    requires lookup.requires((owner,id)),decode.requires((owner,id)),mismatch.requires((id,)),
        forall|m:Projection<B>| #[trigger] lookup.ensures((owner,id),Some(m)) ==> m.head == Some(id),
    ensures if captured matches Some(p) && p.head == Some(id) { out == Ok((captured.unwrap(),None)) }
        else { match out {
            Ok((p,None)) => p.head == Some(id) && lookup.ensures((owner,id),Some(p)),
            Ok((p,Some(c))) => p.head == Some(id) && lookup.ensures((owner,id),None) && decode.ensures((owner,id),Ok((p,c))),
            Err(e) => lookup.ensures((owner,id),None) && (decode.ensures((owner,id),Err(e))
                || exists|p:Projection<B>,c:C| #[trigger] decode.ensures((owner,id),Ok((p,c)))
                    && p.head != Some(id) && mismatch.ensures((id,),e)),
        } },
{
    match captured { Some(p) if p.matches(id) => return Ok((p,None)),_ => {} }
    if let Some(p) = lookup(owner,id) { return Ok((p,None)); }
    let (p,c) = decode(owner,id)?;
    if !p.matches(id) {
        assert(decode.ensures((owner,id),Ok((p,c))));
        return Err(mismatch(id));
    }
    Ok((p,Some(c)))
}
}
