//! Exact ordered visitation of a validated paged-index leaf.
use super::page_range_intersects;
#[cfg(verus_keep_ghost)]
use super::ranges_intersect;
use vstd::prelude::*;

verus! {
/// Track the leaf prefix visited in order. A successful scan reaches every
/// intersecting entry and propagates the first visitor error.
pub(crate) trait LeafRangeVisitor<T> {
    type Error;
    spec fn visited(&self) -> Seq<T>;
    fn visit(&mut self,entry:T) -> Result<(),Self::Error>
        ensures final(self).visited()==old(self).visited().push(entry);
}

pub(crate) fn visit_leaf_range<T:Copy,V:LeafRangeVisitor<T>,Bounds>(
    entries:&[T],start:u64,end:u64,bounds:Bounds,visitor:&mut V,
) -> (out:Result<(),V::Error>)
    where Bounds:Fn(&T)->(u64,u64),
    requires forall|entry:&T| #[trigger] bounds.requires((entry,)),
    ensures out.is_ok() ==> exists|ranges:Seq<(u64,u64)>|
        ranges.len()==entries.len()
        && (forall|i:int| 0<=i<entries.len() ==> bounds.ensures((&entries@[i],),#[trigger] ranges[i]))
        && final(visitor).visited()==old(visitor).visited()
            + Seq::new(ranges.len(),|j:int| (entries@[j],ranges[j])).filter(|item:(T,(u64,u64))|
                ranges_intersect(item.1.0,item.1.1,start,end)).map_values(|item:(T,(u64,u64))| item.0),
{
    let mut i=0usize;
    let ghost ranges=Seq::<(u64,u64)>::empty();
    while i<entries.len()
        invariant i<=entries.len(), ranges.len()==i,
            forall|entry:&T| #[trigger] bounds.requires((entry,)),
            forall|j:int| 0<=j<i ==> bounds.ensures((&entries@[j],),#[trigger] ranges[j]),
            visitor.visited()==old(visitor).visited()
                + Seq::new(ranges.len(),|j:int| (entries@[j],ranges[j])).filter(|item:(T,(u64,u64))|
                    ranges_intersect(item.1.0,item.1.1,start,end)).map_values(|item:(T,(u64,u64))| item.0),
        decreases entries.len()-i,
    {
        let item=entries[i];
        let span=bounds(&entries[i]);
        let ghost prior=ranges;
        proof { ranges=ranges.push(span); }
        if page_range_intersects(span.0,span.1,start,end) {
            visitor.visit(item)?;
        }
        proof {
            let prefix=Seq::new(prior.len(),|j:int| (entries@[j],prior[j]));
            let extended=Seq::new(ranges.len(),|j:int| (entries@[j],ranges[j]));
            assert(extended =~= prefix.push((item,span)));
            assert(extended.drop_last() =~= prefix);
            assert(extended.last()==(item,span));
            let keep=|value:(T,(u64,u64))| ranges_intersect(value.1.0,value.1.1,start,end);
            let item_of=|value:(T,(u64,u64))| value.0;
            reveal_with_fuel(Seq::<_>::filter,2);
            assert(extended.filter(keep)==if keep((item,span)) {
                prefix.filter(keep).push((item,span))
            } else { prefix.filter(keep) });
            if keep((item,span)) {
                assert(prefix.filter(keep).push((item,span)).map_values(item_of)
                    =~= prefix.filter(keep).map_values(item_of).push(item));
                assert((old(visitor).visited()+prefix.filter(keep).map_values(item_of)).push(item)
                    =~= old(visitor).visited()+prefix.filter(keep).map_values(item_of).push(item));
            }
        }
        i=i.saturating_add(1);
    }
    Ok(())
}

/// Dispatch each child once, in the decoded branch's stored order.
pub(crate) fn visit_branch_children<T:Copy,V:LeafRangeVisitor<T>>(
    children:&[T],visitor:&mut V,
) -> (out:Result<(),V::Error>)
    ensures out.is_ok() ==> final(visitor).visited()==old(visitor).visited()+children@,
{
    let mut index=0usize;
    while index<children.len()
        invariant index<=children.len(),
            visitor.visited()==old(visitor).visited()+children@.take(index as int),
        decreases children.len()-index,
    {
        let child=children[index];
        visitor.visit(child)?;
        assert(children@.take(index as int+1) =~= children@.take(index as int).push(child));
        assert((old(visitor).visited()+children@.take(index as int)).push(child)
            =~= old(visitor).visited()+children@.take(index as int).push(child));
        index=index.saturating_add(1);
    }
    assert(children@.take(index as int) =~= children@);
    Ok(())
}

}
