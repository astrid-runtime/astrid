//! An immutable overlay snapshot shares its exact root with every reader.
use super::{
    ObjectId, batch, checkpoint_totals::NodeTotals, checkpoint_value::ValueSlot,
    delta_mutation::Mutation, traversal::Node,
};
use std::sync::Arc;
use vstd::prelude::*;

verus! {
#[derive(Debug,Default)]
pub(crate) struct OverlayMap {
    pub(super) root:Option<Arc<Node>>,
}

impl OverlayMap {
    pub(crate) open spec fn ordered_snapshot(&self) -> bool { super::traversal::ordered(self.root) }

    pub(crate) open spec fn is_empty_snapshot(&self) -> bool { self.root.is_none() }

    pub(crate) fn empty() -> (out:Self)
        ensures out.is_empty_snapshot(),
    { Self {root:None} }

    pub(crate) open spec fn value_at(&self, key: Seq<u8>) -> Option<Option<Vec<u8>>> {
        super::traversal::lookup_spec(self.root, key)
    }

    pub(crate) fn get(&self, key: &[u8]) -> (out: Option<&Option<Vec<u8>>>)
        ensures super::traversal::deref_option(out) == self.value_at(key@),
    {
        super::traversal::lookup(self.root.as_ref(), key)
    }

    pub(crate) open spec fn presence(&self,key:Seq<u8>) -> Option<bool> {batch::presence(self.root,key)}

    /// A complete addressed batch joins both overlay roots and their totals.
    pub(crate) open spec fn recovered_batch<C,E,L:Fn(C,Option<ObjectId>,&Vec<u8>)->Result<(C,Option<Vec<u8>>),E>,
        V:Fn(C,&ValueSlot)->Result<(C,Vec<u8>),E>>(
        &self,initial:(C,NodeTotals),tree:Option<ObjectId>,id:ObjectId,rows:Seq<Mutation>,lookup:L,value:V,
        next:(C,Self,NodeTotals),
    ) -> bool {
        exists|history:Seq<batch::State<C>>|
            #[trigger] batch::history((initial.0,self.root,initial.1),tree,id,rows,lookup,value,history)
            && history.len() == rows.len()+1 && history.last() == (next.0,next.1.root,next.2)
    }

    pub(crate) proof fn preserves_untouched_value<C,E,L,V>(
        &self,initial:(C,NodeTotals),tree:Option<ObjectId>,id:ObjectId,
        rows:Seq<Mutation>,lookup:L,value:V,next:(C,Self,NodeTotals),key:Seq<u8>,
    )
        where L:Fn(C,Option<ObjectId>,&Vec<u8>)->Result<(C,Option<Vec<u8>>),E>,
            V:Fn(C,&ValueSlot)->Result<(C,Vec<u8>),E>,
        requires self.recovered_batch(initial,tree,id,rows,lookup,value,next),
            forall|i:int| 0<=i<rows.len() ==> (#[trigger] rows[i]).key@!=key,
        ensures next.1.value_at(key)==self.value_at(key),
    {
        let h=choose|h:Seq<batch::State<C>>|
            #[trigger] batch::history((initial.0,self.root,initial.1),tree,id,rows,lookup,value,h)
            && h.len()==rows.len()+1 && h.last()==(next.0,next.1.root,next.2);
        batch::untouched_value((initial.0,self.root,initial.1),tree,id,rows,lookup,value,h,rows.len(),key);
        assert(h[rows.len() as int]==h.last());
    }

    /// A complete batch whose accounting is stated directly over its byte sources.
    pub(crate) open spec fn accounted_batch<C>(
        &self,initial:(C,NodeTotals),tree:Option<ObjectId>,rows:Seq<Mutation>,next:(C,Self,NodeTotals),
        checkpoint:spec_fn(Option<ObjectId>,Seq<u8>,Option<Vec<u8>>)->bool,
        replacement:spec_fn(ValueSlot,Vec<u8>)->bool,
    ) -> bool {
        exists|history:Seq<batch::State<C>>|
            history.len() == rows.len()+1
            && history[0] == (initial.0,self.root,initial.1)
            && history.last() == (next.0,next.1.root,next.2)
            && (forall|i:int| 0 <= i < rows.len() ==>
                batch::accounted(#[trigger] history[i],tree,&rows[i],history[i+1],checkpoint,replacement))
    }

    pub(crate) proof fn account_recovered_batch<C,E,L,V>(
        &self,initial:(C,NodeTotals),tree:Option<ObjectId>,id:ObjectId,rows:Seq<Mutation>,lookup:L,value:V,
        next:(C,Self,NodeTotals),
        checkpoint:spec_fn(Option<ObjectId>,Seq<u8>,Option<Vec<u8>>)->bool,
        replacement:spec_fn(ValueSlot,Vec<u8>)->bool,
    )
        where L:Fn(C,Option<ObjectId>,&Vec<u8>)->Result<(C,Option<Vec<u8>>),E>,
            V:Fn(C,&ValueSlot)->Result<(C,Vec<u8>),E>,
        requires self.recovered_batch(initial,tree,id,rows,lookup,value,next),
            forall|c:C,t:Option<ObjectId>,key:&Vec<u8>,state:C,bytes:Option<Vec<u8>>|
                #[trigger] lookup.ensures((c,t,key),Ok((state,bytes))) ==> checkpoint(t,key@,bytes),
            forall|c:C,slot:&ValueSlot,state:C,bytes:Vec<u8>|
                #[trigger] value.ensures((c,slot),Ok((state,bytes))) ==> replacement(*slot,bytes),
        ensures self.accounted_batch(initial,tree,rows,next,checkpoint,replacement),
    {
        let history = choose|history:Seq<batch::State<C>>|
            #[trigger] batch::history((initial.0,self.root,initial.1),tree,id,rows,lookup,value,history)
            && history.len() == rows.len()+1 && history.last() == (next.0,next.1.root,next.2);
        assert forall|i:int| 0 <= i < rows.len() implies
            batch::accounted(#[trigger] history[i],tree,&rows[i],history[i+1],checkpoint,replacement) by {
            batch::account_transition(history[i],tree,id,&rows[i],lookup,value,history[i+1],checkpoint,replacement);
        }
    }

    pub(crate) proof fn accounted_batch_untouched<C>(
        &self, initial:(C,NodeTotals), tree:Option<ObjectId>, rows:Seq<Mutation>,
        next:(C,Self,NodeTotals), checkpoint:spec_fn(Option<ObjectId>,Seq<u8>,Option<Vec<u8>>)->bool,
        replacement:spec_fn(ValueSlot,Vec<u8>)->bool, key:Seq<u8>,
    )
        requires self.accounted_batch(initial,tree,rows,next,checkpoint,replacement),
            forall|i:int| 0<=i<rows.len() ==> (#[trigger] rows[i]).key@!=key,
        ensures next.1.value_at(key)==self.value_at(key),
    {
        let h=choose|history:Seq<batch::State<C>>|
            history.len()==rows.len()+1 && history[0]==(initial.0,self.root,initial.1)
            && history.last()==(next.0,next.1.root,next.2)
            && (forall|i:int| 0<=i<rows.len() ==>
                batch::accounted(#[trigger] history[i],tree,&rows[i],history[i+1],checkpoint,replacement));
        batch::accounted_untouched(tree,rows,h,checkpoint,replacement,key,rows.len());
        assert(h[rows.len() as int]==h.last());
    }

    /// Recover the exact inline bytes contributed by the last row at a key.
    pub(crate) proof fn accounted_batch_last_inline<C>(
        &self, initial:(C,NodeTotals), tree:Option<ObjectId>, rows:Seq<Mutation>,
        next:(C,Self,NodeTotals), checkpoint:spec_fn(Option<ObjectId>,Seq<u8>,Option<Vec<u8>>)->bool,
        replacement:spec_fn(ValueSlot,Vec<u8>)->bool, key:Seq<u8>, last:int,
    )
        requires self.accounted_batch(initial,tree,rows,next,checkpoint,replacement),
            0<=last<rows.len(), rows[last].key@==key,
            forall|i:int| last<i<rows.len() ==> (#[trigger] rows[i]).key@!=key,
            rows[last].value matches Some(slot) ==> slot is Inline
                && forall|bytes:Vec<u8>| #[trigger] replacement(slot,bytes)
                    ==> bytes@==slot->Inline_0@,
        ensures next.1.value_at(key) matches Some(slot) && match rows[last].value {
            None => slot.is_none(),
            Some(value) => slot matches Some(bytes) && bytes@==value->Inline_0@,
        },
    {
        let h=choose|history:Seq<batch::State<C>>|
            history.len()==rows.len()+1 && history[0]==(initial.0,self.root,initial.1)
            && history.last()==(next.0,next.1.root,next.2)
            && (forall|i:int| 0<=i<rows.len() ==>
                batch::accounted(#[trigger] history[i],tree,&rows[i],history[i+1],checkpoint,replacement));
        batch::last_inline_value(tree,rows,h,checkpoint,replacement,key,last,rows.len());
        assert(h[rows.len() as int]==h.last());
    }

    pub(crate) fn recover<C,E,L:Fn(C,Option<ObjectId>,&Vec<u8>)->Result<(C,Option<Vec<u8>>),E>+Copy,
        V:Fn(C,&ValueSlot)->Result<(C,Vec<u8>),E>+Copy>(self,initial:(C,NodeTotals),tree:Option<ObjectId>,id:ObjectId,
        rows:&[Mutation],lookup:L,value:V) -> (out:Result<(C,Self,NodeTotals),batch::Failure<E>>)
        requires self.ordered_snapshot(),forall|c:C,t:Option<ObjectId>,k:&Vec<u8>| #[trigger] lookup.requires((c,t,k)),
            forall|c:C,v:&ValueSlot| #[trigger] value.requires((c,v)),
        ensures out matches Ok((c,o,n)) ==> o.ordered_snapshot() && forall|k:Seq<u8>| #[trigger] o.presence(k) ==
            batch::after_rows(rows@,rows.len() as nat,k,self.presence(k)),
            exists|h:Seq<batch::State<C>>| #[trigger] batch::history((initial.0,self.root,initial.1),tree,id,rows@,lookup,value,h) &&
                match out {
                    Ok((c,o,n)) => h.len()==rows.len()+1 && h.last()==(c,o.root,n),
                    Err((i,e)) => i<rows.len() && h.len()==i+1 && batch::transition(h.last(),tree,id,&rows@[i as int],lookup,value,Err(e)),
                },
    {
        hide(batch::after_rows);
        hide(batch::history);
        hide(batch::transition);
        hide(batch::presence);
        hide(super::traversal::ordered);
        let (c,root,n)=batch::run((initial.0,self.root,initial.1),tree,id,rows,lookup,value)?;
        Ok((c,Self {root},n))
    }

    pub(crate) fn snapshot(&self) -> (out:Self)
        ensures out == *self,
    {
        let root = match &self.root {Some(n) => {let shared = Arc::clone(n); assert(shared == *n); Some(shared)},None => None};
        Self {root}
    }
}

impl Clone for OverlayMap {
    fn clone(&self) -> Self {self.snapshot()}
}
}
