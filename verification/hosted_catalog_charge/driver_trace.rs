//! Compose the production catalog visit transition across the checked driver.
use crate::{ObjectId,ContentName,catalog_leaf_reference as catalog,
    catalog_summary::{CatalogRoot,CatalogValidation,ValidatedRange}};
use catalog::ValidationDriver;
use vstd::{prelude::*,laws_cmp::{obeys_cmp,obeys_cmp_concrete_eq}};

verus! {

pub(super) type Visit = catalog::ValidationVisit<CatalogRoot,catalog::BranchChildren>;

use catalog::EntryDriver;

proof fn trace_keeps_check<Check>(
    stacks:Seq<Seq<Visit>>,states:Seq<EntryDriver<Check>>,i:int,
)
    where Check:Fn(CatalogRoot)->Result<catalog::CheckedEnter,u8> + Copy,
    requires catalog::accepted_visits(stacks,states), 0 <= i < states.len(),
    ensures states[i].check == states[0].check,
    decreases i,
{
    if i > 0 {
        trace_keeps_check(stacks,states,i-1);
        let prior = &states[i-1];
        let next = &states[i];
        assert(catalog::accepted_visit(next,prior,stacks[i-1].last(),stacks[i-1].drop_last(),stacks[i]));
        let out = choose|out:Result<(),catalog::VisitError<u8>>| out is Ok
            && #[trigger] next.step(prior,stacks[i-1].last(),stacks[i-1].drop_last(),stacks[i],out);
        assert(next.check == prior.check);
    }
}

// Preserve the read witness alongside the exact work scheduled by the driver.
pub(super) open spec fn admitted_visit(
    prior:&catalog::CatalogState,next:&catalog::CatalogState,visit:Visit,pending:Seq<Visit>,after:Seq<Visit>,
    admitted:spec_fn(CatalogRoot,catalog::CheckedEnter)->bool,
) -> bool {
    match visit {
        Visit::Exit(..) => true,
        Visit::Enter(root,_) =>
            (exists|range:ValidatedRange<ContentName>|
                #[trigger] admitted(root,catalog::CheckedEnter::Leaf(range)) && after == pending
                && next.results() == prior.results().insert(root.object,range))
            || (exists|left:CatalogRoot,right:CatalogRoot,bit:u64|
                #[trigger] admitted(root,catalog::CheckedEnter::Branch((left,right,bit)))
                && after == pending.push(Visit::Exit(root.object,(left,right,bit)))
                    .push(Visit::Enter(right,Some(bit))).push(Visit::Enter(left,Some(bit)))),
    }
}

proof fn prove_admitted_visit<Check>(
    prior:&EntryDriver<Check>,next:&EntryDriver<Check>,visit:Visit,
    pending:Seq<Visit>,after:Seq<Visit>,
    admitted:spec_fn(CatalogRoot,catalog::CheckedEnter)->bool,
)
    where Check:Fn(CatalogRoot)->Result<catalog::CheckedEnter,u8> + Copy,
    requires catalog::catalog_visit_effect(&prior.state,&next.state,visit,pending,after,prior.check),
        forall|root:CatalogRoot,action:catalog::CheckedEnter|
            #[trigger] prior.check.ensures((root,),Ok(action)) ==> admitted(root,action),
    ensures admitted_visit(&prior.state,&next.state,visit,pending,after,admitted),
{
    if let Visit::Enter(root,_) = visit {
        if after == pending {
            assert(after.len() != pending.len() + 3);
            let range = choose|range:ValidatedRange<ContentName>|
                #[trigger] prior.check.ensures((root,),Ok(catalog::CheckedEnter::Leaf(range)))
                && next.state.results() == prior.state.results().insert(root.object,range)
                && after == pending;
            assert(admitted(root,catalog::CheckedEnter::Leaf(range)));
        } else {
            let (left,right,bit) = choose|left:CatalogRoot,right:CatalogRoot,bit:u64|
                #[trigger] prior.check.ensures((root,),Ok(catalog::CheckedEnter::Branch((left,right,bit))))
                && after == pending.push(Visit::Exit(root.object,(left,right,bit)))
                    .push(Visit::Enter(right,Some(bit))).push(Visit::Enter(left,Some(bit)));
            assert(admitted(root,catalog::CheckedEnter::Branch((left,right,bit))));
        }
    }
}

pub(super) open spec fn admitted_trace(
    root:CatalogRoot,stacks:Seq<Seq<Visit>>,states:Seq<catalog::CatalogState>,
    admitted:spec_fn(CatalogRoot,catalog::CheckedEnter)->bool,
) -> bool {
    stacks.len() == states.len() && stacks.len() > 0
    && stacks[0] == seq![Visit::Enter(root,None)] && stacks.last().len() == 0
    && forall|i:int| 0 <= i && i + 1 < stacks.len() ==>
        admitted_visit(&(#[trigger] states[i]),&states[i+1],
            stacks[i].last(),stacks[i].drop_last(),stacks[i+1],admitted)
}

pub(super) fn validate<Check>(root:CatalogRoot,check:Check,
    Ghost(admitted):Ghost<spec_fn(CatalogRoot,catalog::CheckedEnter)->bool>,
)
    -> (out:Result<CatalogValidation,catalog::ValidationError<catalog::VisitError<u8>>>)
    where Check:Fn(CatalogRoot)->Result<catalog::CheckedEnter,u8> + Copy,
    requires obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
        forall|root:CatalogRoot| #[trigger] check.requires((root,)),
        forall|root:CatalogRoot,action:catalog::CheckedEnter|
            #[trigger] check.ensures((root,),Ok(action)) ==> admitted(root,action),
    ensures out matches Ok(validation) ==> validation.root == Some(root.object)
        && validation.summary == root.summary
        && (exists|stacks:Seq<Seq<Visit>>,states:Seq<catalog::CatalogState>|
            #[trigger] admitted_trace(root,stacks,states,admitted))
        && exists|initial:EntryDriver<Check>,finished:EntryDriver<Check>|
            #[trigger] catalog::accepted_root(root,initial,finished)
            && initial.check == check && initial.state.seen() == Set::<ObjectId>::empty()
            && initial.state.results() == Map::<ObjectId,ValidatedRange<ContentName>>::empty()
            && exists|stacks:Seq<Seq<Visit>>, states:Seq<EntryDriver<Check>>|
                #[trigger] catalog::accepted_visits(stacks,states)
                && stacks[0] == seq![Visit::Enter(root,None)] && stacks.last().len() == 0
                && states[0] == initial && states.last() == finished
                && forall|i:int| 0 <= i && i + 1 < stacks.len() ==>
                    (#[trigger] states[i]).check == check
                    && catalog::catalog_visit_effect(&states[i].state,&states[i+1].state,
                        stacks[i].last(),stacks[i].drop_last(),stacks[i+1],check)
                    && admitted_visit(&states[i].state,&states[i+1].state,stacks[i].last(),stacks[i].drop_last(),stacks[i+1],admitted),
{
    let initial = EntryDriver { state:catalog::CatalogState::new(), check };
    let ghost start = initial;
    let out = catalog::validate_from_driver(root,initial);
    proof {
        if out is Ok {
            let end = choose|end:EntryDriver<Check>| #[trigger] catalog::accepted_root(root,start,end);
            let (stacks,states) = choose|stacks:Seq<Seq<Visit>>,states:Seq<EntryDriver<Check>>|
                #[trigger] catalog::accepted_visits(stacks,states)
                && stacks[0] == seq![Visit::Enter(root,None)] && stacks.last().len() == 0
                && states[0] == start && states.last() == end;
            assert forall|i:int| 0 <= i && i + 1 < stacks.len() implies
                (#[trigger] states[i]).check == check
                && catalog::catalog_visit_effect(&states[i].state,&states[i+1].state,
                    stacks[i].last(),stacks[i].drop_last(),stacks[i+1],check)
                && admitted_visit(&states[i].state,&states[i+1].state,stacks[i].last(),stacks[i].drop_last(),stacks[i+1],admitted) by {
                trace_keeps_check(stacks,states,i);
                let prior = &states[i];
                let next = &states[i+1];
                assert(catalog::accepted_visit(next,prior,stacks[i].last(),stacks[i].drop_last(),stacks[i+1]));
                let out = choose|out:Result<(),catalog::VisitError<u8>>| out is Ok
                    && #[trigger] next.step(prior,stacks[i].last(),stacks[i].drop_last(),stacks[i+1],out);
                assert(next.check == check);
                prove_admitted_visit(prior,next,stacks[i].last(),stacks[i].drop_last(),stacks[i+1],admitted);
            };
            let projected = Seq::new(states.len(), |i:int| states[i].state);
            assert forall|i:int| 0 <= i && i + 1 < stacks.len() implies
                admitted_visit(&(#[trigger] projected[i]),&projected[i+1],
                    stacks[i].last(),stacks[i].drop_last(),stacks[i+1],admitted) by {
                assert(projected[i] == states[i].state);
                assert(projected[i+1] == states[i+1].state);
            };
            assert(admitted_trace(root,stacks,projected,admitted));
        }
    }
    out
}

}
