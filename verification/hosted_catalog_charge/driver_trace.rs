//! Compose the production catalog visit transition across the checked driver.
use crate::{ObjectId,ContentName,catalog_leaf_reference as catalog,
    catalog_summary::{CatalogRoot,CatalogValidation,ValidatedRange}};
use catalog::ValidationDriver;
use std::collections::BTreeMap;
use vstd::{prelude::*,laws_cmp::{obeys_cmp,obeys_cmp_concrete_eq}};

verus! {

type Visit = catalog::ValidationVisit<CatalogRoot,catalog::BranchChildren>;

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

fn validate<Check>(root:CatalogRoot,check:Check)
    -> (out:Result<CatalogValidation,catalog::ValidationError<catalog::VisitError<u8>>>)
    where Check:Fn(CatalogRoot)->Result<catalog::CheckedEnter,u8> + Copy,
    requires obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
        forall|root:CatalogRoot| #[trigger] check.requires((root,)),
    ensures out matches Ok(validation) ==> validation.root == Some(root.object)
        && validation.summary == root.summary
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
                        stacks[i].last(),stacks[i].drop_last(),stacks[i+1],check),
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
                    stacks[i].last(),stacks[i].drop_last(),stacks[i+1],check) by {
                trace_keeps_check(stacks,states,i);
                let prior = &states[i];
                let next = &states[i+1];
                assert(catalog::accepted_visit(next,prior,stacks[i].last(),stacks[i].drop_last(),stacks[i+1]));
                let out = choose|out:Result<(),catalog::VisitError<u8>>| out is Ok
                    && #[trigger] next.step(prior,stacks[i].last(),stacks[i].drop_last(),stacks[i+1],out);
                assert(next.check == check);
            };
        }
    }
    out
}

}
