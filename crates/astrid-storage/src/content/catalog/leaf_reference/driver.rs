//! Shared catalog traversal driver.
use super::super::summary::CatalogRoot;
use super::ObjectId;
#[cfg(verus_keep_ghost)]
use super::catalog_visit_effect;
use super::{
    BranchChildren, CatalogDriver, CatalogState, CatalogVisit, CheckedEnter, Range,
    ValidationDriver, VisitError, apply_catalog_visit,
};
use vstd::prelude::*;

verus! {
pub(in super::super) struct EntryDriver<Check> {
    pub(crate) state:CatalogState,
    pub(crate) check:Check,
}

impl<Check,E> ValidationDriver<CatalogRoot,BranchChildren> for EntryDriver<Check>
    where Check:Fn(CatalogRoot)->Result<CheckedEnter,E> + Copy,
{
    type Error = VisitError<E>;

    open spec fn ready(&self) -> bool {
        &&& self.state.valid()
        &&& vstd::laws_cmp::obeys_cmp::<ObjectId>() && vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>()
        &&& forall|root:CatalogRoot| #[trigger] self.check.requires((root,))
    }

    open spec fn step(&self,prior:&Self,visit:CatalogVisit,pending:Seq<CatalogVisit>,next:Seq<CatalogVisit>,
        out:Result<(),Self::Error>) -> bool {
        &&& self.check == prior.check
        &&& self.state.valid()
        &&& out is Ok ==> catalog_visit_effect(&prior.state,&self.state,visit,pending,next,
            self.check)
    }

    fn visit(&mut self,visit:CatalogVisit,pending:&mut Vec<CatalogVisit>) -> (out:Result<(),Self::Error>)
    {
        let check = self.check;
        apply_catalog_visit(&mut self.state,pending,visit,check)
    }
}

impl<Check,E> CatalogDriver for EntryDriver<Check>
    where Check:Fn(CatalogRoot)->Result<CheckedEnter,E> + Copy,
{
    open spec fn completed(&self) -> Map<ObjectId,Range> {
        self.state.results()
    }

    fn into_results(self) -> (results:std::collections::BTreeMap<ObjectId,Range>) {
        self.state.into_results()
    }
}

}
