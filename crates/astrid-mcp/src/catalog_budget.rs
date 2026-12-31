//! Charge catalog bytes before retaining a page or asking for another.

use vstd::prelude::*;

verus! {

pub(super) struct CatalogBudget {
    remaining: usize,
}

impl CatalogBudget {
    pub(super) fn new(limit: usize) -> (budget: Self)
        ensures budget.balance() == limit,
    {
        Self { remaining: limit }
    }

    pub(super) closed spec fn balance(&self) -> usize {
        self.remaining
    }

    pub(super) fn remaining(&self) -> (bytes: usize)
        ensures bytes == self.balance(),
    {
        self.remaining
    }

    pub(super) fn charge(&mut self, bytes: usize) -> (accepted: bool)
        ensures
            accepted == (0 < bytes <= old(self).balance()),
            final(self).balance() as int == if accepted { old(self).balance() - bytes } else { old(self).balance() as int },
    {
        if bytes == 0 {
            return false;
        }
        let Some(remaining) = self.remaining.checked_sub(bytes) else {
            return false;
        };
        self.remaining = remaining;
        true
    }
}

}
