//! Serialize retirement and native receipt attachment for a registration.

use vstd::prelude::*;

verus! {

pub(super) struct ReceiptSlot<R> {
    retired: bool,
    receipt: Option<R>,
}

impl<R> ReceiptSlot<R> {
    pub(super) closed spec fn state(&self) -> (bool, Option<R>) {
        (self.retired, self.receipt)
    }

    pub(super) fn new() -> (slot: Self)
        ensures slot.state() == (false, None),
    {
        Self { retired: false, receipt: None }
    }

    pub(super) fn receipt(&self) -> (receipt: Option<&R>)
        ensures receipt == self.receipt_view(),
    {
        self.receipt.as_ref()
    }

    pub(super) fn while_live<T, O, F: FnOnce(T) -> O>(&self, input: T, effect: F)
        -> (result: Result<O, T>)
        requires !self.state().0 ==> effect.requires((input,)),
        ensures
            if self.state().0 {
                result == Err(input)
            } else {
                exists|value: O| #[trigger] effect.ensures((input,), value)
                    && result == Ok(value)
            },
    {
        if self.retired { Err(input) } else { Ok(effect(input)) }
    }

    pub(super) fn attach<F: Fn(&R)>(&mut self, receipt: R, seal: F)
        requires
            old(self).state().0 ==> seal.requires((&receipt,)),
            forall|r: &R| old(self).receipt_view() == Some(r) ==> #[trigger] seal.requires((r,)),
        ensures
            final(self).state() == (old(self).state().0, Some(receipt)),
            old(self).state().0 ==> seal.ensures((&receipt,), ()),
            forall|r: &R| old(self).receipt_view() == Some(r) ==> #[trigger] seal.ensures((r,), ()),
    {
        if let Some(prior) = &self.receipt {
            seal(prior);
        }
        if self.retired {
            seal(&receipt);
        }
        self.receipt = Some(receipt);
    }

    pub(super) fn retire<F: FnOnce(&R)>(&mut self, seal: F)
        requires forall|r: &R| old(self).receipt_view() == Some(r) ==> #[trigger] seal.requires((r,)),
        ensures
            final(self).state() == (true, old(self).state().1),
            forall|r: &R| old(self).receipt_view() == Some(r) ==> #[trigger] seal.ensures((r,), ()),
    {
        self.retired = true;
        if let Some(receipt) = &self.receipt {
            seal(receipt);
        }
    }

    pub(super) closed spec fn receipt_view(&self) -> Option<&R> {
        match &self.receipt { Some(r) => Some(r), None => None }
    }
}

}
