//! Retain the reserved runtime owner across activation environment reads.

use vstd::prelude::*;

verus! {

pub(super) struct ActivationOwner<U> {
    uid: U,
}

impl<U: Copy> ActivationOwner<U> {
    pub(super) closed spec fn owner(&self) -> U { self.uid }

    pub(super) fn admit<F: FnOnce(U) -> bool>(uid: U, live: F) -> (out: Option<Self>)
        requires live.requires((uid,)),
        ensures
            live.ensures((uid,), out.is_some()),
            out matches Some(owner) ==> owner.owner() == uid,
    {
        if live(uid) { Some(Self { uid }) } else { None }
    }

    pub(super) fn uid(&self) -> (uid: U)
        ensures uid == self.owner(),
    {
        self.uid
    }

    pub(super) fn finish<T, F: FnOnce(U) -> bool>(self, value: T, live: F) -> (out: Option<T>)
        requires live.requires((self.owner(),)),
        ensures
            live.ensures((self.owner(),), out.is_some()),
            out matches Some(configuration) ==> configuration == value,
    {
        if live(self.uid) { Some(value) } else { None }
    }
}

}
