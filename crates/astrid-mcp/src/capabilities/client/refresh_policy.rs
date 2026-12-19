//! One refresh owner and one coalesced notification per connection.

use vstd::prelude::*;

verus! {

pub(super) enum RefreshState {
    Idle,
    Running,
    Dirty,
}

impl RefreshState {
    pub(super) fn offer(&mut self) -> (owner: bool)
        ensures
            owner == ((*old(self)) is Idle),
            owner ==> (*final(self)) is Running,
            !owner ==> (*final(self)) is Dirty,
    {
        if matches!(self, Self::Idle) {
            *self = Self::Running;
            true
        } else {
            *self = Self::Dirty;
            false
        }
    }

    pub(super) fn consume_pending(&mut self) -> (again: bool)
        ensures
            again == ((*old(self)) is Dirty),
            again ==> (*final(self)) is Running,
            !again ==> (*final(self)) is Idle,
    {
        if matches!(self, Self::Dirty) {
            *self = Self::Running;
            true
        } else {
            *self = Self::Idle;
            false
        }
    }

    pub(super) fn release(&mut self)
        ensures (*final(self)) is Idle,
    {
        *self = Self::Idle;
    }
}

}
