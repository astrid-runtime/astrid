//! Keep the authenticated caller across a suspended event-stream poll.
use vstd::prelude::*;

verus! {
pub(super) struct FramePoll<'a, C> {
    caller: &'a C,
}

impl<'a, C> FramePoll<'a, C> {
    pub(super) closed spec fn subject(self) -> &'a C { self.caller }

    pub(super) fn begin<F: FnOnce(&C) -> bool>(caller: &'a C, check: F) -> (out: Option<Self>)
        requires check.requires((caller,)),
        ensures check.ensures((caller,), out.is_some()),
            out matches Some(poll) ==> poll.subject() == caller,
    {
        if check(caller) { Some(Self { caller }) } else { None }
    }

    pub(super) fn release<T, F: FnOnce(&C) -> bool>(self, frame: T, check: F) -> (out: Option<T>)
        requires check.requires((self.subject(),)),
        ensures check.ensures((self.subject(),), out.is_some()),
            out matches Some(sent) ==> sent == frame,
    {
        if check(self.caller) { Some(frame) } else { None }
    }
}
}
