//! Carry the selected transport and bound reply together to the writer.
#[cfg(any(unix, windows, verus_keep_ghost))]
use super::BoundReply;
#[cfg(any(unix, windows, verus_keep_ghost))]
use vstd::prelude::*;

#[cfg(any(unix, windows, verus_keep_ghost))]
verus! {

pub(crate) struct SelectedConnectionReply<S, L, R> {
    stream: S,
    reply: BoundReply<L, R>,
}

impl<S, L, R> SelectedConnectionReply<S, L, R> {
    pub(crate) closed spec fn selection(self) -> (S, BoundReply<L, R>) {
        (self.stream, self.reply)
    }

    pub(super) fn new(stream: S, reply: BoundReply<L, R>) -> (selected: Self)
        ensures selected.selection() == (stream, reply),
    {
        Self { stream, reply }
    }

    pub(crate) fn into_parts(self) -> (parts: (S, BoundReply<L, R>))
        ensures parts == self.selection(),
    {
        (self.stream, self.reply)
    }
}

}
