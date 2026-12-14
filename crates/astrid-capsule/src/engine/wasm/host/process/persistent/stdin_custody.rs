//! Custody of the selected persistent process's stdin pipe.
use vstd::prelude::*;

verus! {

pub(super) enum Stdin<P> {
    Closed,
    Idle(P),
    Writing,
}

impl<P> Stdin<P> {
    pub(super) fn new(pipe: Option<P>) -> (out: Self)
        ensures out == match pipe { Some(pipe) => Self::Idle(pipe), None => Self::Closed },
    {
        match pipe {
            Some(pipe) => Self::Idle(pipe),
            None => Self::Closed,
        }
    }

    pub(super) fn is_open(&self) -> (open: bool)
        ensures open == !(*self is Closed),
    {
        !matches!(self, Self::Closed)
    }

    pub(super) fn checkout(&mut self) -> (pipe: Option<P>)
        ensures match *old(self) {
            Self::Idle(selected) => pipe == Some(selected) && *final(self) == Self::Writing,
            _ => pipe.is_none() && *final(self) == *old(self),
        },
    {
        if !matches!(&*self, Self::Idle(_)) {
            return None;
        }
        let mut previous = Self::Writing;
        std::mem::swap(self, &mut previous);
        match previous {
            Self::Idle(pipe) => Some(pipe),
            _ => None,
        }
    }

    /// A successful writer can restore its pipe only while it owns the slot.
    pub(super) fn finish(&mut self, pipe: P, written: bool)
        ensures *final(self) == if written && *old(self) is Writing {
            Self::Idle(pipe)
        } else {
            Self::Closed
        },
    {
        *self = if written && matches!(&*self, Self::Writing) {
            Self::Idle(pipe)
        } else {
            Self::Closed
        };
    }

    pub(super) fn close(&mut self)
        ensures *final(self) == Self::Closed,
    {
        *self = Self::Closed;
    }
}

}
