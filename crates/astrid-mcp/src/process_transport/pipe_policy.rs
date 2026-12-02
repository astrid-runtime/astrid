//! Gate native pipe operations at the synchronous writer poll.

use vstd::prelude::*;

verus! {

pub(super) enum PipeState {
    Open,
    Sealed,
}

impl PipeState {
    pub(super) fn seal(&mut self)
        ensures (*final(self)) is Sealed,
    {
        *self = Self::Sealed;
    }

    pub(super) fn poll<T, R, F: FnOnce(T) -> R>(
        &self, input: T, closed: R, write: F,
    ) -> (result: R)
        requires (*self) is Open ==> write.requires((input,)),
        ensures if (*self) is Open { write.ensures((input,), result) } else { result == closed },
    {
        match self {
            Self::Open => write(input),
            Self::Sealed => closed,
        }
    }
}

}
