//! Return the original decoded row only when it belongs to the requested index.
use vstd::prelude::*;

verus! {
pub(super) enum Index {
    Entry(u128),
    Session(u128),
}

pub(super) struct Coordinates {
    pub(super) entry: u128,
    pub(super) session: u128,
}

impl Index {
    pub(super) open spec fn matches(self, at: Coordinates) -> bool {
        match self {
            Self::Entry(id) => id == at.entry,
            Self::Session(id) => id == at.session,
        }
    }

    pub(super) fn bind<R, F: FnOnce(&R) -> Coordinates>(self, row: R, coordinates: F) -> (out: Result<R, ()>)
        requires coordinates.requires((&row,)),
        ensures exists|at: Coordinates| #[trigger] coordinates.ensures((&row,), at)
            && out == if self.matches(at) { Ok(row) } else { Err(()) },
    {
        let at = coordinates(&row);
        assert(coordinates.ensures((&row,), at));
        let belongs = match self {
            Self::Entry(id) => id == at.entry,
            Self::Session(id) => id == at.session,
        };
        assert(belongs == self.matches(at));
        if belongs { Ok(row) } else { Err(()) }
    }
}
}
