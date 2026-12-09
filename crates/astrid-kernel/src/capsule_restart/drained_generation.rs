//! Evidence from the drain carried into the registry publication barrier.

#[cfg(verus_keep_ghost)]
use vstd::laws_eq::obeys_concrete_eq;
use vstd::prelude::*;

verus! {
pub(super) struct DrainedGeneration<I, G> {
    generation: I,
    _load_guard: G,
}

impl<I, G> DrainedGeneration<I, G> {
    pub(super) closed spec fn binding(self) -> (I, G) {
        (self.generation, self._load_guard)
    }

    /// Mint only after the whole-instance drain and final viewer observation.
    pub(super) fn after_viewer_check(
        generation: I, load_guard: G, remaining_viewers: bool,
    ) -> (result: Result<Self, G>)
        ensures result matches Ok(drained) ==> !remaining_viewers
                && drained.binding() == (generation, load_guard),
            result matches Err(held) ==> remaining_viewers && held == load_guard,
    {
        if remaining_viewers {
            Err(load_guard)
        } else {
            Ok(Self { generation, _load_guard: load_guard })
        }
    }

    /// Recheck the current view before making the drained generation available
    /// to the registry writer. Keep its original lifecycle guard in scope.
    pub(super) fn current(&self, observed: Option<&I>) -> (current: Option<&I>)
        where I: Eq,
        requires obeys_concrete_eq::<I>(),
        ensures current.is_some() == (observed matches Some(candidate) && *candidate == self.binding().0),
            current matches Some(selected) ==> *selected == self.binding().0,
    {
        proof { reveal(obeys_concrete_eq); }
        match observed {
            Some(observed) if *observed == self.generation => Some(&self.generation),
            _ => None,
        }
    }
}

}
