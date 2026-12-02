//! Select the exact expected and replacement operands for an install KV edit.
use vstd::prelude::*;

verus! {

#[derive(Clone, Copy)]
pub(super) enum EnvEdit {
    Stage,
    Restore,
}

impl EnvEdit {
    pub(super) fn operands<T>(self, previous: T, staged: T) -> (values: (T, T))
        ensures
            self is Stage ==> values == (previous, staged),
            self is Restore ==> values == (staged, previous),
    {
        match self {
            Self::Stage => (previous, staged),
            Self::Restore => (staged, previous),
        }
    }
}

}
