//! Select the exact expected and replacement operands for an install KV edit.
use vstd::prelude::*;

verus! {

#[derive(Clone, Copy)]
pub(super) enum EnvEdit {
    Stage,
    Restore,
}

impl EnvEdit {
    pub(super) fn operands<K, T>(self, key: K, previous: T, staged: T) -> (values: (K, T, T))
        ensures
            self is Stage ==> values == (key, previous, staged),
            self is Restore ==> values == (key, staged, previous),
    {
        match self {
            Self::Stage => (key, previous, staged),
            Self::Restore => (key, staged, previous),
        }
    }
}

}
