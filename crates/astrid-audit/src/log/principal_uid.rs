//! Select the UID once before the append waits for the audit chain.

#[cfg(verus_keep_ghost)]
use vstd::laws_eq::obeys_concrete_eq;
use vstd::prelude::*;

verus! {

pub(super) fn select<T, F: FnOnce() -> Option<T>>(
    captured: Option<T>,
    resolve: F,
) -> (selected: Option<T>)
    requires captured.is_none() ==> resolve.requires(()),
    ensures
        if captured.is_some() { selected == captured }
        else { resolve.ensures((), selected) },
{
    match captured {
        Some(uid) => Some(uid),
        None => resolve(),
    }
}

/// Whether a queued entry needs an alias lookup or already carries its attribution.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum UidAttribution<T> {
    /// Resolve the alias when the append starts.
    #[default]
    Resolve,
    /// Preserve the supplied UID. None means the entry has no single known UID.
    Pinned(Option<T>),
}

impl<T: Copy> UidAttribution<T> {
    pub(super) fn resolve<F: FnOnce() -> Option<T>>(
        self,
        lookup: F,
    ) -> (selected: Option<T>)
        requires self is Resolve ==> lookup.requires(()),
        ensures match self {
            Self::Resolve => lookup.ensures((), selected),
            Self::Pinned(uid) => selected == uid,
        },
    {
        match self {
            Self::Resolve => lookup(),
            Self::Pinned(uid) => uid,
        }
    }
}

impl<T: Copy + Eq> UidAttribution<T> {
    /// Keep a loss summary attributed only while its calls agree.
    #[must_use]
    pub fn merge_loss(self, incoming: Self) -> (combined: Self)
        requires obeys_concrete_eq::<Option<T>>(),
        ensures combined == match (self, incoming) {
            (Self::Resolve, Self::Resolve) => Self::Resolve,
            (Self::Pinned(left), Self::Pinned(right)) if left == right => Self::Pinned(left),
            _ => Self::Pinned(None),
        },
    {
        proof { reveal(obeys_concrete_eq); }
        match (self, incoming) {
            (Self::Resolve, Self::Resolve) => Self::Resolve,
            (Self::Pinned(left), Self::Pinned(right)) if left == right => Self::Pinned(left),
            _ => Self::Pinned(None),
        }
    }
}


}
