//! Compact inverse membership; small sharing sets need no heap tree.
// Three one-word references occupy the same space as a BTreeSet header;
// the representation adds only its discriminant to that fixed storage.
// Spill only above that capacity and release when the sole owner remains.
// Distinct thresholds avoid allocator churn when a shared owner retires and
// reattaches; they impose no sharing limit or cache-budget policy.
use std::collections::BTreeSet;
use std::sync::Arc;

pub(super) enum CachedPrincipals<P: Ord> {
    Inline([Option<Arc<P>>; 3]),
    Shared(BTreeSet<Arc<P>>),
}

impl<P: Ord> CachedPrincipals<P> {
    pub(super) fn new(principal: Arc<P>) -> Self {
        Self::Inline([Some(principal), None, None])
    }

    pub(super) fn insert(&mut self, principal: Arc<P>) {
        match self {
            Self::Inline(inline) => {
                use super::resident::{InlineInsert, inline_insert, promote_members};
                match inline_insert(inline, &principal, |old, requested| old == requested) {
                    InlineInsert::AlreadyPresent => {},
                    InlineInsert::Vacant(index) => inline[index] = Some(principal),
                    InlineInsert::Promote => {
                        *self = Self::Shared(promote_members(std::mem::take(inline), principal));
                    },
                }
            },
            Self::Shared(shared) => {
                shared.insert(principal);
            },
        }
    }

    #[cfg(any(debug_assertions, test))]
    pub(super) fn contains(&self, principal: &Arc<P>) -> bool {
        match self {
            Self::Inline(inline) => inline.iter().flatten().any(|old| old == principal),
            Self::Shared(shared) => shared.contains(principal.as_ref()),
        }
    }

    pub(super) fn remove(&mut self, principal: &P) {
        match self {
            Self::Inline(inline) => {
                *inline = super::resident::remove_inline_member(
                    std::mem::take(inline),
                    principal,
                    |left, right| left == right,
                );
            },
            Self::Shared(shared) => {
                super::resident::remove_shared_member(shared, principal);
                if let Some(inline) = super::resident::inline_after_removal(shared) {
                    *self = Self::Inline(inline);
                }
            },
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        match self {
            Self::Inline(inline) => inline.iter().all(Option::is_none),
            Self::Shared(shared) => shared.is_empty(),
        }
    }

    #[cfg(test)]
    pub(super) fn into_iter(self) -> impl Iterator<Item = Arc<P>> {
        let (inline, shared) = match self {
            Self::Inline(inline) => (inline, None),
            Self::Shared(shared) => ([None, None, None], Some(shared)),
        };
        inline
            .into_iter()
            .flatten()
            .chain(shared.into_iter().flatten())
    }
}

#[cfg(test)]
mod tests;
