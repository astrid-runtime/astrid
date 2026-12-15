//! Acknowledgement of a published principal root.
use super::RootState;
use vstd::prelude::*;

verus! {
/// Result of publishing one principal-root transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommitOutcome {
    root: RootState,
    objects_inserted: u64,
}

impl CommitOutcome {
    pub closed spec fn binding(&self) -> (RootState,u64) { (self.root,self.objects_inserted) }

    pub(super) const fn published(root: RootState, objects_inserted: u64) -> (out:Self)
        ensures out.binding() == (root,objects_inserted),
    { Self { root, objects_inserted } }

    #[cfg(test)]
    pub(crate) const fn for_test(root: RootState) -> Self {
        Self {
            root,
            objects_inserted: 0,
        }
    }

    /// Complete an upper-layer write using this exact published root and count.
    pub(crate) fn complete<T,F:FnOnce(RootState,u64)->T>(self,finish:F) -> (out:T)
        requires finish.requires(self.binding()),
        ensures finish.ensures(self.binding(),out),
    {
        finish(self.root,self.objects_inserted)
    }

    /// Return the newly visible principal root.
    #[must_use]
    pub const fn root(self) -> (root:RootState)
        ensures root == self.binding().0,
    {
        self.root
    }

    /// Return the number of newly admitted immutable objects.
    ///
    /// This is a privileged engine diagnostic, not principal-visible
    /// accounting. Guest APIs must not expose it or vary admission behavior
    /// from it because doing so would reveal cross-principal deduplication.
    #[must_use]
    pub const fn objects_inserted(self) -> (count:u64)
        ensures count == self.binding().1,
    {
        self.objects_inserted
    }
}
}
