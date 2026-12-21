//! Sealed checkpoint and per-read file membership.
use crate::storage_model::ObjectId;
use vstd::prelude::*;

verus! {

/// Opaque constant-size certificate that an exact immutable KV checkpoint tree
/// may use certified point-reads.
///
/// Constructed only inside this module after full `validate_tree`, for the empty
/// tree, or by inductive checkpoint derivation from a header that already
/// carried a matching certificate. Owner binding is the carrying
/// [`TreeHeader`](super::super::header::TreeHeader) / principal partition: `projected_get` only
/// skips content-boundary revalidation when the live context principal owns
/// that header and `header.tree` matches this certificate. An empty
/// (`None`-root) certificate never authorizes an opened content DAG.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ValidatedCheckpoint {
    root: Option<ObjectId>,
}

impl ValidatedCheckpoint {
    pub(crate) closed spec fn tree(self) -> Option<ObjectId> { self.root }

    pub(super) const fn certified(root: ObjectId) -> (certificate: Self)
        ensures certificate.tree() == Some(root),
    {
        Self { root: Some(root) }
    }

    /// Empty checkpoint tree certificate. Never authorizes content tokens.
    #[must_use]
    pub(crate) const fn empty() -> (certificate: Self)
        ensures certificate.tree().is_none(),
    {
        Self { root: None }
    }

    /// Exact checkpoint tree root covered by this certificate, if any.
    #[must_use]
    pub(crate) const fn root(self) -> (root: Option<ObjectId>)
        ensures root == self.tree(),
    {
        self.root
    }

    /// Return whether this certificate names exactly `tree`.
    #[must_use]
    pub(crate) fn matches_tree(self, tree: Option<ObjectId>) -> (matches: bool)
        ensures matches == (self.tree() == tree),
    {
        match (self.root, tree) {
            (Some(actual), Some(expected)) => actual.same(&expected),
            (None, None) => true,
            _ => false,
        }
    }

    /// Mint a per-read membership token for a content file retrieved under this
    /// certificate. Empty certificates cannot mint; callers must only invoke
    /// this after a bound leaf traversal found the file in this tree.
    pub(super) const fn membership_for_retrieved_file(
        self,
        file: ObjectId,
    ) -> (member: Option<CertifiedValueMembership>)
        ensures self.tree().is_none() ==> member.is_none(),
            self.tree().is_some() ==> (member matches Some(token) && token.object() == file),
    {
        if self.root.is_none() {
            return None;
        }
        Some(CertifiedValueMembership { file })
    }
}

/// Constant-size per-read proof that one content file was retrieved under a
/// sealed [`ValidatedCheckpoint`] tree traversal.
///
/// Constructed only in this module. The content-DAG bridge accepts this type
/// and checks the opened descriptor's file identity; arbitrary opened DAGs
/// cannot be authorized by presenting a tree certificate alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CertifiedValueMembership {
    file: ObjectId,
}

impl CertifiedValueMembership {
    pub(crate) closed spec fn object(self) -> ObjectId { self.file }

    /// Content-DAG file identity bound by the certified retrieval.
    #[must_use]
    pub(crate) const fn file(self) -> (file: ObjectId)
        ensures file == self.object(),
    {
        self.file
    }
}

}
