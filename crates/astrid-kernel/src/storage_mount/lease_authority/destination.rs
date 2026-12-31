//! Route mount effects to their issued view and enforce reserved catalog paths.
use super::callback::{OperationClass, operation_class};
use super::subtree::{BoundSubtree, Owner};
use astrid_core::storage_filesystem::StorageFilesystemOperationV1 as Operation;
use vstd::prelude::*;

verus! {

#[derive(Clone, Copy)]
pub(crate) enum Target<P, F, W> {
    OwnerRoot(Owner<P,F>),
    WorkspaceBranch(Owner<P,F>, W),
    Subtree(BoundSubtree<P,F>),
}

pub(crate) enum Backend<P, F, W> {
    SystemProjection(Operation),
    InvalidPath,
    ReadOnlyPublication,
    Filesystem(Target<P,F,W>, Operation),
}

impl<P, F, W> Target<P,F,W> {
    /// Pair a backend decision with the backing captured in the same lease.
    pub(crate) fn backend_on<B>(self, backing: B, operation: Operation)
        -> (result: (B, Backend<P,F,W>))
        ensures
            result.0 == backing,
            (result.1 is InvalidPath) == ((self matches Self::OwnerRoot(Owner::Principal(_))) && !operation.canonical_paths()),
            (result.1 is ReadOnlyPublication) == ((self matches Self::OwnerRoot(Owner::Principal(_)))
                && operation.canonical_paths() && operation.publication_mutation()),
            (result.1 is SystemProjection) == ((self matches Self::OwnerRoot(Owner::System))
                && super::callback::access_class(operation) == OperationClass::Write),
            result.1 matches Backend::SystemProjection(request) ==> request == operation,
            result.1 matches Backend::Filesystem(target, request) ==> target == self && request == operation,
    {
        (backing, self.backend(operation))
    }

    pub(crate) fn backend(self, operation: Operation) -> (result: Backend<P,F,W>)
        ensures
            (result is SystemProjection) ==
                ((self matches Self::OwnerRoot(Owner::System)) && super::callback::access_class(operation) == OperationClass::Write),
            (result is InvalidPath) ==
                ((self matches Self::OwnerRoot(Owner::Principal(_))) && !operation.canonical_paths()),
            (result is ReadOnlyPublication) ==
                ((self matches Self::OwnerRoot(Owner::Principal(_)))
                    && operation.canonical_paths() && operation.publication_mutation()),
            result matches Backend::Filesystem(Target::OwnerRoot(Owner::Principal(_)), request) ==>
                request.canonical_paths() && !request.publication_mutation(),
            result matches Backend::SystemProjection(request) ==> request == operation,
            result matches Backend::Filesystem(target, request) ==> target == self && request == operation,
    {
        match (&self, operation_class(&operation)) {
            (Self::OwnerRoot(Owner::System), OperationClass::Write) => Backend::SystemProjection(operation),
            (Self::OwnerRoot(Owner::Principal(_)), _) if !operation.has_canonical_paths() => {
                Backend::InvalidPath
            },
            (Self::OwnerRoot(Owner::Principal(_)), _) if operation.mutates_capsule_publication() => {
                Backend::ReadOnlyPublication
            },
            _ => Backend::Filesystem(self, operation),
        }
    }
}

}
