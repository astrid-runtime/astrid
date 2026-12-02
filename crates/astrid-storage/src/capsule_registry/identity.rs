//! Verified identity of an observed capsule package publication.
use super::ObjectId;
use vstd::prelude::*;

verus! {

/// Immutable object IDs for all fixed files in one package generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapsulePackageGeneration {
    archive: ObjectId,
    metadata: ObjectId,
    authority: ObjectId,
}

impl CapsulePackageGeneration {
    /// Construct a generation from the three fixed package object IDs.
    #[must_use]
    pub const fn new(
        archive: ObjectId,
        metadata: ObjectId,
        authority: ObjectId,
    ) -> Self {
        Self {
            archive,
            metadata,
            authority,
        }
    }

    /// Return the archive object ID.
    #[must_use]
    pub const fn archive(&self) -> ObjectId {
        self.archive
    }

    /// Return the metadata object ID.
    #[must_use]
    pub const fn metadata(&self) -> ObjectId {
        self.metadata
    }

    /// Return the authority object ID.
    #[must_use]
    pub const fn authority(&self) -> ObjectId {
        self.authority
    }

    pub(super) fn same(self, other: Self) -> (equal: bool)
        ensures equal == (self == other),
    {
        self.archive.same(&other.archive)
            && self.metadata.same(&other.metadata)
            && self.authority.same(&other.authority)
    }
}

/// Identity of one observed durable package publication.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapsulePublicationIdentity {
    generation: CapsulePackageGeneration,
    installation: Option<ObjectId>,
}

impl CapsulePublicationIdentity {
    pub(super) const fn new(
        generation: CapsulePackageGeneration,
        installation: Option<ObjectId>,
    ) -> Self {
        Self { generation, installation }
    }

    pub(super) closed spec fn content_generation(self) -> CapsulePackageGeneration {
        self.generation
    }

    pub(super) fn for_generation(self, expected: CapsulePackageGeneration)
        -> (matched: Option<Self>)
        ensures matched == if self.content_generation() == expected { Some(self) } else { None },
    {
        if self.generation.same(expected) { Some(self) } else { None }
    }

    pub(super) fn same(self, other: Self) -> (equal: bool)
        ensures equal == (self == other),
    {
        let same_installation = match (self.installation, other.installation) {
            (Some(left), Some(right)) => left.same(&right),
            (None, None) => true,
            _ => false,
        };
        self.generation.same(other.generation) && same_installation
    }
}

}
