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

    pub closed spec fn files(self) -> (ObjectId, ObjectId, ObjectId, Option<ObjectId>) {
        (self.generation.archive, self.generation.metadata, self.generation.authority, self.installation)
    }

    /// The batch reports entries in name order: installation, authority,
    /// metadata, archive. Compare every name before assigning its file ID.
    pub(super) fn from_committed_entries(
        names: [&str; 4],
        entries: [(&str, ObjectId); 4],
    ) -> (identity: Option<Self>)
        ensures
            identity.is_some() == (entries[0].0@ == names[3]@ && entries[1].0@ == names[2]@
                && entries[2].0@ == names[1]@ && entries[3].0@ == names[0]@),
            identity matches Some(receipt) ==> receipt.files()
                == (entries[3].1, entries[2].1, entries[1].1, Some(entries[0].1)),
    {
        let [archive, metadata, authority, installation] = names;
        let [marker_entry, authority_entry, metadata_entry, archive_entry] = entries;
        if marker_entry.0 != installation || authority_entry.0 != authority
            || metadata_entry.0 != metadata || archive_entry.0 != archive
        {
            return None;
        }
        Some(Self {
            generation: CapsulePackageGeneration {
                archive: archive_entry.1,
                metadata: metadata_entry.1,
                authority: authority_entry.1,
            },
            installation: Some(marker_entry.1),
        })
    }

    #[cfg(not(target_family = "wasm"))]
    pub(super) fn entries(self) -> (out: [Option<ObjectId>; 4])
        ensures out[0] == Some(self.files().0)
            && out[1] == Some(self.files().1)
            && out[2] == Some(self.files().2)
            && out[3] == self.files().3,
    {
        self.object_ids()
    }

    /// The exact durable files and installation marker in this receipt.
    #[must_use]
    pub const fn object_ids(self) -> (out: [Option<ObjectId>; 4])
        ensures out[0] == Some(self.files().0)
            && out[1] == Some(self.files().1)
            && out[2] == Some(self.files().2)
            && out[3] == self.files().3,
    {
        [Some(self.generation.archive), Some(self.generation.metadata), Some(self.generation.authority), self.installation]
    }

    pub closed spec fn content_generation(self) -> CapsulePackageGeneration {
        self.generation
    }

    pub(super) fn for_generation(self, expected: CapsulePackageGeneration)
        -> (matched: Option<Self>)
        ensures matched == if self.content_generation() == expected { Some(self) } else { None },
    {
        if self.generation.same(expected) { Some(self) } else { None }
    }

    /// Compare the three fixed files of two independently installed packages.
    #[must_use]
    pub fn same_content(self, other: Self) -> (equal: bool)
        ensures equal == (self.content_generation() == other.content_generation()),
    {
        self.generation.same(other.generation)
    }

    /// Check all durable files and the installation marker.
    #[must_use]
    pub fn same(self, other: Self) -> (equal: bool)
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
