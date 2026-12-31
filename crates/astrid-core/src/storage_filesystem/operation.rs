//! Native mount callback operation and entry kind shared with the verifier.
#[path = "relative_path.rs"]
pub mod relative_path;

use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::string::StringSliceAdditionalSpecFns;

verus! {

/// First catalog component of the durable capsule package files.
pub const CAPSULES_PREFIX: &str = "capsules";

/// First catalog component of the durable package installation markers.
pub const CAPSULE_PUBLICATIONS_PREFIX: &str = "capsule-publications";

pub open spec fn component(path: Seq<u8>, name: Seq<u8>) -> bool {
    &&& (path.len() == name.len() || (path.len() > name.len() && path[name.len() as int] == b'/'))
    &&& forall|index: int| 0 <= index < name.len() ==> #[trigger] path[index] == name[index]
}

#[expect(clippy::arithmetic_side_effects, reason = "Verus checks the cursor remains below the component length")]
/// Check a path prefix at a slash boundary or at the end of the path.
#[must_use]
pub fn starts_with_component(path: &[u8], name: &[u8]) -> (matches: bool)
    ensures matches == component(path@, name@),
{
    let end = name.len();
    if path.len() < end || (path.len() > end && path[end] != b'/') {
        return false;
    }
    let mut index = 0;
    while index < end
        invariant end == name.len(), end <= path.len(), index <= end,
            path.len() == end || (path.len() > end && path@[end as int] == b'/'),
            forall|i: int| 0 <= i < index ==> #[trigger] path@[i] == name@[i],
        decreases end - index,
    {
        if path[index] != name[index] {
            assert(!component(path@, name@));
            return false;
        }
        index += 1;
    }
    true
}

pub open spec fn publication_bytes(path: Seq<u8>) -> bool {
    component(path, CAPSULES_PREFIX.spec_bytes())
        || component(path, CAPSULE_PUBLICATIONS_PREFIX.spec_bytes())
}

fn is_publication_path(path: &str) -> (protected: bool)
    ensures protected == publication_bytes(path.spec_bytes()),
{
    let bytes = path.as_bytes();
    starts_with_component(bytes, CAPSULES_PREFIX.as_bytes())
        || starts_with_component(bytes, CAPSULE_PUBLICATIONS_PREFIX.as_bytes())
}

/// Provider-independent filesystem entry kind.
#[cfg_attr(not(verus_keep_ghost), derive(Clone, Copy, Debug, serde::Deserialize, PartialEq, Eq, serde::Serialize))]
#[cfg_attr(not(verus_keep_ghost), serde(rename_all = "kebab-case"))]
pub enum StorageFilesystemEntryKindV1 {
    /// Regular byte file.
    File,
    /// Namespace directory.
    Directory,
}

/// One filesystem operation over the owner already bound to the lease.
#[cfg_attr(not(verus_keep_ghost), derive(Clone, Debug, serde::Deserialize, PartialEq, Eq, serde::Serialize))]
#[cfg_attr(not(verus_keep_ghost), serde(rename_all = "kebab-case", tag = "operation"))]
pub enum StorageFilesystemOperationV1 {
    /// Read volume presentation and current backing capacity as JSON Data.
    /// The object contains `volume_name`, `block_size`, `total_blocks`, `free_blocks`,
    /// and `available_blocks`. Capacity is physical, not a quota reservation.
    VolumeInfo,
    /// Inspect a relative path. The empty string is the root.
    Stat {
        /// Canonical slash-separated relative path.
        path: String,
    },
    /// Enumerate direct children.
    ReadDirectory {
        /// Canonical slash-separated relative path.
        path: String,
    },
    /// Read one exact file range.
    Read {
        /// Canonical slash-separated relative path.
        path: String,
        /// Initial byte offset.
        offset: u64,
        /// Requested byte count, bounded by [`super::STORAGE_FILESYSTEM_MAX_IO_BYTES`].
        length: u64,
    },
    /// Replace a range, extending with zeroes when necessary.
    Write {
        /// Canonical slash-separated relative path.
        path: String,
        /// Initial byte offset.
        offset: u64,
        /// Replacement bytes, bounded by [`super::STORAGE_FILESYSTEM_MAX_IO_BYTES`].
        data: Vec<u8>,
    },
    /// Set exact file length, truncating or zero-extending.
    SetLength {
        /// Canonical slash-separated relative path.
        path: String,
        /// New logical byte length.
        length: u64,
    },
    /// Create an empty regular file or directory.
    Create {
        /// Canonical slash-separated relative path.
        path: String,
        /// Requested entry kind.
        kind: StorageFilesystemEntryKindV1,
    },
    /// Remove one file or empty directory.
    Remove {
        /// Canonical slash-separated relative path.
        path: String,
    },
    /// Rename an entry within the same mounted owner view.
    Rename {
        /// Existing relative path.
        from: String,
        /// New relative path.
        to: String,
        /// Atomically replace a compatible destination when it exists.
        replace: bool,
    },
    /// Flush all acknowledged mutations to durable storage.
    Sync,
}

impl StorageFilesystemOperationV1 {
    /// Whether every supplied path already has canonical owner-relative spelling.
    pub open spec fn canonical_paths(self) -> bool {
        match self {
            Self::Create { path, .. } | Self::Remove { path } | Self::SetLength { path, .. }
                | Self::Write { path, .. } | Self::Read { path, .. }
                | Self::ReadDirectory { path } | Self::Stat { path } => {
                    relative_path::canonical(vstd::utf8::encode_utf8(path@))
                },
            Self::Rename { from, to, .. } => relative_path::canonical(vstd::utf8::encode_utf8(from@))
                && relative_path::canonical(vstd::utf8::encode_utf8(to@)),
            Self::Sync | Self::VolumeInfo => true,
        }
    }

    /// Admit only original paths that the filesystem will accept without rewriting.
    #[must_use]
    pub fn has_canonical_paths(&self) -> (valid: bool)
        ensures valid == self.canonical_paths(),
    {
        match self {
            Self::Create { path, .. } | Self::Remove { path } | Self::SetLength { path, .. }
                | Self::Write { path, .. } | Self::Read { path, .. }
                | Self::ReadDirectory { path } | Self::Stat { path } => {
                    relative_path::is_canonical(path.as_str().as_bytes())
                },
            Self::Rename { from, to, .. } => relative_path::is_canonical(from.as_str().as_bytes())
                && relative_path::is_canonical(to.as_str().as_bytes()),
            Self::Sync | Self::VolumeInfo => true,
        }
    }

    /// Whether this operation mutates the durable capsule publication namespace.
    pub open spec fn publication_mutation(self) -> bool {
        match self {
            Self::Create { path, .. } | Self::Remove { path } | Self::SetLength { path, .. }
                | Self::Write { path, .. } => publication_bytes(vstd::utf8::encode_utf8(path@)),
            Self::Rename { from, to, .. } => publication_bytes(vstd::utf8::encode_utf8(from@)) || publication_bytes(vstd::utf8::encode_utf8(to@)),
            Self::Read { .. } | Self::ReadDirectory { .. } | Self::Stat { .. }
                | Self::Sync | Self::VolumeInfo => false,
        }
    }

    /// Check the actual path of every mutation, including both ends of a rename.
    #[must_use]
    pub fn mutates_capsule_publication(&self) -> (protected: bool)
        ensures protected == self.publication_mutation(),
    {
        match self {
            Self::Create { path, .. } | Self::Remove { path } | Self::SetLength { path, .. }
                | Self::Write { path, .. } => is_publication_path(path.as_str()),
            Self::Rename { from, to, .. } => is_publication_path(from.as_str()) || is_publication_path(to.as_str()),
            Self::Read { .. } | Self::ReadDirectory { .. } | Self::Stat { .. }
                | Self::Sync | Self::VolumeInfo => false,
        }
    }
}

}
