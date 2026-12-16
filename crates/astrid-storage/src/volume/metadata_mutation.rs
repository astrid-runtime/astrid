//! Typed namespace mutations recorded in a volume transaction.
#[cfg(not(verus_keep_ghost))]
use super::VolumeRegion;
use vstd::prelude::*;

verus! {

// The metadata operation proof treats the already validated key as opaque.
#[cfg(verus_keep_ghost)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeRegion(u64);

/// One path-free namespace mutation committed as part of a volume transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VolumeMetadataMutation {
    /// Move the source to an absent destination.
    Rename {
        /// Existing region to move.
        source: VolumeRegion,
        /// Absent name that becomes current.
        destination: VolumeRegion,
    },
    /// Move the source over an existing destination.
    Replace {
        /// Existing prepared region to move.
        source: VolumeRegion,
        /// Existing current name to replace.
        destination: VolumeRegion,
    },
}

impl VolumeMetadataMutation {
    pub(crate) open spec fn fields_spec(&self) -> (u8,&VolumeRegion,&VolumeRegion) {
        match self {
            Self::Rename {source,destination}=>(1,source,destination),
            Self::Replace {source,destination}=>(2,source,destination),
        }
    }

    /// Borrow the operation tag and both exact typed keys for the wire encoder.
    #[cfg(not(target_family = "wasm"))]
    pub(crate) fn fields(&self) -> (out:(u8,&VolumeRegion,&VolumeRegion))
        ensures out==self.fields_spec(),
    {
        match self {
            Self::Rename {source,destination}=>(1,source,destination),
            Self::Replace {source,destination}=>(2,source,destination),
        }
    }

    /// Construct the requested operation without changing either key.
    #[cfg(not(target_family = "wasm"))]
    pub(crate) fn from_fields(kind:u8,source:VolumeRegion,destination:VolumeRegion) -> (out:Option<Self>)
        ensures out.is_some()==(kind==1 || kind==2),
            out matches Some(entry) ==> entry.fields_spec()==(kind,&source,&destination),
    {
        match kind {
            1=>Some(Self::Rename {source,destination}),
            2=>Some(Self::Replace {source,destination}),
            _=>None,
        }
    }
}

}
