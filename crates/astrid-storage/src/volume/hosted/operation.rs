//! Wire tags for records in the hosted volume.
#[cfg(verus_keep_ghost)]
use crate::hosted_volume_region_key::identical_journal_bytes;
#[cfg(not(verus_keep_ghost))]
use crate::volume::identical_journal_bytes;
use vstd::prelude::*;

pub(super) const COMMIT_REGION: &str = match std::str::from_utf8(&COMMIT_REGION_BYTES) {
    Ok(name) => name,
    Err(_) => panic!("the volume commit region must be UTF-8"),
};

#[cfg(not(verus_keep_ghost))]
pub(super) const METADATA_TRANSACTION_REGION: &str =
    match std::str::from_utf8(&METADATA_TRANSACTION_REGION_BYTES) {
        Ok(name) => name,
        Err(_) => panic!("the volume metadata region must be UTF-8"),
    };

verus! {

pub(super) const METADATA_TRANSACTION_REGION_BYTES:[u8;34]=*b"system/volume-metadata-transaction";

/// Admit the metadata transaction envelope before applying its namespace moves.
pub(super) fn is_metadata_transaction_envelope(
    operation:u8,name:&[u8],logical_offset:u64,
) -> (valid:bool)
    ensures valid==(operation==Operation::MetadataTransaction as u8
        && name@==METADATA_TRANSACTION_REGION_BYTES@ && logical_offset==0),
{
    operation==Operation::MetadataTransaction as u8 && logical_offset==0
        && identical_journal_bytes(name,&METADATA_TRANSACTION_REGION_BYTES)
}

pub(super) const COMMIT_REGION_BYTES: [u8;20] = *b"system/volume-commit";

pub(super) const INDEX_PAGE_REGION_BYTES:[u8;26]=*b"system/volume-extent-index";

/// Admit exactly the canonical index page envelope before decoding its body.
pub(super) fn is_index_page_envelope(
    operation:Operation,name:&[u8],logical_offset:u64,payload_length:u64,page_length:u64,
) -> (valid:bool)
    ensures valid==(operation is IndexPage && name@==INDEX_PAGE_REGION_BYTES@
        && logical_offset==0 && payload_length==page_length),
{
    operation as u8==Operation::IndexPage as u8 && logical_offset==0 && payload_length==page_length
        && identical_journal_bytes(name,&INDEX_PAGE_REGION_BYTES)
}

/// Admit only the canonical Commit operation, name and logical offset.
pub(super) fn is_commit_boundary(operation:Operation,name:&[u8],logical_offset:u64) -> (valid:bool)
    ensures valid==(operation is Commit && name@==COMMIT_REGION_BYTES@
        && logical_offset==0),
{
    if operation as u8!=Operation::Commit as u8 || logical_offset!=0 {
        return false;
    }
    let matched=identical_journal_bytes(name,&COMMIT_REGION_BYTES);
    assert(matched==(name@==COMMIT_REGION_BYTES@));
    matched
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum Operation {
    Create = 1,
    Write = 2,
    Truncate = 3,
    Remove = 4,
    Rename = 5,
    Replace = 6,
    MetadataTransaction = 7,
    Commit = 8,
    IndexPage = 9,
}

impl Operation {
    pub(super) fn decode(value:u8) -> (out:Option<Self>)
        ensures out.is_some()==(1<=value<=9),
            out matches Some(operation) ==> operation as u8==value,
    {
        match value {
            1 => Some(Self::Create),
            2 => Some(Self::Write),
            3 => Some(Self::Truncate),
            4 => Some(Self::Remove),
            5 => Some(Self::Rename),
            6 => Some(Self::Replace),
            7 => Some(Self::MetadataTransaction),
            8 => Some(Self::Commit),
            9 => Some(Self::IndexPage),
            _ => None,
        }
    }
}

}
