//! Wire tags for records in the hosted volume.
use vstd::prelude::*;

verus! {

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
