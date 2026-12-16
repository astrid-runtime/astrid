//! Canonical region identity and journal-byte projection.
#[cfg(not(verus_keep_ghost))]
use std::io;
use vstd::prelude::*;

#[cfg(not(verus_keep_ghost))]
use super::MAX_REGION_NAME_BYTES;

verus! {

/// Validated, portable name of one byte-addressable volume region.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VolumeRegion(String);

impl VolumeRegion {
    pub closed spec fn name(&self) -> Seq<char> { self.0@ }

    /// Borrow the canonical UTF-8 region name.
    #[must_use]
    pub fn as_str(&self) -> (name:&str)
        ensures name@==self.name(),
    { self.0.as_str() }

    #[cfg(not(target_family = "wasm"))]
    pub(crate) fn journal_bytes(&self) -> (bytes:&[u8])
        ensures bytes@==vstd::utf8::encode_utf8(self.name()),
    { self.as_str().as_bytes() }
}

/// Equal wire bytes identify the same logical region name.
proof fn journal_name_injective(left:&VolumeRegion,right:&VolumeRegion)
    requires vstd::utf8::encode_utf8(left.name())==vstd::utf8::encode_utf8(right.name()),
    ensures left.name()==right.name(),
{
    vstd::utf8::encode_utf8_decode_utf8(left.name());
    vstd::utf8::encode_utf8_decode_utf8(right.name());
}

}

#[cfg(not(verus_keep_ghost))]
impl VolumeRegion {
    /// Construct a portable region name.
    ///
    /// # Errors
    ///
    /// Rejects empty names, absolute names, traversal, empty components,
    /// backslashes, control characters, and names beyond the format limit.
    pub fn new(name: impl Into<String>) -> io::Result<Self> {
        let name = name.into();
        if name.is_empty()
            || name.len() > MAX_REGION_NAME_BYTES
            || name.starts_with('/')
            || name.ends_with('/')
            || name.contains('\\')
            || name.chars().any(char::is_control)
            || name
                .split('/')
                .any(|part| part.is_empty() || part == "." || part == "..")
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid Astrid volume region name {name:?}"),
            ));
        }
        Ok(Self(name))
    }
}
