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

    /// Retain the validated input exactly when creating the key.
    fn from_validated(text:String) -> (key:Self)
        ensures key.name()==text@,
    { Self(text) }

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

/// A successful recovery key retains the exact decoded text and its wire bytes.
#[cfg(not(target_family = "wasm"))]
pub(crate) fn decode_region_text<'a,E,P,N,M>(
    bytes:&'a [u8],parse:P,key_of:N,mismatch:M,
) -> (out:Result<VolumeRegion,E>)
    where P:FnOnce(&'a [u8])->Result<&'a str,E>, N:FnOnce(&'a str)->Result<VolumeRegion,E>,
        M:FnOnce()->E,
    requires parse.requires((bytes,)), mismatch.requires(()),
        forall|text:&'a str| #[trigger] parse.ensures((bytes,),Ok(text))
            && vstd::utf8::encode_utf8(text@)==bytes@ ==> key_of.requires((text,)),
    ensures out matches Ok(key) ==> vstd::utf8::encode_utf8(key.name())==bytes@
        && exists|text:&'a str| #[trigger] parse.ensures((bytes,),Ok(text))
            && text@==key.name() && text@==vstd::utf8::decode_utf8(bytes@)
            && key_of.ensures((text,),Ok(key)),
{
    let text=parse(bytes)?;
    if !identical_journal_bytes(text.as_bytes(),bytes) {
        return Err(mismatch());
    }
    proof {
        assert(parse.ensures((bytes,),Ok(text)));
        assert(vstd::utf8::encode_utf8(text@)==bytes@);
        vstd::utf8::encode_utf8_decode_utf8(text@);
    }
    let key=key_of(text)?;
    if !identical_journal_bytes(key.journal_bytes(),bytes) {
        return Err(mismatch());
    }
    proof {
        vstd::utf8::encode_utf8_decode_utf8(key.name());
        assert(text@==key.name());
    }
    assert(key_of.ensures((text,),Ok(key)));
    assert(exists|observed:&'a str| #[trigger] parse.ensures((bytes,),Ok(observed))
        && observed@==key.name() && observed@==vstd::utf8::decode_utf8(bytes@)
        && key_of.ensures((observed,),Ok(key)));
    Ok(key)
}

/// Check that a native parse preserved the complete byte representation.
#[cfg(not(target_family = "wasm"))]
pub(crate) fn identical_journal_bytes(left:&[u8],right:&[u8]) -> (equal:bool)
    ensures equal==(left@==right@),
{
    if left.len()!=right.len() { return false; }
    let mut i=0usize;
    while i<right.len()
        invariant i<=right.len(), left.len()==right.len(),
            forall|j:int| 0<=j<i ==> #[trigger] left@[j]==right@[j],
        decreases right.len()-i,
    {
        if left[i]!=right[i] { return false; }
        i=i.saturating_add(1);
    }
    assert(left@ =~= right@);
    true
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
        Ok(Self::from_validated(name))
    }
}
