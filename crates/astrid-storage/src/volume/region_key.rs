//! Canonical region identity and journal-byte projection.
#[cfg(not(verus_keep_ghost))]
use std::io;
use vstd::prelude::*;

#[cfg(all(test, not(verus_keep_ghost)))]
mod tests;

#[cfg(not(target_family = "wasm"))]
#[path = "region_key/utf8.rs"]
mod utf8;

verus! {

/// Maximum number of UTF-8 bytes in an on-disk region name.
pub(crate) const MAX_REGION_NAME_BYTES: usize = 512;

/// In UTF-8, the C0 controls and DEL are single-byte characters, and the
/// C1 controls are encoded by C2 followed by 80 through 9F.
spec fn forbidden_byte(bytes:Seq<u8>,i:int) -> bool {
    let byte=bytes[i];
    let starts_component=i==0 || bytes[i-1]==b'/';
    let ends_after_one=i+1==bytes.len() || bytes[i+1]==b'/';
    let ends_after_two=i+2==bytes.len() || bytes[i+2]==b'/';
    byte<0x20 || byte==0x7f || byte==b'\\'
        || (byte==0xc2 && i+1<bytes.len() && 0x80<=bytes[i+1]<=0x9f)
        || (byte==b'/' && (starts_component || i+1==bytes.len()))
        || (byte==b'.' && starts_component && (ends_after_one
            || (i+1<bytes.len() && bytes[i+1]==b'.' && ends_after_two)))
}

pub(crate) closed spec fn portable_region_bytes(bytes:Seq<u8>) -> bool {
    0<bytes.len()<=MAX_REGION_NAME_BYTES
        && forall|i:int| 0<=i<bytes.len() ==> !#[trigger] forbidden_byte(bytes,i)
}

pub(crate) proof fn portable_wire_bound(bytes:Seq<u8>)
    requires portable_region_bytes(bytes),
    ensures bytes.len()<=MAX_REGION_NAME_BYTES,
{ }

fn portable_region_name(text:&str) -> (valid:bool)
    ensures valid==portable_region_bytes(vstd::utf8::encode_utf8(text@)),
{
    let bytes=text.as_bytes();
    if bytes.is_empty() || bytes.len()>MAX_REGION_NAME_BYTES { return false; }
    let mut i=0usize;
    while i<bytes.len()
        invariant i<=bytes.len(), 0<bytes.len()<=MAX_REGION_NAME_BYTES,
            bytes@==vstd::utf8::encode_utf8(text@),
            forall|j:int| 0<=j<i ==> !#[trigger] forbidden_byte(bytes@,j),
        decreases bytes.len()-i,
    {
        let byte=bytes[i];
        let next=i.saturating_add(1);
        let after_next=next.saturating_add(1);
        let starts_component=i==0 || bytes[i.saturating_sub(1)]==b'/';
        let ends_after_one=next==bytes.len() || bytes[next]==b'/';
        let forbidden=byte<0x20 || byte==0x7f || byte==b'\\'
            || (byte==0xc2 && next<bytes.len() && 0x80<=bytes[next] && bytes[next]<=0x9f)
            || (byte==b'/' && (starts_component || next==bytes.len()))
            || (byte==b'.' && starts_component && (ends_after_one
                || (next<bytes.len() && bytes[next]==b'.'
                    && (after_next==bytes.len() || bytes[after_next]==b'/'))));
        assert(forbidden==forbidden_byte(bytes@,i as int));
        if forbidden {
            assert(!portable_region_bytes(bytes@)) by {
                if portable_region_bytes(bytes@) {
                    assert(!forbidden_byte(bytes@,i as int));
                }
            }
            return false;
        }
        i=next;
    }
    assert(portable_region_bytes(bytes@));
    true
}

/// Validated, portable name of one byte-addressable volume region.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VolumeRegion(String);

impl VolumeRegion {
    pub closed spec fn name(&self) -> Seq<char> { self.0@ }

    /// Preserve the original text for diagnostics when it fails validation.
    fn from_owned(text:String) -> (out:Result<Self,String>)
        ensures out.is_ok()==portable_region_bytes(vstd::utf8::encode_utf8(text@)),
            out matches Ok(region) ==> region.name()==text@ && region.portable(),
            out matches Err(invalid) ==> invalid@==text@,
    {
        if portable_region_name(text.as_str()) { Ok(Self(text)) } else { Err(text) }
    }

    pub(crate) closed spec fn portable(&self) -> bool {
        portable_region_bytes(vstd::utf8::encode_utf8(self.name()))
    }

    pub(crate) proof fn portable_wire(&self)
        requires self.portable(),
        ensures portable_region_bytes(vstd::utf8::encode_utf8(self.name())),
    { }

    /// Borrow the canonical UTF-8 region name.
    #[must_use]
    pub fn as_str(&self) -> (name:&str)
        ensures name@==self.name(),
    { self.0.as_str() }

    /// Copy a region key while retaining the exact logical name.
    #[cfg(not(target_family = "wasm"))]
    pub(crate) fn copy_key(&self) -> (out:Self)
        ensures out.name()==self.name(),
    { Self(self.0.clone()) }

    #[cfg(not(target_family = "wasm"))]
    fn from_text(text:&str) -> (out:Result<Self,String>)
        ensures out.is_ok()==portable_region_bytes(vstd::utf8::encode_utf8(text@)),
            out matches Ok(region) ==> region.name()==text@ && region.portable(),
    { Self::from_owned(text.to_owned()) }

    #[cfg(not(target_family = "wasm"))]
    pub(crate) fn journal_bytes(&self) -> (bytes:&[u8])
        ensures bytes@==vstd::utf8::encode_utf8(self.name()), vstd::utf8::valid_utf8(bytes@),
    {
        proof { vstd::utf8::encode_utf8_valid_utf8(self.name()); }
        self.as_str().as_bytes()
    }
}

/// Decode every portable UTF-8 name to the key for those exact bytes.
#[cfg(not(target_family = "wasm"))]
pub(crate) fn decode_region_text<E,P,N>(
    bytes:&[u8],invalid_utf8:P,invalid_name:N,
) -> (out:Result<VolumeRegion,E>)
    where P:FnOnce()->E, N:FnOnce(&str)->E,
    requires invalid_utf8.requires(()),
        forall|text:&str| #[trigger] invalid_name.requires((text,)),
    ensures out.is_ok()==(portable_region_bytes(bytes@) && vstd::utf8::valid_utf8(bytes@)),
        out matches Ok(key) ==> vstd::utf8::encode_utf8(key.name())==bytes@
            && key.name()==vstd::utf8::decode_utf8(bytes@) && key.portable()
            && vstd::utf8::valid_utf8(bytes@),
{
    let Some(text)=utf8::read_text(bytes) else { return Err(invalid_utf8()); };
    proof { vstd::utf8::encode_utf8_decode_utf8(text@); }
    match VolumeRegion::from_text(text) {
        Ok(key)=>Ok(key),
        Err(invalid)=>Err(invalid_name(invalid.as_str())),
    }
}

/// The real writer projection and reader reconstruct the original logical key.
#[cfg(all(verus_keep_ghost, not(target_family = "wasm")))]
fn read_emitted_key<E,P,N>(key:&VolumeRegion,invalid_utf8:P,invalid_name:N)
    -> (out:Result<VolumeRegion,E>)
    where P:FnOnce()->E, N:FnOnce(&str)->E,
    requires key.portable(), invalid_utf8.requires(()),
        forall|text:&str| #[trigger] invalid_name.requires((text,)),
    ensures out matches Ok(recovered) && recovered.name()==key.name(),
{
    let bytes=key.journal_bytes();
    let result=decode_region_text(bytes,invalid_utf8,invalid_name);
    proof { vstd::utf8::encode_utf8_decode_utf8(key.name()); }
    result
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
pub(crate) proof fn journal_name_injective(left:&VolumeRegion,right:&VolumeRegion)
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
        Self::from_owned(name.into()).map_err(|name| invalid_region_name(&name))
    }
}

#[cfg(not(verus_keep_ghost))]
pub(crate) fn invalid_region_name(name: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("invalid Astrid volume region name {name:?}"),
    )
}
