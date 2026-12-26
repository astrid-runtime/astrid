//! Validated UTF-8 keys in the owner-local content catalog.
use vstd::prelude::*;

verus! {
/// Canonical name of one principal-owned content value.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ContentName(String);

/// Failure to validate a principal content name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ContentNameError {
    /// The name was empty.
    Empty,
    /// The name contained a null byte.
    ContainsNull,
    /// Persisted name bytes were not valid UTF-8.
    InvalidUtf8,
}

impl ContentName {
    pub closed spec fn spelling(&self) -> Seq<char> { self.0@ }

    /// Copy a validated name without changing its canonical spelling.
    pub(crate) fn duplicate(&self) -> (out:Self)
        ensures out.spelling() == self.spelling(),
    {
        Self(self.0.clone())
    }

    pub(crate) fn from_owned(value:String) -> (out:Result<Self,ContentNameError>)
        ensures match out {
            Ok(name) => name.spelling() == value@ && value@.len() != 0
                && !vstd::utf8::encode_utf8(value@).contains(0u8),
            Err(ContentNameError::Empty) => value@.len() == 0,
            Err(ContentNameError::ContainsNull) => value@.len() != 0 && vstd::utf8::encode_utf8(value@).contains(0u8),
            Err(ContentNameError::InvalidUtf8) => false,
        },
    {
        if value.is_empty() { return Err(ContentNameError::Empty); }
        let text = value.as_str();
        if text.as_bytes().contains(&0) { return Err(ContentNameError::ContainsNull); }
        Ok(Self(value))
    }

    /// Convert an already resolved filesystem spelling into the identical catalog key.
    pub(crate) fn from_path(path:&str) -> (out:Result<Self,ContentNameError>)
        ensures match out {
            Ok(name) => name.spelling() == path@ && path@.len() != 0
                && !vstd::utf8::encode_utf8(path@).contains(0u8),
            Err(ContentNameError::Empty) => path@.len() == 0,
            Err(ContentNameError::ContainsNull) => path@.len() != 0 && vstd::utf8::encode_utf8(path@).contains(0u8),
            Err(ContentNameError::InvalidUtf8) => false,
        },
    { Self::from_owned(path.to_owned()) }

    /// Accept decoded storage text only when it preserves the stored bytes.
    fn from_decoded_bytes(bytes: &[u8], text: &str) -> (out: Result<Self,ContentNameError>)
        ensures out matches Ok(name) ==> vstd::utf8::encode_utf8(name.spelling()) == bytes@,
    {
        let decoded = text.as_bytes();
        if decoded != bytes {
            return Err(ContentNameError::InvalidUtf8);
        }
        assert(decoded@ =~= bytes@);
        Self::from_path(text)
    }

    /// Validate decoded text against the original storage bytes before admission.
    pub(crate) fn from_encoded_bytes<'a,Decode>(bytes:&'a [u8],decode:Decode)
        -> (out:Result<Self,ContentNameError>)
        where Decode:FnOnce(&'a [u8])->Option<&'a str>,
        requires decode.requires((bytes,)),
        ensures out matches Ok(name) ==> vstd::utf8::encode_utf8(name.spelling()) == bytes@,
    {
        let text = decode(bytes).ok_or(ContentNameError::InvalidUtf8)?;
        Self::from_decoded_bytes(bytes,text)
    }

    /// Borrow the canonical UTF-8 name.
    #[must_use]
    pub fn as_str(&self) -> (text:&str)
        ensures text@ == self.spelling(),
    { self.0.as_str() }

    /// Return a catalog leaf's value only for the exact requested name.
    pub(crate) fn select_value<T>(&self, requested: &Self, value: T) -> (out: Option<T>)
        ensures out == if self.spelling() == requested.spelling() { Some(value) } else { None },
    {
        if self.as_str() == requested.as_str() { Some(value) } else { None }
    }

    /// Select the MSB-first branch of a catalog key, with zero padding.
    pub(crate) fn catalog_branch(&self, byte_index: usize, bit_in_byte: u8) -> (right: bool)
        requires bit_in_byte < 8,
        ensures right == ((if byte_index < vstd::utf8::encode_utf8(self.spelling()).len() {
            vstd::utf8::encode_utf8(self.spelling())[byte_index as int]
        } else { 0u8 }) & (0x80u8 >> bit_in_byte) != 0),
    {
        let bytes = self.as_str().as_bytes();
        let byte = if byte_index < bytes.len() { bytes[byte_index] } else { 0 };
        byte & (0x80_u8 >> bit_in_byte) != 0
    }

    /// Return the branch bit using the same addressing as point lookup.
    pub(crate) fn catalog_bit(&self, bit:u64) -> (out:Option<bool>)
        ensures out.is_some() == (bit / 8 <= usize::MAX),
            out matches Some(right) ==> {
                let key = vstd::utf8::encode_utf8(self.spelling());
                let byte = if bit / 8 < key.len() { key[(bit / 8) as int] } else { 0u8 };
                right == (byte & (0x80u8 >> (bit % 8) as u8) != 0)
            },
    {
        let byte_index = usize::try_from(bit / 8).ok()?;
        let within = u8::try_from(bit % 8).ok()?;
        Some(self.catalog_branch(byte_index,within))
    }

    /// Choose the child at the persisted bit of the requested catalog key.
    pub(crate) fn catalog_child<T>(&self, bit: u64, left: T, right: T) -> (child: Option<T>)
        ensures child.is_some() == (bit / 8 <= usize::MAX),
            child matches Some(selected) ==> {
                let key = vstd::utf8::encode_utf8(self.spelling());
                let byte = if bit / 8 < key.len() { key[(bit / 8) as int] } else { 0u8 };
                selected == if byte & (0x80u8 >> (bit % 8) as u8) != 0 { right } else { left }
            },
    {
        Some(if self.catalog_bit(bit)? { right } else { left })
    }

    /// Consume the name and return its UTF-8 representation.
    #[must_use]
    pub fn into_inner(self) -> (text:String)
        ensures text@ == self.spelling(),
    { self.0 }
}
}
