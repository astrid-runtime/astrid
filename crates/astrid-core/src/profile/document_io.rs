//! Pass a profile document between its codec and its selected filesystem entry.
use vstd::prelude::*;

verus! {

pub(super) fn save<P: ?Sized, T, E, Encode, Write>(
    path: &P, profile: &T, encode: Encode, write: Write,
) -> (out: Result<(), E>)
    where Encode: FnOnce(&T) -> Result<String, E>,
          Write: FnOnce(&P, &[u8]) -> Result<(), E>,
    requires encode.requires((profile,)),
        forall|text: String, data: &[u8]| #[trigger] encode.ensures((profile,), Ok(text))
            && data@ == vstd::utf8::encode_utf8(text@) ==> #[trigger] write.requires((path, data)),
    ensures
        (exists|text: String, data: &[u8]| #[trigger] encode.ensures((profile,), Ok(text))
            && data@ == vstd::utf8::encode_utf8(text@) && #[trigger] write.ensures((path, data), out))
        || (out matches Err(e) && encode.ensures((profile,), Err(e))),
{
    let text = encode(profile)?;
    write(path, str::as_bytes(text.as_str()))
}

pub(super) fn load<P: ?Sized, T, E, Read, Decode>(
    path: &P, read: Read, decode: Decode,
) -> (out: Result<T, E>)
    where Read: FnOnce(&P) -> Result<String, E>, Decode: FnOnce(&str) -> Result<T, E>,
    requires read.requires((path,)),
        forall|text: String, input: &str| #[trigger] read.ensures((path,), Ok(text))
            && input@ == text@ ==> #[trigger] decode.requires((input,)),
    ensures
        (exists|text: String, input: &str| #[trigger] read.ensures((path,), Ok(text))
            && input@ == text@ && #[trigger] decode.ensures((input,), out))
        || (out matches Err(e) && read.ensures((path,), Err(e))),
{
    let text = read(path)?;
    decode(text.as_str())
}

/// Decode an existing document, or call the compatibility constructor only
/// when the read classified the entry as missing.
pub(super) fn load_or_default<P:?Sized,T,E,Read,Decode,Default>(
    path:&P, read:Read, decode:Decode, default:Default,
) -> (out:Result<T,E>)
    where Read:FnOnce(&P) -> Result<Option<String>,E>,
        Decode:FnOnce(&str) -> Result<T,E>, Default:FnOnce() -> T,
    requires read.requires((path,)),
        read.ensures((path,),Ok(None)) ==> default.requires(()),
        forall|text:String,input:&str| #[trigger] read.ensures((path,),Ok(Some(text)))
            && input@ == text@ ==> #[trigger] decode.requires((input,)),
    ensures (exists|text:String,input:&str| #[trigger] read.ensures((path,),Ok(Some(text)))
            && text@ == input@ && #[trigger] decode.ensures((input,),out))
        || (out matches Ok(value) && read.ensures((path,),Ok(None)) && default.ensures((),value))
        || (out matches Err(error) && read.ensures((path,),Err(error))),
{
    match read(path)? {
        Some(text) => decode(text.as_str()),
        None => Ok(default()),
    }
}

}
