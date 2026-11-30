//! Follow the UTF-8 image from its encoder through Unix publication and strict recovery.
use vstd::prelude::*;

verus! {

#[derive(PartialEq, Eq)]
enum Failure { Encode, Open, Write, Sync, Rename, Read, Decode }

/// The native filesystem and encoder are adapters. Require the primitive callbacks
/// to accept only the expected paths, handle and encoded bytes, and propagate each
/// primitive's outcome. The handle is an opaque identifier in this composition.
fn publish_and_reopen<T,O,W,S,R,C,L,D>(
    profile: &T, stage: u64, target: u64, handle: u64, Ghost(image): Ghost<Seq<u8>>,
    encode: C, open: O, write: W, sync: S, rename: R, read: L, decode: D, ok: (bool,bool,bool,bool,bool,bool,bool),
) -> (out: Result<T, Failure>)
    where C: FnOnce(&T) -> Result<String,Failure>, O: FnOnce(&u64) -> Result<u64,Failure>,
          W: FnOnce(&u64,&[u8]) -> Result<(),Failure>, S: FnOnce(u64) -> Result<(),Failure>,
          R: FnOnce(&u64,&u64) -> Result<(),Failure>, L: FnOnce(&u64) -> Result<String,Failure>,
          D: FnOnce(&str) -> Result<T,Failure>,
    requires
        encode.requires((profile,)),
        forall|r: Result<String,Failure>| #[trigger] encode.ensures((profile,),r) ==>
            if ok.0 { r matches Ok(text) && vstd::utf8::encode_utf8(text@) == image }
            else { r == Err(Failure::Encode) },
        open.requires((&stage,)),
        forall|r: Result<u64,Failure>| #[trigger] open.ensures((&stage,),r) ==>
            r == (if ok.1 {Ok(handle)} else {Err(Failure::Open)}),
        forall|bytes: &[u8]| bytes@ == image ==> #[trigger] write.requires((&handle,bytes)),
        forall|bytes: &[u8], r: Result<(),Failure>| bytes@ == image && #[trigger] write.ensures((&handle,bytes),r)
            ==> r == (if ok.2 {Ok(())} else {Err(Failure::Write)}),
        sync.requires((handle,)),
        forall|r: Result<(),Failure>| #[trigger] sync.ensures((handle,),r) ==>
            r == (if ok.3 {Ok(())} else {Err(Failure::Sync)}),
        rename.requires((&stage,&target)),
        forall|r: Result<(),Failure>| #[trigger] rename.ensures((&stage,&target),r) ==>
            r == (if ok.4 {Ok(())} else {Err(Failure::Rename)}),
        read.requires((&target,)),
        forall|r: Result<String,Failure>| #[trigger] read.ensures((&target,),r) ==>
            if ok.5 { r matches Ok(text) && vstd::utf8::encode_utf8(text@) == image }
            else { r == Err(Failure::Read) },
        forall|input: &str| vstd::utf8::encode_utf8(input@) == image ==> #[trigger] decode.requires((input,)),
        forall|input: &str, r: Result<T,Failure>| vstd::utf8::encode_utf8(input@) == image
            && #[trigger] decode.ensures((input,),r) ==> if ok.6 { r.is_ok() } else { r == Err(Failure::Decode) },
    ensures out.err() == (if !ok.0 {Some(Failure::Encode)} else if !ok.1 {Some(Failure::Open)}
        else if !ok.2 {Some(Failure::Write)} else if !ok.3 {Some(Failure::Sync)}
        else if !ok.4 {Some(Failure::Rename)} else if !ok.5 {Some(Failure::Read)}
        else if !ok.6 {Some(Failure::Decode)} else {None}),
        out.is_ok() ==> {
            &&& open.ensures((&stage,),Ok(handle))
            &&& sync.ensures((handle,),Ok(()))
            &&& rename.ensures((&stage,&target),Ok(()))
            &&& exists|text: String, data: &[u8]| #[trigger] encode.ensures((profile,),Ok(text))
                && vstd::utf8::encode_utf8(text@) == data@ && data@ == image && #[trigger] write.ensures((&handle,data),Ok(()))
            &&& exists|text: String, input: &str| #[trigger] read.ensures((&target,),Ok(text))
                && input@ == text@ && vstd::utf8::encode_utf8(text@) == image && #[trigger] decode.ensures((input,),out)
        },
{
    let persist = |at: &u64, bytes: &[u8]| -> (r: Result<(),Failure>)
        requires *at == target, bytes@ == image,
        ensures r == (if !ok.1 {Err(Failure::Open)} else if !ok.2 {Err(Failure::Write)}
            else if !ok.3 {Err(Failure::Sync)} else if !ok.4 {Err(Failure::Rename)} else {Ok(())}),
            r.is_ok() ==> (open.ensures((&stage,),Ok(handle)) && write.ensures((&handle,bytes),Ok(()))
                && sync.ensures((handle,),Ok(())) && rename.ensures((&stage,at),Ok(()))),
    {
        crate::staged_replace::replace(&stage,at,bytes,open,write,sync,rename)
    };
    crate::document_io::save(&target, profile, encode, persist)?;
    crate::document_io::load(&target, read, decode)
}

}
