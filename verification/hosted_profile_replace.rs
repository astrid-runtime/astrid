//! Connect the UTF-8 encoder to Unix staged publication and its first failed operation.
use vstd::prelude::*;

verus! {

#[derive(PartialEq, Eq)]
enum Failure { Encode, Open, Write, Sync, Rename }

/// The native filesystem and encoder are adapters. Require the primitive callbacks
/// to accept only the expected paths, handle and encoded bytes, and propagate each
/// primitive's outcome. The handle is an opaque identifier in this composition.
fn publish<T,O,W,S,R,C>(
    profile: &T, stage: u64, target: u64, handle: u64, Ghost(image): Ghost<Seq<u8>>,
    encode: C, open: O, write: W, sync: S, rename: R, ok: (bool,bool,bool,bool,bool),
) -> (out: Result<(), Failure>)
    where C: FnOnce(&T) -> Result<String,Failure>, O: FnOnce(&u64) -> Result<u64,Failure>,
          W: FnOnce(&u64,&[u8]) -> Result<(),Failure>, S: FnOnce(u64) -> Result<(),Failure>,
          R: FnOnce(&u64,&u64) -> Result<(),Failure>,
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
    ensures out == (if !ok.0 {Err(Failure::Encode)} else if !ok.1 {Err(Failure::Open)}
        else if !ok.2 {Err(Failure::Write)} else if !ok.3 {Err(Failure::Sync)}
        else if !ok.4 {Err(Failure::Rename)} else {Ok(())}),
{
    let persist = |at: &u64, bytes: &[u8]| -> (r: Result<(),Failure>)
        requires *at == target, bytes@ == image,
        ensures r == (if !ok.1 {Err(Failure::Open)} else if !ok.2 {Err(Failure::Write)}
            else if !ok.3 {Err(Failure::Sync)} else if !ok.4 {Err(Failure::Rename)} else {Ok(())}),
    {
        crate::staged_replace::replace(&stage,at,bytes,open,write,sync,rename)
    };
    crate::document_io::save(&target, profile, encode, persist)
}

}
