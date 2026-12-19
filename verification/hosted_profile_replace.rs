//! Follow the UTF-8 image from its encoder through Unix publication and strict recovery.
use vstd::prelude::*;

verus! {

#[derive(PartialEq, Eq)]
enum Failure { Encode, Open, Write, Sync, Rename, DirectorySync, Read, Decode }

/// The native filesystem and encoder are adapters. Require the primitive callbacks
/// to accept only the expected paths, handle and encoded bytes, and propagate each
/// primitive's outcome. The handle is an opaque identifier in this composition.
fn publish_and_reopen<T,O,W,S,R,C,L,D,B>(
    profile: &T, stage: u64, target: u64, parent: u64, handle: u64, Ghost(image): Ghost<Seq<u8>>,
    encode: C, open: O, write: W, sync: S, rename: R, barrier: B, read: L, decode: D, parent_synced: bool, ok: (bool,bool,bool,bool,bool,bool,bool),
) -> (out: Result<T, Failure>)
    where C: FnOnce(&T) -> Result<String,Failure>, O: FnOnce(&u64) -> Result<u64,Failure>,
          W: FnOnce(&u64,&[u8]) -> Result<(),Failure>, S: FnOnce(u64) -> Result<(),Failure>,
          R: FnOnce(&u64,&u64) -> Result<(),Failure>, B: FnOnce(&u64) -> Result<(),Failure>, L: FnOnce(&u64) -> Result<String,Failure>,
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
        barrier.requires((&parent,)),
        forall|r: Result<(),Failure>| #[trigger] barrier.ensures((&parent,),r) ==>
            r == (if parent_synced { Ok(()) } else { Err(Failure::DirectorySync) }),
        read.requires((&target,)),
        forall|r: Result<String,Failure>| #[trigger] read.ensures((&target,),r) ==>
            if ok.5 { r matches Ok(text) && vstd::utf8::encode_utf8(text@) == image }
            else { r == Err(Failure::Read) },
        forall|input: &str| vstd::utf8::encode_utf8(input@) == image ==> #[trigger] decode.requires((input,)),
        forall|input: &str, r: Result<T,Failure>| vstd::utf8::encode_utf8(input@) == image
            && #[trigger] decode.ensures((input,),r) ==> if ok.6 { r == Ok(*profile) } else { r == Err(Failure::Decode) },
    ensures out.is_ok() ==> out == Ok(*profile),
        out.err() == (if !ok.0 {Some(Failure::Encode)} else if !ok.1 {Some(Failure::Open)}
        else if !ok.2 {Some(Failure::Write)} else if !ok.3 {Some(Failure::Sync)}
        else if !ok.4 {Some(Failure::Rename)} else if !parent_synced {Some(Failure::DirectorySync)}
        else if !ok.5 {Some(Failure::Read)}
        else if !ok.6 {Some(Failure::Decode)} else {None}),
        out == Err(Failure::DirectorySync) ==> (
            rename.ensures((&stage,&target),Ok(()))
            && barrier.ensures((&parent,),Err(Failure::DirectorySync))),
        out.is_ok() ==> {
            &&& open.ensures((&stage,),Ok(handle))
            &&& sync.ensures((handle,),Ok(()))
            &&& rename.ensures((&stage,&target),Ok(()))
            &&& barrier.ensures((&parent,),Ok(()))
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
    let publication = crate::profile_command::save_and_confirm(
        profile,
        &target,
        |selected: &T, at: &u64| -> (r: Result<(), Failure>)
            requires selected == profile, *at == target,
            ensures r == (if !ok.0 { Err(Failure::Encode) } else if !ok.1 { Err(Failure::Open) }
                else if !ok.2 { Err(Failure::Write) } else if !ok.3 { Err(Failure::Sync) }
                else if !ok.4 { Err(Failure::Rename) } else { Ok(()) }),
                r.is_ok() ==> {
                    &&& open.ensures((&stage,), Ok(handle))
                    &&& sync.ensures((handle,), Ok(()))
                    &&& rename.ensures((&stage, at), Ok(()))
                    &&& exists|text: String, data: &[u8]| #[trigger] encode.ensures((profile,), Ok(text))
                        && vstd::utf8::encode_utf8(text@) == data@ && data@ == image
                        && #[trigger] write.ensures((&handle, data), Ok(()))
                },
        {
            crate::document_io::save(at, selected, encode, persist)
        },
        |at: &u64| requires *at == target { },
        |at: &u64| -> (r: Result<(), Failure>)
            requires *at == target,
            ensures barrier.ensures((&parent,), r),
        {
            let r = crate::profile_command::confirm_parent(
                &(*at, parent),
                |path: &(u64, u64)| -> (selected: Option<&u64>)
                    requires path.0 == target, path.1 == parent,
                    ensures selected == Some(&path.1),
                { Some(&path.1) },
                || -> (error: Failure) ensures error == Failure::Open { Failure::Open },
                |directory: &u64| -> (synced: Result<(), Failure>)
                    requires *directory == parent,
                    ensures barrier.ensures((directory,), synced),
                {
                    let synced = barrier(directory);
                    assert(barrier.ensures((directory,), synced));
                    synced
                },
            );
            r
        },
    );
    publication?;
    crate::document_io::load(&target, read, decode)
}

/// An already-visible grant is confirmed in the same parent directory as a new grant.
fn confirm_existing_grant<G:Copy>(parent:&u64,
    sync_parent:impl FnOnce(&u64)->Result<(),Failure>,
) -> (out:Result<Option<(u64,G)>,Failure>)
    requires sync_parent.requires((parent,)),
    ensures match out {
        Ok(None) => sync_parent.ensures((parent,),Ok(())),
        Ok(Some(_)) => false,
        Err(error) => sync_parent.ensures((parent,),Err(error)),
    },
{
    crate::profile_command::confirm_existing((), parent, sync_parent)?;
    Ok(None)
}

/// The new-grant branch forwards the exact updated image to the production save
/// adapter. The persisted bytes must decode to that image on a successful read.
fn grant_image_round_trip<G:Copy>(
    profile:u64, grant:G, already_present:bool, target:&u64, stage:u64, parent:u64, handle:u64, parent_synced:bool,
    encode:impl FnOnce(&(u64,G))->Result<String,Failure>,
    read:impl FnOnce(&u64)->Result<String,Failure>,
    decode:impl FnOnce(&str)->Result<(u64,G),Failure>,
    Ghost(bytes):Ghost<Seq<u8>>,
) -> (out:Result<Option<(u64,G)>,Failure>)
    requires
        encode.requires((&(profile,grant),)),
        forall|r:Result<String,Failure>| #[trigger] encode.ensures((&(profile,grant),),r)
            ==> (r matches Ok(text) && vstd::utf8::encode_utf8(text@) == bytes),
        read.requires((target,)),
        forall|r:Result<String,Failure>| #[trigger] read.ensures((target,),r)
            ==> (r matches Ok(text) && vstd::utf8::encode_utf8(text@) == bytes),
        forall|s:&str| vstd::utf8::encode_utf8(s@)==bytes ==> #[trigger] decode.requires((s,)),
        forall|s:&str,r:Result<(u64,G),Failure>| vstd::utf8::encode_utf8(s@)==bytes
            && #[trigger] decode.ensures((s,),r) ==> r==Ok((profile,grant)),
    ensures out == if !parent_synced { Err(Failure::DirectorySync) }
        else if already_present { Ok(None) } else { Ok(Some((profile,grant))) },
{
    crate::profile_command::publish_grant(profile,grant,
        |_:&u64, _:&G| -> (r:bool) ensures r==already_present { already_present },
        |_:u64| -> (r:Result<Option<(u64,G)>,Failure>)
            ensures r == if parent_synced { Ok(None) } else { Err(Failure::DirectorySync) },
        {
            confirm_existing_grant(&parent,
                |directory:&u64| -> (r:Result<(),Failure>)
                    requires *directory == parent,
                    ensures r == if parent_synced { Ok(()) } else { Err(Failure::DirectorySync) },
                { if parent_synced { Ok(()) } else { Err(Failure::DirectorySync) } })
        },
        |selected:u64,candidate:G| -> (r:Result<Option<(u64,G)>,Failure>)
            requires selected==profile, candidate==grant,
            ensures r == if parent_synced { Ok(Some((selected,candidate))) } else { Err(Failure::DirectorySync) },
        {
            let image=(selected,candidate);
            let reopened=publish_and_reopen(&image, stage,*target,parent,handle,Ghost(bytes),
                encode,
                |_:&u64| -> (r:Result<u64,Failure>) ensures r==Ok(handle) { Ok(handle) },
                |_:&u64,_:&[u8]| -> (r:Result<(),Failure>) ensures r==Ok(()) { Ok(()) },
                |_:u64| -> (r:Result<(),Failure>) ensures r==Ok(()) { Ok(()) },
                |_:&u64,_:&u64| -> (r:Result<(),Failure>) ensures r==Ok(()) { Ok(()) },
                |directory:&u64| -> (r:Result<(),Failure>)
                    requires *directory == parent,
                    ensures r == if parent_synced { Ok(()) } else { Err(Failure::DirectorySync) },
                { if parent_synced { Ok(()) } else { Err(Failure::DirectorySync) } },
                read,decode,parent_synced,(true,true,true,true,true,true,true))?;
            Ok(Some(reopened))
        })
}

/// Recover the exact capsule and endpoint from a freshly saved egress grant.
fn egress_image_round_trip(
    profile:u64, capsule:u64, endpoint:u64, existing:Option<(u64,u64)>,
    target:&u64, stage:u64, parent:u64, handle:u64, parent_synced:bool,
    encode:impl FnOnce(&(u64,(u64,u64)))->Result<String,Failure>,
    read:impl FnOnce(&u64)->Result<String,Failure>,
    decode:impl FnOnce(&str)->Result<(u64,(u64,u64)),Failure>,
    Ghost(bytes):Ghost<Seq<u8>>,
) -> (out:Result<Option<(u64,(u64,u64))>,Failure>)
    requires
        encode.requires((&(profile,(capsule,endpoint)),)),
        forall|r:Result<String,Failure>| #[trigger] encode.ensures((&(profile,(capsule,endpoint)),),r)
            ==> (r matches Ok(text) && vstd::utf8::encode_utf8(text@) == bytes),
        read.requires((target,)),
        forall|r:Result<String,Failure>| #[trigger] read.ensures((target,),r)
            ==> (r matches Ok(text) && vstd::utf8::encode_utf8(text@) == bytes),
        forall|s:&str| vstd::utf8::encode_utf8(s@)==bytes ==> #[trigger] decode.requires((s,)),
        forall|s:&str,r:Result<(u64,(u64,u64)),Failure>| vstd::utf8::encode_utf8(s@)==bytes
            && #[trigger] decode.ensures((s,),r) ==> r==Ok((profile,(capsule,endpoint))),
    ensures out == if !parent_synced { Err(Failure::DirectorySync) }
        else if existing == Some((capsule,endpoint)) { Ok(None) }
        else { Ok(Some((profile,(capsule,endpoint)))) },
{
    let already_present = match existing {
        Some((stored_capsule,stored_endpoint)) => stored_capsule == capsule && stored_endpoint == endpoint,
        None => false,
    };
    grant_image_round_trip(profile,(capsule,endpoint),already_present,target,stage,parent,handle,
        parent_synced,encode,read,decode,Ghost(bytes))
}

}
