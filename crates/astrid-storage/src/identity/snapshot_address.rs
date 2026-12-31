//! Validate the address of a user returned by a related snapshot read.

#[cfg(not(verus_keep_ghost))]
use super::record_binding;
#[cfg(verus_keep_ghost)]
use crate::identity_record_binding as record_binding;
#[cfg(not(verus_keep_ghost))]
use crate::kv::{KvEntry, KvRelatedRead};
#[cfg(verus_keep_ghost)]
use crate::kv_entry::{KvEntry, KvRelatedRead};
#[cfg(verus_keep_ghost)]
use crate::marker_key as uuid_text;
#[cfg(not(verus_keep_ghost))]
use astrid_core::uuid_text;
use vstd::prelude::*;

verus! {

pub(super) enum AddressError {
    Namespace,
    UserKey,
}

pub(super) const USER_PREFIX: &[u8; 5] = b"user/";

pub(super) open spec fn spells_user_key(id: Seq<u8>, key: Seq<u8>) -> bool {
    let prefix = USER_PREFIX@;
    key.len() >= prefix.len() && key.take(prefix.len() as int) == prefix
        && uuid_text::spells(id, key.skip(prefix.len() as int))
}

/// Produce the exact canonical storage address for this UUID.
pub(super) fn encode_user_key(id:&[u8;16]) -> (out:Vec<u8>)
    ensures spells_user_key(id@,out@),
{
    let suffix = uuid_text::encode(id);
    let mut key = Vec::with_capacity(41);
    assert(key@ =~= Seq::<u8>::empty());
    key.extend_from_slice(USER_PREFIX);
    key.extend_from_slice(&suffix);
    assert(key@ =~= USER_PREFIX@ + suffix@);
    assert(key@.take(5) =~= USER_PREFIX@);
    assert(key@.skip(5) =~= suffix@);
    key
}

/// Select a user storage key only from the address-validated link returned by the decoder.
pub(super) fn resolve_user_key<Row,E,D,B,I>(
    address:&str,value:&[u8],decode:D,bind:B,identity:I,
) -> (out:Result<Vec<u8>,E>)
    where D:FnOnce(&[u8])->Result<Row,E>,B:FnOnce(&str,Row)->Result<Row,E>,
        I:FnOnce(&Row)->[u8;16],
    requires decode.requires((value,)),
        forall|row:Row| #[trigger] decode.ensures((value,),Ok(row)) ==> bind.requires((address,row)),
        forall|row:Row,bound:Row| #[trigger] bind.ensures((address,row),Ok(bound)) ==> identity.requires((&bound,)),
    ensures match out {
        Ok(key) => exists|row:Row,bound:Row,id:[u8;16]|
            #[trigger] decode.ensures((value,),Ok(row)) &&
            #[trigger] bind.ensures((address,row),Ok(bound)) &&
            #[trigger] identity.ensures((&bound,),id) && spells_user_key(id@,key@),
        Err(error) => decode.ensures((value,),Err(error)) || exists|row:Row|
            #[trigger] decode.ensures((value,),Ok(row)) && #[trigger] bind.ensures((address,row),Err(error)),
    },
{
    let encode = |id:[u8;16]| -> (key:Vec<u8>) ensures spells_user_key(id@,key@),
    { encode_user_key(&id) };
    let out = record_binding::decode_link(address,value,decode,bind,identity,encode);
    proof {
        if let Ok(key) = &out {
            let (row,bound,id,target) = choose|row:Row,bound:Row,id:[u8;16],target:Vec<u8>|
                #[trigger] decode.ensures((value,),Ok(row)) && #[trigger] bind.ensures((address,row),Ok(bound)) &&
                #[trigger] identity.ensures((&bound,),id) && #[trigger] encode.ensures((id,),target) &&
                out == Ok(target);
            assert(spells_user_key(id@,key@));
            assert(exists|r:Row,b:Row,selected:[u8;16]|
                #[trigger] decode.ensures((value,),Ok(r)) && #[trigger] bind.ensures((address,r),Ok(b)) &&
                #[trigger] identity.ensures((&b,),selected) && spells_user_key(selected@,key@)) by {
                assert(decode.ensures((value,),Ok(row)) && bind.ensures((address,row),Ok(bound)) &&
                    identity.ensures((&bound,),id) && spells_user_key(id@,key@));
            }
        }
    }
    out
}

/// A related-read result must carry the key selected by its callback.
pub(super) fn require_selected_key<T,E>(
    selected:Option<&[u8]>,observed:&[u8],row:T,mismatch:E,
) -> (out:Result<T,E>)
    ensures out == if selected matches Some(key) && key@ == observed@ {
        Ok(row)
    } else { Err(mismatch) },
{
    let Some(key) = selected else { return Err(mismatch); };
    if key == observed {
        assert(key@ =~= observed@);
        Ok(row)
    } else {
        Err(mismatch)
    }
}

/// Dispatch a backend reply, with fallback only for an explicitly unsupported read.
pub(super) fn finish_related<T,E,D>(
    reply:Result<KvRelatedRead,E>,selected:Option<&[u8]>,mismatch:impl FnOnce()->E,decode:D,
) -> (out:Result<RelatedIdentity<T>,E>)
    where D:FnOnce(&KvEntry,&[u8])->Result<T,E>,
    requires forall|row:KvEntry,bytes:&[u8]| reply == Ok(KvRelatedRead::Found(row)) &&
        #[trigger] row.spells_key(bytes@) && (selected matches Some(key) && key@ == bytes@)
        ==> #[trigger] decode.requires((&row,bytes)),
        reply is Ok ==> mismatch.requires(()),
    ensures match reply {
        Err(error) => out == Err(error),
        Ok(KvRelatedRead::Unsupported) => out == Ok(RelatedIdentity::Compatibility),
        Ok(KvRelatedRead::Missing) => out == Ok(RelatedIdentity::Snapshot(None)),
        Ok(KvRelatedRead::Found(row)) =>
            exists|bytes:&[u8]| #[trigger] row.spells_key(bytes@) &&
            (if selected matches Some(key) && key@ == bytes@ {
                match out {
                    Ok(RelatedIdentity::Snapshot(Some(user))) => decode.ensures((&row,bytes),Ok(user)),
                    Err(error) => decode.ensures((&row,bytes),Err(error)),
                    _ => false,
                }
            } else { out matches Err(error) && mismatch.ensures((),error) }),
    },
{
    match reply? {
        KvRelatedRead::Unsupported => Ok(RelatedIdentity::Compatibility),
        KvRelatedRead::Missing => Ok(RelatedIdentity::Snapshot(None)),
        KvRelatedRead::Found(row) => {
            let observed = row.key_bytes();
            require_selected_key(selected,observed,(),mismatch())?;
            let user = decode(&row,observed)?;
            Ok(RelatedIdentity::Snapshot(Some(user)))
        },
    }
}

pub(super) enum RelatedIdentity<T> {
    Compatibility,
    Snapshot(Option<T>),
}

impl<T> RelatedIdentity<T> {
    /// Project only an admitted snapshot value while preserving its dispatch decision.
    pub(super) fn project<U,F:FnOnce(T)->U>(self,project:F) -> (out:RelatedIdentity<U>)
        requires forall|value:T| self == RelatedIdentity::Snapshot(Some(value)) ==> project.requires((value,)),
        ensures match self {
            RelatedIdentity::Compatibility => out == RelatedIdentity::Compatibility,
            RelatedIdentity::Snapshot(None) => out == RelatedIdentity::Snapshot(None),
            RelatedIdentity::Snapshot(Some(value)) => out matches RelatedIdentity::Snapshot(Some(result)) &&
                project.ensures((value,),result),
        },
    {
        match self {
            RelatedIdentity::Compatibility => RelatedIdentity::Compatibility,
            RelatedIdentity::Snapshot(None) => RelatedIdentity::Snapshot(None),
            RelatedIdentity::Snapshot(Some(value)) => RelatedIdentity::Snapshot(Some(project(value))),
        }
    }
}

/// Decode a related user only from the admitted row and preserve its UUID binding.
#[expect(clippy::too_many_arguments, reason = "the reply and each independent decoding boundary are explicit")]
pub(super) fn finish_related_user<Row,E,Refusal,AddressErr,Decode,Mismatch,Identity>(
    reply:Result<KvRelatedRead,E>, selected:Option<&[u8]>, expected:&[u8],
    refusal:Refusal,address_error:AddressErr,decode:Decode,mismatch:Mismatch,identity:Identity,
) -> (out:Result<RelatedIdentity<Row>,E>)
    where Refusal:FnOnce()->E,AddressErr:FnOnce(AddressError)->E,
        Decode:FnOnce(&Vec<u8>)->Result<Row,E>,Mismatch:FnOnce([u8;16])->E,
        Identity:FnOnce(&Row)->[u8;16],
    requires reply is Ok ==> refusal.requires(()),
        forall|e:AddressError| #[trigger] address_error.requires((e,)),
        forall|bytes:&Vec<u8>| #[trigger] decode.requires((bytes,)),
        forall|id:[u8;16]| #[trigger] mismatch.requires((id,)),
        forall|row:Row,bytes:&Vec<u8>| #[trigger] decode.ensures((bytes,),Ok(row)) ==> identity.requires((&row,)),
    ensures match reply {
        Err(error) => out == Err(error),
        Ok(KvRelatedRead::Unsupported) => out == Ok(RelatedIdentity::Compatibility),
        Ok(KvRelatedRead::Missing) => out == Ok(RelatedIdentity::Snapshot(None)),
        Ok(KvRelatedRead::Found(entry)) => match out {
            Err(_) => true,
            Ok(RelatedIdentity::Snapshot(Some(user))) =>
                (exists|key:&[u8],namespace:&[u8]|
                    #[trigger] entry.spells_key(key@) && #[trigger] entry.spells_namespace(namespace@) &&
                    (selected matches Some(wanted) && wanted@ == key@) && namespace@ == expected@ &&
                    (exists|id:[u8;16]| #[trigger] identity.ensures((&user,),id) && spells_user_key(id@,key@))) &&
                decode.ensures((&entry.value,),Ok(user)),
            _ => false,
        },
    },
{
    let decode_row = |entry:&KvEntry,key:&[u8]| -> (out:Result<Row,E>)
        requires entry.spells_key(key@), selected matches Some(wanted) && wanted@ == key@,
        ensures out matches Ok(user) ==> decode.ensures((&entry.value,),Ok(user)) &&
            exists|key:&[u8],namespace:&[u8]|
                #[trigger] entry.spells_key(key@) && #[trigger] entry.spells_namespace(namespace@) &&
                namespace@ == expected@ &&
                (selected matches Some(wanted) && wanted@ == key@) &&
                (exists|id:[u8;16]| #[trigger] identity.ensures((&user,),id) && spells_user_key(id@,key@)),
    {
        let namespace = entry.namespace_bytes();
        // Reuse the original vector as the decoder input while checking its byte view.
        let value = &entry.value;
        decode_bound_user((expected,namespace),key,value.as_slice(),address_error,
            |_bytes:&[u8]| -> (out:Result<Row,E>)
                ensures decode.ensures((value,),out),
            { decode(value) },mismatch,identity)
    };
    finish_related(reply,selected,refusal,decode_row)
}

/// Admit only canonical user addresses within the scope of this read.
pub(super) fn user_id(expected: &[u8], observed: &[u8], key: &[u8])
    -> (out: Result<[u8; 16], AddressError>)
    ensures
        (out == Err(AddressError::Namespace)) == (expected@ != observed@),
        out matches Ok(id) ==> expected@ == observed@ && spells_user_key(id@, key@),
        forall|id: [u8; 16]| expected@ == observed@ && #[trigger] spells_user_key(id@, key@)
            ==> out == Ok(id),
{
    if expected != observed {
        return Err(AddressError::Namespace);
    }
    assert(expected@ =~= observed@);
    let prefix = USER_PREFIX.as_slice();
    if key.len() < prefix.len() {
        return Err(AddressError::UserKey);
    }
    let (start, spelling) = key.split_at(prefix.len());
    if start != prefix {
        return Err(AddressError::UserKey);
    }
    assert(start@ =~= prefix@);
    uuid_text::decode(spelling).ok_or(AddressError::UserKey)
}

/// Decode the value from the addressed row, then bind the result to that UUID.
pub(super) fn decode_user<Row, T, E, Error, Decode, Bind>(
    expected: &[u8], observed: &[u8], key: &[u8], value: &[u8],
    address_error: Error, decode: Decode, bind: Bind,
) -> (out: Result<T, E>)
    where Error: FnOnce(AddressError) -> E, Decode: FnOnce(&[u8]) -> Result<Row, E>,
        Bind: FnOnce([u8; 16], Row) -> Result<T, E>,
    requires forall|error: AddressError| #[trigger] address_error.requires((error,)),
        decode.requires((value,)),
        forall|id: [u8; 16], row: Row| #[trigger] spells_user_key(id@, key@)
            && #[trigger] decode.ensures((value,), Ok(row)) ==> bind.requires((id, row)),
    ensures match out {
        Ok(_) => expected@ == observed@ && exists|id: [u8; 16], row: Row|
            #[trigger] spells_user_key(id@, key@) && #[trigger] decode.ensures((value,), Ok(row))
            && #[trigger] bind.ensures((id, row), out),
        Err(error) =>
            address_error.ensures((AddressError::Namespace,),error) && expected@ != observed@ ||
            address_error.ensures((AddressError::UserKey,),error) && expected@ == observed@ &&
                !(exists|id:[u8;16]| #[trigger] spells_user_key(id@,key@)) ||
            (expected@ == observed@ &&
                (exists|id:[u8;16]| #[trigger] spells_user_key(id@,key@)) &&
                decode.ensures((value,),Err(error))) ||
            (expected@ == observed@ && exists|id:[u8;16],row:Row|
                #[trigger] spells_user_key(id@,key@) && #[trigger] decode.ensures((value,),Ok(row)) &&
                #[trigger] bind.ensures((id,row),Err(error))),
    },
{
    let address = user_id(expected, observed, key);
    let id = match address {
        Ok(id) => id,
        Err(e) => {
            let error = address_error(e);
            proof {
                assert(address_error.ensures((e,),error));
                if e is UserKey {
                    assert forall|id:[u8;16]| #[trigger] spells_user_key(id@,key@)
                        implies false by { assert(address == Ok(id)); }
                }
            }
            return Err(error);
        },
    };
    let row = decode(value)?;
    let out = bind(id, row);
    proof {
        if let Err(error) = &out {
            assert(exists|owner:[u8;16],selected:Row|
                #[trigger] spells_user_key(owner@,key@) && #[trigger] decode.ensures((value,),Ok(selected)) &&
                #[trigger] bind.ensures((owner,selected),Err(*error))) by {
                assert(spells_user_key(id@,key@) && decode.ensures((value,),Ok(row)) &&
                    bind.ensures((id,row),Err(*error)));
            }
        } else {
            assert(exists|owner: [u8; 16], selected: Row|
                #[trigger] spells_user_key(owner@, key@) && #[trigger] decode.ensures((value,), Ok(selected))
                && #[trigger] bind.ensures((owner, selected), out)) by {
                assert(spells_user_key(id@, key@) && decode.ensures((value,), Ok(row))
                    && bind.ensures((id, row), out));
            }
        }
    }
    out
}

/// Bind the original decoded row directly to the UUID spelled by the snapshot key.
pub(super) fn decode_bound_user<Row,E,AddressErr,Decode,Mismatch,Identity>(
    namespaces:(&[u8],&[u8]),key:&[u8],value:&[u8],
    address_error:AddressErr,decode:Decode,mismatch:Mismatch,identity:Identity,
) -> (out:Result<Row,E>)
    where AddressErr:FnOnce(AddressError)->E,Decode:FnOnce(&[u8])->Result<Row,E>,
        Mismatch:FnOnce([u8;16])->E,Identity:FnOnce(&Row)->[u8;16],
    requires forall|e:AddressError| #[trigger] address_error.requires((e,)),
        decode.requires((value,)),
        forall|id:[u8;16]| #[trigger] spells_user_key(id@,key@) ==> mismatch.requires((id,)),
        forall|row:Row| #[trigger] decode.ensures((value,),Ok(row)) ==> identity.requires((&row,)),
    ensures out matches Ok(row) ==> namespaces.0@ == namespaces.1@ &&
        decode.ensures((value,),Ok(row)) &&
        (exists|id:[u8;16]| #[trigger] identity.ensures((&row,),id) && spells_user_key(id@,key@)),
{
    let bind = |id:[u8;16],row:Row| -> (out:Result<Row,E>)
        requires spells_user_key(id@,key@),decode.ensures((value,),Ok(row)),
        ensures out.is_ok() ==> out == Ok(row) && identity.ensures((&row,),id),
    {
        let error = mismatch(id);
        let bound = record_binding::bind_user_uuid(row,id,error,identity);
        proof {
            if bound.is_ok() {
                let actual = choose|actual:[u8;16]| #[trigger] identity.ensures((&row,),actual) &&
                    bound == if actual@ == id@ { Ok(row) } else { Err(error) };
                assert(actual =~= id);
            }
        }
        bound
    };
    let result = decode_user(namespaces.0,namespaces.1,key,value,address_error,decode,bind);
    proof {
        if let Ok(row) = &result {
            let (id,decoded) = choose|id:[u8;16],selected:Row| #[trigger] spells_user_key(id@,key@)
                && #[trigger] decode.ensures((value,),Ok(selected))
                && #[trigger] bind.ensures((id,selected),result);
            assert(*row == decoded);
            assert(identity.ensures((row,),id));
        }
    }
    result
}

}
