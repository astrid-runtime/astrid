//! Validate the address of a user returned by a related snapshot read.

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
        Err(_) => true,
    },
{
    let id = user_id(expected, observed, key).map_err(address_error)?;
    let row = decode(value)?;
    let out = bind(id, row);
    proof {
        if out.is_ok() {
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

}
