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

}
