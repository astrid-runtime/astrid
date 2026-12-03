//! Compose grant offer admission with the later profile writer binding.
use crate::grant_owner::expected_uid;
use crate::principal_binding::{matches_pair, select};
use vstd::prelude::*;

verus! {

/// The writer can receive the original capsule operand only if the original
/// alias still denotes the UID pinned by the prompt.
fn admitted_grant<T, R, F: FnOnce(T) -> R>(
    external: bool,
    stamp: Option<[u8; 32]>,
    at_offer: [u8; 32],
    alias: &[u8],
    live_forward: Option<&[u8; 32]>,
    live_reverse: Option<&[u8]>,
    capsule: T,
    write: F,
) -> (out: Option<R>)
    requires write.requires((capsule,)),
    ensures
        if external == stamp.is_some()
            && (stamp matches Some(uid) ==> uid@ == at_offer@)
            && (live_forward matches Some(uid) && uid@ == at_offer@)
            && (live_reverse matches Some(name) && name@ == alias@) {
            out matches Some(result) && write.ensures((capsule,), result)
        } else { out.is_none() },
{
    let Ok(expected) = expected_uid(external, stamp) else { return None; };
    let Some(captured) = select(expected, at_offer) else { return None; };
    if matches_pair(alias, &captured, live_forward, live_reverse) {
        Some(write(capsule))
    } else {
        None
    }
}

}
