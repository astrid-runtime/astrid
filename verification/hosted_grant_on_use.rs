//! Compose grant offer admission with the later profile writer binding.
use crate::grant_owner::expected_uid;
use crate::grant_response_authority::matches;
use crate::native_device_fence_address::release_pair;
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

/// Correlate the transport response before releasing the profile operation.
/// The current-registration and retirement observations are supplied by the
/// native profile and fence guards.
fn responsive_grant<R, F: FnOnce() -> R>(
    same_origin: bool,
    external: bool,
    offered_uid: &[u8; 32],
    response_uid: Option<&[u8; 32]>,
    offered: (Option<&str>, Option<u128>),
    response: (Option<&str>, Option<u128>),
    current_registration: bool,
    retired_registration: bool,
    apply: F,
) -> (out: Option<R>)
    requires apply.requires(()),
    ensures
        if same_origin
            && (if external { response_uid matches Some(uid) && uid@ == offered_uid@ }
                else { response_uid.is_none() })
            && (match (offered.0, response.0) {
                (None, None) => true,
                (Some(a), Some(b)) => a@ == b@,
                _ => false,
            })
            && offered.1 == response.1
            && current_registration && !retired_registration {
            out matches Some(result) && apply.ensures((), result)
        } else { out.is_none() },
{
    if !matches(same_origin, external, offered_uid, response_uid, offered, response)
        || !current_registration {
        return None;
    }
    release_pair(false, retired_registration, apply)
}

}
