//! Correlate the responder's authenticated principal and device to an offer.
use vstd::prelude::*;

verus! {

/// Compare an approval response or recipient with the offer's authority.
#[must_use]
pub fn matches(
    same_origin: bool,
    external: bool,
    expected_uid: &[u8; 32],
    response_uid: Option<&[u8; 32]>,
    offered: (Option<&str>, Option<u128>),
    response: (Option<&str>, Option<u128>),
) -> (accepted: bool)
    ensures accepted == (same_origin
        && (if external { response_uid matches Some(uid) && uid@ == expected_uid@ }
            else { response_uid.is_none() })
        && (match (offered.0, response.0) {
            (None, None) => true,
            (Some(left), Some(right)) => left@ == right@,
            _ => false,
        })
        && offered.1 == response.1),
{
    let owner_matches = match (external, response_uid) {
        (true, Some(uid)) => {
            let equal = uid.as_slice() == expected_uid.as_slice();
            if equal { assert(uid@ =~= expected_uid@); }
            equal
        },
        (false, None) => true,
        _ => false,
    };
    let fingerprint_matches = match (offered.0, response.0) {
        (None, None) => true,
        (Some(left), Some(right)) => left == right,
        _ => false,
    };
    same_origin && owner_matches && fingerprint_matches && offered.1 == response.1
}

}
