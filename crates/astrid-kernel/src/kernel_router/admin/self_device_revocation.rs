//! Identify when a confirmed deletion retired the caller's own registration.

use vstd::prelude::*;

verus! {
pub(super) fn matches_registration(
    same_principal: bool,
    same_key: bool,
    admitted: Option<u128>,
    retired: Option<u128>,
) -> (matches: bool)
    ensures matches == (same_principal && same_key && admitted == retired),
{
    same_principal && same_key && match (admitted, retired) {
        (Some(admitted), Some(retired)) => admitted == retired,
        (None, None) => true,
        _ => false,
    }
}
}
