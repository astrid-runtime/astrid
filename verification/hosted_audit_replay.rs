//! Conditional installation and independent readback of a durable append projection.
use crate::audit_replay::Projection;
use vstd::prelude::*;

verus! {
/// A storage adapter receives the complete conditional write. Its success bit
/// and any later readback may vary independently under concurrency.
fn replay<'a>(ns: &'a str, key: &'a str, prior: Option<&'a [u8]>, desired: &'a [u8],
    swapped: bool, observed: Option<&'a [u8]>) -> (accepted: bool)
    ensures accepted == (swapped || (observed matches Some(bytes) && bytes@ == desired@)),
{
    let projection = Projection { namespace: ns, key, expected: prior, next: desired };
    let install = |n: &'a str, k: &'a str, e: Option<&'a [u8]>, d: &'a [u8]| -> (value: bool)
        requires n == ns, k == key, e == prior, d == desired,
        ensures value == swapped,
    { swapped };
    let wrote = projection.install(install);
    let read = |n: &'a str, k: &'a str| -> (value: Option<&'a [u8]>)
        requires n == ns, k == key, !swapped,
        ensures value == observed,
    { observed };
    match projection.read_after_conflict(wrote, read) {
        None => true,
        Some(current) => projection.confirms(current),
    }
}
}
