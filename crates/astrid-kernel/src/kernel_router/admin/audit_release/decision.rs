//! An audit reply must use the principal bound at admission.
use vstd::prelude::*;

verus! {

pub(crate) fn publish_bound<Uid: Copy, T, F>(
    admitted: Option<Uid>,
    pending: T,
    publish: F,
) -> (published: bool)
    where F: FnOnce(Uid, T) -> bool,
    requires admitted matches Some(uid) ==> publish.requires((uid, pending)),
    ensures
        admitted.is_none() ==> !published,
        admitted matches Some(uid) ==> publish.ensures((uid, pending), published),
{
    match admitted {
        Some(uid) => publish(uid, pending),
        None => false,
    }
}

}
