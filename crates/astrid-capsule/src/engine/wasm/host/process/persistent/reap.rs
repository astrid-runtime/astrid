//! Request termination through the detached entry's own monitor token.
use vstd::prelude::*;

verus! {
pub(super) fn request_termination<T, Cancel: FnOnce(T)>(token: T, cancel: Cancel)
    requires cancel.requires((token,)),
    ensures cancel.ensures((token,), ()),
{
    cancel(token);
}
}
