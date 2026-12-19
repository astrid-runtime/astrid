//! Capture the owner and UID together before dispatch can await.

use vstd::prelude::*;

verus! {

pub(crate) fn capture_reply_recipient<O, U>(owner: Option<O>, uid: Option<U>)
    -> (recipient: (Option<O>, Option<U>))
    ensures recipient == (owner, uid),
{
    (owner, uid)
}

}
