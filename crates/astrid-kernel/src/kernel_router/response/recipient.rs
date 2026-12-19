//! Capture the owner and UID together before dispatch can await.

use vstd::prelude::*;

verus! {

pub(crate) fn capture_reply_recipient<O, U>(owner: Option<O>, uid: Option<U>)
    -> (recipient: (Option<O>, Option<U>))
    ensures recipient == (owner, uid),
{
    (owner, uid)
}

/// Apply the captured recipient to the caller's reply fields.
pub(crate) fn stamp_reply_recipient<O, U>(
    owner: &mut Option<O>, uid: &mut Option<U>, recipient: (Option<O>, Option<U>),
)
    ensures *final(owner) == recipient.0, *final(uid) == recipient.1,
{
    *owner = recipient.0;
    *uid = recipient.1;
}

}
