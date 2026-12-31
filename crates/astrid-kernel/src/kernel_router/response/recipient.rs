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

/// Construct the event with the exact serialized body before offering it to the bus.
#[cfg_attr(
    not(verus_keep_ghost),
    expect(clippy::semicolon_if_nothing_returned, reason = "the final block is a Verus proof")
)]
pub(crate) fn publish_reply_event<Payload, Event, Make, Offer>(
    payload: Payload, make: Make, offer: Offer,
)
    where Make: FnOnce(Payload) -> Event, Offer: FnOnce(Event),
    requires make.requires((payload,)),
        forall|event: Event| #[trigger] make.ensures((payload,), event) ==> offer.requires((event,)),
    ensures exists|event: Event| #[trigger] make.ensures((payload,), event)
        && #[trigger] offer.ensures((event,), ()),
{
    let event = make(payload);
    offer(event);
    proof {
        assert(exists|built: Event| #[trigger] make.ensures((payload,), built)
            && #[trigger] offer.ensures((built,), ())) by {
            assert(make.ensures((payload,), event) && offer.ensures((event,), ()));
        }
    }
}

}
