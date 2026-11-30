//! Independently varying lifetime observations surround the suspended body poll.
use crate::frame_poll::FramePoll;
use vstd::prelude::*;

verus! {
fn delivery<C, T>(bearer: &C, received: Option<T>, before: impl FnOnce(&C) -> bool,
    after: impl FnOnce(&C) -> bool) -> (out: Option<T>)
    requires before.requires((bearer,)), after.requires((bearer,)),
    ensures
        exists|admitted: bool| #[trigger] before.ensures((bearer,), admitted)
            && (if admitted && received.is_some() {
                exists|live: bool| #[trigger] after.ensures((bearer,), live)
                    && out == (if live { received } else { None })
            } else { out.is_none() }),
{
    let poll = FramePoll::begin(bearer, before)?;
    poll.release(received?, after)
}
}
