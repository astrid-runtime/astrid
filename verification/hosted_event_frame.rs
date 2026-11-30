//! Independently varying lifetime observations surround the suspended body poll.
use crate::bearer_lifetime::Lifetime;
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

struct Observation<'a> {
    now: u64,
    principal: u128,
    principal_epoch: Option<u64>,
    key: &'a str,
    key_epoch: Option<u64>,
}

impl Observation<'_> {
    spec fn allows(self, b: &Lifetime<u128>) -> bool {
        &&& self.now < b.expires
        &&& !(self.principal == *b.principal && (self.principal_epoch matches Some(at) && b.issued <= at))
        &&& !(b.device matches Some(key) && key@ == self.key@ && (self.key_epoch matches Some(at) && b.issued <= at))
    }

    fn observe(&self, b: &Lifetime<u128>) -> (live: bool)
        ensures live == self.allows(b),
    {
        b.live(self.now,
            |subject: &u128| -> (epoch: Option<u64>)
                ensures epoch == if *subject == self.principal { self.principal_epoch } else { None },
            { if *subject == self.principal { self.principal_epoch } else { None } },
            |_: &u128, key: &str, issued: u64| -> (denied: bool)
                ensures denied == (key@ == self.key@ && (self.key_epoch matches Some(at) && issued <= at)),
            { match self.key_epoch {
                Some(at) => key == self.key && issued <= at,
                None => false,
            } })
    }
}

fn observed_delivery<T>(bearer: &Lifetime<u128>, received: Option<T>,
    first: &Observation, last: &Observation) -> (out: Option<T>)
    ensures out == if first.allows(bearer) && last.allows(bearer) { received } else { None },
{
    delivery(bearer, received, |b: &Lifetime<u128>| -> (live: bool) ensures live == first.allows(b), { first.observe(b) },
        |b: &Lifetime<u128>| -> (live: bool) ensures live == last.allows(b), { last.observe(b) })
}
}
