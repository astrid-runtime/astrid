//! Independently varying lifetime observations surround the suspended body poll.
use crate::bearer_lifetime::Lifetime;
use crate::frame_poll::{self, BodyStep};
use vstd::prelude::*;

verus! {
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

fn observed_poll<T>(bearer: &Lifetime<u128>, input: BodyStep<T>,
    first: &Observation, last: &Observation) -> (out: BodyStep<T>)
    ensures out == if !first.allows(bearer) { BodyStep::Closed } else {
        match input {
            BodyStep::Frame(frame) if last.allows(bearer) => BodyStep::Frame(frame),
            BodyStep::Frame(_) | BodyStep::Closed => BodyStep::Closed,
            BodyStep::Pending => BodyStep::Pending,
        }
    },
{
    frame_poll::drive(bearer,
        |b: &Lifetime<u128>| -> (live: bool) ensures live == first.allows(b), { first.observe(b) },
        || -> (polled: BodyStep<T>) ensures polled == input, { input },
        |b: &Lifetime<u128>| -> (live: bool) ensures live == last.allows(b), { last.observe(b) })
}
}
