//! Keep readiness publication scoped to the Store's runtime generation.
use vstd::prelude::*;

verus! {

pub(super) struct ReadySignal<S> {
    generation: Option<u64>,
    sender: S,
}

impl<S> ReadySignal<S> {
    pub(super) closed spec fn binding(&self) -> (Option<u64>, S) {
        (self.generation, self.sender)
    }

    pub(super) fn new(generation: Option<u64>, sender: S) -> (signal: Self)
        ensures signal.binding() == (generation, sender),
    {
        Self { generation, sender }
    }

    pub(super) fn publish<R, Send>(&self, current: Option<u64>, send: Send) -> (result: Option<R>)
        where Send: FnOnce(&S) -> R,
        requires current == self.binding().0 ==> send.requires((&self.binding().1,)),
        ensures
            result.is_some() == (current == self.binding().0),
            result matches Some(value) ==> send.ensures((&self.binding().1,), value),
    {
        let matches = match (current, self.generation) {
            (Some(current), Some(expected)) => current == expected,
            (None, None) => true,
            _ => false,
        };
        if matches { Some(send(&self.sender)) } else { None }
    }
}

#[cfg(verus_keep_ghost)]
fn readiness_uses_the_matching_generation_and_sender(
    installed: Option<u64>, active: Option<u64>, sender: u64,
) -> (notified: Option<u64>)
    ensures notified == if installed == active { Some(sender) } else { None },
{
    ReadySignal::new(installed, sender).publish(active,
        |channel: &u64| -> (published: u64) ensures published == *channel
        { *channel },
    )
}

}
