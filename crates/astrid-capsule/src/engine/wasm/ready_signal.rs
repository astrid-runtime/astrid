//! Keep readiness publication scoped to the Store's runtime generation.
use vstd::prelude::*;

verus! {

pub(super) struct ReadySignal<S> {
    generation: Option<u64>,
    sender: S,
}

pub(super) struct ReadyReceiver<R> {
    generation: Option<u64>,
    receiver: R,
}

pub(super) fn bind_channel<S, R>(
    generation: Option<u64>,
    endpoints: (S, R),
) -> (bound: (ReadySignal<S>, ReadyReceiver<R>))
    ensures
        bound.0.binding() == (generation, endpoints.0),
        bound.1.binding() == (generation, endpoints.1),
{
    let (sender, receiver) = endpoints;
    (ReadySignal::new(generation, sender), ReadyReceiver { generation, receiver })
}

impl<R> ReadyReceiver<R> {
    pub(super) closed spec fn binding(&self) -> (Option<u64>, R) {
        (self.generation, self.receiver)
    }

    pub(super) fn for_generation(&self, current: Option<u64>) -> (receiver: Option<&R>)
        ensures
            receiver.is_some() == (current == self.binding().0),
            receiver matches Some(value) ==> *value == self.binding().1,
    {
        if same_generation(current, self.generation) { Some(&self.receiver) } else { None }
    }
}

fn same_generation(current: Option<u64>, installed: Option<u64>) -> (matches: bool)
    ensures matches == (current == installed),
{
    match (current, installed) {
        (Some(current), Some(expected)) => current == expected,
        (None, None) => true,
        _ => false,
    }
}

pub(super) fn admit_worker_activation(
    channel: Option<u64>,
    store: Option<u64>,
    activated: bool,
    cancelled: bool,
) -> (admitted: bool)
    ensures admitted == (channel == store && activated && !cancelled),
{
    same_generation(channel, store) && activated && !cancelled
}

pub(super) fn poll_live_worker<A, R, F: FnOnce(A) -> R>(
    cancelled: bool,
    operand: A,
    poll: F,
) -> (result: Option<R>)
    requires !cancelled ==> poll.requires((operand,)),
    ensures
        result.is_some() == !cancelled,
        result matches Some(value) ==> poll.ensures((operand,), value),
{
    if cancelled { None } else { Some(poll(operand)) }
}

#[cfg(verus_keep_ghost)]
fn live_worker_poll_keeps_the_operand(cancelled: bool, guest: u64, context: u64)
    -> (result: Option<(u64, u64)>)
    ensures result == if cancelled { None } else { Some((guest, context)) },
{
    poll_live_worker(cancelled, (guest, context),
        |operand: (u64, u64)| -> (result: (u64, u64)) ensures result == operand
        { operand },
    )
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
        let matches = same_generation(current, self.generation);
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

#[cfg(verus_keep_ghost)]
fn readiness_channel_preserves_both_endpoints(
    installed: Option<u64>, active: Option<u64>, sender: u64, receiver: u64,
) -> (endpoints: (Option<u64>, Option<u64>))
    ensures endpoints ==
        if installed == active { (Some(sender), Some(receiver)) } else { (None, None) },
{
    let (tx, rx) = bind_channel(installed, (sender, receiver));
    let published = tx.publish(active,
        |channel: &u64| -> (selected: u64) ensures selected == *channel
        { *channel },
    );
    let observed = match rx.for_generation(active) {
        Some(channel) => Some(*channel),
        None => None,
    };
    (published, observed)
}

}
