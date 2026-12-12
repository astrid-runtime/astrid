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

pub(super) enum ReadyWait {
    Ready,
    Wait,
    Crashed,
}

/// Classify the warm receiver read before starting a shared wait.
pub(super) fn ready_wait(sample: Option<bool>) -> (out:ReadyWait)
    ensures (out is Ready) == (sample == Some(true)),
        (out is Wait) == (sample == Some(false)),
        (out is Crashed) == sample.is_none(),
{
    match sample {
        Some(true) => ReadyWait::Ready,
        Some(false) => ReadyWait::Wait,
        None => ReadyWait::Crashed,
    }
}

#[cfg(verus_keep_ghost)]
fn replacement_wait_rejects_old_receiver(
    generation:Option<u64>, retired:Option<u64>, latched:bool,
) -> (out:ReadyWait)
    ensures (out is Crashed) == (generation != retired),
        (out is Ready) == (generation == retired && latched),
        (out is Wait) == (generation == retired && !latched),
{
    let (_,receiver) = bind_channel(retired,((),latched));
    ready_wait(receiver.observe(generation,
        |value:&bool| -> (out:bool) ensures out == *value, { *value }))
}

/// Populate the shared wait only with a clone from the requested generation.
pub(super) fn append_wait_receiver<R, C>(
    waiting: &mut Vec<R>, receiver: &ReadyReceiver<R>, generation: Option<u64>, clone: C,
) -> (added: bool)
    where C: FnOnce(&R) -> R,
    requires generation == receiver.binding().0 ==> clone.requires((&receiver.binding().1,)),
    ensures
        added == (generation == receiver.binding().0),
        !added ==> final(waiting)@ == old(waiting)@,
        added ==> exists|cloned: R| #[trigger] clone.ensures((&receiver.binding().1,), cloned)
            && final(waiting)@ == old(waiting)@.push(cloned),
{
    let Some(cloned) = receiver.observe(generation, clone) else { return false };
    waiting.push(cloned);
    true
}

#[cfg(verus_keep_ghost)]
fn replacement_shared_wait_keeps_exact_receiver(
    waiting: &mut Vec<u64>, generation: Option<u64>, installed: Option<u64>, channel: u64,
) -> (added: bool)
    ensures
        added == (generation == installed),
        final(waiting)@ == if added { old(waiting)@.push(channel) } else { old(waiting)@ },
{
    let (_, receiver) = bind_channel(installed, ((), channel));
    append_wait_receiver(waiting, &receiver, generation,
        |endpoint: &u64| -> (cloned: u64) ensures cloned == *endpoint,
        { *endpoint },
    )
}

pub(super) struct ReadinessProgress {
    next: usize,
    workers: usize,
}

impl ReadinessProgress {
    pub(super) closed spec fn prefix(&self) -> (usize, usize) {
        (self.next, self.workers)
    }

    pub(super) fn new(workers: usize) -> (progress: Self)
        ensures progress.prefix() == (0, workers),
    {
        Self { next: 0, workers }
    }

    /// The next observation must be for an outstanding worker.
    pub(super) fn pending(&self) -> (index: Option<usize>)
        ensures index == if self.prefix().0 < self.prefix().1 {
            Some(self.prefix().0)
        } else {
            None
        },
    {
        if self.next < self.workers { Some(self.next) } else { None }
    }

    /// Count one successful observation, leaving the prefix intact on failure.
    pub(super) fn acknowledge(&mut self, index: usize, signaled: bool) -> (accepted: bool)
        ensures
            accepted == (signaled && index == old(self).prefix().0 && index < old(self).prefix().1),
            final(self).prefix().1 == old(self).prefix().1,
            accepted ==> final(self).prefix().0 == index + 1,
            !accepted ==> final(self).prefix().0 == old(self).prefix().0,
    {
        if !signaled || self.pending() != Some(index) {
            return false;
        }
        self.next = index + 1;
        true
    }
}

#[cfg(verus_keep_ghost)]
fn replacement_cannot_finish_after_only_one_worker(first_signaled: bool, second_signaled: bool)
    -> (complete: bool)
    ensures complete == (first_signaled && second_signaled),
{
    let mut progress = ReadinessProgress::new(2);
    if !progress.acknowledge(0, first_signaled) { return false; }
    let Some(second) = progress.pending() else { return false; };
    if !progress.acknowledge(second, second_signaled) { return false; }
    progress.pending().is_none()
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

    /// Observe only the receiver for the requested generation.
    pub(super) fn observe<T,F>(&self, current: Option<u64>, inspect:F) -> (out:Option<T>)
        where F:FnOnce(&R)->T,
        requires current == self.binding().0 ==> inspect.requires((&self.binding().1,)),
        ensures out.is_some() == (current == self.binding().0),
            out matches Some(observation) ==> inspect.ensures((&self.binding().1,),observation),
    {
        let receiver = self.for_generation(current)?;
        Some(inspect(receiver))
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

pub(super) enum ActivationSample {
    Wait,
    Stop,
    Published,
}

/// Interpret a sampled watch value and cancellation before waiting or starting.
pub(super) fn activation_sample(published:bool, cancelled:bool) -> (next:ActivationSample)
    ensures (next is Published) == (published && !cancelled),
        (next is Wait) == (!published && !cancelled),
        (next is Stop) == cancelled,
{
    if cancelled { ActivationSample::Stop }
    else if published { ActivationSample::Published }
    else { ActivationSample::Wait }
}

#[cfg(verus_keep_ghost)]
fn activation_publication_and_worker_generation_agree(
    channel:Option<u64>, store:Option<u64>, published:bool, wait_cancelled:bool, start_cancelled:bool,
) -> (admitted:bool)
    ensures admitted == (channel == store && published && !wait_cancelled && !start_cancelled),
{
    let observed = activation_sample(published,wait_cancelled);
    admit_worker_activation(channel,store,matches!(observed, ActivationSample::Published),start_cancelled)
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

/// Deliver the exact ready signal and generation through the live-device adapter.
pub(super) fn publish_guest_ready<S,R,Live>(
    signal: Option<&ReadySignal<S>>, generation: Option<u64>, live: Live,
) -> (out: Option<R>)
    where Live: FnOnce(&ReadySignal<S>, Option<u64>) -> Option<R>,
    requires forall|selected: &ReadySignal<S>| signal == Some(selected)
        ==> live.requires((selected, generation)),
    ensures match signal {
        None => out.is_none(),
        Some(selected) => live.ensures((selected, generation), out),
    },
{
    match signal {
        Some(selected) => live(selected, generation),
        None => None,
    }
}

#[cfg(verus_keep_ghost)]
fn guest_readiness_requires_live_device_and_generation(
    installed: Option<u64>, active: Option<u64>, sender: u64, present: bool, live: bool,
) -> (out: Option<u64>)
    ensures out == if present && live && installed == active { Some(sender) } else { None },
{
    let signal = ReadySignal::new(installed,sender);
    publish_guest_ready(if present { Some(&signal) } else { None },active,
        |selected: &ReadySignal<u64>, generation: Option<u64>| -> (value: Option<u64>)
            ensures value == if live && selected.binding().0 == generation {
                Some(selected.binding().1)
            } else { None },
        {
            if live {
                selected.publish(generation,
                    |channel: &u64| -> (chosen: u64) ensures chosen == *channel,
                    { *channel },
                )
            } else { None }
        },
    )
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
fn old_latch_cannot_satisfy_replacement(
    retired: u64, replacement: u64, old_latch: bool, new_latch: bool,
) -> (out:(Option<bool>,Option<bool>))
    requires retired != replacement,
    ensures out == (None,Some(new_latch)),
{
    let (_,old) = bind_channel(Some(retired),((),old_latch));
    let (_,new) = bind_channel(Some(replacement),((),new_latch));
    let old_observation = old.observe(Some(replacement),
        |latch:&bool| -> (value:bool) ensures value == *latch, { *latch });
    let new_observation = new.observe(Some(replacement),
        |latch:&bool| -> (value:bool) ensures value == *latch, { *latch });
    (old_observation,new_observation)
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
