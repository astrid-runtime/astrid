//! FIFO storage owned by one native socket subscription.

use std::collections::VecDeque;
use vstd::prelude::*;

verus! {

/// Measure the exact payload the native queue will retain.
pub(super) fn measure_payload<Payload,Error,Encode>(
    payload: &Payload, encode: Encode,
) -> (length: Option<usize>)
    where Encode: FnOnce(&Payload) -> Result<Vec<u8>,Error>,
    requires encode.requires((payload,)),
    ensures length matches Some(count) ==> exists|bytes: Vec<u8>|
            #[trigger] encode.ensures((payload,),Ok(bytes)) && count == bytes.len(),
        length.is_none() ==> exists|err: Error| #[trigger] encode.ensures((payload,),Err(err)),
{
    match encode(payload) {
        Ok(bytes) => {
            let length = bytes.len();
            proof {
                assert(exists|value: Vec<u8>| #[trigger] encode.ensures((payload,),Ok(value))
                    && length == value.len()) by { assert(encode.ensures((payload,),Ok(bytes))); }
            }
            Some(length)
        },
        Err(_error) => {
            proof {
                assert(exists|err: Error| #[trigger] encode.ensures((payload,),Err(err))) by {
                    assert(encode.ensures((payload,),Err(_error)));
                }
            }
            None
        },
    }
}

/// Charge the serialized payload and the envelope fields retained by egress.
pub(super) open spec fn estimated_charge(payload: Option<usize>, topic: usize, principal: usize) -> int {
    match payload {
        None => usize::MAX as int,
        Some(payload) => if (payload as int) + topic + principal + 1024 > usize::MAX {
            usize::MAX as int
        } else {
            (payload as int) + topic + principal + 1024
        },
    }
}

pub(super) fn frame_charge(payload: Option<usize>, topic: usize, principal: usize) -> (charge: usize)
    ensures charge as int == estimated_charge(payload, topic, principal),
{
    match payload {
        None => usize::MAX,
        Some(payload) => payload.saturating_add(topic).saturating_add(principal).saturating_add(1024),
    }
}

#[derive(Clone, Copy)]
pub(super) struct Writer<'a> {
    pub owner: u128,
    pub principal: &'a str,
    pub fingerprint: Option<&'a str>,
    pub registration: Option<u128>,
}

impl Writer<'_> {
    pub(super) open spec fn matches(&self, peer: &Writer<'_>) -> bool {
        self.owner == peer.owner && self.principal@ == peer.principal@
            && self.registration == peer.registration
            && match (self.fingerprint, peer.fingerprint) {
                (Some(a), Some(b)) => a@ == b@,
                (None, None) => self.registration.is_none(),
                _ => false,
            }
    }
}

/// Release this exact queue handle to its authenticated socket writer.
pub(super) fn bind_writer<T>(registered: Writer<'_>, handshake: Writer<'_>, handle: T) -> (bound: Option<T>)
    ensures bound == if registered.matches(&handshake) { Some(handle) } else { None },
{
    if registered.owner != handshake.owner || registered.principal != handshake.principal { return None; }
    match (registered.fingerprint, handshake.fingerprint) {
        (Some(a), Some(b)) if a == b => {},
        (None, None) if registered.registration.is_none() => {},
        _ => return None,
    }
    match (registered.registration, handshake.registration) {
        (Some(a), Some(b)) if a == b => Some(handle),
        (None, None) => Some(handle),
        _ => None,
    }
}

pub(super) struct DeliveryQueue<T> {
    events: VecDeque<(T, usize)>,
    bytes: usize,
    closed: bool,
}

pub(super) enum Receipt<T> {
    Closed,
    Empty,
    Event(T),
}

pub(super) enum Selection<T> {
    Closed,
    Empty,
    Rejected,
    Event(T),
}

impl<T> Selection<T> {
    /// Transfer a selected frame into the writer's admission wrapper.
    pub(super) fn map_event<Output, Wrap>(self, wrap: Wrap) -> (out: Selection<Output>)
        where Wrap: FnOnce(T) -> Output,
        requires self matches Selection::Event(event) ==> wrap.requires((event,)),
        ensures match (self, out) {
            (Selection::Event(event), Selection::Event(wrapped)) => wrap.ensures((event,), wrapped),
            (Selection::Closed, Selection::Closed)
            | (Selection::Empty, Selection::Empty)
            | (Selection::Rejected, Selection::Rejected) => true,
            _ => false,
        },
    {
        match self {
            Selection::Closed => Selection::Closed,
            Selection::Empty => Selection::Empty,
            Selection::Rejected => Selection::Rejected,
            Selection::Event(event) => Selection::Event(wrap(event)),
        }
    }
}

spec fn weight<T>(entries: Seq<(T, usize)>) -> nat
    decreases entries.len(),
{
    if entries.len() == 0 { 0 } else { entries[0].1 as nat + weight(entries.drop_first()) }
}

proof fn weight_append<T>(entries: Seq<(T, usize)>, entry: (T, usize))
    ensures weight(entries.push(entry)) == weight(entries) + entry.1,
    decreases entries.len(),
{
    reveal_with_fuel(weight, 2);
    if entries.len() != 0 {
        assert(entries.push(entry)[0] == entries[0]);
        assert(entries.push(entry).drop_first() =~= entries.drop_first().push(entry));
        weight_append(entries.drop_first(), entry);
    } else {
        assert(entries.push(entry)[0] == entry);
        assert(entries.push(entry).drop_first().len() == 0);
    }
}

impl<T> DeliveryQueue<T> {
    pub(super) closed spec fn contents(&self) -> Seq<(T, usize)> { self.events@ }
    pub(super) closed spec fn retained(&self) -> nat { self.bytes as nat }
    pub(super) closed spec fn terminal(&self) -> bool { self.closed }
    pub(super) closed spec fn consistent(&self) -> bool {
        self.bytes == weight(self.events@) && (self.closed ==> self.events@.len() == 0)
    }

    pub(super) fn new() -> (q: Self)
        ensures q.consistent(), !q.terminal(), q.contents().len() == 0, q.retained() == 0,
    {
        Self { events: VecDeque::new(), bytes: 0, closed: false }
    }

    pub(super) fn is_closed(&self) -> (closed: bool)
        ensures closed == self.terminal(),
    { self.closed }

    pub(super) fn enqueue(&mut self, event: T, bytes: usize, slots: usize, budget: usize, reply_overflow: bool) -> (accepted: bool)
        ensures
            accepted == (!old(self).terminal() && !reply_overflow && old(self).contents().len() < slots &&
                old(self).retained() + bytes <= budget),
            final(self).terminal() == !accepted,
            accepted ==> final(self).contents() == old(self).contents().push((event, bytes)),
            accepted ==> final(self).retained() == old(self).retained() + bytes,
            !accepted ==> final(self).contents().len() == 0 && final(self).retained() == 0,
            old(self).consistent() ==> final(self).consistent(),
    {
        if self.closed || reply_overflow || self.events.len() >= slots
            || self.bytes > budget || bytes > budget.saturating_sub(self.bytes)
        {
            self.events.clear();
            self.bytes = 0;
            self.closed = true;
            return false;
        }
        proof { weight_append(self.events@, (event, bytes)); }
        self.bytes = self.bytes.saturating_add(bytes);
        self.events.push_back((event, bytes));
        true
    }

    pub(super) fn receive(&mut self) -> (result: Receipt<T>)
        ensures
            old(self).terminal() == final(self).terminal(),
            old(self).consistent() ==> final(self).consistent(),
            match result {
                Receipt::Closed => old(self).terminal() && final(self).contents() == old(self).contents() && final(self).retained() == old(self).retained(),
                Receipt::Empty => !old(self).terminal() && old(self).contents().len() == 0 && final(self).contents() == old(self).contents() && final(self).retained() == old(self).retained(),
                Receipt::Event(event) => !old(self).terminal() && old(self).contents().len() > 0 &&
                    event == old(self).contents()[0].0 && final(self).contents() == old(self).contents().drop_first()
                    && (old(self).consistent() ==> final(self).retained() + old(self).contents()[0].1 == old(self).retained()),
            },
    {
        if self.closed { return Receipt::Closed; }
        let Some((event, bytes)) = self.events.pop_front() else { return Receipt::Empty; };
        self.bytes = self.bytes.saturating_sub(bytes);
        Receipt::Event(event)
    }

    /// Remove one entry and recheck its provenance before releasing it.
    pub(super) fn receive_selected<Allows>(&mut self, allows: Allows) -> (result: Selection<T>)
        where Allows: FnOnce(&T) -> bool,
        requires old(self).contents().len() > 0 ==> allows.requires((&old(self).contents()[0].0,)),
        ensures
            old(self).terminal() == final(self).terminal(),
            old(self).consistent() ==> final(self).consistent(),
            match result {
                Selection::Closed => old(self).terminal()
                    && final(self).contents() == old(self).contents(),
                Selection::Empty => !old(self).terminal() && old(self).contents().len() == 0
                    && final(self).contents() == old(self).contents(),
                Selection::Rejected => !old(self).terminal() && old(self).contents().len() > 0
                    && allows.ensures((&old(self).contents()[0].0,), false)
                    && final(self).contents() == old(self).contents().drop_first(),
                Selection::Event(event) => !old(self).terminal() && old(self).contents().len() > 0
                    && event == old(self).contents()[0].0 && allows.ensures((&event,), true)
                    && final(self).contents() == old(self).contents().drop_first(),
            },
    {
        match self.receive() {
            Receipt::Closed => Selection::Closed,
            Receipt::Empty => Selection::Empty,
            Receipt::Event(event) => {
                if allows(&event) { Selection::Event(event) } else { Selection::Rejected }
            },
        }
    }

}

}

impl<T> Default for DeliveryQueue<T> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
impl<T> DeliveryQueue<T> {
    pub(super) fn retained_size(&self) -> (usize, usize) {
        (self.events.len(), self.bytes)
    }
}
