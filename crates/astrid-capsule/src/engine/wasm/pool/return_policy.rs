//! Dispose of the same leased instance that passed through invocation cleanup.
use std::collections::{HashMap, VecDeque};
use vstd::prelude::*;

verus! {
/// Records whether this checkout can return a component to the warm pool.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum CheckoutState { Idle, Entered, Returned }

impl CheckoutState {
    pub(super) fn begin_call(&mut self)
        ensures *final(self) == Self::Entered,
    {
        *self = Self::Entered;
    }

    pub(super) fn complete_call(&mut self)
        ensures *final(self) == Self::Returned,
    {
        *self = Self::Returned;
    }

    pub(super) fn reusable(self) -> (allowed: bool)
        ensures allowed == (self != Self::Entered),
    {
        !matches!(self, Self::Entered)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Policy { Discard, ResetAndReuse, PreserveAndReuse }

/// Only a completed free-checkout return needs an occupancy scan.
pub(super) fn policy<V, F: FnOnce() -> bool>(healthy: bool, free: bool, responses: &HashMap<u64, V>, empty: F) -> (decision: Policy)
    requires vstd::std_specs::hash::hash_map_inv(responses),
        healthy && free && responses@.len() == 0 ==> empty.requires(()),
    ensures if !healthy { decision == Policy::Discard }
        else if !free { decision == Policy::PreserveAndReuse }
        else if responses@.len() != 0 { decision == Policy::Discard }
        else { exists|observed: bool| #[trigger] empty.ensures((), observed)
            && decision == (if observed { Policy::ResetAndReuse } else { Policy::Discard }) },
{
    if !healthy { Policy::Discard }
    else if !free { Policy::PreserveAndReuse }
    else if !responses.is_empty() { Policy::Discard }
    else if empty() { Policy::ResetAndReuse }
    else { Policy::Discard }
}

pub(super) enum Returned<T> { Retired(T), Warm(T) }

/// Retain the cleanup result in both variants so the native caller can only
/// enqueue the value returned by cleanup on the warm path.
pub(super) fn finish<T, F: FnOnce(T, bool) -> T>(decision: Policy, instance: T, clear: F)
    -> (returned: Returned<T>)
    requires clear.requires((instance, decision != Policy::PreserveAndReuse)),
    ensures match returned {
        Returned::Warm(clean) => decision != Policy::Discard
            && clear.ensures((instance, decision == Policy::ResetAndReuse), clean),
        Returned::Retired(clean) => decision == Policy::Discard && clear.ensures((instance, true), clean),
    },
{
    let reset = !matches!(decision, Policy::PreserveAndReuse);
    let clean = clear(instance, reset);
    match decision {
        Policy::Discard => Returned::Retired(clean),
        _ => Returned::Warm(clean),
    }
}

/// Only a cleaned warm instance can enter the queue.
pub(super) fn enqueue<T>(queue: &mut VecDeque<T>, returned: Returned<T>)
    ensures final(queue)@ == match returned {
        Returned::Warm(instance) => old(queue)@.push(instance),
        Returned::Retired(_) => old(queue)@,
    },
{
    if let Returned::Warm(instance) = returned {
        queue.push_back(instance);
    }
}

/// Select and remove the newest warm return from the same queue.
pub(super) fn checkout_warm<T>(queue: &mut VecDeque<T>) -> (out: Option<T>)
    ensures match out {
        Some(instance) => old(queue)@.len() > 0 && instance == old(queue)@.last()
            && final(queue)@ == old(queue)@.drop_last(),
        None => old(queue)@.len() == 0 && final(queue)@ == old(queue)@,
    },
{
    queue.pop_back()
}

/// Store-local bindings indexed by the Wasmtime resource representation.
pub(super) trait ConnectionBindings: Sized {
    spec fn empty(&self) -> bool;
    fn clear_bindings(&mut self)
        ensures final(self).empty();
}

/// Rotate the table together with the HTTP responses and connection identities.
pub(super) fn reset_resources<T, V, B: ConnectionBindings, F: FnOnce() -> T>(
    table: &mut T, responses: &mut HashMap<u64, V>, bindings: &mut B, reset: bool, fresh: F,
)
    requires vstd::std_specs::hash::hash_map_inv(old(responses)), reset ==> fresh.requires(()),
    ensures vstd::std_specs::hash::hash_map_inv(final(responses)),
        if reset {
            fresh.ensures((), *final(table)) && final(responses)@ == Map::empty() && final(bindings).empty()
        } else {
            *final(table) == *old(table) && final(responses)@ == old(responses)@ && *final(bindings) == *old(bindings)
        },
{
    if reset {
        *table = fresh();
        responses.clear();
        bindings.clear_bindings();
    }
}

}
