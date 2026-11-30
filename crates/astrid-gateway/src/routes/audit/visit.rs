//! Consume audit candidates in order, dropping the partial page on refusal.
use vstd::prelude::*;

verus! {
pub(super) enum Step<S> {
    Next(S),
    Stop(S),
    Refused,
}

/// Each adjacent pair records one continuing step for the corresponding input.
pub(super) open spec fn prefix<E, S, F: Fn(S, E) -> Step<S>>(
    items: Seq<E>, initial: S, apply: F, states: Seq<S>,
) -> bool {
    &&& 0 < states.len() <= items.len() + 1
    &&& states[0] == initial
    &&& forall |i:int| 0 <= i < states.len() - 1 ==>
        apply.ensures((states[i],#[trigger] items[i]), Step::Next(states[i+1]))
}

pub(super) open spec fn completed<E, S, F: Fn(S, E) -> Step<S>>(
    items: Seq<E>, initial: S, apply: F, states: Seq<S>, out: Option<S>,
) -> bool {
    let i = states.len() - 1;
    let s = states[i];
    prefix(items, initial, apply, states) && if i == items.len() { out == Some(s) } else {
        match out {
            None => apply.ensures((s, items[i]), Step::Refused),
            Some(end) => apply.ensures((s, items[i]), Step::Stop(end)),
        }
    }
}

/// A terminal result comes from the first stopping or refusing step, or from
/// exhaustion after a continuing step for every input element.
pub(super) fn visit<E, S, F: Fn(S, E) -> Step<S>>(items: Vec<E>, initial: S, apply: F)
    -> (out: Option<S>)
    requires forall |s:S, e:E| #[trigger] apply.requires((s,e)),
    ensures exists |states: Seq<S>| completed(items@, initial, apply, states, out),
{
    let mut state = initial;
    let ghost mut states = seq![initial];
    for item in iter: items.into_iter()
        invariant
            forall |s:S, e:E| #[trigger] apply.requires((s,e)),
            states.len() == iter.index + 1, states.last() == state,
            prefix(items@, initial, apply, states),
    {
        let ghost index = iter.index as int;
        let step = apply(state, item);
        assert(apply.ensures((states[index],items@[index]), step));
        match step {
            Step::Next(next) => {
                state = next;
                proof {
                    let before = states;
                    states = states.push(next);
                    assert forall |i:int| 0 <= i < states.len() - 1 implies
                        apply.ensures((states[i],items@[i]), Step::Next(#[trigger] states[i+1])) by {
                        if i < index { assert(before[i+1] == states[i+1]); }
                    }
                }
            },
            Step::Stop(end) => {
                assert(completed(items@, initial, apply, states, Some(end)));
                return Some(end);
            },
            Step::Refused => {
                assert(completed(items@, initial, apply, states, None));
                return None;
            },
        }
    }
    assert(completed(items@, initial, apply, states, Some(state)));
    Some(state)
}
}
