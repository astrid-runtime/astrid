//! Consume the storage snapshot newest first, dropping the partial page on refusal.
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
#[expect(clippy::manual_while_let_some, reason = "Verus uses the pure loop guard to prove snapshot exhaustion")]
pub(super) fn newest_first<E, S, F: Fn(S, E) -> Step<S>>(items: Vec<E>, initial: S, apply: F)
    -> (out: Option<S>)
    requires forall |s:S, e:E| #[trigger] apply.requires((s,e)),
    ensures exists |states: Seq<S>| completed(items@.reverse(), initial, apply, states, out),
{
    let ghost ordered = items@.reverse();
    let mut remaining = items;
    let mut state = initial;
    let ghost mut states = seq![initial];
    while !remaining.is_empty()
        invariant
            forall |s:S, e:E| #[trigger] apply.requires((s,e)),
            ordered == items@.reverse(),
            remaining.len() + states.len() == ordered.len() + 1, states.last() == state,
            remaining@ == items@.take(remaining.len() as int),
            prefix(ordered, initial, apply, states),
        decreases remaining.len(),
    {
        let ghost index = states.len() - 1;
        let item = remaining.pop().expect("nonempty snapshot has a final entry");
        assert(item == ordered[index]);
        let step = apply(state, item);
        assert(apply.ensures((states[index],ordered[index]), step));
        match step {
            Step::Next(next) => {
                proof {
                    let before = states;
                    states = states.push(next);
                    assert forall |i:int| 0 <= i < states.len() - 1 implies
                        apply.ensures((states[i],ordered[i]), Step::Next(#[trigger] states[i+1])) by {
                        if i < index { assert(before[i+1] == states[i+1]); }
                    }
                }
                state = next;
            },
            Step::Stop(end) => {
                assert(completed(ordered, initial, apply, states, Some(end)));
                return Some(end);
            },
            Step::Refused => {
                assert(completed(ordered, initial, apply, states, None));
                return None;
            },
        }
    }
    assert(completed(ordered, initial, apply, states, Some(state)));
    Some(state)
}
}
