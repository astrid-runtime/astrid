//! Pack consecutive checkpoint rows into leaf pages without dropping or reordering slots.
use super::checkpoint_entries::Row;
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::std_specs::iter::IteratorSpec;

verus! {

pub(super) enum Error<E> { Source(E), MissingOverflow }

pub(super) open spec fn packed<S, T, E, Emit: Fn(S, &[Row]) -> Result<(S, T), E>>(
    initial: S, final_state: S, leaves: Seq<T>, groups: Seq<Seq<Row>>,
    states: Seq<S>, emit: Emit,
) -> bool {
    &&& leaves.len() == groups.len() && states.len() == groups.len() + 1
    &&& states[0] == initial && states.last() == final_state
    &&& forall|i: int| 0 <= i < groups.len() ==> groups[i].len() > 0 &&
        exists|group: &[Row]| group@ == groups[i]
            && #[trigger] emit.ensures((states[i], group), Ok((states[i + 1], leaves[i])))
}

pub(super) open spec fn concatenate(groups: Seq<Seq<Row>>) -> Seq<Row>
    decreases groups.len(),
{
    if groups.len() == 0 {
        Seq::empty()
    } else {
        concatenate(groups.drop_last()) + groups.last()
    }
}

pub(super) type Packed<S, T> = (S, Vec<T>, Ghost<(Seq<Seq<Row>>, Seq<S>)>);

/// Emit full pages as the ordered input is consumed. The overflow row is
/// retained as the first row of the next page.
pub(super) fn pack<S, T, E, Fit, Emit>(initial: S, rows: Vec<Row>, fits: Fit, emit: Emit)
    -> (out: Result<Packed<S, T>, Error<E>>)
    where Fit: Fn(&[Row]) -> Result<bool, E>,
        Emit: Fn(S, &[Row]) -> Result<(S, T), E>,
    requires forall|rows: &[Row]| #[trigger] fits.requires((rows,)),
        forall|state: S, rows: &[Row]| #[trigger] emit.requires((state, rows)),
    ensures out matches Ok((state, leaves, witness)) ==>
        packed(initial, state, leaves@, witness@.0, witness@.1, emit)
        && concatenate(witness@.0) == rows@,
{
    let mut state = initial;
    let mut leaves = Vec::new();
    let mut current = Vec::new();
    let ghost original = rows@;
    let ghost mut groups = Seq::<Seq<Row>>::empty();
    let ghost mut states = seq![initial];
    let ghost mut consumed = 0nat;
    let mut iter = rows.into_iter();
    loop
        invariant
            packed(initial, state, leaves@, groups, states, emit),
            original == rows@, consumed <= original.len(),
            IteratorSpec::remaining(&iter) == original.skip(consumed as int),
            concatenate(groups) + current@ == original.take(consumed as int),
            forall|rows: &[Row]| #[trigger] fits.requires((rows,)),
            forall|state: S, rows: &[Row]| #[trigger] emit.requires((state, rows)),
        decreases original.len() - consumed,
    {
        let Some(row) = iter.next() else {
            assert(consumed == original.len());
            if current.is_empty() {
                assert(concatenate(groups) == original);
            } else {
                let group = current.as_slice();
                let (next, leaf) = match emit(state, group) {
                    Ok(pair) => pair,
                    Err(error) => return Err(Error::Source(error)),
                };
                let ghost prior = leaves@;
                leaves.push(leaf);
                proof {
                    extend(initial, state, next, prior, groups, states, group, leaf, emit);
                    groups = groups.push(current@);
                    states = states.push(next);
                    assert(concatenate(groups) == original);
                }
                state = next;
            }
            assert(packed(initial, state, leaves@, groups, states, emit));
            return Ok((state, leaves, Ghost((groups, states))));
        };
        assert(row == original[consumed as int]);
        current.push(row);
        proof {
            consumed = consumed + 1;
            assert(original.take(consumed as int) =~= original.take(consumed as int - 1).push(row));
            assert(concatenate(groups) + current@ =~= original.take(consumed as int));
        }
        if current.len() <= 1 {
            continue;
        }
        let fits_current = match fits(&current) {
            Ok(fits_current) => fits_current,
            Err(error) => return Err(Error::Source(error)),
        };
        if !fits_current {
            let ghost before = current@;
            let Some(overflow) = current.pop() else { return Err(Error::MissingOverflow); };
            assert(current@ == before.drop_last() && overflow == before.last());
            let group = current.as_slice();
            let (next, leaf) = match emit(state, group) {
                Ok(pair) => pair,
                Err(error) => return Err(Error::Source(error)),
            };
            let ghost prior = leaves@;
            leaves.push(leaf);
            proof {
                extend(initial, state, next, prior, groups, states, group, leaf, emit);
                groups = groups.push(current@);
                states = states.push(next);
            }
            state = next;
            current = vec![overflow];
            assert(concatenate(groups) + current@ =~= original.take(consumed as int));
        }
    }
}

proof fn extend<S, T, E, Emit: Fn(S, &[Row]) -> Result<(S, T), E>>(
    initial: S, state: S, next: S, leaves: Seq<T>, groups: Seq<Seq<Row>>,
    states: Seq<S>, group: &[Row], leaf: T, emit: Emit,
)
    requires packed(initial, state, leaves, groups, states, emit), group.len() > 0,
        emit.ensures((state, group), Ok((next, leaf))),
    ensures packed(initial, next, leaves.push(leaf), groups.push(group@), states.push(next), emit),
        concatenate(groups.push(group@)) == concatenate(groups) + group@,
{
    reveal_with_fuel(concatenate, 2);
    let all = groups.push(group@);
    let trace = states.push(next);
    let output = leaves.push(leaf);
    assert(all.drop_last() =~= groups);
    assert(all.last() == group@);
    assert(concatenate(all) == concatenate(groups) + group@);
    assert forall|i: int| 0 <= i < all.len() implies all[i].len() > 0 &&
        exists|rows: &[Row]| rows@ == all[i]
            && #[trigger] emit.ensures((trace[i], rows), Ok((trace[i + 1], output[i]))) by {
        if i == groups.len() {
            assert(emit.ensures((trace[i], group), Ok((trace[i + 1], output[i]))));
        } else {
            assert(all[i] == groups[i] && trace[i] == states[i]
                && trace[i + 1] == states[i + 1] && output[i] == leaves[i]);
            let rows = choose|rows: &[Row]| rows@ == groups[i]
                && #[trigger] emit.ensures((states[i], rows), Ok((states[i + 1], leaves[i])));
            assert(emit.ensures((trace[i], rows), Ok((trace[i + 1], output[i]))));
        }
    }
}

}
