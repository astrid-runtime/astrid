//! Evidence from the drain carried into the registry publication barrier.

#[cfg(verus_keep_ghost)]
use vstd::laws_eq::obeys_concrete_eq;
use vstd::prelude::*;

verus! {
/// Carry the exact retired generation, runtime and viewer list into drain.
pub(super) fn retired_views<I, R, V, Retire, Cancel, CancelView>(
    generation: I, runtime: R, viewers: Vec<V>,
    retire: Retire, cancel: Cancel, cancel_view: CancelView,
) -> (out: (I, R, Vec<V>))
    where Retire: FnOnce(&R), Cancel: FnOnce(&R), CancelView: Fn(&R, &V),
    requires retire.requires((&runtime,)), cancel.requires((&runtime,)),
        forall|viewer: &V| #[trigger] cancel_view.requires((&runtime, viewer)),
    ensures out.0 == generation, out.1 == runtime, out.2@ == viewers@,
        retire.ensures((&runtime,), ()), cancel.ensures((&runtime,), ()),
        forall|i: int| 0 <= i < viewers@.len()
            ==> #[trigger] cancel_view.ensures((&runtime, &viewers@[i]), ()),
{
    retire(&runtime);
    cancel(&runtime);
    let mut index = 0;
    while index < viewers.len()
        invariant
            index <= viewers@.len(),
            forall|viewer: &V| #[trigger] cancel_view.requires((&runtime, viewer)),
            forall|i: int| 0 <= i < index
                ==> #[trigger] cancel_view.ensures((&runtime, &viewers@[i]), ()),
        decreases viewers@.len() - index,
    {
        cancel_view(&runtime, &viewers[index]);
        index = index.saturating_add(1);
    }
    (generation, runtime, viewers)
}

/// Record the selected viewer only when its drain returned successfully.
pub(super) fn record_viewer_drain<V, E>(
    drained: &mut Vec<V>, viewer: V, observed: Result<(), E>,
) -> (out: Result<(), E>)
    ensures out == observed,
        final(drained)@ == if observed.is_ok() {
            old(drained)@.push(viewer)
        } else { old(drained)@ },
{
    observed?;
    drained.push(viewer);
    Ok(())
}

/// Cancel and copy only the pending viewers into the next drain pass.
pub(super) fn retry_viewers<R, V, Cancel, CopyViewer>(
    runtime: &R, pending: &[&V], cancel: Cancel, copy: CopyViewer,
) -> (next: Vec<V>)
    where Cancel: Fn(&R, &V), CopyViewer: Fn(&V) -> V,
    requires
        forall|viewer: &V| #[trigger] cancel.requires((runtime, viewer)),
        forall|viewer: &V| #[trigger] copy.requires((viewer,)),
        forall|viewer: &V, value: V| #[trigger] copy.ensures((viewer,), value)
            ==> value == *viewer,
    ensures
        next@ == pending@.unref(),
        forall|i: int| 0 <= i < pending@.len()
            ==> #[trigger] cancel.ensures((runtime, pending@[i]), ()),
{
    let mut next = Vec::with_capacity(pending.len());
    let mut index = 0;
    while index < pending.len()
        invariant
            index <= pending@.len(), next@ == pending@.unref().take(index as int),
            forall|viewer: &V| #[trigger] cancel.requires((runtime, viewer)),
            forall|viewer: &V| #[trigger] copy.requires((viewer,)),
            forall|viewer: &V, value: V| #[trigger] copy.ensures((viewer,), value)
                ==> value == *viewer,
            forall|i: int| 0 <= i < index
                ==> #[trigger] cancel.ensures((runtime, pending@[i]), ()),
        decreases pending@.len() - index,
    {
        let viewer = pending[index];
        cancel(runtime, viewer);
        let value = copy(viewer);
        next.push(value);
        assert(pending@.unref()[index as int] == *viewer);
        assert(pending@.unref().take((index + 1) as int)
            =~= pending@.unref().take(index as int).push(value));
        index = index.saturating_add(1);
    }
    assert(pending@.unref().take(index as int) =~= pending@.unref());
    next
}

/// Select the attached viewers which have no completed drain observation.
pub(super) fn pending_viewers<'a, P: Eq>(attached: &'a [P], finished: &[P])
    -> (pending: Vec<&'a P>)
    requires obeys_concrete_eq::<P>(),
    ensures
        forall|viewer: P| #[trigger] pending@.unref().contains(viewer) ==
            (attached@.contains(viewer) && !finished@.contains(viewer)),
{
    proof { reveal(obeys_concrete_eq); }
    let mut pending: Vec<&'a P> = Vec::new();
    let mut index = 0;
    while index < attached.len()
        invariant
            index <= attached.len(), obeys_concrete_eq::<P>(),
            forall|peer: P| #[trigger] pending@.unref().contains(peer) ==
                (attached@.take(index as int).contains(peer) && !finished@.contains(peer)),
        decreases attached.len() - index,
    {
        let viewer = &attached[index];
        let done = finished_viewer(finished, viewer);
        let ghost previous = pending@.unref();
        if !done {
            pending.push(viewer);
            assert(pending@.unref() =~= previous.push(*viewer));
        }
        let ghost prefix = attached@.take(index as int);
        assert(attached@.take((index + 1) as int) =~= prefix.push(*viewer));
        assert forall|peer: P| #[trigger] pending@.unref().contains(peer) ==
            (attached@.take((index + 1) as int).contains(peer) && !finished@.contains(peer)) by {
            vstd::seq_lib::lemma_seq_contains_after_push(prefix, *viewer, peer);
            if !done {
                vstd::seq_lib::lemma_seq_contains_after_push(previous, *viewer, peer);
            }
        }
        index = index.saturating_add(1);
    }
    assert(attached@.take(index as int) =~= attached@);
    pending
}

fn finished_viewer<P: Eq>(finished: &[P], viewer: &P) -> (found: bool)
    requires obeys_concrete_eq::<P>(),
    ensures found == finished@.contains(*viewer),
{
    proof { reveal(obeys_concrete_eq); }
    let mut index = 0;
    while index < finished.len()
        invariant
            index <= finished.len(), obeys_concrete_eq::<P>(),
            !finished@.take(index as int).contains(*viewer),
        decreases finished.len() - index,
    {
        let current = &finished[index];
        let ghost prefix = finished@.take(index as int);
        assert(finished@.take((index + 1) as int) =~= prefix.push(*current));
        proof { vstd::seq_lib::lemma_seq_contains_after_push(prefix, *current, *viewer); }
        let same = P::eq(current, viewer);
        assert(same == (*current == *viewer)) by { reveal(obeys_concrete_eq); }
        if same {
            assert(finished@[index as int] == *viewer);
            assert(exists|i: int| 0 <= i < finished@.len() && finished@[i] == *viewer);
            assert(finished@.contains(*viewer));
            return true;
        }
        assert(!prefix.push(*current).contains(*viewer));
        assert(!finished@.take((index + 1) as int).contains(*viewer));
        index = index.saturating_add(1);
    }
    assert(finished@.take(index as int) =~= finished@);
    false
}

/// A successful whole-runtime observation for the generation being retired.
pub(super) struct QuiescedGeneration<I> {
    generation: I,
}

impl<I> QuiescedGeneration<I> {
    pub(super) closed spec fn generation(self) -> I {
        self.generation
    }

    /// Expose the retired generation for the read-guard viewer observation.
    pub(super) fn viewer_generation(&self) -> (selected: &I)
        ensures *selected == self.generation(),
    {
        &self.generation
    }

    pub(super) fn observe<E>(generation: I, observation: Result<(), E>) -> (out: Result<Self, E>)
        ensures match observation {
            Ok(()) => out matches Ok(receipt) && receipt.generation() == generation,
            Err(error) => out == Err(error),
        },
    {
        observation?;
        Ok(Self { generation })
    }
}

/// Carry the same route into publication only after its preparation succeeds.
pub(super) fn prepared_install<A, E>(route: A, result: Result<(), E>)
    -> (out: Result<Option<A>, E>)
    ensures out == match result {
        Ok(()) => Ok(Some(route)),
        Err(error) => Err(error),
    },
{
    result?;
    Ok(Some(route))
}

pub(super) struct DrainedGeneration<I, G> {
    generation: I,
    _load_guard: G,
}

impl<I, G> DrainedGeneration<I, G> {
    pub(super) closed spec fn binding(self) -> (I, G) {
        (self.generation, self._load_guard)
    }

    /// Mint only after the whole-instance drain and final viewer observation.
    pub(super) fn after_viewer_check<P>(
        quiesced: QuiescedGeneration<I>, load_guard: G, remaining_viewers: &[P],
    ) -> (result: Result<Self, G>)
        ensures result matches Ok(drained) ==> remaining_viewers@.len() == 0
                && drained.binding() == (quiesced.generation(), load_guard),
            result matches Err(held) ==> remaining_viewers@.len() > 0 && held == load_guard,
    {
        if remaining_viewers.is_empty() {
            Ok(Self { generation: quiesced.generation, _load_guard: load_guard })
        } else {
            Err(load_guard)
        }
    }

    /// Either authorize publication or return custody of the lock and the pending viewers.
    pub(super) fn from_viewer_snapshot<'a, P: Eq>(
        quiesced: QuiescedGeneration<I>, load_guard: G, attached: &'a [P], finished: &[P],
    ) -> (result: Result<Self, (G, Vec<&'a P>)>)
        requires obeys_concrete_eq::<P>(),
        ensures
            result matches Ok(drained) ==> drained.binding() == (quiesced.generation(), load_guard)
                && forall|viewer: P| attached@.contains(viewer)
                    ==> #[trigger] finished@.contains(viewer),
            result matches Err((guard, pending)) ==> guard == load_guard && pending@.len() > 0
                && forall|viewer: P| #[trigger] pending@.unref().contains(viewer) ==
                    (attached@.contains(viewer) && !finished@.contains(viewer)),
    {
        let pending = pending_viewers(attached, finished);
        match Self::after_viewer_check(quiesced, load_guard, pending.as_slice()) {
            Ok(drained) => {
                assert forall|viewer: P| attached@.contains(viewer)
                    implies #[trigger] finished@.contains(viewer) by {
                    if !finished@.contains(viewer) {
                        assert(pending@.unref().contains(viewer));
                        assert(pending@.unref().len() == 0);
                    }
                };
                Ok(drained)
            },
            Err(guard) => Err((guard, pending)),
        }
    }

    /// Recheck the current view before making the drained generation available
    /// to the registry writer. Keep its original lifecycle guard in scope.
    pub(super) fn current(&self, observed: Option<&I>) -> (current: Option<&I>)
        where I: Eq,
        requires obeys_concrete_eq::<I>(),
        ensures current.is_some() == (observed matches Some(candidate) && *candidate == self.binding().0),
            current matches Some(selected) ==> *selected == self.binding().0,
    {
        proof { reveal(obeys_concrete_eq); }
        match observed {
            Some(observed) if *observed == self.generation => Some(&self.generation),
            _ => None,
        }
    }

    /// Construct the native preparation future only while the old view is current.
    pub(super) fn prepare_current<A, R, Prepare: FnOnce(A, &I) -> R>(
        &self, observed: Option<&I>, input: A, prepare: Prepare,
    ) -> (out: Option<R>)
        where I: Eq,
        requires obeys_concrete_eq::<I>(),
            (observed matches Some(candidate) && *candidate == self.binding().0)
                ==> prepare.requires((input, &self.binding().0)),
        ensures out.is_some() == (observed matches Some(candidate) && *candidate == self.binding().0),
            out matches Some(value) ==> prepare.ensures((input, &self.binding().0), value),
    {
        let current = self.current(observed)?;
        Some(prepare(input, current))
    }

    /// Keep the reserved replacement paired with the exact drained predecessor.
    pub(super) fn with_replacement<R, Publish: FnOnce(&I, &I) -> R>(
        &self, observed: Option<&I>, reserved: &I, publish: Publish,
    ) -> (out: Option<R>)
        where I: Eq,
        requires obeys_concrete_eq::<I>(),
            (observed matches Some(candidate) && *candidate == self.binding().0)
                ==> publish.requires((&self.binding().0, reserved)),
        ensures out.is_some() == (observed matches Some(candidate) && *candidate == self.binding().0),
            out matches Some(value) ==> publish.ensures((&self.binding().0, reserved), value),
    {
        let current = self.current(observed)?;
        Some(publish(current, reserved))
    }

}

}
