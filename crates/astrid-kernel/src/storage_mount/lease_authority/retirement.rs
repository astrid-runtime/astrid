//! Bind registry removal and cleanup to the drained lease.

use vstd::prelude::*;

verus! {

#[cfg(any(unix, windows, verus_keep_ghost))]
pub(crate) enum ListenerPoll<S> { Accepted(S), Retry, Retire }

/// Only a classified transient accept error keeps the listener serving.
#[cfg(any(unix, windows, verus_keep_ghost))]
pub(crate) fn accept_outcome<S, E, Retry>(result: Result<S, E>, retry: Retry) -> (outcome: ListenerPoll<S>)
    where Retry: FnOnce(&E) -> bool,
    requires result matches Err(error) ==> retry.requires((&error,)),
    ensures match result {
        Ok(stream) => outcome matches ListenerPoll::Accepted(accepted) && accepted == stream,
        Err(error) => !(outcome is Accepted) && retry.ensures((&error,), outcome is Retry),
    },
{
    match result {
        Ok(stream) => ListenerPoll::Accepted(stream),
        Err(error) if retry(&error) => ListenerPoll::Retry,
        Err(_) => ListenerPoll::Retire,
    }
}

/// Stop the accept loop once the selected lease is no longer live.
#[cfg(any(unix, windows, verus_keep_ghost))]
pub(crate) fn expiry_ends_listener<L, Live>(lease: &L, live: Live) -> (expired: bool)
    where Live: FnOnce(&L) -> bool,
    requires live.requires((lease,)),
    ensures live.ensures((lease,), !expired),
{
    !live(lease)
}

/// Select both work gates from the same sealed lease before either drain starts.
#[cfg(any(unix, windows, verus_keep_ghost))]
pub(crate) fn select_drain_gates<'a,L,C,D,Callbacks,Connections>(
    lease:&'a L,callbacks:Callbacks,connections:Connections,
) -> (selected:(&'a C,&'a D))
    where Callbacks:FnOnce(&'a L)->&'a C,Connections:FnOnce(&'a L)->&'a D,
    requires callbacks.requires((lease,)),connections.requires((lease,)),
    ensures callbacks.ensures((lease,),selected.0),connections.ensures((lease,),selected.1),
{
    (callbacks(lease),connections(lease))
}
/// Observe only the receiver selected for the lease carried into the wait.
#[cfg(any(unix, windows, verus_keep_ghost))]
pub(crate) fn select_listener_exit<L, R, Select>(lease: &L, select: Select)
    -> (selected: (&L, R))
    where Select: FnOnce(&L) -> R,
    requires select.requires((lease,)),
    ensures selected.0 == lease, select.ensures((lease,), selected.1),
{
    (lease, select(lease))
}

/// Carry the selected receiver, and only that receiver, into the exit wait.
#[cfg(any(unix, windows, verus_keep_ghost))]
pub(crate) struct SelectedListenerExit<L,R> {
    lease: L,
    receiver: R,
}

#[cfg(any(unix, windows, verus_keep_ghost))]
impl<L,R> SelectedListenerExit<L,R> {
    pub(crate) closed spec fn binding(self) -> (L,R) { (self.lease,self.receiver) }

    pub(crate) fn new(lease: L, receiver: R) -> (out: Self)
        ensures out.binding() == (lease,receiver),
    {
        Self { lease,receiver }
    }

    pub(crate) fn begin<Wait,F>(self, wait: Wait) -> (out: (L,F))
        where Wait: FnOnce(R) -> F,
        requires wait.requires((self.binding().1,)),
        ensures out.0 == self.binding().0,
            wait.ensures((self.binding().1,),out.1),
    {
        (self.lease,wait(self.receiver))
    }
}

/// Values delivered by the channel do not witness listener exit.
#[cfg(any(unix, windows, verus_keep_ghost))]
pub(crate) fn observe_listener_exit<L, V>(
    lease: L, observation: &Result<V, ()>,
) -> (exited: Option<L>)
    ensures exited == match observation { Ok(_) => None, Err(()) => Some(lease) },
{
    match observation {
        Ok(_) => None,
        Err(()) => Some(lease),
    }
}

/// A listener exit witness retains the exact subject observed at closure.
#[cfg(any(unix, windows, verus_keep_ghost))]
pub(crate) struct ListenerExited<L> {
    lease: L,
}

#[cfg(any(unix, windows, verus_keep_ghost))]
impl<L> ListenerExited<L> {
    pub(crate) closed spec fn subject(self) -> L { self.lease }

    pub(crate) fn observe<V>(lease: L, observation: &Result<V, ()>) -> (out: Option<Self>)
        ensures out.is_some() == observation.is_err(),
            out matches Some(exit) ==> exit.subject() == lease,
    {
        Some(Self { lease: observe_listener_exit(lease, observation)? })
    }

    pub(crate) fn into_lease(self) -> (lease: L)
        ensures lease == self.subject(),
    {
        self.lease
    }
}

/// Bind listener exit and any required endpoint observation before consulting the drains.
#[cfg(any(unix, windows, verus_keep_ghost))]
pub(crate) fn acknowledge_listener_drain<T, Drain>(
    listener_matches: bool, endpoint_matches: bool, subject: T, drain: Drain,
) -> (confirmed: Option<T>)
    where Drain: FnOnce(T) -> Option<T>,
    requires listener_matches && endpoint_matches ==> drain.requires((subject,)),
    ensures
        !listener_matches || !endpoint_matches ==> confirmed.is_none(),
        listener_matches && endpoint_matches ==> drain.ensures((subject,), confirmed),
{
    if listener_matches && endpoint_matches { drain(subject) } else { None }
}

/// Combine an observed listener closure with the other retirement evidence.
#[cfg(any(unix, windows, verus_keep_ghost))]
pub(crate) fn acknowledge_observed_listener<L,T,Match,Drain>(
    listener: Option<ListenerExited<L>>, expected: &L, matches: Match,
    endpoint_matches: bool, subject: T, drain: Drain,
) -> (confirmed: Option<T>)
    where Match: FnOnce(L,&L)->bool, Drain: FnOnce(T)->Option<T>,
    requires listener matches Some(exit) ==> matches.requires((exit.subject(),expected)),
        endpoint_matches && (exists|exit: ListenerExited<L>|
            listener==Some(exit) && #[trigger] matches.ensures((exit.subject(),expected),true))
            ==> drain.requires((subject,)),
    ensures
        listener.is_none() || !endpoint_matches ==> confirmed.is_none(),
        listener matches Some(exit) ==> exists|matched:bool|
            #[trigger] matches.ensures((exit.subject(),expected),matched)
            && (matched && endpoint_matches ==> drain.ensures((subject,),confirmed))
            && (!matched || !endpoint_matches ==> confirmed.is_none()),
{
    let exit = listener?;
    let observed = exit.into_lease();
    let same_lease = matches(observed,expected);
    acknowledge_listener_drain(same_lease,endpoint_matches,subject,drain)
}

/// Check listener, endpoint, and both work drains before entering cleanup.
#[cfg(any(unix, windows, verus_keep_ghost))]
pub(crate) fn retire_observed_drain<L,T,R,E,Match,Drain,Reject,Retire>(
    listener:Option<ListenerExited<L>>,expected:(&L,bool),matches:Match,
    subject:T,drain:Drain,reject:Reject,retire:Retire,
) -> (out:Result<R,E>)
    where Match:FnOnce(L,&L)->bool,Drain:FnOnce(T)->Option<T>,Reject:FnOnce()->E,
        Retire:FnOnce(T)->Result<R,E>,
    requires listener matches Some(exit) ==> matches.requires((exit.subject(),expected.0)),
        expected.1 && (exists|exit:ListenerExited<L>| listener==Some(exit)
            && #[trigger] matches.ensures((exit.subject(),expected.0),true)) ==> drain.requires((subject,)),
        reject.requires(()),
        forall|selected:T| #[trigger] drain.ensures((subject,),Some(selected)) ==> retire.requires((selected,)),
    ensures (listener.is_none() || !expected.1) ==> (out matches Err(error) && reject.ensures((),error)),
        listener matches Some(exit) ==> exists|matched:bool|
            #[trigger] matches.ensures((exit.subject(),expected.0),matched)
            && (!matched || !expected.1 ==> (out matches Err(error) && reject.ensures((),error)))
            && (matched && expected.1 ==> (
                (drain.ensures((subject,),None) && (out matches Err(error) && reject.ensures((),error)))
                || exists|selected:T| #[trigger] drain.ensures((subject,),Some(selected))
                    && retire.ensures((selected,),out)
            )),
{
    let confirmed = acknowledge_observed_listener(listener,expected.0,matches,expected.1,subject,drain);
    retire_after_drain(confirmed,reject,retire)
}
/// Continue retirement only with drain evidence bound to the lease.
pub(crate) fn retire_after_drain<T, R, E, Reject, Retire>(
    drained: Option<T>, reject: Reject, retire: Retire,
) -> (result: Result<R, E>)
    where Reject: FnOnce() -> E, Retire: FnOnce(T) -> Result<R, E>,
    requires drained.is_none() ==> reject.requires(()),
        drained matches Some(subject) ==> retire.requires((subject,)),
    ensures match drained {
        None => result matches Err(error) && reject.ensures((), error),
        Some(subject) => retire.ensures((subject,), result),
    },
{
    match drained {
        None => Err(reject()),
        Some(subject) => retire(subject),
    }
}

/// Construct a native probe for the selected lease's endpoint.
#[cfg(any(windows, verus_keep_ghost))]
pub(crate) fn select_endpoint_probe<L, P, Work, Endpoint, Probe>(
    lease: &L, endpoint: Endpoint, probe: Probe,
) -> (selected: (&L, Work))
    where Endpoint: FnOnce(&L) -> P, Probe: FnOnce(P) -> Work,
    requires endpoint.requires((lease,)),
        forall|path: P| #[trigger] endpoint.ensures((lease,), path) ==> probe.requires((path,)),
    ensures exists|path: P, work: Work|
        #[trigger] endpoint.ensures((lease,), path) && #[trigger] probe.ensures((path,), work)
            && selected == (lease, work),
{
    let path = endpoint(lease);
    let work = probe(path);
    let selected = (lease, work);
    proof {
        assert(exists|target: P, pending: Work| #[trigger] endpoint.ensures((lease,), target)
            && #[trigger] probe.ensures((target,), pending) && selected == (lease, pending)) by {
            assert(endpoint.ensures((lease,), path) && probe.ensures((path,), work));
        }
    }
    selected
}

/// A scheduler failure can only take the refusal path. In particular, a
/// panicked or discarded worker cannot manufacture a backend completion.
pub(crate) fn resolve_join<R, J, T, Complete, Failure>(
    joined: Result<R, J>, complete: Complete, failure: Failure,
) -> (out: T)
    where Complete: FnOnce(R) -> T, Failure: FnOnce(J) -> T,
    requires
        joined matches Ok(value) ==> complete.requires((value,)),
        joined matches Err(error) ==> failure.requires((error,)),
    ensures match joined {
        Ok(value) => complete.ensures((value,), out),
        Err(error) => failure.ensures((error,), out),
    },
{
    match joined {
        Ok(value) => complete(value),
        Err(error) => failure(error),
    }
}

/// Preserve the worker's exact outcome or translate the scheduler failure.
pub(crate) fn joined_worker_result<R, E, JoinError>(
    joined: Result<Result<R, E>, JoinError>, join_failed: impl FnOnce(JoinError) -> E,
) -> (result: Result<R, E>)
    requires joined matches Err(error) ==> join_failed.requires((error,)),
    ensures match joined {
        Ok(observed) => result == observed,
        Err(error) => result matches Err(ref refusal) && join_failed.ensures((error,), *refusal),
    },
{
    resolve_join(joined,
        |observed: Result<R, E>| -> (out: Result<R, E>)
            ensures out == observed,
        { observed },
        |error: JoinError| -> (out: Result<R, E>)
            requires join_failed.requires((error,)),
            ensures out matches Err(ref refusal) && join_failed.ensures((error,), *refusal),
        { Err(join_failed(error)) },
    )
}

/// A Windows probe finishes the wait only when it reports absence.
#[cfg(any(windows, verus_keep_ghost))]
pub(crate) fn endpoint_absent<E>(observed: Result<bool,E>) -> (out:Result<bool,E>)
    ensures out == match observed { Ok(present) => Ok(!present), Err(error) => Err(error) },
{
    match observed { Ok(present) => Ok(!present), Err(error) => Err(error) }
}

/// Yield the pending work only once this probe reports absence.
#[cfg(any(windows, verus_keep_ghost))]
pub(crate) fn settle_endpoint_probe<T, E>(
    observed: Result<bool, E>, pending: T,
) -> (out: Result<Option<T>, E>)
    ensures out == match observed {
        Ok(false) => Ok(Some(pending)),
        Ok(true) => Ok(None),
        Err(error) => Err(error),
    },
{
    let absent = endpoint_absent(observed)?;
    if absent { Ok(Some(pending)) } else { Ok(None) }
}

/// Return the probe loop's result, or classify the elapsed wait as a refusal.
#[cfg(any(windows, verus_keep_ghost))]
pub(crate) fn endpoint_wait_result<E, Elapsed>(
    wait: Result<Result<(), E>, Elapsed>, timed_out: impl FnOnce(Elapsed) -> E,
) -> (result: Result<(), E>)
    requires wait matches Err(elapsed) ==> timed_out.requires((elapsed,)),
    ensures match wait {
        Ok(observed) => result == observed,
        Err(elapsed) => result matches Err(error) && timed_out.ensures((elapsed,), error),
    },
{
    match wait {
        Ok(observed) => observed,
        Err(elapsed) => {
            let error = timed_out(elapsed);
            assert(timed_out.ensures((elapsed,), error));
            Err(error)
        },
    }
}

/// Forward drain evidence only after the endpoint absence observation succeeds.
#[cfg(any(windows, verus_keep_ghost))]
pub(crate) fn endpoint_observed<D, E>(endpoint: Result<(), E>, drain: D)
    -> (outcome: Result<D, E>)
    ensures outcome == match endpoint { Ok(()) => Ok(drain), Err(error) => Err(error) },
{
    match endpoint {
        Ok(()) => Ok(drain),
        Err(error) => Err(error),
    }
}

/// Successful native endpoint absence, tied to the probed lease.
#[cfg(any(windows, verus_keep_ghost))]
pub(crate) struct EndpointAbsent<L> {
    lease: L,
}

#[cfg(any(windows, verus_keep_ghost))]
impl<L> EndpointAbsent<L> {
    pub(crate) closed spec fn subject(self) -> L { self.lease }

    pub(crate) fn observe<E>(lease: L, result: Result<(), E>) -> (out: Result<Self, E>)
        ensures match result {
            Ok(()) => out matches Ok(absent) && absent.subject() == lease,
            Err(error) => out == Err(error),
        },
    {
        Ok(Self { lease: endpoint_observed(result, lease)? })
    }

    pub(crate) fn into_lease(self) -> (lease: L)
        ensures lease == self.subject(),
    {
        self.lease
    }
}

/// Keep a failed cleanup or registry removal from becoming a receipt.
pub(crate) fn retirement_receipt<I, E>(id: I, result: Result<bool, E>) -> (receipt: Result<I, E>)
    ensures receipt == match result { Ok(_) => Ok(id), Err(error) => Err(error) },
{
    match result {
        Ok(_) => Ok(id),
        Err(error) => Err(error),
    }
}

/// Render the exact management outcome using the matching reply constructor.
pub(crate) fn render_management_result<R, E, Reply, Render, Refuse>(
    outcome: Result<R, E>, render: Render, refuse: Refuse,
) -> (reply: Reply)
    where Render: FnOnce(R) -> Reply, Refuse: FnOnce(E) -> Reply,
    requires match outcome {
        Ok(receipt) => render.requires((receipt,)),
        Err(error) => refuse.requires((error,)),
    },
    ensures match outcome {
        Ok(receipt) => render.ensures((receipt,), reply),
        Err(error) => refuse.ensures((error,), reply),
    },
{
    match outcome {
        Ok(receipt) => render(receipt),
        Err(error) => refuse(error),
    }
}

/// Retain the exact authorized allocation for retirement, including stale entries.
pub(crate) fn retirement_target<L, E, Missing>(
    selected: Result<Option<L>, E>, missing: Missing,
) -> (target: Result<L, E>)
    where Missing: FnOnce() -> E,
    requires selected == Ok(None) ==> missing.requires(()),
    ensures match selected {
        Ok(Some(lease)) => target == Ok(lease),
        Ok(None) => target matches Err(error) && missing.ensures((), error),
        Err(error) => target == Err(error),
    },
{
    match selected {
        Ok(Some(lease)) => Ok(lease),
        Ok(None) => Err(missing()),
        Err(error) => Err(error),
    }
}

/// The only constructor seals the carried lease before returning it.
pub(crate) struct SealedLease<L> {
    lease: L,
}

impl<L> SealedLease<L> {
    pub(crate) closed spec fn selected(self) -> L { self.lease }

    pub(crate) fn seal<Seal: FnOnce(&L)>(lease: L, seal: Seal) -> (sealed: Self)
        requires seal.requires((&lease,)),
        ensures sealed.selected() == lease, seal.ensures((&lease,),()),
    {
        seal(&lease);
        Self { lease }
    }

    pub(crate) fn into_lease(self) -> (lease: L)
        ensures lease == self.selected(),
    {
        self.lease
    }
}

/// Seal the selected allocation before handing it to asynchronous drain.
pub(crate) fn seal_retirement_target<L,E,Missing,Seal>(
    selected: Result<Option<L>,E>, missing: Missing, seal: Seal,
) -> (target: Result<SealedLease<L>,E>)
    where Missing: FnOnce()->E, Seal: FnOnce(&L),
    requires selected == Ok(None) ==> missing.requires(()),
        selected matches Ok(Some(lease)) ==> seal.requires((&lease,)),
    ensures match selected {
        Ok(Some(lease)) => target matches Ok(sealed) && sealed.selected() == lease && seal.ensures((&lease,),()),
        Ok(None) => target matches Err(error) && missing.ensures((),error),
        Err(error) => target == Err(error),
    },
{
    let lease = retirement_target(selected,missing)?;
    Ok(SealedLease::seal(lease,seal))
}

/// A registry lookup distinguishes a completed removal from a replacement.
pub(crate) enum RegistryObservation { Absent, Selected, Replacement }

impl RegistryObservation {
    /// Classify the slot while its registry access guard is still held.
    pub(crate) fn observe<L, Matches>(current: Option<L>, selected: &L, matches: Matches)
        -> (observation: Self)
        where Matches: FnOnce(&L, &L) -> bool,
        requires current matches Some(lease) ==> matches.requires((&lease, selected)),
        ensures
            (observation is Absent) == current.is_none(),
            current matches Some(lease) ==> matches.ensures((&lease, selected), observation is Selected),
    {
        match current {
            None => Self::Absent,
            Some(lease) if matches(&lease, selected) => Self::Selected,
            Some(_) => Self::Replacement,
        }
    }

    pub(crate) fn select<E>(self, replaced: E) -> (result: Result<bool, E>)
        ensures result == match self {
            Self::Absent => Ok(false),
            Self::Selected => Ok(true),
            Self::Replacement => Err(replaced),
        },
    {
        match self {
            Self::Absent => Ok(false),
            Self::Selected => Ok(true),
            Self::Replacement => Err(replaced),
        }
    }
}

/// Confirm that the registry removed the selected mount key and allocation.
pub(crate) fn confirm_registry_removal<I, L, E, Remove, Missing>(
    id: &I, lease: &L, remove: Remove, missing: Missing,
) -> (result: Result<(), E>)
    where Remove: FnOnce(&I, &L) -> bool, Missing: FnOnce() -> E,
    requires remove.requires((id, lease)),
        remove.ensures((id, lease), false) ==> missing.requires(()),
    ensures remove.ensures((id, lease), result.is_ok()),
        result matches Err(error) ==> missing.ensures((), error),
{
    if remove(id, lease) { Ok(()) } else { Err(missing()) }
}

/// Check the removed key again while the caller still excludes publication.
pub(crate) fn confirm_registry_absence<I, E, IsAbsent, Present>(
    id: &I, is_absent: IsAbsent, present: Present,
) -> (result: Result<(), E>)
    where IsAbsent: FnOnce(&I) -> bool, Present: FnOnce() -> E,
    requires is_absent.requires((id,)),
        is_absent.ensures((id,), false) ==> present.requires(()),
    ensures is_absent.ensures((id,), result.is_ok()),
        result matches Err(error) ==> present.ensures((), error),
{
    if is_absent(id) { Ok(()) } else { Err(present()) }
}

/// Keep the result of conditional removal tied to the allocation returned by the table.
pub(crate) fn removed_selected_row<G, I, L, Remove>(
    guard: &G, id: &I, selected: &L, remove: Remove,
) -> (removed: bool)
    where Remove: FnOnce(&G, &I, &L) -> Option<L>,
    requires remove.requires((guard, id, selected)),
        forall|row: L| #[trigger] remove.ensures((guard, id, selected), Some(row))
            ==> row == *selected,
    ensures removed ==> remove.ensures((guard, id, selected), Some(*selected)),
        !removed ==> remove.ensures((guard, id, selected), None),
{
    let Some(_row) = remove(guard, id, selected) else {
        return false;
    };
    assert(remove.ensures((guard, id, selected), Some(_row)));
    assert(_row == *selected);
    assert(remove.ensures((guard, id, selected), Some(*selected)));
    true
}

/// Remove from the table selected by the caller while borrowing its write guard.
pub(crate) fn remove_from_live_table<Table, G, I, L, Remove>(
    table: &Table, guard: &G, id: &I, selected: &L, remove: Remove,
) -> (removed: bool)
    where Remove: FnOnce(&Table, &G, &I, &L) -> Option<L>,
    requires remove.requires((table, guard, id, selected)),
        forall|row: L| #[trigger] remove.ensures((table, guard, id, selected), Some(row))
            ==> row == *selected,
    ensures removed ==> remove.ensures((table, guard, id, selected), Some(*selected)),
        !removed ==> remove.ensures((table, guard, id, selected), None),
{
    removed_selected_row(
        guard, id, selected,
        |locked: &G, key: &I, lease: &L| -> (row: Option<L>)
            requires *locked == *guard, *key == *id, *lease == *selected,
            ensures remove.ensures((table, locked, key, lease), row),
        { remove(table, locked, key, lease) },
    )
}

/// Authorize removal only for the requested key and selected allocation.
pub(crate) fn matches_registry_removal<K, L, SameKey, SameLease>(
    key: &K, observed_key: &K, selected: &L, observed: &L,
    same_key: SameKey, same_lease: SameLease,
) -> (matches: bool)
    where SameKey: FnOnce(&K, &K) -> bool, SameLease: FnOnce(&L, &L) -> bool,
    requires
        same_key.requires((key, observed_key)),
        same_key.ensures((key, observed_key), true) ==> same_lease.requires((selected, observed)),
    ensures
        matches ==> same_key.ensures((key, observed_key), true)
            && same_lease.ensures((selected, observed), true),
        !matches ==> same_key.ensures((key, observed_key), false)
            || (same_key.ensures((key, observed_key), true)
                && same_lease.ensures((selected, observed), false)),
{
    same_key(key, observed_key) && same_lease(selected, observed)
}

/// Confirm removal and absence while retaining the same publication guard.
#[expect(clippy::too_many_arguments, reason = "name each verified observation and error while retaining the same registry guard")]
pub(crate) fn confirm_locked_registry_retirement<Table, G, I, L, E, Remove, IsAbsent, Missing, Present>(
    table: &Table, guard: &G, id: &I, lease: &L, remove: Remove, is_absent: IsAbsent, missing: Missing, present: Present,
) -> (result: Result<(), E>)
    where Remove: FnOnce(&Table, &G, &I, &L) -> bool, IsAbsent: FnOnce(&Table, &G, &I) -> bool,
        Missing: FnOnce() -> E, Present: FnOnce() -> E,
    requires
        remove.requires((table, guard, id, lease)),
        remove.ensures((table, guard, id, lease), false) ==> missing.requires(()),
        remove.ensures((table, guard, id, lease), true) ==> is_absent.requires((table, guard, id)),
        remove.ensures((table, guard, id, lease), true) && is_absent.ensures((table, guard, id), false)
            ==> present.requires(()),
    ensures
        result.is_ok() ==> remove.ensures((table, guard, id, lease), true)
            && is_absent.ensures((table, guard, id), true),
        result matches Err(error) ==> (remove.ensures((table, guard, id, lease), false)
            && missing.ensures((), error)) || (remove.ensures((table, guard, id, lease), true)
            && is_absent.ensures((table, guard, id), false) && present.ensures((), error)),
{
    confirm_registry_removal(
        id, lease,
        |key: &I, selected: &L| -> (observed: bool)
            requires key == id, selected == lease,
            ensures remove.ensures((table, guard, key, selected), observed),
        { remove(table, guard, key, selected) },
        missing,
    )?;
    confirm_registry_absence(
        id,
        |key: &I| -> (observed: bool)
            requires key == id,
            ensures is_absent.ensures((table, guard, key), observed),
        { is_absent(table, guard, key) },
        present,
    )
}

/// Clean the selected lease before releasing its registry slot. A failed
/// cleanup preserves the slot so another retirement attempt can retry it.
pub(crate) fn cleanup_before_removal<I, L, Cleanup, Remove>(
    id: &I,
    lease: &L,
    observation: RegistryObservation,
    replaced: String,
    cleanup: Cleanup,
    remove: Remove,
) -> (result: Result<bool, String>)
    where Cleanup: FnOnce(&L) -> Result<(), String>, Remove: FnOnce(&I, &L) -> Result<(), String>,
    requires
        observation is Selected ==> cleanup.requires((lease,)),
        observation is Selected && cleanup.ensures((lease,), Ok(()))
            ==> remove.requires((id, lease)),
    ensures match observation {
        RegistryObservation::Absent => result == Ok(false),
        RegistryObservation::Replacement => result == Err(replaced),
        RegistryObservation::Selected => match result {
            Ok(false) => false,
            Ok(true) => cleanup.ensures((lease,), Ok(())) && remove.ensures((id, lease), Ok(())),
            Err(error) => cleanup.ensures((lease,), Err(error))
                || cleanup.ensures((lease,), Ok(())) && remove.ensures((id, lease), Err(error)),
        },
    },
{
    if !observation.select(replaced)? {
        return Ok(false);
    }
    cleanup(lease)?;
    remove(id, lease)?;
    Ok(true)
}

/// Bind the retirement receipt to the same subject passed to cleanup and removal.
pub(crate) fn cleanup_and_acknowledge<I, L, Cleanup, Remove>(
    id: I, lease: &L, observation: RegistryObservation, replaced: String,
    cleanup: Cleanup, remove: Remove,
) -> (receipt: Result<I, String>)
    where Cleanup: FnOnce(&L) -> Result<(), String>, Remove: FnOnce(&I, &L) -> Result<(), String>,
    requires
        observation is Selected ==> cleanup.requires((lease,)),
        observation is Selected && cleanup.ensures((lease,), Ok(()))
            ==> remove.requires((&id, lease)),
    ensures match observation {
        RegistryObservation::Absent => receipt == Ok(id),
        RegistryObservation::Replacement => receipt == Err(replaced),
        RegistryObservation::Selected => match receipt {
            Ok(confirmed) => confirmed == id && cleanup.ensures((lease,), Ok(()))
                && remove.ensures((&id, lease), Ok(())),
            Err(error) => cleanup.ensures((lease,), Err(error))
                || cleanup.ensures((lease,), Ok(())) && remove.ensures((&id, lease), Err(error)),
        },
    },
{
    let outcome = cleanup_before_removal(&id, lease, observation, replaced, cleanup, remove);
    retirement_receipt(id, outcome)
}

/// Observe the exact key and allocation before applying the cleanup decision.
pub(crate) fn observe_cleanup_and_acknowledge<I,L,Observe,Cleanup,Remove>(
    id:I, lease:&L, observe:Observe, replaced:String, cleanup:Cleanup, remove:Remove,
) -> (receipt:Result<I,String>)
    where Observe:FnOnce(&I,&L)->RegistryObservation,
        Cleanup:FnOnce(&L)->Result<(),String>, Remove:FnOnce(&I,&L)->Result<(),String>,
    requires observe.requires((&id,lease)), cleanup.requires((lease,)),
        cleanup.ensures((lease,),Ok(())) ==> remove.requires((&id,lease)),
    ensures exists|observation:RegistryObservation| #[trigger] observe.ensures((&id,lease),observation)
        && match observation {
            RegistryObservation::Absent => Ok(id) == receipt,
            RegistryObservation::Replacement => Err(replaced) == receipt,
            RegistryObservation::Selected => match receipt {
                Ok(confirmed) => id == confirmed && cleanup.ensures((lease,), Ok(()))
                    && remove.ensures((&id, lease), Ok(())),
                Err(error) => cleanup.ensures((lease,), Err(error))
                    || cleanup.ensures((lease,), Ok(())) && remove.ensures((&id, lease), Err(error)),
            },
        },
{
    let observation=observe(&id,lease);
    let ghost observed=observation;
    let receipt=cleanup_and_acknowledge(id,lease,observation,replaced,cleanup,remove);
    proof {
        assert(observe.ensures((&id,lease),observed));
        assert(cleanup_and_acknowledge.ensures((id,lease,observed,replaced,cleanup,remove),receipt));
    }
    receipt
}

/// Keep the publication guard through initial registry observation, path
/// cleanup and the final removal observation.
#[expect(clippy::too_many_arguments, reason = "name the guarded observation, cleanup and removal contracts separately")]
pub(crate) fn observe_locked_cleanup_and_acknowledge<Table, G, I, L, Observe, Cleanup, Remove>(
    table: &Table, guard: &G, id: I, lease: &L, observe: Observe, replaced: String, cleanup: Cleanup, remove: Remove,
) -> (receipt: Result<I, String>)
    where Observe: FnOnce(&Table, &G, &I, &L) -> RegistryObservation,
        Cleanup: FnOnce(&Table, &G, &L) -> Result<(), String>,
        Remove: FnOnce(&Table, &G, &I, &L) -> Result<(), String>,
    requires observe.requires((table, guard, &id, lease)), cleanup.requires((table, guard, lease)),
        cleanup.ensures((table, guard, lease), Ok(())) ==> remove.requires((table, guard, &id, lease)),
    ensures exists|observation: RegistryObservation|
        #[trigger] observe.ensures((table, guard, &id, lease), observation)
        && match observation {
            RegistryObservation::Absent => receipt == Ok(id),
            RegistryObservation::Replacement => receipt == Err(replaced),
            RegistryObservation::Selected => match receipt {
                Ok(confirmed) => confirmed == id && cleanup.ensures((table, guard, lease), Ok(()))
                    && remove.ensures((table, guard, &id, lease), Ok(())),
                Err(error) => cleanup.ensures((table, guard, lease), Err(error))
                    || cleanup.ensures((table, guard, lease), Ok(()))
                        && remove.ensures((table, guard, &id, lease), Err(error)),
            },
        },
{
    observe_cleanup_and_acknowledge(
        id, lease,
        |key: &I, selected: &L| -> (out: RegistryObservation)
            requires *key == id, selected == lease,
            ensures observe.ensures((table, guard, key, selected), out),
        { observe(table, guard, key, selected) },
        replaced,
        |selected: &L| -> (out: Result<(), String>)
            requires selected == lease,
            ensures cleanup.ensures((table, guard, selected), out),
        { cleanup(table, guard, selected) },
        |key: &I, selected: &L| -> (out: Result<(), String>)
            requires *key == id, selected == lease,
                cleanup.ensures((table, guard, selected), Ok(())),
            ensures remove.ensures((table, guard, key, selected), out),
        { remove(table, guard, key, selected) },
    )
}

/// Reject a mismatched registry guard before any retirement callback runs.
#[expect(clippy::too_many_arguments, reason = "keep each guarded retirement operation explicit")]
pub(crate) fn cleanup_under_owning_registry_guard<Table, G, I, L, Observe, Cleanup, Remove, Foreign>(
    guard_matches: bool, table: &Table, guard: &G, id: I, lease: &L,
    observe: Observe, replaced: String, cleanup: Cleanup, remove: Remove, foreign: Foreign,
) -> (out: Result<I, String>)
    where Observe: FnOnce(&Table, &G, &I, &L) -> RegistryObservation,
        Cleanup: FnOnce(&Table, &G, &L) -> Result<(), String>,
        Remove: FnOnce(&Table, &G, &I, &L) -> Result<(), String>,
        Foreign: FnOnce(&I) -> String,
    requires
        !guard_matches ==> foreign.requires((&id,)),
        guard_matches ==> observe.requires((table, guard, &id, lease))
            && cleanup.requires((table, guard, lease)),
        guard_matches && cleanup.ensures((table, guard, lease), Ok(()))
            ==> remove.requires((table, guard, &id, lease)),
    ensures
        !guard_matches ==> (out matches Err(error) && foreign.ensures((&id,), error)),
        out.is_ok() ==> guard_matches && out == Ok(id),
        guard_matches ==> exists|observation: RegistryObservation|
            #[trigger] observe.ensures((table, guard, &id, lease), observation)
            && match observation {
                RegistryObservation::Absent => out == Ok(id),
                RegistryObservation::Replacement => out == Err(replaced),
                RegistryObservation::Selected => match out {
                    Ok(confirmed) => confirmed == id && cleanup.ensures((table, guard, lease), Ok(()))
                        && remove.ensures((table, guard, &id, lease), Ok(())),
                    Err(error) => cleanup.ensures((table, guard, lease), Err(error))
                        || (cleanup.ensures((table, guard, lease), Ok(()))
                            && remove.ensures((table, guard, &id, lease), Err(error))),
                },
            },
{
    if !guard_matches {
        return Err(foreign(&id));
    }
    observe_locked_cleanup_and_acknowledge(table, guard, id, lease, observe, replaced, cleanup, remove)
}

/// Pass both cleanup paths from the retired lease to the same removal.
pub(crate) fn remove_selected_paths<'a, L, P, R, Paths, Remove>(
    lease: &'a L, paths: Paths, remove: Remove,
) -> (result: R)
    where Paths: FnOnce(&'a L) -> (P, P), Remove: FnOnce(P, P) -> R,
    requires paths.requires((lease,)),
        forall|root: P, endpoint: P| #[trigger] paths.ensures((lease,), (root, endpoint))
            ==> remove.requires((root, endpoint)),
    ensures exists|root: P, endpoint: P|
        #[trigger] paths.ensures((lease,), (root, endpoint))
        && #[trigger] remove.ensures((root, endpoint), result),
{
    let (root, endpoint) = paths(lease);
    let result = remove(root, endpoint);
    proof {
        assert(exists|selected_root: P, selected_endpoint: P|
            #[trigger] paths.ensures((lease,), (selected_root, selected_endpoint))
            && #[trigger] remove.ensures((selected_root, selected_endpoint), result)) by {
            assert(paths.ensures((lease,), (root, endpoint))
                && remove.ensures((root, endpoint), result));
        }
    }
    result
}

/// Retry may treat a missing resource as completed. Preserve all other errors.
pub(crate) fn absent_is_removed<E, Absent: FnOnce(&E) -> bool>(
    removal: Result<(), E>, absent: Absent,
) -> (result: Result<(), E>)
    requires removal matches Err(error) ==> absent.requires((&error,)),
    ensures match removal {
        Ok(()) => result == Ok(()),
        Err(error) => exists|missing: bool|
            #[trigger] absent.ensures((&error,), missing)
            && result == if missing { Ok(()) } else { Err(error) },
    },
{
    let Err(error) = removal else { return Ok(()); };
    let missing = absent(&error);
    let result = if missing { Ok(()) } else { Err(error) };
    proof {
        assert(exists|observed: bool| #[trigger] absent.ensures((&error,), observed)
            && result == if observed { Ok(()) } else { Err(error) }) by {
            assert(absent.ensures((&error,), missing));
        }
    }
    result
}

/// Retire the exact callback endpoint before touching the selected root.
pub(crate) fn cleanup_mount_resources<P: ?Sized, E, Endpoint, Prepare, Manifest, Root>(
    root: &P, endpoint: &P, unlink: Endpoint, prepare: Prepare, manifest: Manifest, directory: Root,
) -> (result: Result<(), E>)
    where Endpoint: FnOnce(&P) -> Result<(), E>, Prepare: FnOnce(&P) -> Result<(), E>,
        Manifest: FnOnce(&P) -> Result<(), E>, Root: FnOnce(&P) -> Result<(), E>,
    requires
        unlink.requires((endpoint,)),
        unlink.ensures((endpoint,), Ok(())) ==> prepare.requires((root,)),
        unlink.ensures((endpoint,), Ok(())) && prepare.ensures((root,), Ok(()))
            ==> manifest.requires((root,)),
        unlink.ensures((endpoint,), Ok(())) && prepare.ensures((root,), Ok(()))
            && manifest.ensures((root,), Ok(())) ==> directory.requires((root,)),
    ensures
        result.is_ok() ==> unlink.ensures((endpoint,), Ok(())),
        result.is_ok() ==> prepare.ensures((root,), Ok(())),
        result.is_ok() ==> manifest.ensures((root,), Ok(())),
        result.is_ok() ==> directory.ensures((root,), result),
        result matches Err(error) ==> unlink.ensures((endpoint,), Err(error))
            || (unlink.ensures((endpoint,), Ok(())) && (
                prepare.ensures((root,), Err(error))
                || (prepare.ensures((root,), Ok(())) && (
                    manifest.ensures((root,), Err(error))
                    || (manifest.ensures((root,), Ok(())) && directory.ensures((root,), Err(error)))
                ))
            )),
{
    let unlinked = unlink(endpoint);
    assert(unlink.ensures((endpoint,), unlinked));
    unlinked?;
    assert(unlink.ensures((endpoint,), Ok(())));
    assert(prepare.requires((root,)));
    let prepared = prepare(root);
    assert(prepare.ensures((root,), prepared));
    prepared?;
    assert(prepare.ensures((root,), Ok(())));
    let removed = manifest(root);
    assert(manifest.ensures((root,), removed));
    removed?;
    assert(manifest.ensures((root,), Ok(())));
    let result = directory(root);
    assert(directory.ensures((root,), result));
    result
}

/// Transfer the accepted stream only with the issuing kernel and a permit.
#[cfg(any(unix, windows, verus_keep_ghost))]
pub(crate) fn admit_connection<K, S, P, Admit>(kernel: Option<K>, stream: S, admit: Admit)
    -> (result: Result<(K, S, P), S>)
    where Admit: FnOnce() -> Option<P>,
    requires kernel.is_some() ==> admit.requires(()),
    ensures match result {
        Ok((owner, accepted, permit)) => kernel == Some(owner) && accepted == stream
            && admit.ensures((), Some(permit)),
        Err(unused) => unused == stream && (kernel.is_none() || admit.ensures((), None)),
    },
{
    let Some(kernel) = kernel else { return Err(stream); };
    match admit() {
        Some(permit) => Ok((kernel, stream, permit)),
        None => Err(stream),
    }
}

/// A refused stream is closed without handing it to a connection task.
#[cfg(any(unix, windows, verus_keep_ghost))]
pub(crate) fn handoff_connection<K, S, P, Admit, Close>(
    kernel: Option<K>, stream: S, admit: Admit, close: Close,
) -> (result: Option<(K, S, P)>)
    where Admit: FnOnce() -> Option<P>, Close: FnOnce(S),
    requires kernel.is_some() ==> admit.requires(()), close.requires((stream,)),
    ensures match result {
        Some((owner, accepted, permit)) => kernel == Some(owner) && accepted == stream
            && admit.ensures((), Some(permit)),
        None => close.ensures((stream,), ()) && (kernel.is_none() || admit.ensures((), None)),
    },
{
    match admit_connection(kernel, stream, admit) {
        Ok(connection) => Some(connection),
        Err(unused) => {
            close(unused);
            None
        },
    }
}

/// Start a task only with a connection permit for the selected lease.
#[cfg(any(unix, windows, verus_keep_ghost))]
pub(crate) fn start_connection<K, L, S, P, T, Match, Start, Refuse>(
    admitted: (K, S, P), lease: L, matches: Match, start: Start, refuse: Refuse,
) -> (task: Option<T>)
    where Match: FnOnce(&P, &L) -> bool, Start: FnOnce(K, L, S, P) -> T, Refuse: FnOnce(S, P),
    requires matches.requires((&admitted.2, &lease)),
        start.requires((admitted.0, lease, admitted.1, admitted.2)),
        refuse.requires((admitted.1, admitted.2)),
    ensures matches.ensures((&admitted.2, &lease), task.is_some()),
        task matches Some(value) ==> start.ensures((admitted.0, lease, admitted.1, admitted.2), value),
        task.is_none() ==> refuse.ensures((admitted.1,admitted.2),()),
{
    let (kernel, stream, permit) = admitted;
    if matches(&permit, &lease) {
        Some(start(kernel, lease, stream, permit))
    } else {
        // Keep endpoint closure ahead of releasing even a refused permit.
        refuse(stream, permit);
        None
    }
}

/// Close the native transport before making exit observable to waiters.
#[cfg(any(unix, windows, verus_keep_ghost))]
pub(crate) fn close_before_release<L, E, Receipt, R, Close, Signal>(
    listener: L,
    exit: E,
    close: Close,
    signal: Signal,
) -> (result: R)
    where Close: FnOnce(L) -> Receipt, Signal: FnOnce(E, Receipt) -> R,
    requires
        close.requires((listener,)),
        forall|receipt: Receipt| close.ensures((listener,), receipt)
            ==> signal.requires((exit, receipt)),
    ensures exists|receipt: Receipt| close.ensures((listener,), receipt)
        && signal.ensures((exit, receipt), result),
{
    let receipt = close(listener);
    signal(exit, receipt)
}

/// Attempt endpoint cleanup, then remove the manifest and mount directory
/// only after the directory is ready. Keep trying the directory after a
/// manifest removal error because the manifest may already be absent.
pub(crate) fn rollback_mount_paths<P, E, Endpoint, Prepare, Manifest, Root>(
    root: P, endpoint: P, remove_endpoint: Endpoint, prepare: Prepare,
    remove_manifest: Manifest, remove_root: Root,
)
    where Endpoint: FnOnce(P) -> Result<(), E>, Prepare: FnOnce(P) -> bool,
        Manifest: FnOnce(P) -> Result<(), E>, Root: FnOnce(P) -> Result<(), E>,
        P: Copy,
    requires
        remove_endpoint.requires((endpoint,)),
        prepare.requires((root,)),
        prepare.ensures((root,), true) ==> remove_manifest.requires((root,)) && remove_root.requires((root,)),
    ensures
        exists|result: Result<(), E>| remove_endpoint.ensures((endpoint,), result),
        exists|ready: bool| prepare.ensures((root,), ready)
            && (ready ==> exists|manifest: Result<(), E>, directory: Result<(), E>|
                remove_manifest.ensures((root,), manifest) && remove_root.ensures((root,), directory)),
{
    let _endpoint_result = remove_endpoint(endpoint);
    assert(remove_endpoint.ensures((endpoint,), _endpoint_result));
    let ready = prepare(root);
    assert(prepare.ensures((root,), ready));
    if ready {
        let _manifest = remove_manifest(root);
        let _directory = remove_root(root);
        assert(remove_manifest.ensures((root,), _manifest) && remove_root.ensures((root,), _directory));
    }
}

/// Consume the socket and exit signal before closing either one.
#[cfg(any(unix, windows, verus_keep_ghost))]
pub(crate) fn close_transport_once<L, E, Receipt, R, Close, Signal>(
    transport: &mut Option<(L, E)>, close: Close, signal: Signal,
) -> (result: Option<R>)
    where Close: FnOnce(L) -> Receipt, Signal: FnOnce(E, Receipt) -> R,
    requires (*old(transport)) matches Some((socket, exit)) ==>
        close.requires((socket,))
        && forall|receipt: Receipt| close.ensures((socket,), receipt)
            ==> signal.requires((exit, receipt)),
    ensures final(transport).is_none(),
        match *old(transport) {
            None => result.is_none(),
            Some((socket, exit)) => result matches Some(value)
                && exists|receipt: Receipt| close.ensures((socket,), receipt)
                    && signal.ensures((exit, receipt), value),
        },
{
    let (socket, exit) = transport.take()?;
    Some(close_before_release(socket, exit, close, signal))
}

/// Return the issuing lease only when its transport has been closed and
/// the corresponding completion sender has been released.
#[cfg(any(unix, windows, verus_keep_ghost))]
pub(crate) fn close_bound_listener<'a, L, E, Lease, Receipt, Close, Signal>(
    transport: &mut Option<(L, E)>, lease: &'a Lease, close: Close, signal: Signal,
) -> (retired: Option<&'a Lease>)
    where Close: FnOnce(L) -> Receipt, Signal: FnOnce(E, Receipt),
    requires (*old(transport)) matches Some((socket, exit)) ==>
        close.requires((socket,))
        && forall|receipt: Receipt| close.ensures((socket,), receipt)
            ==> signal.requires((exit, receipt)),
    ensures
        final(transport).is_none(),
        match *old(transport) {
            None => retired.is_none(),
            Some((socket, exit)) => retired == Some(lease)
                && exists|receipt: Receipt| close.ensures((socket,), receipt)
                    && signal.ensures((exit, receipt), ()),
        },
{
    close_transport_once(transport, close, signal)?;
    Some(lease)
}

}
