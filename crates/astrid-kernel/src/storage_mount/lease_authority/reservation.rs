//! A lease preparation can publish only once and only before retirement.
use vstd::prelude::*;

verus! {

/// A reservation guard can authorize writes only for its own registry.
pub(crate) fn admits_registry_guard(same_registry: bool) -> (admitted: bool)
    ensures admitted == same_registry,
{
    same_registry
}


/// Authorize retirement using the source of this exact held guard.
pub(crate) fn owns_registry_guard<Table,Guard,Matches>(
    table:&Table,guard:&Guard,matches:Matches,
) -> (owned:bool)
    where Matches:FnOnce(&Table,&Guard)->bool,
    requires matches.requires((table,guard)),
    ensures matches.ensures((table,guard),owned),
{
    admits_registry_guard(matches(table,guard))
}

/// Bind the writer to the same table and guard that passed the identity check.
pub(crate) fn bind_registry_writer<Table, Guard, Writer, Matches, Bind>(
    table: Table, guard: Guard, matches: Matches, bind: Bind,
) -> (writer: Option<Writer>)
    where Matches: FnOnce(&Table, &Guard) -> bool,
        Bind: FnOnce(Table, Guard) -> Writer,
    requires matches.requires((&table, &guard)),
        matches.ensures((&table, &guard), true) ==> bind.requires((table, guard)),
    ensures matches.ensures((&table, &guard), writer.is_some()),
        writer matches Some(selected) ==> bind.ensures((table, guard), selected),
{
    if admits_registry_guard(matches(&table, &guard)) {
        Some(bind(table, guard))
    } else {
        None
    }
}

pub(crate) enum Reservation<R> { Preparing(R), Closed }

/// Borrow only the reservation selected by the mount ID from the held table.
pub(crate) fn pending_mount_entry<'a,K: Ord,R>(
    pending: &'a mut std::collections::BTreeMap<K,Reservation<R>>, id: &K,
) -> (entry: Option<&'a mut Reservation<R>>)
    requires vstd::std_specs::btree::btree_map_inv(old(pending)),
        vstd::laws_cmp::obeys_cmp::<K>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<K>(),
    ensures vstd::std_specs::btree::btree_map_inv(final(pending)),
        match entry {
            Some(row) => old(pending)@.get(*id) == Some(*row)
                && final(pending)@ == old(pending)@.insert(*id,*final(row)),
            None => !old(pending)@.contains_key(*id) && final(pending)@ == old(pending)@,
        },
{
    pending.get_mut(id)
}

/// Reserve an ID only if neither registry has it. Query the live registry
/// only when the pending registry did not already rule out publication.
pub(crate) fn mount_id_available<K, Live>(id: &K, pending: bool, live: Live)
    -> (available: bool)
    where Live: FnOnce(&K) -> bool,
    requires !pending ==> live.requires((id,)),
    ensures pending ==> !available,
        !pending ==> live.ensures((id,), !available),
{
    !pending && !live(id)
}

/// Install a preparation under the exact ID selected by the allocator.
pub(crate) fn reserve_pending_mount<K: Ord + Copy, R, Live>(
    pending: &mut std::collections::BTreeMap<K, Reservation<R>>, id: K, requester: R, live: Live,
) -> (admitted: bool)
    where Live: FnOnce(&K) -> bool,
    requires vstd::std_specs::btree::btree_map_inv(old(pending)),
        vstd::laws_cmp::obeys_cmp::<K>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<K>(),
        !old(pending)@.contains_key(id) ==> forall|key: &K| *key == id ==> live.requires((key,)),
    ensures vstd::std_specs::btree::btree_map_inv(final(pending)),
        final(pending)@ == if admitted {
            old(pending)@.insert(id, Reservation::Preparing(requester))
        } else { old(pending)@ },
        old(pending)@.contains_key(id) ==> !admitted,
        !old(pending)@.contains_key(id) ==> exists|key: &K, present: bool| *key == id
            && present == !admitted && #[trigger] live.ensures((key,), present),
{
    let key = &id;
    let occupied = pending.contains_key(key);
    let admitted = mount_id_available(key, occupied, live);
    if admitted {
        pending.insert(id, Reservation::Preparing(requester));
    }
    assert(!old(pending)@.contains_key(id) ==> exists|observed: &K, present: bool|
        *observed == id && present == !admitted && #[trigger] live.ensures((observed,), present)) by {
        if !occupied {
            assert(live.ensures((key,), !admitted));
        }
    }
    admitted
}

/// Release only the pending slot owned by the dropping issue.
pub(crate) fn release_pending_mount<K: Ord, R>(
    pending: &mut std::collections::BTreeMap<K, Reservation<R>>, id: &K,
)
    requires vstd::std_specs::btree::btree_map_inv(old(pending)),
        vstd::laws_cmp::obeys_cmp::<K>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<K>(),
    ensures vstd::std_specs::btree::btree_map_inv(final(pending)),
        final(pending)@ == old(pending)@.remove(*id),
{
    let _ = pending.remove(id);
}

/// Continue publication only while a reservation for this ID is present.
#[cfg(any(test, verus_keep_ghost))]
pub(crate) fn publish_reserved<L, R, Publish>(reservation: Option<R>, candidate: L, publish: Publish)
    -> (result: Result<(), L>)
    where Publish: FnOnce(R, L) -> Result<(), L>,
    requires reservation matches Some(found) ==> publish.requires((found, candidate)),
    ensures match reservation {
        None => result == Err(candidate),
        Some(found) => publish.ensures((found, candidate), result),
    },
{
    match reservation {
        None => Err(candidate),
        Some(found) => publish(found, candidate),
    }
}

impl<R> Reservation<R> {
    pub(crate) fn requester(&self) -> (requester: Option<&R>)
        ensures match self {
            Self::Preparing(value) => requester == Some(value),
            Self::Closed => requester.is_none(),
        },
    {
        match self { Self::Preparing(value) => Some(value), Self::Closed => None }
    }

    pub(crate) fn retire(&mut self, affected: bool)
        ensures *final(self) == if affected { Self::Closed } else { *old(self) },
    {
        if affected { *self = Self::Closed; }
    }

    /// Claim only the preparation selected for the issued lease.
    pub(crate) fn claim_matching_publication(&mut self, matches_scope: bool) -> (admitted: bool)
        ensures
            admitted == (matches_scope && *old(self) is Preparing),
            *final(self) == if matches_scope { Self::Closed } else { *old(self) },
    {
        matches_scope && self.claim_publication()
    }

    /// A refused claim returns its exact prepared input to the caller.
    pub(crate) fn install_or_return<L, Install>(
        &mut self, matches_scope: bool, candidate: L, install: Install,
    ) -> (result: Result<(), L>)
        where Install: FnOnce(L),
        requires matches_scope && *old(self) is Preparing ==> install.requires((candidate,)),
        ensures
            (result is Ok) == (matches_scope && *old(self) is Preparing),
            result is Ok ==> install.ensures((candidate,), ()),
            result is Err ==> result == Err(candidate),
            *final(self) == if matches_scope { Self::Closed } else { *old(self) },
    {
        if self.claim_matching_publication(matches_scope) {
            install(candidate);
            Ok(())
        } else {
            Err(candidate)
        }
    }

    pub(crate) fn claim_publication(&mut self) -> (admitted: bool)
        ensures
            *final(self) == Self::Closed,
            admitted == (*old(self) is Preparing),
    {
        let admitted = matches!(self, Self::Preparing(_));
        *self = Self::Closed;
        admitted
    }
}

/// All three identities must match the preparation before it can publish.
pub(crate) fn publication_matches_scope(
    same_mount: bool, same_registry: bool, same_requester: bool,
) -> (matches: bool)
    ensures matches == (same_mount && same_registry && same_requester),
{
    same_mount && same_registry && same_requester
}

/// Pair the published lease allocation with its bound socket and exit sender.
#[cfg(any(unix, windows, verus_keep_ghost))]
pub(crate) fn bind_listener_transport<S,L,X>(state: S, listener: L, exit: X)
    -> (out: (S,Option<(L,X)>))
    ensures out == (state,Some((listener,exit))),
{
    (state,Some((listener,exit)))
}

/// Pass the published lease and its exact listener channels to the runtime.
#[cfg(any(unix, windows, verus_keep_ghost))]
pub(crate) fn start_published_listener<S,L,X,D,Start>(
    state: S, listener: L, exit: X, shutdown: D, start: Start,
)
    where Start: FnOnce(S,L,X,D),
    requires start.requires((state,listener,exit,shutdown)),
    ensures start.ensures((state,listener,exit,shutdown),()),
{
    start(state,listener,exit,shutdown);
}

/// Install the selected allocation in the live registry before handing the
/// same allocation to the listener startup adapter.
pub(crate) fn install_before_start<L, Insert, Start>(
    lease: L, insert: Insert, start: Start,
)
    where Insert: FnOnce(&L), Start: FnOnce(L),
    requires
        insert.requires((&lease,)),
        insert.ensures((&lease,), ()) ==> start.requires((lease,)),
    ensures insert.ensures((&lease,), ()), start.ensures((lease,), ()),
{
    insert(&lease);
    start(lease);
}

/// Publish the selected lease at its exact reservation key.
pub(crate) fn publish_live_row<Table, I, L, Insert>(
    table: Table, id: &I, lease: &L, insert: Insert,
)
    where Insert: FnOnce(Table, &I, &L),
    requires insert.requires((table, id, lease)),
    ensures insert.ensures((table, id, lease), ()),
{
    insert(table, id, lease);
}

/// Return a prepared candidate untouched if its live slot is occupied.
pub(crate) fn require_vacant_publication<K, L, Live>(
    id: &K, candidate: L, live: Live,
) -> (out: Result<L, L>)
    where Live: FnOnce(&K) -> bool,
    requires live.requires((id,)),
    ensures if out.is_ok() { out == Ok(candidate) && live.ensures((id,),false) }
        else { out == Err(candidate) && live.ensures((id,),true) },
{
    if live(id) { Err(candidate) } else { Ok(candidate) }
}

/// Claim the locked pending entry for the exact candidate, then give its
/// allocation and listener to installation and startup in that order.
pub(crate) fn publish_scoped<R, L, Requester, Insert, Start>(
    pending: Option<&mut Reservation<R>>, same_mount: bool, same_registry: bool,
    candidate: L, same_requester: Requester, insert: Insert, start: Start,
) -> (out: Result<(), L>)
    where Requester: FnOnce(&R) -> bool, Insert: FnOnce(&L), Start: FnOnce(L),
    requires
        match pending {
            Some(entry) => match *entry {
                Reservation::Preparing(requester) => same_requester.requires((&requester,)),
                Reservation::Closed => true,
            },
            None => true,
        },
        insert.requires((&candidate,)),
        insert.ensures((&candidate,), ()) ==> start.requires((candidate,)),
    ensures
        out.is_ok() ==> same_mount && same_registry,
        match pending {
            Some(entry) => match *entry {
                Reservation::Preparing(requester) => exists|matched:bool|
                    #[trigger] same_requester.ensures((&requester,),matched)
                    && out.is_ok()==(same_mount && same_registry && matched),
                Reservation::Closed => out.is_err(),
            },
            None => out.is_err(),
        },
        out.is_ok() ==> match pending {
            Some(entry) => match *entry {
                Reservation::Preparing(requester) => same_requester.ensures((&requester,),true),
                Reservation::Closed => false,
            },
            None => false,
        },
        out.is_ok() ==> insert.ensures((&candidate,), ()) && start.ensures((candidate,), ()),
        out.is_err() ==> out == Err(candidate),
        match pending {
            Some(entry) => *final(entry) == if out.is_ok() { Reservation::Closed } else { *entry },
            None => true,
        },
{
    let Some(entry) = pending else { return Err(candidate); };
    let ghost before = *entry;
    let requester_matches = match entry.requester() {
        Some(requester) => {
            let yes = same_requester(requester);
            assert(same_requester.ensures((requester,), yes));
            yes
        },
        None => false,
    };
    let matches = publication_matches_scope(same_mount, same_registry, requester_matches);
    let out = entry.install_or_return(matches, candidate, |selected: L|
        requires selected == candidate,
        ensures insert.ensures((&selected,), ()) && start.ensures((selected,), ()),
    {
        install_before_start(selected, insert, start);
    });
    assert(out.is_ok() == (matches && before is Preparing));
    out
}

/// Select and consume a single pending entry while the registry writer is held.
pub(crate) fn publish_from_pending<K: Ord,R,L,Requester,Insert,Start>(
    pending: &mut std::collections::BTreeMap<K,Reservation<R>>, id: &K,
    (same_mount,same_registry): (bool,bool), candidate: L, same_requester: Requester,
    insert: Insert, start: Start,
) -> (out: Result<(),L>)
    where Requester: FnOnce(&R) -> bool, Insert: FnOnce(&L), Start: FnOnce(L),
    requires vstd::std_specs::btree::btree_map_inv(old(pending)),
        vstd::laws_cmp::obeys_cmp::<K>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<K>(),
        forall|requester: &R| old(pending)@.get(*id) == Some(Reservation::Preparing(*requester))
            ==> #[trigger] same_requester.requires((requester,)),
        insert.requires((&candidate,)),
        insert.ensures((&candidate,),()) ==> start.requires((candidate,)),
    ensures vstd::std_specs::btree::btree_map_inv(final(pending)),
        out.is_ok() ==> same_mount && same_registry
            && (old(pending)@.get(*id) matches Some(Reservation::Preparing(requester))
                && same_requester.ensures((&requester,),true)),
        old(pending)@.get(*id) matches Some(Reservation::Preparing(requester)) ==>
            (exists|matched:bool| #[trigger] same_requester.ensures((&requester,),matched)
                && out.is_ok()==(same_mount && same_registry && matched)),
        out.is_ok() ==> insert.ensures((&candidate,),()) && start.ensures((candidate,),()),
        out.is_err() ==> out == Err(candidate),
        final(pending)@ == if out.is_ok() {
            old(pending)@.insert(*id,Reservation::Closed)
        } else { old(pending)@ },
{
    let entry = pending_mount_entry(pending,id);
    publish_scoped(entry,same_mount,same_registry,candidate,same_requester,insert,start)
}

/// A prepared listener may be installed only with both lifecycle channels
/// belonging to the lease selected for publication.
#[cfg(any(unix, windows, verus_keep_ghost))]
pub(crate) fn mount_listener_channels_match(exit_matches: bool, shutdown_matches: bool)
    -> (matches: bool)
    ensures matches == (exit_matches && shutdown_matches),
{
    exit_matches && shutdown_matches
}

/// Match selected channels against those observed on the exact lease.
#[cfg(any(unix, windows, verus_keep_ghost))]
pub(crate) fn observe_listener_channels<S,X,D,Exit,Shutdown>(
    state: &S, exit: &X, shutdown: &D, match_exit: Exit, match_shutdown: Shutdown,
) -> (out: (bool,bool))
    where Exit: FnOnce(&S,&X) -> bool, Shutdown: FnOnce(&S,&D) -> bool,
    requires match_exit.requires((state,exit)), match_shutdown.requires((state,shutdown)),
    ensures match_exit.ensures((state,exit),out.0), match_shutdown.ensures((state,shutdown),out.1),
{
    (match_exit(state,exit),match_shutdown(state,shutdown))
}

#[cfg(any(unix, windows, verus_keep_ghost))]
pub(crate) fn install_bound_listener<L, Install>(
    listener: L, exit_matches: bool, shutdown_matches: bool, install: Install,
) -> (out: Result<(), L>)
    where Install: FnOnce(L) -> Result<(), L>,
    requires exit_matches && shutdown_matches ==> install.requires((listener,)),
    ensures
        !exit_matches || !shutdown_matches ==> out == Err(listener),
        out.is_ok() ==> exit_matches && shutdown_matches,
        exit_matches && shutdown_matches ==> install.ensures((listener,), out),
{
    if mount_listener_channels_match(exit_matches,shutdown_matches) { install(listener) } else { Err(listener) }
}

/// Install only a prepared listener and release its receipt only on success.
pub(crate) fn publish_prepared<L, P, E, Install, Rollback>(
    prepared: Result<(L, P), E>, install: Install, rejected: E, rollback: Rollback,
) -> (published: Result<P, E>)
    where Install: FnOnce(L) -> Result<(), L>, Rollback: FnOnce(L),
    requires
        prepared matches Ok((listener, _)) ==> install.requires((listener,)),
        forall|listener: L, receipt: P, refused: L|
            prepared == Ok((listener, receipt)) && install.ensures((listener,), Err(refused))
            ==> refused == listener && rollback.requires((listener,)),
    ensures match prepared {
        Err(error) => published == Err(error),
        Ok((listener, receipt)) => if published is Ok {
            published == Ok(receipt) && install.ensures((listener,), Ok(()))
        } else {
            published == Err(rejected)
                && install.ensures((listener,), Err(listener))
                && rollback.ensures((listener,), ())
        },
    },
{
    let (listener, receipt) = prepared?;
    let ghost selected = listener;
    let installation = install(listener);
    match installation {
        Ok(_installed) => {
            assert(installation == Ok(_installed));
            assert(install.ensures((selected,), installation));
            Ok(receipt)
        },
        Err(handle) => {
            assert(installation == Err(handle));
            assert(install.ensures((selected,), installation));
            assert(handle == selected);
            rollback(handle);
            Err(rejected)
        },
    }
}

/// Confirm the parent before exclusively reserving the selected directory.
pub(crate) fn reserve_resource<P: ?Sized, E, EnsureParent, Create>(
    parent: &P, resource: &P, ensure_parent: EnsureParent, create: Create,
) -> (result: Result<(), E>)
    where EnsureParent: FnOnce(&P) -> Result<(), E>, Create: FnOnce(&P) -> Result<(), E>,
    requires
        ensure_parent.requires((parent,)),
        ensure_parent.ensures((parent,), Ok(())) ==> create.requires((resource,)),
    ensures match result {
        Ok(()) => ensure_parent.ensures((parent,), Ok(()))
            && create.ensures((resource,), result),
        Err(error) => ensure_parent.ensures((parent,), Err(error))
            || (ensure_parent.ensures((parent,), Ok(())) && create.ensures((resource,), result)),
    },
{
    ensure_parent(parent)?;
    create(resource)
}

/// A failed bind has no owned endpoint. Only its directory cleanup runs.
pub(crate) fn bind_endpoint<P: ?Sized, L, E, Bind, Cleanup>(
    endpoint: &P, bind: Bind, cleanup: Cleanup,
) -> (candidate: Result<L, E>)
    where Bind: FnOnce(&P) -> Result<L, E>, Cleanup: FnOnce(&E),
    requires
        bind.requires((endpoint,)),
        forall|error: E| #[trigger] bind.ensures((endpoint,), Err(error))
            ==> cleanup.requires((&error,)),
    ensures
        bind.ensures((endpoint,), candidate),
        match candidate { Err(ref error) => cleanup.ensures((error,), ()), Ok(_) => true },
{
    let bound = bind(endpoint);
    if let Err(ref error) = bound {
        cleanup(error);
    }
    bound
}

/// A publication candidate exists only after the private endpoint and its
/// manifest are prepared. Rollback consumes the exact bound handle.
pub(crate) fn prepare_publication<L, Input, P, E, Write, Rollback>(
    bound: Result<L, E>, input: Input, write: Write, rollback: Rollback,
) -> (candidate: Result<(L, P), E>)
    where Write: FnOnce(Input) -> Result<P, E>, Rollback: FnOnce(L),
    requires match bound {
        Err(_) => true,
        Ok(listener) => write.requires((input,)) && rollback.requires((listener,)),
    },
    ensures match bound {
        Err(error) => candidate == Err(error),
        Ok(listener) => match candidate {
            Ok((selected, manifest)) => selected == listener && write.ensures((input,), Ok(manifest)),
            Err(error) => write.ensures((input,), Err(error)) && rollback.ensures((listener,), ()),
        },
    },
{
    let listener = bound?;
    match write(input) {
        Ok(manifest) => Ok((listener, manifest)),
        Err(error) => {
            rollback(listener);
            Err(error)
        },
    }
}

/// A stable disable has the same retirement scope as delete. If the alias
/// changed, a captured registered UID cannot retire its management replacement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RequesterRetirement {
    AliasAndCaptured,
    Captured,
}

impl RequesterRetirement {
    /// A disable can acknowledge the drain only if all observations agree.
    pub(crate) fn stable_through_drain(
        self, observed: Option<[u8; 32]>, after: Option<[u8; 32]>,
    ) -> (stable: bool)
        ensures stable == (self is AliasAndCaptured && match (observed, after) {
            (Some(before), Some(current)) => before@ == current@,
            (None, None) => true,
            _ => false,
        }),
    {
        matches!(self, Self::AliasAndCaptured)
            && matches!(Self::for_disable(observed, after), Self::AliasAndCaptured)
    }

    /// Acknowledge only after complete cleanup and a stable requester binding.
    pub(crate) fn finish_disable<E>(
        self, observed: Option<[u8; 32]>, after: Option<[u8; 32]>,
        cleanup: Result<(), E>, changed: E,
    ) -> (result: Result<(), E>)
        ensures result == match cleanup {
            Err(error) => Err(error),
            Ok(()) => if self is AliasAndCaptured && match (observed, after) {
                (Some(before), Some(current)) => before@ == current@,
                (None, None) => true,
                _ => false,
            } { Ok(()) } else { Err(changed) },
        },
    {
        cleanup?;
        if self.stable_through_drain(observed, after) {
            Ok(())
        } else {
            Err(changed)
        }
    }

    pub(crate) fn for_disable(
        captured: Option<[u8; 32]>,
        observed: Option<[u8; 32]>,
    ) -> (scope: Self)
        ensures (scope is AliasAndCaptured) == match (captured, observed) {
            (Some(original), Some(current)) => original@ == current@,
            (None, None) => true,
            _ => false,
        },
    {
        if matches!((captured, observed), (None, None))
            || super::requester::same_requester(captured, observed)
        {
            Self::AliasAndCaptured
        } else {
            Self::Captured
        }
    }


}

pub(crate) enum RequesterKey<'a> { Registered([u8; 32]), Management(&'a str) }

impl RequesterKey<'_> {
    /// Hand the live lease to the sealing adapter only when it is selected.
    #[cfg(verus_keep_ghost)]
    pub(crate) fn seal_matching<L, Seal: FnOnce(&L)>(
        self, alias: &str, uid: Option<[u8; 32]>, scope: RequesterRetirement,
        lease: L, seal: Seal,
    ) -> (retired: Option<L>)
        requires seal.requires((&lease,)),
        ensures
            retired.is_some() == match self {
                Self::Registered(id) => uid matches Some(current) && current@ == id@,
                Self::Management(name) => name@ == alias@ && (scope is AliasAndCaptured || uid.is_none()),
            },
            retired.is_some() ==> retired == Some(lease) && seal.ensures((&lease,), ()),
    {
        if self.retires(alias, uid, scope) {
            seal(&lease);
            Some(lease)
        } else { None }
    }

    pub(crate) fn retires(
        self,
        alias: &str,
        uid: Option<[u8; 32]>,
        scope: RequesterRetirement,
    ) -> (affected: bool)
        ensures affected == match self {
            Self::Registered(id) => match uid { Some(current) => current@ == id@, None => false },
            Self::Management(name) => name@ == alias@ && (scope is AliasAndCaptured || uid.is_none()),
        },
    {
        match self {
            Self::Registered(id) => super::requester::same_requester(Some(id), uid),
            Self::Management(name) => name == alias
                && (matches!(scope, RequesterRetirement::AliasAndCaptured) || uid.is_none()),
        }
    }
}

}
