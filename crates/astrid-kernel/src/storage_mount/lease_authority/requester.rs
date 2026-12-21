//! Owner-local control of a live native mount lease.
use vstd::prelude::*;

verus! {

/// Renew the selected lease only while its newly admitted permit is held.
pub(crate) fn renew_admitted<L, P, Admit, Renew>(
    lease: &L, admit: Admit, renew: Renew,
) -> (out: Option<P>)
    where Admit: FnOnce(&L) -> Option<P>, Renew: FnOnce(&L, &P),
    requires admit.requires((lease,)),
        forall|permit: P| #[trigger] admit.ensures((lease,), Some(permit))
            ==> renew.requires((lease, &permit)),
    ensures admit.ensures((lease,), out),
        out matches Some(permit) ==> renew.ensures((lease, &permit), ()),
{
    let permit = admit(lease)?;
    renew(lease, &permit);
    Some(permit)
}

/// Choose the read-only refusal only if the held permit allowed renewal.
pub(crate) fn renew_read_only_reply<'a, L, P, Admit, Renew>(
    lease: &L, stale: &'a str, admit: Admit, renew: Renew,
) -> (reply: (&'static str, &'a str))
    where Admit: FnOnce(&L) -> Option<P>, Renew: FnOnce(&L, &P) -> bool,
    requires admit.requires((lease,)),
        forall|permit: P| #[trigger] admit.ensures((lease,), Some(permit))
            ==> renew.requires((lease, &permit)),
    ensures
        reply.0@ == "read-only"@ || reply.0@ == "stale-lease"@,
        reply.0@ == "read-only"@ ==> reply.1@ == "storage mount lease is read-only"@
            && exists|permit:P| #[trigger] admit.ensures((lease,), Some(permit))
                && renew.ensures((lease, &permit), true),
        reply.0@ == "stale-lease"@ ==> reply.1@ == stale@
            && (admit.ensures((lease,), None)
                || exists|permit:P| #[trigger] admit.ensures((lease,), Some(permit))
                    && renew.ensures((lease, &permit), false)),
{
    let renewed = match admit(lease) {
        Some(permit) => renew(lease, &permit),
        None => false,
    };
    if renewed { ("read-only", "storage mount lease is read-only") }
    else { ("stale-lease", stale) }
}

/// Render status only with a permit belonging to the selected lease.
pub(crate) fn render_status<L, P, S, Matches, Render>(
    lease: &L, permit: Option<P>, matches: Matches, render: Render,
) -> (status: Option<S>)
    where Matches: FnOnce(&P, &L) -> bool, Render: FnOnce(&P, &L) -> S,
    requires permit matches Some(ref admitted) ==> matches.requires((admitted, lease)),
        permit matches Some(ref admitted) ==> render.requires((admitted, lease)),
    ensures
        permit.is_none() ==> status.is_none(),
        match permit {
            None => true,
            Some(admitted) => matches.ensures((&admitted, lease), status.is_some()),
        },
        match (permit, status) {
            (Some(admitted), Some(value)) => render.ensures((&admitted, lease), value),
            _ => true,
        },
{
    match permit {
        Some(admitted) if matches(&admitted, lease) => Some(render(&admitted, lease)),
        _ => None,
    }
}

/// Publish fresh mount tables only after both are observed empty.
pub(crate) fn confirm_fresh_tables<P, L, PendingEmpty, LiveEmpty>(
    pending: P, live: L, pending_empty: PendingEmpty, live_empty: LiveEmpty,
) -> (result: Option<(P, L)>)
    where PendingEmpty: FnOnce(&P) -> bool, LiveEmpty: FnOnce(&L) -> bool,
    requires pending_empty.requires((&pending,)), live_empty.requires((&live,)),
    ensures result.is_some() ==> result == Some((pending, live))
        && pending_empty.ensures((&pending,), true) && live_empty.ensures((&live,), true),
        result.is_none() ==> pending_empty.ensures((&pending,), false)
            || pending_empty.ensures((&pending,), true) && live_empty.ensures((&live,), false),
{
    if pending_empty(&pending) && live_empty(&live) {
        Some((pending, live))
    } else {
        None
    }
}

/// Construct and confirm fresh tables for the standalone proof consumers.
#[cfg(verus_keep_ghost)]
pub(crate) fn initialize_fresh_tables<P,L,NewPending,NewLive,PendingEmpty,LiveEmpty>(
    new_pending:NewPending,new_live:NewLive,pending_empty:PendingEmpty,live_empty:LiveEmpty,
) -> (out:Option<(P,L)>)
    where NewPending:FnOnce()->P, NewLive:FnOnce()->L,
        PendingEmpty:FnOnce(&P)->bool, LiveEmpty:FnOnce(&L)->bool,
    requires new_pending.requires(()), new_live.requires(()),
        forall|pending:P| #[trigger] new_pending.ensures((),pending) ==> pending_empty.requires((&pending,)),
        forall|live:L| #[trigger] new_live.ensures((),live) ==> live_empty.requires((&live,)),
    ensures exists|pending:P,live:L| #[trigger] new_pending.ensures((),pending)
        && #[trigger] new_live.ensures((),live)
        && confirm_fresh_tables.ensures((pending,live,pending_empty,live_empty),out),
{
    let pending=new_pending();
    let live=new_live();
    let ghost constructed=(pending,live);
    let out=confirm_fresh_tables(pending,live,pending_empty,live_empty);
    proof {
        assert(new_pending.ensures((),constructed.0) && new_live.ensures((),constructed.1));
        assert(confirm_fresh_tables.ensures((constructed.0,constructed.1,pending_empty,live_empty),out));
    }
    out
}

/// Initialize both tables from the same reservation source before publication.
pub(crate) fn initialize_mount_tables_from_source<S,P,L,NewPending,NewLive,PendingEmpty,LiveEmpty>(
    source: &S, new_pending: NewPending, new_live: NewLive,
    pending_empty: PendingEmpty, live_empty: LiveEmpty,
) -> (out: Option<(P,L)>)
    where NewPending:FnOnce(&S)->P, NewLive:FnOnce(&S)->L,
        PendingEmpty:FnOnce(&P)->bool, LiveEmpty:FnOnce(&L)->bool,
    requires new_pending.requires((source,)), new_live.requires((source,)),
        forall|pending:P| #[trigger] new_pending.ensures((source,),pending) ==> pending_empty.requires((&pending,)),
        forall|live:L| #[trigger] new_live.ensures((source,),live) ==> live_empty.requires((&live,)),
    ensures out matches Some((pending,live)) ==> new_pending.ensures((source,),pending)
        && new_live.ensures((source,),live)
        && pending_empty.ensures((&pending,),true) && live_empty.ensures((&live,),true),
        out.is_none() ==> exists|pending:P,live:L| #[trigger] new_pending.ensures((source,),pending)
            && #[trigger] new_live.ensures((source,),live)
            && (pending_empty.ensures((&pending,),false)
                || pending_empty.ensures((&pending,),true) && live_empty.ensures((&live,),false)),
{
    let pending = new_pending(source);
    let live = new_live(source);
    let ghost constructed = (pending, live);
    let out = confirm_fresh_tables(pending,live,pending_empty,live_empty);
    proof {
        assert(new_pending.ensures((source,),constructed.0));
        assert(new_live.ensures((source,),constructed.1));
    }
    out
}

/// Install fresh authority together with the startup watermark it will use.
#[cfg(any(unix, windows, verus_keep_ghost))]
pub(crate) fn bind_fresh_mount_authority<P, L, W, E>(
    tables: Result<(P, L), E>, watermark: W,
) -> (out: Result<(P, L, W), E>)
    ensures out == match tables {
        Ok((pending, live)) => Ok((pending, live, watermark)),
        Err(error) => Err(error),
    },
{
    let (pending, live) = tables?;
    Ok((pending, live, watermark))
}

/// Select one row and copy its lease while the table's read guard is alive.
pub(crate) fn observe_row<'a, Table, K, Guard, L, Get, CopyLease>(
    table: &'a Table, id: &K, get: Get, copy_lease: CopyLease,
    Ghost(expected): Ghost<Option<L>>,
) -> (out: Option<L>)
    where Get: FnOnce(&'a Table, &K) -> Option<Guard>, CopyLease: FnOnce(&Guard) -> L,
    requires
        get.requires((table, id)),
        get.ensures((table, id), None) ==> expected.is_none(),
        forall|guard: &Guard| #[trigger] get.ensures((table, id), Some(*guard))
            ==> copy_lease.requires((guard,)),
        forall|guard: &Guard, lease: L| #[trigger] get.ensures((table, id), Some(*guard))
            && #[trigger] copy_lease.ensures((guard,), lease) ==> expected == Some(lease),
    ensures out == expected, out.is_none() ==> get.ensures((table, id), None),
        out.is_some() ==> exists|guard: Guard, lease: L|
            #[trigger] get.ensures((table, id), Some(guard)) && #[trigger] copy_lease.ensures((&guard,), lease)
                && out == Some(lease),
{
    let guard = get(table, id)?;
    let lease = copy_lease(&guard);
    let out = Some(lease);
    proof {
        assert(exists|observed: Guard, copied: L|
            #[trigger] get.ensures((table, id), Some(observed))
                && #[trigger] copy_lease.ensures((&observed,), copied)
                && out == Some(copied)) by {
            assert(get.ensures((table, id), Some(guard)));
            assert(copy_lease.ensures((&guard,), lease));
        }
    }
    out
}

/// Resolve the requested mount from the same live table supplied by the kernel.
pub(crate) fn resolve_from_live_table<Table, K, L, E, Lookup, Authorize>(
    table: &Table, id: &K, lookup: Lookup, authorize: Authorize,
) -> (result: Result<Option<L>, E>)
    where Lookup: FnOnce(&Table, &K) -> Option<L>, Authorize: FnOnce(L) -> Result<L, E>,
    requires
        lookup.requires((table, id)),
        forall|lease: L| lookup.ensures((table, id), Some(lease)) ==> authorize.requires((lease,)),
    ensures
        (forall|lease: L| !lookup.ensures((table, id), Some(lease))) ==> result == Ok(None),
        result == Ok(None) ==> lookup.ensures((table, id), None),
        result matches Ok(Some(lease)) ==> exists|observed: L|
            #[trigger] lookup.ensures((table, id), Some(observed))
            && authorize.ensures((observed,), Ok(lease)),
        result matches Err(error) ==> exists|observed: L|
            #[trigger] lookup.ensures((table, id), Some(observed))
            && authorize.ensures((observed,), Err(error)),
{
    resolve_live_entry(id,
        |key: &K| -> (entry: Option<L>)
            requires *key == *id,
            ensures lookup.ensures((table, key), entry),
        { lookup(table, key) },
        authorize,
    )
}

/// Consult requester authority only for the exact entry found in the live registry.
pub(crate) fn resolve_live_entry<K, L, E, Lookup, Authorize>(
    id: &K, lookup: Lookup, authorize: Authorize,
) -> (result: Result<Option<L>, E>)
    where Lookup: FnOnce(&K) -> Option<L>, Authorize: FnOnce(L) -> Result<L, E>,
    requires
        lookup.requires((id,)),
        forall|lease: L| lookup.ensures((id,), Some(lease)) ==> authorize.requires((lease,)),
    ensures
        (forall|lease: L| !lookup.ensures((id,), Some(lease))) ==> result == Ok(None),
        result == Ok(None) ==> lookup.ensures((id,), None),
        result matches Ok(Some(lease)) ==> exists|observed: L|
            lookup.ensures((id,), Some(observed)) && authorize.ensures((observed,), Ok(lease)),
        result matches Err(error) ==> exists|observed: L|
            lookup.ensures((id,), Some(observed)) && authorize.ensures((observed,), Err(error)),
{
    match lookup(id) {
        None => Ok(None),
        Some(lease) => match authorize(lease) {
            Ok(allowed) => Ok(Some(allowed)),
            Err(error) => Err(error),
        },
    }
}

pub(crate) fn same_requester(issued: Option<[u8; 32]>, caller: Option<[u8; 32]>) -> (accepted: bool)
    ensures accepted == (issued matches Some(owner) && caller matches Some(uid) && uid@ == owner@),
{
    let (Some(owner), Some(uid)) = (issued, caller) else { return false; };
    if uid.as_slice() != owner.as_slice() { return false; }
    assert(uid@ =~= owner@);
    true
}

/// Require liveness on the exact lease selected by management authorization.
pub(crate) fn require_live_entry<L, E, Missing, Live>(
    selected: Result<Option<L>, E>, missing: Missing, stale: E, live: Live,
) -> (result: Result<L, E>)
    where Missing: FnOnce() -> E, Live: FnOnce(&L) -> bool,
    requires selected == Ok(None) ==> missing.requires(()),
        selected matches Ok(Some(ref lease)) ==> live.requires((lease,)),
    ensures match selected {
        Err(error) => result == Err(error),
        Ok(None) => result matches Err(error) && missing.ensures((), error),
        Ok(Some(lease)) => if result is Ok {
            result == Ok(lease) && live.ensures((&lease,), true)
        } else {
            result == Err(stale) && live.ensures((&lease,), false)
        },
    },
{
    match selected {
        Err(error) => Err(error),
        Ok(None) => Err(missing()),
        Ok(Some(lease)) if live(&lease) => Ok(lease),
        Ok(Some(_)) => Err(stale),
    }
}

/// Acquire callback custody only for a live, admitted sync lease.
pub(crate) fn begin_sync<L, P, E, Missing, Live, Acquire, Closed>(
    selected: Result<Option<L>, E>, missing: Missing, stale: E, live: Live, acquire: Acquire, closed: Closed,
) -> (out: Result<(L, P), E>)
    where Missing: FnOnce() -> E, Live: FnOnce(&L) -> bool, Acquire: FnOnce(&L) -> Option<P>,
        Closed: FnOnce() -> E,
    requires
        selected == Ok(None) ==> missing.requires(()),
        selected matches Ok(Some(ref lease)) ==> live.requires((lease,))
            && acquire.requires((lease,)) && closed.requires(()),
    ensures
        selected matches Err(error) ==> out == Err(error),
        selected == Ok(None) ==> (out matches Err(error) && missing.ensures((), error)),
        out matches Ok((lease, permit)) ==> selected == Ok(Some(lease))
            && live.ensures((&lease,), true) && acquire.ensures((&lease,), Some(permit)),
{
    let lease = require_live_entry(selected, missing, stale, live)?;
    let Some(permit) = acquire(&lease) else { return Err(closed()); };
    Ok((lease, permit))
}

/// Select the observed lease only for its requester or cross-owner authority.
pub(crate) fn select_management_lease<L, Resolve: FnOnce() -> Option<[u8; 32]>>(
    lease: L, issued: Option<[u8; 32]>, cross_owner: bool, resolve: Resolve,
) -> (selected: Option<L>)
    requires !cross_owner ==> resolve.requires(()),
    ensures
        cross_owner ==> selected == Some(lease),
        selected.is_some() ==> selected == Some(lease),
        !cross_owner ==> exists|caller: Option<[u8; 32]>|
            #[trigger] resolve.ensures((), caller) &&
            (selected.is_some() == (issued matches Some(owner) && caller matches Some(uid) && uid@ == owner@)),
{
    if cross_owner || same_requester(issued, resolve()) { Some(lease) } else { None }
}

/// Preserve the registry allocation on authorization and preserve the refusal on denial.
pub(crate) fn authorize_management_lease<L, E, Resolve, Denied>(
    lease: L, issued: Option<[u8; 32]>, cross_owner: bool, resolve: Resolve, denied: Denied,
) -> (selected: Result<L, E>)
    where Resolve: FnOnce() -> Option<[u8; 32]>, Denied: FnOnce() -> E,
    requires !cross_owner ==> resolve.requires(()), denied.requires(()),
    ensures
        cross_owner ==> selected == Ok(lease),
        selected matches Ok(allowed) ==> allowed == lease,
        selected matches Err(error) ==> denied.ensures((), error),
        !cross_owner ==> exists|caller: Option<[u8; 32]>|
            #[trigger] resolve.ensures((), caller) &&
            (selected.is_ok() == (issued matches Some(owner) && caller matches Some(uid) && uid@ == owner@)),
{
    match select_management_lease(lease, issued, cross_owner, resolve) {
        Some(allowed) => Ok(allowed),
        None => Err(denied()),
    }
}


}
