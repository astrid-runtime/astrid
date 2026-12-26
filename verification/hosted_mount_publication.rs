//! Prepare and install a native mount listener with the exact manifest receipt.
use vstd::prelude::*;

verus! {

/// The listener gate compares both channels against the same selected lease.
fn authorize_selected_listener<S,X,D,L,Exit,Shutdown,Install>(
    state: &S, exit: &X, shutdown: &D, listener: L,
    match_exit: Exit, match_shutdown: Shutdown, install: Install,
) -> (out: Result<(),L>)
    where Exit: FnOnce(&S,&X) -> bool, Shutdown: FnOnce(&S,&D) -> bool,
        Install: FnOnce(L) -> Result<(),L>,
    requires match_exit.requires((state,exit)), match_shutdown.requires((state,shutdown)),
        match_exit.ensures((state,exit),true) && match_shutdown.ensures((state,shutdown),true)
            ==> install.requires((listener,)),
    ensures out.is_ok() ==> match_exit.ensures((state,exit),true)
        && match_shutdown.ensures((state,shutdown),true),
        !match_exit.ensures((state,exit),true) || !match_shutdown.ensures((state,shutdown),true)
            ==> out == Err(listener),
{
    let (exit_matches,shutdown_matches) = crate::mount_reservation::observe_listener_channels(
        state,exit,shutdown,match_exit,match_shutdown,
    );
    crate::mount_reservation::install_bound_listener(listener,exit_matches,shutdown_matches,install)
}

/// Preserve the allocation, socket and exit signal through native startup.
fn start_bound_mount_transport<S,L,X,D,Insert,Launch>(
    state: S, listener: L, exit: X, shutdown: D, insert: Insert, launch: Launch,
)
    where Insert: FnOnce(&(S,L,X)), Launch: FnOnce(S,Option<(L,X)>,D),
    requires insert.requires((&(state,listener,exit),)),
        insert.ensures((&(state,listener,exit),),()) ==>
            launch.requires((state,Some((listener,exit)),shutdown)),
    ensures insert.ensures((&(state,listener,exit),),()),
        launch.ensures((state,Some((listener,exit)),shutdown),()),
{
    crate::mount_reservation::install_before_start(
        (state,listener,exit),insert,
        |selected: (S,L,X)|
            requires selected == (state,listener,exit),
                insert.ensures((&selected,),()),
            ensures launch.ensures((state,Some((listener,exit)),shutdown),()),
        {
            crate::mount_reservation::start_published_listener(
                selected.0,selected.1,selected.2,shutdown,
                |lease: S, socket: L, signal: X, stop: D|
                    requires (lease,socket,signal,stop) == (state,listener,exit,shutdown),
                    ensures launch.ensures((state,Some((listener,exit)),shutdown),()),
                {
                    let (lease,transport) = crate::mount_reservation::bind_listener_transport(lease,socket,signal);
                    launch(lease,transport,stop);
                },
            );
        },
    );
}

// The issuer either installs the prepared listener for the paired channels
// or rolls back that same handle and withholds its private manifest receipt.
fn publish_mount_with_bound_lifecycle<Manifest, Error, Install, Rollback>(
    listener: u64, receipt: Manifest, rejected: Error, exit_matches: bool,
    shutdown_matches: bool, install: Install, rollback: Rollback,
) -> (published: Result<Manifest, Error>)
    where Install: FnOnce(u64) -> Result<(), u64>, Rollback: FnOnce(u64),
    requires
        exit_matches && shutdown_matches ==> install.requires((listener,)),
        forall|refused: u64| install.ensures((listener,), Err(refused)) ==> refused == listener,
        rollback.requires((listener,)),
    ensures
        !exit_matches || !shutdown_matches ==>
            published == Err(rejected) && rollback.ensures((listener,), ()),
        published.is_ok() ==>
            exit_matches && shutdown_matches && install.ensures((listener,), Ok(()))
                && published == Ok(receipt),
{
    use crate::mount_reservation::{install_bound_listener, publish_prepared};
    publish_prepared(
        Ok((listener, receipt)),
        |prepared: u64| -> (out: Result<(), u64>)
            requires prepared == listener,
            ensures
                !exit_matches || !shutdown_matches ==> out == Err(listener),
                exit_matches && shutdown_matches ==> install.ensures((listener,), out),
                out matches Err(refused) ==> refused == listener,
        {
            install_bound_listener(prepared, exit_matches, shutdown_matches, install)
        },
        rejected, rollback,
    )
}

// Preparing a manifest calls the writer with the selected state and its
// token, and keeps the exact bound listener beside the returned receipt.
fn prepare_mount_manifest<L, State, Token, Receipt, E, Write, Rollback>(
    listener: L, state: State, token: Token, write: Write, rollback: Rollback,
) -> (result: Result<(L, Receipt), E>)
    where Write: FnOnce((State, Token)) -> Result<Receipt, E>, Rollback: FnOnce(L),
    requires write.requires(((state, token),)), rollback.requires((listener,)),
    ensures match result {
        Ok((selected, receipt)) => selected == listener
            && write.ensures(((state, token),), Ok(receipt)),
        Err(error) => write.ensures(((state, token),), Err(error))
            && rollback.ensures((listener,), ()),
    },
{
    crate::mount_reservation::prepare_publication(Ok(listener), (state, token), write, rollback)
}

fn failed_manifest_closes_listener_before_cleaning_its_selected_paths(
    listener: u64, root: u64, endpoint: u64, error: u64,
) -> (candidate: Result<(u64, ()), u64>)
    ensures candidate == Err(error),
{
    crate::mount_reservation::prepare_publication(
        Ok(listener), (root, endpoint),
        |paths: (u64, u64)| -> (written: Result<(), u64>)
            requires paths == (root, endpoint)
            ensures written == Err(error)
        { Err(error) },
        |bound: u64| requires bound == listener {
            crate::mount_retirement::close_before_release(
                bound, (root, endpoint),
                |native: u64| -> (closed: u64)
                    requires native == listener
                    ensures closed == listener
                { native },
                |paths: (u64, u64), closed: u64|
                    requires paths == (root, endpoint), closed == listener
                {},
            );
        },
    )
}

// The directory receipt must bind the exact resource selected for this
// mount. A rejected reservation reaches neither the listener nor its cleanup.
fn bind_after_exclusive_mount_reservation<Listener, Error, Bind>(
    resource: u64,
    reservation: Result<u64, Error>,
    mismatched: Error,
    bind: Bind,
) -> (listener: Result<Listener, Error>)
    where Bind: FnOnce(u64) -> Result<Listener, Error>,
    requires reservation == Ok(resource) ==> bind.requires((resource,)),
    ensures match reservation {
        Err(error) => listener == Err(error),
        Ok(claimed) => if claimed == resource {
            bind.ensures((resource,), listener)
        } else {
            listener == Err(mismatched)
        },
    },
{
    let claimed = reservation?;
    if claimed != resource { return Err(mismatched); }
    bind(claimed)
}

// The native reservation checks and the listener bind must use the
// same selected resource. Neither callback errors nor an occupied
// resource can produce a bound listener.
fn reserve_native_mount_then_bind<E, Listener, Ensure, Create, Bind>(
    parent: u64, resource: u64, ensure_parent: Ensure, create: Create, bind: Bind,
) -> (listener: Result<Listener, E>)
    where Ensure: FnOnce(&u64) -> Result<(), E>,
        Create: FnOnce(&u64) -> Result<(), E>,
        Bind: FnOnce(u64) -> Result<Listener, E>,
    requires
        ensure_parent.requires((&parent,)),
        ensure_parent.ensures((&parent,), Ok(())) ==> create.requires((&resource,)),
        ensure_parent.ensures((&parent,), Ok(()))
            && create.ensures((&resource,), Ok(())) ==> bind.requires((resource,)),
    ensures
        listener.is_ok() ==> ensure_parent.ensures((&parent,), Ok(()))
            && create.ensures((&resource,), Ok(()))
            && bind.ensures((resource,), listener),
        listener matches Err(error) ==>
            ensure_parent.ensures((&parent,), Err(error))
            || (ensure_parent.ensures((&parent,), Ok(()))
                && (create.ensures((&resource,), Err(error))
                    || (create.ensures((&resource,), Ok(()))
                        && bind.ensures((resource,), Err(error))))),
{
    crate::mount_reservation::reserve_resource(&parent, &resource, ensure_parent, create)?;
    bind(resource)
}

// A manifest can accompany only the listener bound after the
// reservation for this resource, using the issued state and token.
fn reserve_native_mount_and_prepare<E, L, S, T, P, Ensure, Create, Bind, Write, Rollback>(
    parent: u64, resource: u64, state: S, token: T,
    ensure_parent: Ensure, create: Create, bind: Bind, write: Write, rollback: Rollback,
) -> (prepared: Result<(L, P), E>)
    where Ensure: FnOnce(&u64) -> Result<(), E>,
        Create: FnOnce(&u64) -> Result<(), E>,
        Bind: FnOnce(u64) -> Result<L, E>,
        Write: FnOnce((S, T)) -> Result<P, E>,
        Rollback: FnOnce(L),
    requires
        ensure_parent.requires((&parent,)),
        ensure_parent.ensures((&parent,), Ok(())) ==> create.requires((&resource,)),
        ensure_parent.ensures((&parent,), Ok(()))
            && create.ensures((&resource,), Ok(())) ==> bind.requires((resource,)),
        forall|listener: L| bind.ensures((resource,), Ok(listener))
            ==> write.requires(((state, token),)) && rollback.requires((listener,)),
    ensures
        prepared matches Ok((listener, manifest)) ==>
            ensure_parent.ensures((&parent,), Ok(()))
            && create.ensures((&resource,), Ok(()))
            && bind.ensures((resource,), Ok(listener))
            && write.ensures(((state, token),), Ok(manifest)),
{
    let bound = reserve_native_mount_then_bind(parent, resource, ensure_parent, create, bind)?;
    prepare_mount_manifest(bound, state, token, write, rollback)
}

// Only the listener from a successfully prepared manifest can be
// installed. A retirement that refuses installation returns that handle
// to rollback rather than exposing the manifest as a completed lease.
fn publish_native_mount_after_preparation<E, L, P, Install, Rollback>(
    prepared: Result<(L, P), E>, install: Install, rejected: E, rollback: Rollback,
) -> (published: Result<P, E>)
    where Install: FnOnce(L) -> Result<(), L>, Rollback: FnOnce(L),
    requires
        prepared matches Ok((listener, _)) ==> install.requires((listener,)),
        forall|listener: L, manifest: P, refused: L|
            prepared == Ok((listener, manifest)) && install.ensures((listener,), Err(refused))
            ==> refused == listener && rollback.requires((listener,)),
    ensures
        published matches Ok(manifest) ==> exists|listener: L|
            #[trigger] install.ensures((listener,), Ok(())) && prepared == Ok((listener, manifest)),
        prepared matches Err(error) ==> published == Err(error),
        prepared matches Ok((listener, _)) ==> published.is_err()
            ==> published == Err(rejected) && rollback.ensures((listener,), ()),
{
    crate::mount_reservation::publish_prepared(prepared, install, rejected, rollback)
}

// Tie every successful publication to one resource, issued state, token,
// and listener across preparation and installation.
fn publish_reserved_native_mount<E, L, S, T, P, Ensure, Create, Bind, Write, Install, PrepareRollback, InstallRollback>(
    parent: u64, resource: u64, state: S, token: T,
    ensure_parent: Ensure, create: Create, bind: Bind, write: Write,
    prepare_rollback: PrepareRollback, install: Install, rejected: E, install_rollback: InstallRollback,
) -> (published: Result<P, E>)
    where Ensure: FnOnce(&u64) -> Result<(), E>,
        Create: FnOnce(&u64) -> Result<(), E>,
        Bind: FnOnce(u64) -> Result<L, E>,
        Write: FnOnce((S, T)) -> Result<P, E>,
        PrepareRollback: FnOnce(L),
        Install: FnOnce(L) -> Result<(), L>,
        InstallRollback: FnOnce(L),
    requires
        ensure_parent.requires((&parent,)),
        ensure_parent.ensures((&parent,), Ok(())) ==> create.requires((&resource,)),
        ensure_parent.ensures((&parent,), Ok(()))
            && create.ensures((&resource,), Ok(())) ==> bind.requires((resource,)),
        forall|listener: L| #[trigger] bind.ensures((resource,), Ok(listener))
            ==> write.requires(((state, token),)) && prepare_rollback.requires((listener,))
                && install.requires((listener,)) && install_rollback.requires((listener,)),
        forall|listener: L, refused: L| #[trigger] install.ensures((listener,), Err(refused))
            ==> refused == listener,
    ensures
        published matches Ok(manifest) ==>
            ensure_parent.ensures((&parent,), Ok(()))
            && create.ensures((&resource,), Ok(()))
            && write.ensures(((state, token),), Ok(manifest))
            && (exists|listener: L| #[trigger] install.ensures((listener,), Ok(()))
                && bind.ensures((resource,), Ok(listener))),
{
    let prepared = reserve_native_mount_and_prepare(
        parent, resource, state, token, ensure_parent, create, bind, write, prepare_rollback,
    );
    publish_native_mount_after_preparation(prepared, install, rejected, install_rollback)
}

// Follow the production install adapter: carry the issued allocation
// beside its prepared listener when claiming the locked requester row.
fn install_prepared_mount_for_requester<R, L, S, Requester, Insert, Start>(
    pending: Option<&mut crate::mount_reservation::Reservation<R>>,
    same_mount: bool, same_registry: bool, state: S, listener: L,
    same_requester: Requester, insert: Insert, start: Start,
) -> (installed: Result<(), L>)
    where Requester: FnOnce(&R) -> bool, Insert: FnOnce(&(S, L)), Start: FnOnce((S, L)),
    requires
        match pending {
            Some(entry) => match *entry {
                crate::mount_reservation::Reservation::Preparing(requester) =>
                    same_requester.requires((&requester,)),
                crate::mount_reservation::Reservation::Closed => true,
            },
            None => true,
        },
        insert.requires((&(state, listener),)),
        insert.ensures((&(state, listener),), ()) ==> start.requires(((state, listener),)),
    ensures
        installed.is_ok() ==> same_mount && same_registry && match pending {
            Some(entry) => match *entry {
                crate::mount_reservation::Reservation::Preparing(requester) =>
                    same_requester.ensures((&requester,), true),
                crate::mount_reservation::Reservation::Closed => false,
            },
            None => false,
        },
        installed.is_ok() ==> insert.ensures((&(state, listener),), ())
            && start.ensures(((state, listener),), ()),
        installed.is_err() ==> installed == Err(listener),
        match pending {
            Some(entry) => *final(entry) == if installed.is_ok() {
                crate::mount_reservation::Reservation::Closed
            } else { *entry },
            None => true,
        },
{
    match crate::mount_reservation::publish_scoped(
        pending, same_mount, same_registry, (state, listener), same_requester, insert, start,
    ) {
        Ok(()) => Ok(()),
        Err((_, rejected_listener)) => Err(rejected_listener),
    }
}

// A publication receipt requires the locked scope check and startup
// of the exact prepared listener. Refusal sends that listener to rollback.
fn publish_prepared_mount_for_requester<R, L, S, P, E, Requester, Insert, Start, Rollback>(
    pending: Option<&mut crate::mount_reservation::Reservation<R>>,
    same_mount: bool, same_registry: bool, state: S, listener: L, manifest: P,
    same_requester: Requester, insert: Insert, start: Start, rejected: E, rollback: Rollback,
) -> (published: Result<P, E>)
    where Requester: FnOnce(&R) -> bool, Insert: FnOnce(&(S, L)),
        Start: FnOnce((S, L)), Rollback: FnOnce(L),
    requires
        match pending {
            Some(entry) => match *entry {
                crate::mount_reservation::Reservation::Preparing(requester) =>
                    same_requester.requires((&requester,)),
                crate::mount_reservation::Reservation::Closed => true,
            },
            None => true,
        },
        insert.requires((&(state, listener),)),
        insert.ensures((&(state, listener),), ()) ==> start.requires(((state, listener),)),
        rollback.requires((listener,)),
    ensures
        published.is_ok() ==> published == Ok(manifest) && same_mount && same_registry
            && insert.ensures((&(state, listener),), ()) && start.ensures(((state, listener),), ())
            && match pending {
                Some(entry) => match *entry {
                    crate::mount_reservation::Reservation::Preparing(requester) =>
                        same_requester.ensures((&requester,), true),
                    crate::mount_reservation::Reservation::Closed => false,
                },
                None => false,
            },
        published.is_err() ==> published == Err(rejected) && rollback.ensures((listener,), ()),
{
    let install = |selected: L| -> (out: Result<(), L>)
        requires selected == listener,
        ensures
            out.is_ok() ==> same_mount && same_registry
                && insert.ensures((&(state, listener),), ())
                && start.ensures(((state, listener),), ())
                && match pending {
                    Some(entry) => match *entry {
                        crate::mount_reservation::Reservation::Preparing(requester) =>
                            same_requester.ensures((&requester,), true),
                        crate::mount_reservation::Reservation::Closed => false,
                    },
                    None => false,
                },
            out.is_err() ==> out == Err(listener),
    {
        install_prepared_mount_for_requester(
            pending, same_mount, same_registry, state, selected, same_requester, insert, start,
        )
    };
    publish_native_mount_after_preparation(Ok((listener, manifest)), install, rejected, rollback)
}

// An installation writes through the original issue key, and can reach
// that write only when the prepared lease carries the same identity.
fn install_under_reserved_mount_id<R, Requester, Insert, Start>(
    pending: Option<&mut crate::mount_reservation::Reservation<R>>,
    reserved: u128, prepared: u128, same_registry: bool, listener: u64,
    same_requester: Requester, insert: Insert, start: Start,
) -> (result: Result<(), u64>)
    where Requester: FnOnce(&R) -> bool, Insert: FnOnce(u128, u128), Start: FnOnce((u128, u64)),
    requires
        match pending {
            Some(entry) => match *entry {
                crate::mount_reservation::Reservation::Preparing(requester) =>
                    same_requester.requires((&requester,)),
                crate::mount_reservation::Reservation::Closed => true,
            },
            None => true,
        },
        insert.requires((reserved, prepared)),
        insert.ensures((reserved, prepared), ()) ==> start.requires(((prepared, listener),)),
    ensures result.is_ok() ==> prepared == reserved && same_registry
        && insert.ensures((reserved, reserved), ()) && start.ensures(((reserved, listener),), ()),
        result.is_ok() ==> match pending {
                Some(entry) => match *entry {
                    crate::mount_reservation::Reservation::Preparing(requester) =>
                        same_requester.ensures((&requester,), true),
                    crate::mount_reservation::Reservation::Closed => false,
                },
                None => false,
            },
        result.is_err() ==> result == Err(listener),
        match pending {
            Some(entry) => *final(entry) == if result.is_ok() {
                crate::mount_reservation::Reservation::Closed
            } else { *entry },
            None => true,
        },
{
    install_prepared_mount_for_requester(
        pending, reserved == prepared, same_registry, prepared, listener,
        same_requester,
        |candidate: &(u128, u64)|
            requires *candidate == (prepared, listener),
            ensures insert.ensures((reserved, prepared), ()),
        { insert(reserved, candidate.0); },
        start,
    )
}

// No install can consume the prepared listener until the exact
// watermark comparison has issued the reserved ID.
fn install_after_native_watermark_commit<R, Commit, Requester, Insert, Start>(
    pending: Option<&mut crate::mount_reservation::Reservation<R>>, same_registry: bool,
    namespace: u64, sequence: u64, prepared: u128, listener: u64,
    commit: Commit, same_requester: Requester, insert: Insert, start: Start,
) -> (outcome: Result<Option<()>, u64>)
    where Commit: FnOnce(Vec<u8>, Vec<u8>) -> Result<bool, u64>,
        Requester: FnOnce(&R) -> bool, Insert: FnOnce(u128, u128), Start: FnOnce((u128, u64)),
    requires
        namespace < (1u64 << 58),
        match pending {
            Some(entry) => match *entry {
                crate::mount_reservation::Reservation::Preparing(requester) =>
                    same_requester.requires((&requester,)),
                crate::mount_reservation::Reservation::Closed => true,
            },
            None => true,
        },
        forall|expected: Vec<u8>, replacement: Vec<u8>|
            crate::mount_watermark_codec::decoded_mount_watermark(expected@) == Some((namespace, sequence))
            && crate::mount_watermark_codec::decoded_mount_watermark(replacement@)
                == Some((namespace, (sequence + 1) as u64))
            ==> #[trigger] commit.requires((expected, replacement)),
        forall|reserved: u128| insert.requires((reserved, prepared)),
        forall|reserved: u128| insert.ensures((reserved, prepared), ()) ==> start.requires(((prepared, listener),)),
    ensures
        outcome == Ok(Some(())) ==> match pending {
                Some(entry) => match *entry {
                    crate::mount_reservation::Reservation::Preparing(requester) =>
                        same_requester.ensures((&requester,), true),
                    crate::mount_reservation::Reservation::Closed => false,
                },
                None => false,
            },
        outcome == Ok(Some(())) ==> same_registry && insert.ensures((prepared, prepared), ())
            && start.ensures(((prepared, listener),), ())
            && ((prepared & 0x3fff_ffff_ffff_ffff) | (((prepared >> 64) & 3) << 62)) == (sequence + 1) as u128
            && ((((prepared >> 80) << 10) | ((prepared >> 66) & 0x3ff)) == namespace as u128)
            && exists|expected: Vec<u8>, replacement: Vec<u8>|
                #[trigger] commit.ensures((expected, replacement), Ok(true))
                && crate::mount_watermark_codec::decoded_mount_watermark(expected@) == Some((namespace, sequence))
                && crate::mount_watermark_codec::decoded_mount_watermark(replacement@)
                    == Some((namespace, (sequence + 1) as u64)),
        match pending {
            Some(entry) => *final(entry) == if outcome == Ok(Some(())) {
                crate::mount_reservation::Reservation::Closed
            } else { *entry },
            None => true,
        },
{
    let Some(reserved) = crate::hosted_mount_generation::reserve_from_native_watermark_rows(
        namespace, sequence, listener, commit,
    )? else {
        return Ok(None);
    };
    install_under_reserved_mount_id(
        pending, reserved, prepared, same_registry, listener,
        same_requester,
        insert, start,
    )?;
    Ok(Some(()))
}

// The retirement pass closes the preparation under the pending lock.
// Resuming with the old listener rolls it back and withholds the manifest.
fn retired_mount_preparation_refuses_publication<Insert, Start, Close, Cleanup>(
    requester: [u8; 32], alias: &str, reserved: u128, listener: u64,
    manifest: u64, rejected: u64, root: u64, endpoint: u64,
    insert: Insert, start: Start, close: Close, cleanup: Cleanup,
) -> (result: Result<u64, u64>)
    where Insert: FnOnce(u128, u128), Start: FnOnce((u128, u64)),
        Close: FnOnce(u64) -> u64, Cleanup: FnOnce((u64, u64), u64),
    requires
        close.requires((listener,)),
        forall|receipt: u64| #[trigger] close.ensures((listener,), receipt)
            ==> cleanup.requires(((root, endpoint), receipt)),
        insert.requires((reserved, reserved)),
        insert.ensures((reserved, reserved), ()) ==> start.requires(((reserved, listener),)),
    ensures result == Err(rejected),
        exists|receipt: u64| close.ensures((listener,), receipt)
            && cleanup.ensures(((root, endpoint), receipt), ()),
{
    use crate::mount_reservation::{RequesterKey, RequesterRetirement, Reservation};
    let mut pending = Reservation::Preparing(requester);
    let affected = RequesterKey::Registered(requester).retires(
        alias, Some(requester), RequesterRetirement::Captured,
    );
    pending.retire(affected);
    assert(pending is Closed);
    let install = move |candidate: u64| -> (installed: Result<(), u64>)
        requires candidate == listener,
        ensures installed == Err(listener),
    {
        let mut pending = pending;
        let result = install_under_reserved_mount_id(
            Some(&mut pending), reserved, reserved, true, candidate,
            |_: &[u8; 32]| -> (matches: bool) ensures matches { true },
            insert, start,
        );
        assert(pending is Closed);
        result
    };
    let rollback = |refused: u64|
        requires refused == listener,
        ensures exists|receipt: u64| close.ensures((listener,), receipt)
            && cleanup.ensures(((root, endpoint), receipt), ()),
    {
        crate::mount_retirement::close_before_release(refused, (root, endpoint), close, cleanup);
    };
    crate::mount_reservation::publish_prepared(Ok((listener, manifest)), install, rejected, rollback)
}

// Requester retirement closes the pending claim before validating its live
// snapshot. Refusing the snapshot leaves that claim closed for publication.
fn snapshot_count_refusal_keeps_pending_mount_closed<R>(
    pending: &mut crate::mount_reservation::Reservation<R>, affected: bool,
    rows: Vec<(u128, u64)>, count: usize, id: u128, listener: u64,
) -> (result: (bool, Result<(), u64>))
    requires affected, rows@.len() != count,
    ensures !result.0, result.1 == Err(listener),
        *final(pending) is Closed,
{
    pending.retire(affected);
    let selected = crate::mount_shutdown::finish_snapshot_rows(rows, count);
    let publication = install_under_reserved_mount_id(
        Some(pending), id, id, true, listener,
        |_: &R| -> (matches: bool) ensures matches { true },
        |_: u128, _: u128| {}, |_: (u128, u64)| {},
    );
    (selected.is_some(), publication)
}

// Use the same cleanup driver as native rollback. Even if endpoint
// removal reports an error, the admitted root still receives both steps.
fn retired_mount_rollback_attempts_exact_native_paths<Remove, Manifest, Directory>(
    requester: [u8; 32], alias: &str, id: u128, socket: u64, root: u64, endpoint: u64,
    rejected: u64, endpoint_error: u64, remove: Remove, manifest: Manifest, directory: Directory,
) -> (result: Result<u64, u64>)
    where Remove: FnOnce(u64) -> Result<(), u64>, Manifest: FnOnce(u64) -> Result<(), u64>,
        Directory: FnOnce(u64) -> Result<(), u64>,
    requires
        remove.requires((endpoint,)), manifest.requires((root,)), directory.requires((root,)),
        forall|observed: Result<(), u64>| #[trigger] remove.ensures((endpoint,), observed)
            ==> observed == Err(endpoint_error),
    ensures
        result == Err(rejected), remove.ensures((endpoint,), Err(endpoint_error)),
        exists|file: Result<(), u64>, dir: Result<(), u64>|
            manifest.ensures((root,), file) && directory.ensures((root,), dir),
{
    retired_mount_preparation_refuses_publication(
        requester, alias, id, socket, 0, rejected, root, endpoint,
        |_: u128, _: u128| {}, |_: (u128, u64)| {},
        |selected: u64| -> (closed: u64) ensures closed == selected { selected },
        |paths: (u64, u64), closed: u64|
            requires paths == (root, endpoint), closed == socket,
            ensures remove.ensures((endpoint,), Err(endpoint_error)),
                exists|file: Result<(), u64>, dir: Result<(), u64>|
                    manifest.ensures((root,), file) && directory.ensures((root,), dir),
        {
            let (removed,files)=crate::mount_retirement::rollback_mount_paths(
                paths.0, paths.1, remove,
                |_: u64| -> (ready: bool) ensures ready { true },
                manifest, directory,
            );
            assert(removed==Err(endpoint_error));
            assert(files is Some);
        },
    )
}

// Each cleanup error remains attributable to its operation, including
// directory removal after a failed manifest removal.
fn rollback_reports_distinct_cleanup_errors(
    root:u64,endpoint:u64,endpoint_error:u8,manifest_error:u8,directory_error:u8,
) -> (out:(Result<(),u8>,Option<(Result<(),u8>,Result<(),u8>)>))
    ensures out==(Err(endpoint_error),Some((Err(manifest_error),Err(directory_error)))),
{
    crate::mount_retirement::rollback_mount_paths(
        root,endpoint,
        |path:u64| -> (result:Result<(),u8>)
            requires path==endpoint,
            ensures result==Err(endpoint_error),
        { Err(endpoint_error) },
        |path:u64| -> (ready:bool)
            requires path==root,
            ensures ready,
        { true },
        |path:u64| -> (result:Result<(),u8>)
            requires path==root,
            ensures result==Err(manifest_error),
        { Err(manifest_error) },
        |path:u64| -> (result:Result<(),u8>)
            requires path==root,
            ensures result==Err(directory_error),
        { Err(directory_error) },
    )
}

// If the native directory preparation fails, the production driver
// still attempts removal of the selected endpoint. Directory and manifest
// adapters are inadmissible in this case.
fn rollback_with_unready_mount_directory<Remove, Prepare, Manifest, Directory>(
    root: u64, endpoint: u64, remove: Remove, prepare: Prepare, manifest: Manifest, directory: Directory,
)
    where Remove: FnOnce(u64) -> Result<(), u64>, Prepare: FnOnce(u64) -> bool,
        Manifest: FnOnce(u64) -> Result<(), u64>, Directory: FnOnce(u64) -> Result<(), u64>,
    requires
        remove.requires((endpoint,)), prepare.requires((root,)),
        !prepare.ensures((root,), true),
        !manifest.requires((root,)), !directory.requires((root,)),
    ensures
        exists|result: Result<(), u64>| remove.ensures((endpoint,), result),
        prepare.ensures((root,), false),
{
    let (_,files)=crate::mount_retirement::rollback_mount_paths(root, endpoint, remove, prepare, manifest, directory);
    assert(files.is_none());
}

// A reservation refusal returns the exact listener even when retirement
// races with publication. The checked publisher can therefore use that
// same listener as its rollback subject.
fn absent_mount_reservation_rolls_back_prepared_listener<L, P, E, Rollback>(
    listener: L, receipt: P, rejected: E, rollback: Rollback,
) -> (result: Result<P, E>)
    where Rollback: FnOnce(L),
    requires rollback.requires((listener,)),
    ensures result.is_err() ==> result == Err(rejected) && rollback.ensures((listener,), ()),
{
    let refuse = |candidate: L| -> (result: Result<(), L>)
        ensures result == Err(candidate),
    {
        crate::mount_reservation::publish_reserved(None::<()>, candidate, |_, handle| Err(handle))
    };
    crate::mount_reservation::publish_prepared(Ok((listener, receipt)), refuse, rejected, rollback)
}

fn mount_publication_returns_receipt_only_after_installation(
    listener: u64, manifest: u64, install_allowed: bool, refusal: u64,
) -> (published: Result<u64, u64>)
    ensures published == if install_allowed { Ok(manifest) } else { Err(refusal) },
{
    crate::mount_reservation::publish_prepared(
        Ok((listener, manifest)),
        |handle: u64| -> (result: Result<(), u64>)
            requires handle == listener
            ensures result == if install_allowed { Ok(()) } else { Err(handle) }
        {
            if install_allowed { Ok(()) } else { Err(handle) }
        },
        refusal,
        |handle: u64| requires handle == listener {},
    )
}

fn refused_publication_rolls_back_selected_listener<L, P, E, Rollback>(
    listener: L, receipt: P, rejected: E, rollback: Rollback,
) -> (result: Result<P, E>)
    where Rollback: FnOnce(L),
    requires rollback.requires((listener,)),
    ensures result.is_err() ==> result == Err(rejected) && rollback.ensures((listener,), ()),
{
    let refuse = |candidate: L| -> (result: Result<(), L>)
        ensures result == Err(candidate),
    { Err(candidate) };
    crate::mount_reservation::publish_prepared(Ok((listener, receipt)), refuse, rejected, rollback)
}

}
