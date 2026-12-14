//! Proof consumers for persistent launch, stdin and retirement custody.
use std::collections::HashMap;
use vstd::laws_eq::obeys_concrete_eq;
use vstd::prelude::*;
use vstd::std_specs::hash::{hash_map_inv, obeys_key_model};

verus! {

fn require_authorized_native_spawn<C, P, E, SpawnError, Authorize, Spawn>(
    command: C, authorize: Authorize, spawn: Spawn,
) -> (out: Result<Result<P, SpawnError>, E>)
    where Authorize: FnOnce() -> Result<(), E>, Spawn: FnOnce(C) -> Result<P, SpawnError>,
    requires authorize.requires(()),
        authorize.ensures((), Ok(())) ==> spawn.requires((command,)),
    ensures match out {
        Ok(observation) => authorize.ensures((), Ok(()))
            && spawn.ensures((command,), observation),
        Err(error) => authorize.ensures((), Err(error)),
    },
{
    crate::spawn_admission::spawn_authorized(command, authorize, spawn)
}

fn require_background_quota<P, Live: FnOnce(&P) -> usize>(
    creator: &P, background_live: usize, total: usize, principal_limit: usize,
    total_limit: usize, persistent_live: Live,
) -> (allowed: bool)
    requires persistent_live.requires((creator,)),
    ensures exists|live: usize| #[trigger] persistent_live.ensures((creator,), live)
        && allowed == ((background_live as int + live as int) < principal_limit as int
            && total < total_limit),
{
    crate::spawn_admission::background_quota_allows(
        creator, background_live, total, principal_limit, total_limit, persistent_live,
    )
}

fn require_background_publication<P, Child, Handle, E, Publish, Charge>(
    creator: P, child: Child, publish: Publish, charge: Charge,
) -> (out: Result<Handle, E>)
    where Publish: FnOnce(Child) -> Result<Handle, E>, Charge: FnOnce(P),
    requires publish.requires((child,)),
        forall|handle: Handle| #[trigger] publish.ensures((child,), Ok(handle))
            ==> charge.requires((creator,)),
    ensures publish.ensures((child,), out),
        out.is_ok() ==> charge.ensures((creator,), ()),
{
    crate::spawn_admission::publish_background(creator, child, publish, charge)
}

fn require_deferred_attach<R, E>(active: bool, denied: E, unavailable: E) -> (out: Result<R, E>)
    ensures out == if active { Err(unavailable) } else { Err(denied) },
{
    crate::spawn_admission::deferred_attach(active, denied, unavailable)
}

fn require_deferred_watch<E>(unavailable: E) -> (out: Result<(), E>)
    ensures out == Err(unavailable),
{
    crate::spawn_admission::deferred_watch(unavailable)
}

fn require_deferred_unwatch<E>() -> (out: Result<(), E>)
    ensures out == Ok(()),
{
    crate::spawn_admission::deferred_unwatch()
}

/// The monitor receives the exact child, cleanup and token before that token
/// can reach the live registry or its failed-publication cancellation path.
fn monitor_token_for_publication<C, R, T, Reservation, Start: FnOnce(C, R, Reservation, &T)>(
    child: C, cleanup: R, reservation: Reservation, token: T, start: Start,
) -> (out: T)
    requires start.requires((child, cleanup, reservation, &token)),
    ensures out == token, start.ensures((child, cleanup, reservation, &out), ()),
{
    crate::process_publication::start_monitor(child, cleanup, reservation, token, start)
}

fn require_stop_row_identity<K: Eq + core::hash::Hash, T, Same: FnOnce(&T) -> bool>(
    entries: &mut HashMap<K, T>, key: &K, same: Same,
) -> (out: Option<T>)
    requires hash_map_inv(old(entries)), obeys_key_model::<K>(), obeys_concrete_eq::<K>(),
        old(entries)@.contains_key(*key) ==> same.requires((&old(entries)@[*key],)),
    ensures hash_map_inv(final(entries)),
        match out {
            Some(removed) => old(entries)@.contains_key(*key)
                && removed == old(entries)@[*key]
                && same.ensures((&old(entries)@[*key],), true)
                && final(entries)@ == old(entries)@.remove(*key),
            None => final(entries)@ == old(entries)@,
        },
{
    crate::process_selection::remove_if_same(entries, key, same)
}

fn require_confirmed_stop_retirement<K, E, Entry, Receiver, Remove, Reap>(
    key: K, exit: crate::process_exit_confirmation::ConfirmedExit<E>, receiver: Receiver, remove: Remove, reap: Reap,
) -> (out: (E, Receiver))
    where Remove: FnOnce(K) -> Option<Entry>, Reap: FnOnce(Entry),
    requires remove.requires((key,)),
        forall|entry: Entry| #[trigger] remove.ensures((key,), Some(entry))
            ==> reap.requires((entry,)),
    ensures out.0 == exit.observed(), out.1 == receiver,
        remove.ensures((key,), None) || exists|entry: Entry|
            #[trigger] remove.ensures((key,), Some(entry)) && reap.ensures((entry,), ()),
{
    crate::process_exit_confirmation::retire_confirmed(key, exit, receiver, remove, reap)
}

fn require_owned_release<K: Eq + core::hash::Hash, T, E, O, L, Reap>(
    entries: &mut HashMap<K, T>, key: &K, owns: O, live: L,
    foreign: E, running: E, reap: Reap,
) -> (out: Result<(), E>)
    where O: FnOnce(&T) -> bool, L: FnOnce(&T) -> bool, Reap: FnOnce(T),
    requires hash_map_inv(old(entries)), obeys_key_model::<K>(), obeys_concrete_eq::<K>(),
        old(entries)@.contains_key(*key) ==> owns.requires((&old(entries)@[*key],)),
        old(entries)@.contains_key(*key) && owns.ensures((&old(entries)@[*key],), true)
            ==> live.requires((&old(entries)@[*key],)),
        old(entries)@.contains_key(*key) && owns.ensures((&old(entries)@[*key],), true)
            && live.ensures((&old(entries)@[*key],), false)
            ==> reap.requires((old(entries)@[*key],)),
    ensures hash_map_inv(final(entries)),
        final(entries)@ != old(entries)@ ==> {
            let before = old(entries)@;
            before.contains_key(*key)
                && owns.ensures((&before[*key],), true)
                && live.ensures((&before[*key],), false)
                && final(entries)@ == before.remove(*key)
                && reap.ensures((before[*key],), ())
                && out == Ok(())
        },
{
    let outcome = crate::process_selection::release(entries, key, owns, live);
    crate::process_selection::finish_release(outcome, foreign, running, reap)
}

fn require_cancelled_stdin_checkout<Row, Pipe, Close, Dispose>(
    row: &Row, pipe: Option<Pipe>, close: Close, dispose: Dispose,
)
    where Close: FnOnce(&Row), Dispose: FnOnce(Pipe),
    requires pipe.is_some() ==> close.requires((row,)),
        pipe matches Some(checked_out) ==> dispose.requires((checked_out,)),
    ensures pipe matches Some(checked_out) ==>
        close.ensures((row,), ()) && dispose.ensures((checked_out,), ()),
{
    crate::process_stdin_custody::cancel_checkout(row, pipe, close, dispose);
}

fn require_admitted_process_dispatch<G, Input, R, E, Run: FnOnce(&G, Input) -> Option<Result<R, E>>>(
    admission: Result<G, E>, input: Input, run: Run, cancelled: E,
) -> (out: Result<(G, Result<R, E>), E>)
    requires admission matches Ok(guard) ==> run.requires((&guard, input)),
    ensures match admission {
        Err(error) => out == Err(error),
        Ok(guard) => out matches Ok((retained, result)) && retained == guard
            && (run.ensures((&guard, input), Some(result))
                || (run.ensures((&guard, input), None) && result == Err(cancelled))),
    },
{
    crate::spawn_admission::run_admitted_operation(admission, input, run, cancelled)
}

fn require_stdin_write_completion<P, E>(
    slot: &mut crate::process_stdin_custody::Stdin<P>, pipe: P, written: Result<(), E>, bytes: &[u8],
) -> (out: Result<usize, E>)
    ensures out == match written { Ok(()) => Ok(bytes.len()), Err(error) => Err(error) },
        *final(slot) == if written.is_ok() && *old(slot) is Writing {
            crate::process_stdin_custody::Stdin::Idle(pipe)
        } else {
            crate::process_stdin_custody::Stdin::Closed
        },
{
    crate::process_stdin_custody::complete_write(slot, pipe, written, bytes)
}

fn require_stdin_write_admission<'a, Principal, Row, E, Resolve, TooLarge>(
    id: &str, principal: &Principal, capsule: &str, bytes: &'a [u8], limit: usize,
    resolve: Resolve, too_large: TooLarge,
) -> (out: Result<(Row, &'a [u8]), E>)
    where Resolve: FnOnce(&str, &Principal, &str) -> Result<Row, E>, TooLarge: FnOnce() -> E,
    requires bytes.len() <= limit ==> resolve.requires((id, principal, capsule)),
        bytes.len() > limit ==> too_large.requires(()),
    ensures match out {
        Ok((row, payload)) => bytes.len() <= limit && payload == bytes
            && resolve.ensures((id, principal, capsule), Ok(row)),
        Err(error) => if bytes.len() > limit { too_large.ensures((), error) }
            else { resolve.ensures((id, principal, capsule), Err(error)) },
    },
{
    crate::process_stdin_custody::admit_write(id, principal, capsule, bytes, limit, resolve, too_large)
}

fn require_tracked_cleanup_completion<I, R, Dispose: FnOnce(I)>(
    injection: I, reservation: R, dispose: Dispose,
) -> (retained: R)
    requires dispose.requires((injection,)),
    ensures retained == reservation, dispose.ensures((injection,), ()),
{
    crate::process_cleanup::finish_tracked_cleanup(injection, reservation, dispose)
}

fn require_rejected_cleanup_evidence<C, S, E, Lost: FnOnce(&E) -> bool>(
    cleanup: C, observation: Result<S, E>, lost: Lost,
) -> (out: Result<crate::process_exit_confirmation::RejectedCleanup<C>, (C, E)>)
    requires observation matches Err(error) ==> lost.requires((&error,)),
    ensures match (observation, out) {
        (Ok(_), Ok(crate::process_exit_confirmation::RejectedCleanup::Exited(ready))) => ready == cleanup,
        (Err(error), Ok(crate::process_exit_confirmation::RejectedCleanup::Lost(ready))) =>
            ready == cleanup && lost.ensures((&error,), true),
        (Err(error), Err((retained, reported))) =>
            retained == cleanup && reported == error && lost.ensures((&error,), false),
        _ => false,
    },
{
    crate::process_exit_confirmation::admit_rejected_cleanup(cleanup, observation, lost)
}

fn require_prepublication_custody<C, P, E, Retire: FnOnce(C)>(
    custody: C, prepared: Result<P, E>, retire: Retire,
) -> (out: Result<(C, P), E>)
    requires prepared.is_err() ==> retire.requires((custody,)),
    ensures match prepared {
        Ok(fields) => out == Ok((custody, fields)),
        Err(error) => out == Err(error) && retire.ensures((custody,), ()),
    },
{
    crate::spawn_admission::finish_prepublication(custody, prepared, retire)
}

fn require_reserved_spawn<R, C, P, E, Authorize, Spawn>(
    reservation: Result<R, E>, command: Result<C, E>, authorize: Authorize, spawn: Spawn,
) -> (out: Result<(R, P), E>)
    where Authorize: FnOnce() -> Result<(), E>, Spawn: FnOnce(C) -> Result<P, E>,
    requires reservation.is_ok() && command.is_ok() ==> authorize.requires(()),
        match command {
            Ok(prepared) => reservation.is_ok() && authorize.ensures((), Ok(()))
                ==> spawn.requires((prepared,)),
            Err(_) => true,
        },
    ensures match reservation {
        Err(error) => out == Err(error),
        Ok(original) => match command {
            Err(error) => out == Err(error),
            Ok(prepared) => match out {
                Ok((retained, child)) => retained == original && authorize.ensures((), Ok(()))
                    && spawn.ensures((prepared,), Ok(child)),
                Err(error) => authorize.ensures((), Err(error))
                    || (authorize.ensures((), Ok(())) && spawn.ensures((prepared,), Err(error))),
            },
        },
    },
{
    crate::spawn_admission::spawn_reserved(reservation, command, authorize, spawn)
}

fn require_open_tracker_reservation<G, T, R, Closed, Reserve>(
    guard: G, tracker: &T, closed: Closed, reserve: Reserve,
) -> (out: Option<R>)
    where Closed: FnOnce(&G, &T) -> bool, Reserve: FnOnce(&G, &T) -> R,
    requires closed.requires((&guard, tracker)),
        closed.ensures((&guard, tracker), false) ==> reserve.requires((&guard, tracker)),
    ensures match out {
        Some(reservation) => closed.ensures((&guard, tracker), false)
            && reserve.ensures((&guard, tracker), reservation),
        None => closed.ensures((&guard, tracker), true),
    },
{
    crate::process_cleanup::reserve_while_open(guard, tracker, closed, reserve)
}

fn require_rejected_retirement_custody<T, C, R, Start: FnOnce(T, C, R)>(
    reservation: T, child: C, cleanup: R, start: Start,
)
    requires start.requires((reservation, child, cleanup)),
    ensures start.ensures((reservation, child, cleanup), ()),
{
    crate::process_publication::start_rejected_retirement(reservation, child, cleanup, start);
}


/// An exhausted publication can request termination only through the token
/// belonging to the monitor that received this launch's child and cleanup.
fn cancel_unpublished_monitor<C,R,T,Reservation,Start:FnOnce(C,R,Reservation,&T),Cancel:FnOnce(T)>(
    child:C, cleanup:R, reservation:Reservation, token:T, start:Start, cancel:Cancel,
)
    requires start.requires((child,cleanup,reservation,&token)), cancel.requires((token,)),
    ensures start.ensures((child,cleanup,reservation,&token),()), cancel.ensures((token,),()),
{
    let token = monitor_token_for_publication(child,cleanup,reservation,token,start);
    crate::process_reap::request_termination(token,cancel);
}

}
