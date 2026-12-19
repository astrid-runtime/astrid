//! Composing shutdown failures and preserving retirement outcomes.
use vstd::prelude::*;

verus! {

// Preserve the owner through interruption recording and release it before admission.
fn interrupted_projection_records_before_release<P, K, Record, DropOwner, Release>(
    permit: P,
    owner: K,
    record: Record,
    drop_owner: DropOwner,
    release: Release,
)
    where Record: FnOnce(&K), DropOwner: FnOnce(K), Release: FnOnce(P),
    requires
        record.requires((&owner,)),
        record.ensures((&owner,), ()) ==> drop_owner.requires((owner,)),
        drop_owner.ensures((owner,), ()) ==> release.requires((permit,)),
    ensures record.ensures((&owner,), ()), drop_owner.ensures((owner,), ()),
        release.ensures((permit,), ()),
{
    crate::mount_shutdown::release_projection_cleanup(permit, owner, false, record, drop_owner, release);
}

// Taking the worker's original custody supplies both release operands once.
fn interrupted_projection_releases_original_custody<P, K, Record, DropOwner, Release>(
    slot: &mut Option<(K, P)>, record: Record, drop_owner: DropOwner, release: Release,
)
    where Record: FnOnce(&K), DropOwner: FnOnce(K), Release: FnOnce(P),
    requires old(slot).is_some(),
        record.requires((&(old(slot)->0).0,)),
        record.ensures((&(old(slot)->0).0,), ()) ==> drop_owner.requires(((old(slot)->0).0,)),
        drop_owner.ensures(((old(slot)->0).0,), ()) ==> release.requires(((old(slot)->0).1,)),
    ensures final(slot).is_none(), record.ensures((&(old(slot)->0).0,), ()),
        drop_owner.ensures(((old(slot)->0).0,), ()), release.ensures(((old(slot)->0).1,), ()),
{
    let (owner, permit) = crate::capsule_candidate_ownership::take(slot).unwrap();
    crate::mount_shutdown::release_projection_cleanup(permit, owner, false, record, drop_owner, release);
}

// The existing callback captures the exact guard and completion function.
fn detached_callback_retains_the_original_admission<C, G, F, Wrap, Complete>(
    slot: &mut Option<C>, guard: G, finish: F, wrap: Wrap, complete: Complete,
)
    where Wrap: FnOnce(C, G, F) -> C, Complete: FnOnce(G, F),
    requires *old(slot) matches Some(callback) ==> wrap.requires((callback, guard, finish)),
        old(slot).is_none() ==> complete.requires((guard, finish)),
    ensures match *old(slot) {
        Some(callback) => *final(slot) matches Some(wrapped)
            && wrap.ensures((callback, guard, finish), wrapped),
        None => final(slot).is_none() && complete.ensures((guard, finish), ()),
    },
{
    crate::process_storage_cleanup_guard::retain(slot, guard, finish, wrap, complete);
}

// Submission of detached cleanup preserves the old runtime, both admissions
// and its exclusive-acquisition observer together through the native adapter.
fn detached_restart_submits_original_cleanup_custody(
    retired: u64, work: u64, device: u64, observer: u64,
) -> (submitted: (u64, u64, u64, u64))
    ensures submitted == (retired, work, device, observer),
{
    crate::capsule_retirement_custody::submit(retired, work, device, observer,
        |runtime: u64, held_work: u64, held_device: u64, started: u64|
            -> (handle: (u64, u64, u64, u64))
            ensures handle == (runtime, held_work, held_device, started),
        { (runtime, held_work, held_device, started) },
    )
}

// Failed native handoff returns the callback together with its captured guard.
fn disconnected_capsule_cleanup_recovers_original_callback<C, G>(
    callback: C, guard: G,
) -> (returned: Option<(C, G)>)
    ensures returned == Some((callback, guard)),
{
    let mut slot = Some((callback, guard));
    let returned = crate::process_storage_cleanup_guard::handoff(
        &mut slot,
        true,
        |owned: (C, G)| -> (sent: Result<(), (C, G)>) ensures sent == Err(owned) { Err(owned) },
    );
    assert(slot.is_none());
    returned
}

// A returned callback still carries its original admission when no runtime can start.
fn failed_capsule_delivery_preserves_guard_through_drop_fallback<C, G, R, Fallback>(
    callback: C, guard: G, worker_started: bool, fallback: Fallback,
)
    where Fallback: FnOnce((C, G)),
    requires fallback.requires(((callback, guard),)),
    ensures fallback.ensures(((callback, guard),), ()),
{
    let retained = crate::process_storage_cleanup_guard::deliver(
        (callback, guard),
        worker_started,
        |owned: (C, G)| -> (sent: Result<(), (C, G)>) ensures sent == Err(owned) { Err(owned) },
    );
    assert(retained.is_some());
    crate::process_storage_cleanup_guard::execute_drop(
        retained.unwrap(), None::<R>, |_: R, _: (C, G)| {}, fallback,
    );
}

// Compose worker execution and waiter decoding without substituting the panic.
fn capsule_waiter_preserves_cleanup_panic<C, P, Run>(
    callback: C, payload: P, run: Run,
)
    where Run: FnOnce(C) -> Result<bool, P>,
    requires run.requires((callback,)),
        forall|outcome: Result<bool, P>| run.ensures((callback,), outcome) ==> outcome == Err(payload),
{
    crate::process_storage_cleanup_guard::run_and_report(
        callback,
        run,
        |outcome: Result<bool, P>|
            requires outcome == Err(payload),
        {
            let decoded = crate::process_storage_cleanup_guard::completion(Some(outcome));
            assert(decoded == Err(Some(payload)));
        },
    );
}

// A reported incomplete teardown stays incomplete through the native waiter.
fn capsule_waiter_preserves_incomplete_cleanup<C, P, Run>(callback: C, run: Run)
    where Run: FnOnce(C) -> Result<bool, P>,
    requires run.requires((callback,)),
        forall|outcome: Result<bool, P>| run.ensures((callback,), outcome) ==> outcome == Ok(false),
{
    crate::process_storage_cleanup_guard::run_and_report(
        callback,
        run,
        |outcome: Result<bool, P>|
            requires outcome == Ok(false),
        {
            let decoded = crate::process_storage_cleanup_guard::completion(Some(outcome));
            assert(decoded == Ok(false));
        },
    );
}

// An unsuccessful projection cannot disappear behind successful storage finalization.
fn unsuccessful_projection_survives_retained_shutdown<E>(error: E, completed: bool)
    -> (result: Result<(), E>)
    ensures result == if completed { Ok(()) } else { Err(error) },
{
    let interrupted = crate::process_storage_cleanup_guard::finish_if_completed(
        completed,
        (),
        |_: ()| -> (interrupted: bool) ensures !interrupted { false },
        |_: ()| -> (interrupted: bool) ensures interrupted { true },
    );
    let projection = crate::mount_shutdown::projection_cleanup_result(
        interrupted,
        || -> (cause: E) ensures cause == error { error },
    );
    let mounts = crate::mount_shutdown::combine_producer_results(
        Ok(()), projection, |first: E, _: E| first,
    );
    let producers = crate::mount_shutdown::combine_producer_results(
        mounts, Ok(()), |first: E, _: E| first,
    );
    crate::retained_shutdown_outcome::finish(
        Ok(()), producers.err(), |first: E, _: E| first,
        |prior: E| -> (reported: E) ensures reported == prior { prior },
    )
}

// A bit per failing stage gives the report a distinguishable error value
// for every combination of successful and failed shutdown operations.
fn shutdown_failure_coverage(mount: bool, projection: bool, mcp: bool, pack: bool, close: bool)
    -> (result: Result<(),u8>)
    ensures result == if !mount && !projection && !mcp && !pack && !close {
        Ok(())
    } else {
        Err(((if mount { 1u8 } else { 0u8 }) + (if mcp { 2u8 } else { 0u8 })
            + (if pack { 4u8 } else { 0u8 }) + (if close { 8u8 } else { 0u8 }) + (if projection { 16u8 } else { 0u8 })) as u8)
    },
{
    let projection = crate::mount_shutdown::projection_cleanup_result(
        projection,
        || -> (error: u8) ensures error == 16 { 16 },
    );
    let mounts = crate::mount_shutdown::combine_producer_results(
        if mount { Err(1u8) } else { Ok(()) },
        projection,
        |a: u8,b: u8| -> (combined: u8) requires a == 1 && b == 16, ensures combined == 17 { a + b },
    );
    let producers = crate::mount_shutdown::combine_producer_results(
        mounts,
        if mcp { Err(2u8) } else { Ok(()) },
        |a: u8,b: u8| -> (combined: u8) requires a <= 17 && b == 2, ensures combined == a + b { a + b },
    );
    let storage = crate::retained_shutdown_outcome::pack_and_close(
        if pack { Err(4u8) } else { Ok(()) },
        if close { Err(8u8) } else { Ok(()) },
        |a: u8,b: u8| -> (combined: u8) requires a == 4 && b == 8, ensures combined == 12 { a + b },
    );
    crate::retained_shutdown_outcome::finish(
        storage, producers.err(),
        |durable: u8,producer: u8| -> (combined: u8)
            requires durable <= 12 && producer <= 19, ensures combined == durable + producer
        { durable + producer },
        |earlier: u8| -> (reported: u8) ensures reported == earlier { earlier },
    )
}

// If all four shutdown operations fail, each reaches the final report
// through the same functions used by native shutdown and finalization.
fn report_all_shutdown_failures<
    E,
    Producers: FnOnce(E,E) -> E,
    Storage: FnOnce(E,E) -> E,
    Report: FnOnce(E,E) -> E,
>(
    mount: E, mcp: E, pack: E, close: E,
    producers: Producers, storage: Storage, report: Report,
) -> (result: Result<(),E>)
    requires producers.requires((mount,mcp)), storage.requires((pack,close)),
        forall|producer: E, durable: E| producers.ensures((mount,mcp), producer)
            && storage.ensures((pack,close), durable) ==> report.requires((durable,producer)),
    ensures result matches Err(reported) && exists|producer: E, durable: E|
        producers.ensures((mount,mcp), producer) && storage.ensures((pack,close), durable)
            && report.ensures((durable,producer), reported),
{
    let producer_result = crate::mount_shutdown::combine_producer_results(Err(mount), Err(mcp), producers);
    let durable_result = crate::retained_shutdown_outcome::pack_and_close(Err(pack), Err(close), storage);
    crate::retained_shutdown_outcome::finish(durable_result, producer_result.err(), report, |error| error)
}

// Join both producer results, then carry an ancillary failure through a
// successful retained pack and close.
fn successful_pack_reports_producer_failures<E, Both: FnOnce(E,E) -> E, Report: FnOnce(E) -> E>(
    mounts: Result<(),E>, mcp: Result<(),E>, both: Both, report: Report,
) -> (result: Result<(),E>)
    requires match (mounts, mcp) {
        (Err(first), Err(second)) => both.requires((first,second))
            && forall|error: E| both.ensures((first,second), error) ==> report.requires((error,)),
        (Err(error), Ok(())) | (Ok(()), Err(error)) => report.requires((error,)),
        (Ok(()), Ok(())) => true,
    },
    ensures match (mounts, mcp) {
        (Err(first), Err(second)) => result matches Err(reported) && exists|error: E|
            both.ensures((first,second), error) && report.ensures((error,), reported),
        (Err(error), Ok(())) | (Ok(()), Err(error)) =>
            result matches Err(reported) && report.ensures((error,), reported),
        (Ok(()), Ok(())) => result == Ok(()),
    },
{
    let producers = crate::mount_shutdown::combine_producer_results(mounts, mcp, both);
    let mut pending = None;
    if let Err(error) = producers {
        crate::retained_shutdown_outcome::record(&mut pending, error, |previous, _| previous);
    }
    crate::retained_shutdown_outcome::finish(Ok(()), pending, |error, _| error, report)
}

// Compose retained custody's error recording with a successful pack and close.
fn report_retained_shutdown_failures<E, Merge: FnOnce(E,E) -> E, Report: FnOnce(E) -> E>(
    first: E, second: E, merge: Merge, report: Report,
) -> (result: Result<(),E>)
    requires merge.requires((first,second)),
        forall|error: E| merge.ensures((first,second), error) ==> report.requires((error,)),
    ensures result matches Err(reported) && exists|error: E|
        merge.ensures((first,second), error) && report.ensures((error,), reported),
{
    let mut pending = None;
    crate::retained_shutdown_outcome::record(&mut pending, first, |previous, error| previous);
    crate::retained_shutdown_outcome::record(&mut pending, second, merge);
    crate::retained_shutdown_outcome::finish(Ok(()), pending, |error, _| error, report)
}

// A later successful cleanup cannot mask the earlier failure on shutdown.
fn mount_retirement_preserves_first_failure<R,E,Report: FnOnce(Vec<E>) -> String>(
    prior: E, receipt: R, report: Report,
) -> (outcome: Result<(),String>)
    requires forall|errors: Vec<E>| errors@ == seq![prior] ==> report.requires((errors,)),
    ensures outcome matches Err(error)
        && exists|errors: Vec<E>| errors@ == seq![prior] && report.ensures((errors,), error),
{
    let mut failures = Vec::<E>::new();
    crate::mount_shutdown::record_retirement(&mut failures, Err::<R,E>(prior));
    crate::mount_shutdown::record_retirement(&mut failures, Ok(receipt));
    crate::mount_shutdown::finish_retirement(failures, report)
}

}
