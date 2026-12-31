//! Error collection and ordering for a sealed native mount snapshot.
use vstd::prelude::*;

verus! {

// Enumerate the exact sealed allocations in native retirement order.
fn retirement_visits_every_sealed_lease(leases: crate::mount_shutdown::SealedSnapshot<u64>)
    -> (visited: Vec<u64>)
    ensures visited@ == leases.entries(),
{
    let mut visited = Vec::new();
    let mut index = 0usize;
    let count = leases.len();
    while index < count
        invariant count == leases.entries().len(), index <= count,
            visited@ == leases.entries().take(index as int),
        decreases leases.entries().len() - index,
    {
        let lease = leases.next_lease(&mut index).unwrap();
        visited.push(*lease);
        assert(visited@ =~= leases.entries().take(index as int));
    }
    assert(visited@ =~= leases.entries());
    visited
}

// Compose the checked traversal with receipt identity and error recording.
fn sealed_mount_retirement_preserves_receipt_errors(
    leases: crate::mount_shutdown::SealedSnapshot<u64>,
    receipts: &[Result<u64, u64>],
    mismatch: u64,
) -> (failures: Vec<u64>)
    requires receipts@.len() == leases.entries().len(),
    ensures failures@ == Seq::new(receipts@.len(), |i: int|
        retirement_error(leases.entries()[i], receipts@[i], mismatch))
        .filter(|error: Option<u64>| error.is_some())
        .map_values(|error: Option<u64>| error.unwrap()),
{
    let ghost expected = Seq::new(receipts@.len(), |i: int|
        retirement_error(leases.entries()[i], receipts@[i], mismatch));
    let mut failures = Vec::new();
    let count = leases.len();
    let mut index = 0usize;
    while index < count
        invariant count == receipts@.len(), count == leases.entries().len(),
            expected.len() == count,
            forall|i: int| 0 <= i < count ==> #[trigger] expected[i]
                == retirement_error(leases.entries()[i], receipts@[i], mismatch),
            index <= count,
            failures@ == expected.take(index as int).filter(|error: Option<u64>| error.is_some())
                .map_values(|error: Option<u64>| error.unwrap()),
        decreases count - index,
    {
        let current_index = index;
        let (lease, receipt) = leases.next_retirement(
            &mut index,
            |selected: &u64| -> (work: (u64, Result<u64, u64>))
                ensures work == (*selected, receipts@[current_index as int]),
            { (*selected, receipts[current_index]) },
        ).unwrap();
        assert(lease == leases.entries()[current_index as int]);
        let ghost prefix = expected.take(current_index as int);
        let ghost prior = failures@;
        crate::mount_shutdown::RetirementWork::new(lease, receipt).record(
            &mut failures,
            |returned: &u64| -> (id: u64) ensures id == *returned { *returned },
            |_: &u64| -> (error: u64) ensures error == mismatch { mismatch },
        );
        proof {
            let current = expected[current_index as int];
            assert(current == retirement_error(lease, receipt, mismatch));
            assert(failures@ == if current.is_some() { prior.push(current.unwrap()) } else { prior });
            assert(expected.take(index as int) =~= prefix.push(current)) by {
                assert forall|j: int| 0 <= j < index as int implies
                    expected.take(index as int)[j] == prefix.push(current)[j] by {
                    if j < current_index as int {
                        assert(prefix[j] == expected[j]);
                    }
                };
            }
            prefix.lemma_filter_push(current, |error: Option<u64>| error.is_some());
            assert(failures@ =~= expected.take(index as int).filter(|error: Option<u64>| error.is_some())
                .map_values(|error: Option<u64>| error.unwrap()));
        }
    }
    assert(expected.take(index as int) =~= expected);
    failures
}

// Connect the exact ordered failure list from an arbitrary sealed snapshot
// to retained finalization. An empty list leaves the storage outcome intact.
fn sealed_mount_failures_reach_retained_finalization<
    Report: FnOnce(Vec<u64>) -> String,
    Combined: FnOnce(String, String) -> String,
    Earlier: FnOnce(String) -> String,
>(
    leases: crate::mount_shutdown::SealedSnapshot<u64>,
    receipts: &[Result<u64, u64>], mismatch: u64, storage: Result<(), String>,
    report: Report, combined: Combined, earlier: Earlier,
) -> (outcome: Result<(), String>)
    requires
        receipts@.len() == leases.entries().len(),
        forall|failures: Vec<u64>| failures@ == snapshot_errors(leases.entries(), receipts@, mismatch)
            && failures@.len() > 0 ==> report.requires((failures,)),
        forall|failures: Vec<u64>, prior: String|
            failures@ == snapshot_errors(leases.entries(), receipts@, mismatch)
            && failures@.len() > 0 && report.ensures((failures,), prior)
            ==> (match storage {
                Ok(()) => earlier.requires((prior,)),
                Err(error) => combined.requires((error, prior)),
            }),
    ensures
        if snapshot_errors(leases.entries(), receipts@, mismatch).len() == 0 {
            outcome == storage
        } else {
            outcome matches Err(message) && exists|failures: Vec<u64>, prior: String|
                failures@ == snapshot_errors(leases.entries(), receipts@, mismatch)
                && report.ensures((failures,), prior)
                && match storage {
                    Ok(()) => earlier.ensures((prior,), message),
                    Err(error) => combined.ensures((error, prior), message),
                }
        },
{
    let ghost expected = snapshot_errors(leases.entries(), receipts@, mismatch);
    let failures = sealed_mount_retirement_preserves_receipt_errors(leases, receipts, mismatch);
    assert(failures@ == expected);
    let mounts = crate::mount_shutdown::finish_retirement(failures, report);
    crate::retained_shutdown_outcome::finish(storage, mounts.err(), combined, earlier)
}

spec fn snapshot_errors(leases: Seq<u64>, receipts: Seq<Result<u64, u64>>, mismatch: u64) -> Seq<u64> {
    Seq::new(receipts.len(), |i: int| retirement_error(leases[i], receipts[i], mismatch))
        .filter(|error: Option<u64>| error.is_some())
        .map_values(|error: Option<u64>| error.unwrap())
}

spec fn retirement_error(lease: u64, receipt: Result<u64, u64>, mismatch: u64) -> Option<u64> {
    match receipt {
        Ok(id) => if id == lease { None } else { Some(mismatch) },
        Err(error) => Some(error),
    }
}

// Model an arbitrary sequence of completed retirements. Later successes
// cannot erase failures, which reach the shutdown reporter in input order.
fn mount_retirement_failure_order<E: Copy, Report: FnOnce(Vec<E>) -> String>(
    results: &[Option<E>], report: Report,
) -> (outcome: Result<(),String>)
    requires forall|errors: Vec<E>| errors@.len() > 0
        && errors@ == results@.filter(|r: Option<E>| r.is_some()).map_values(|r: Option<E>| r.unwrap())
        ==> report.requires((errors,)),
    ensures if results@.filter(|r: Option<E>| r.is_some()).len() == 0 {
        outcome == Ok(())
    } else {
        outcome matches Err(message) && exists|errors: Vec<E>|
            errors@ == results@.filter(|r: Option<E>| r.is_some()).map_values(|r: Option<E>| r.unwrap())
            && report.ensures((errors,), message)
    },
{
    let mut failures = Vec::<E>::new();
    let mut i = 0;
    while i < results.len()
        invariant 0 <= i <= results@.len(),
            failures@ == results@.take(i as int).filter(|r: Option<E>| r.is_some())
                .map_values(|r: Option<E>| r.unwrap()),
        decreases results@.len() - i,
    {
        let ghost prefix = results@.take(i as int);
        let observed = results[i];
        let result = match observed {
            Some(error) => Err(error),
            None => Ok(()),
        };
        crate::mount_shutdown::record_retirement(&mut failures, result);
        proof {
            assert(results@.take(i as int + 1) =~= prefix.push(observed));
            prefix.lemma_filter_push(observed, |r: Option<E>| r.is_some());
            assert(failures@ =~= results@.take(i as int + 1).filter(|r: Option<E>| r.is_some())
                .map_values(|r: Option<E>| r.unwrap()));
        }
        i += 1;
    }
    assert(results@.take(i as int) =~= results@);
    crate::mount_shutdown::finish_retirement(failures, report)
}

}
