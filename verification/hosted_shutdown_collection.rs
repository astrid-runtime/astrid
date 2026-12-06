//! Error ordering for the completed mount retirements.
use vstd::prelude::*;

verus! {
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
