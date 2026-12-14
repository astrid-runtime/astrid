//! Compose native mount-table count admission with bounded restart observation.
use crate::restart_snapshot;
use vstd::prelude::*;

verus! {

fn read_first_complete(
    counts: &[(usize, usize); 4],
) -> (out: Result<Option<u8>, u8>)
    ensures match out {
        Ok(None) => forall|i: int| 0 <= i < 4 ==>
            ((#[trigger] counts@[i]).0 == 0 || counts@[i].0 >= counts@[i].1),
        Ok(Some(i)) => i < 4 && 0 < counts@[i as int].0 && counts@[i as int].0 < counts@[i as int].1
            && forall|j: int| 0 <= j < i ==>
                ((#[trigger] counts@[j]).0 == 0 || counts@[j].0 >= counts@[j].1),
        Err(_) => false,
    },
{
    let read = |i: u8| -> (observed: Result<Option<u8>,u8>)
        requires i < 4,
        ensures observed == if 0 < counts@[i as int].0 && counts@[i as int].0 < counts@[i as int].1 {
            Ok(Some(i))
        } else {
            Ok(None)
        },
    {
        let (written, capacity) = counts[i as usize];
        if restart_snapshot::complete_count(written, capacity) {
            Ok(Some(i))
        } else {
            Ok(None)
        }
    };
    let out = restart_snapshot::observe_snapshot(read);
    proof {
        match out {
            Ok(None) => {
                assert forall|i: int| 0 <= i < 4 implies
                    (#[trigger] counts@[i]).0 == 0 || counts@[i].0 >= counts@[i].1 by {
                    assert(read.ensures((i as u8,), Ok(None)));
                }
            },
            _ => {
                let i = choose|i: u8| i < 4 && #[trigger] read.ensures((i,), out)
                    && forall|j: u8| j < i ==> #[trigger] read.ensures((j,), Ok(None));
                assert(out == Ok(Some(i)));
                assert forall|j: int| 0 <= j < i implies
                    (#[trigger] counts@[j]).0 == 0 || counts@[j].0 >= counts@[j].1 by {
                    assert(read.ensures((j as u8,), Ok(None)));
                }
            },
        }
    }
    out
}

}
