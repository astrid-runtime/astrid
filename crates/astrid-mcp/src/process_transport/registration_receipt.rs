//! Record the launched transport before handing it to negotiation.
use vstd::prelude::*;

verus! {

pub(super) fn retain<T, R, F: FnOnce(&T) -> R>(started: T, record: F) -> (out: (T, R))
    requires record.requires((&started,)),
    ensures out.0 == started, record.ensures((&started,), out.1),
{
    let observed = record(&started);
    (started, observed)
}

}
