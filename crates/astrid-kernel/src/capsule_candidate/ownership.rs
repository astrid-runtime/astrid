//! Exclusive handoff of an unpublished runtime and its drain admission.

use vstd::prelude::*;

verus! {

pub(super) fn take<T, P>(slot: &mut Option<(T, P)>) -> (owned: Option<(T, P)>)
    ensures owned == *old(slot), final(slot).is_none(),
{
    slot.take()
}

pub(super) fn transfer<T, P, R, E, F: FnOnce(T) -> Result<R, (T, E)>>(
    slot: &mut Option<(T, P)>,
    publish: F,
) -> (result: Result<R, E>)
    requires
        old(slot).is_some(),
        publish.requires(((old(slot)->0).0,)),
    ensures
        match result {
            Ok(value) => final(slot).is_none()
                && publish.ensures(((old(slot)->0).0,), Ok(value)),
            Err(error) => final(slot).is_some()
                && (final(slot)->0).1 == (old(slot)->0).1
                && publish.ensures(((old(slot)->0).0,), Err(((final(slot)->0).0, error))),
        },
{
    let (runtime, permit) = take(slot).expect("candidate is unpublished");
    match publish(runtime) {
        Ok(value) => Ok(value),
        Err((runtime, error)) => {
            *slot = Some((runtime, permit));
            Err(error)
        },
    }
}

}
