//! Exclusive handoff of unpublished resources and their drain admissions.

use vstd::prelude::*;

verus! {

pub(crate) fn take<T, P>(slot: &mut Option<(T, P)>) -> (owned: Option<(T, P)>)
    ensures owned == *old(slot), final(slot).is_none(),
{
    slot.take()
}

/// Recover custody locally when the native worker cannot accept it.
pub(crate) fn handoff_or_retain<T, Send: FnOnce(T) -> Result<(), T>>(
    owned: T,
    ready: bool,
    send: Send,
) -> (retained: Option<T>)
    requires
        ready ==> send.requires((owned,)),
        forall|returned: T| send.ensures((owned,), Err(returned)) ==> returned == owned,
    ensures
        retained.is_none() ==> exists|sent: Result<(), T>| sent.is_ok() && send.ensures((owned,), sent),
        !ready ==> retained == Some(owned),
        ready && retained.is_some() ==> retained == Some(owned)
            && send.ensures((owned,), Err(owned)),
{
    if !ready {
        return Some(owned);
    }
    let delivery = send(owned);
    match delivery {
        Ok(()) => {
            assert(delivery.is_ok() && send.ensures((owned,), delivery));
            None
        },
        Err(returned) => Some(returned),
    }
}

pub(super) fn transfer<T, P, R, E, F: FnOnce(T) -> Result<R, (T, E)>>(
    slot: &mut Option<(T, P)>,
    ready: bool,
    publish: F,
) -> (result: Result<Option<R>, E>)
    requires
        old(slot).is_some(),
        ready ==> publish.requires(((old(slot)->0).0,)),
    ensures
        !ready ==> result == Ok(None) && *final(slot) == *old(slot),
        ready ==> match result {
            Ok(None) => false,
            Ok(Some(value)) => final(slot).is_none()
                && publish.ensures(((old(slot)->0).0,), Ok(value)),
            Err(error) => final(slot).is_some()
                && (final(slot)->0).1 == (old(slot)->0).1
                && publish.ensures(((old(slot)->0).0,), Err(((final(slot)->0).0, error))),
        },
{
    if !ready {
        return Ok(None);
    }
    let (runtime, permit) = take(slot).expect("candidate is unpublished");
    match publish(runtime) {
        Ok(value) => Ok(Some(value)),
        Err((runtime, error)) => {
            *slot = Some((runtime, permit));
            Err(error)
        },
    }
}

}
