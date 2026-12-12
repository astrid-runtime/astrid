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

pub(super) enum Readiness {
    Pending,
    Activated,
    Ready,
}

impl Readiness {
    pub(super) fn observe(&mut self, ready: bool) -> (admitted: bool)
        ensures
            admitted == (ready && (*old(self) is Activated)),
            (*final(self) is Ready) == admitted,
            !admitted ==> *final(self) is Pending,
    {
        let admitted = ready && matches!(self, Self::Activated);
        *self = if admitted { Self::Ready } else { Self::Pending };
        admitted
    }
}

pub(super) fn transfer<T, P, R, E, F: FnOnce(T) -> Result<R, (T, E)>>(
    slot: &mut Option<(T, P)>,
    readiness: &Readiness,
    publish: F,
) -> (result: Result<Option<R>, E>)
    requires
        old(slot).is_some(),
        (*readiness is Ready) ==> publish.requires(((old(slot)->0).0,)),
    ensures
        !(*readiness is Ready) ==> result == Ok(None) && *final(slot) == *old(slot),
        (*readiness is Ready) ==> match result {
            Ok(None) => false,
            Ok(Some(value)) => final(slot).is_none()
                && publish.ensures(((old(slot)->0).0,), Ok(value)),
            Err(error) => final(slot).is_some()
                && (final(slot)->0).1 == (old(slot)->0).1
                && publish.ensures(((old(slot)->0).0,), Err(((final(slot)->0).0, error))),
        },
{
    if !matches!(readiness, Readiness::Ready) {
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

#[cfg(verus_keep_ghost)]
fn restart_publication_needs_activation_and_readiness(runtime: u64, permit: u64, activated: bool, ready: bool)
    -> (out: (Result<Option<u64>, ()>, Option<(u64, u64)>))
    ensures out == if activated && ready { (Ok(Some(runtime)), None) }
        else { (Ok(None), Some((runtime, permit))) },
{
    let mut readiness = if activated { Readiness::Activated } else { Readiness::Pending };
    let _ = readiness.observe(ready);
    let mut slot = Some((runtime, permit));
    let result = transfer(&mut slot, &readiness,
        |selected: u64| -> (result: Result<u64, (u64, ())>)
            ensures result == Ok(selected),
        { Ok(selected) },
    );
    (result, slot)
}

}
