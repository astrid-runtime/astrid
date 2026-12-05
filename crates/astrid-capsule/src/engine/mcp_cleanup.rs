//! Registration and cleanup transitions serialized by the teardown mutex.
use vstd::prelude::*;

verus! {

pub(super) enum Phase {
    Open(Option<String>),
    Draining(Option<String>),
    Done,
}

/// Owned by the single worker elected by begin.
pub(super) struct Cleanup {
    target: Option<String>,
}

impl Cleanup {
    pub(super) closed spec fn name(&self) -> Option<Seq<char>> {
        match self.target { Some(s) => Some(s@), None => None }
    }

    pub(super) fn target(&self) -> (value: Option<&str>)
        ensures self.name() == match value { Some(s) => Some(s@), None => None },
    {
        match &self.target { Some(s) => Some(s.as_str()), None => None }
    }
}

impl Phase {
    pub(super) open spec fn name(&self) -> Option<Seq<char>> {
        match self {
            Self::Open(Some(s)) | Self::Draining(Some(s)) => Some(s@),
            _ => None,
        }
    }

    pub(super) fn register(&mut self, target: String) -> (accepted: bool)
        ensures accepted == ((*old(self)) is Open),
            accepted ==> (*final(self)) is Open && final(self).name() == Some(target@),
            !accepted ==> *final(self) == *old(self),
    {
        match self {
            Self::Open(slot) => { *slot = Some(target); true },
            _ => false,
        }
    }

    pub(super) fn target(&self) -> (value: Option<String>)
        ensures self.name() == match value { Some(s) => Some(s@), None => None },
    {
        match self {
            Self::Open(Some(s)) | Self::Draining(Some(s)) => Some(s.clone()),
            _ => None,
        }
    }

    pub(super) fn begin(&mut self) -> (work: Option<Cleanup>)
        ensures work.is_some() == ((*old(self)) is Open),
            work matches Some(task) ==> (*final(self)) is Draining
                && task.name() == old(self).name() && final(self).name() == task.name(),
            work.is_none() ==> *final(self) == *old(self),
    {
        if let Self::Open(slot) = self {
            let retained = slot.clone();
            let target = slot.take();
            *self = Self::Draining(retained);
            Some(Cleanup { target })
        } else { None }
    }

    pub(super) fn finish(&mut self, work: Cleanup) -> (completed: bool)
        ensures completed == ((*old(self)) is Draining && old(self).name() == work.name()),
            completed ==> (*final(self)) is Done,
            !completed ==> *final(self) == *old(self),
    {
        let matches = match (&*self, work.target()) {
            (Self::Draining(Some(owned)), Some(done)) => owned.as_str() == done,
            (Self::Draining(None), None) => true,
            _ => false,
        };
        if matches { *self = Self::Done; }
        matches
    }
}

/// One pending activation in the runtime's teardown state.
pub(super) struct Activation(());

pub(super) fn hold_activation(
    phase: &mut Phase, held: &mut bool, target: String,
) -> (guard: Option<Activation>)
    ensures
        guard.is_some() == (!*old(held) && (*old(phase)) is Open),
        guard.is_some() ==> *final(held) && (*final(phase)) is Open
            && final(phase).name() == Some(target@),
        guard.is_none() ==> *final(held) == *old(held) && *final(phase) == *old(phase),
{
    if *held || !phase.register(target) {
        return None;
    }
    *held = true;
    Some(Activation(()))
}

pub(super) fn release_activation(held: &mut bool, _guard: Activation)
    ensures !*final(held),
{
    *held = false;
}

pub(super) fn hook_registration<'a, T>(
    phase: &Phase, held: bool, active: &'a Option<T>,
) -> (registration: Option<&'a T>)
    ensures registration == if (*phase) is Open && !held {
        match active { Some(handle) => Some(handle), None => None }
    } else { None },
{
    if matches!(phase, Phase::Open(_)) && !held {
        active.as_ref()
    } else {
        None
    }
}

pub(super) fn publish_hook_registration<T>(
    phase: &Phase, _hold: &Activation, active: &mut Option<T>, pending: &mut Option<T>,
)
    ensures
        (*phase) is Open ==> *final(active) == *old(pending) && final(pending).is_none(),
        !((*phase) is Open) ==> *final(active) == *old(active) && *final(pending) == *old(pending),
{
    if matches!(phase, Phase::Open(_)) {
        *active = pending.take();
    }
}

/// Completion cannot consume the worker until the activation releases its hold.
pub(super) fn finish_after_activation(phase: &mut Phase, held: bool, work: Cleanup)
    -> (completed: bool)
    ensures
        completed == (!held && (*old(phase)) is Draining && old(phase).name() == work.name()),
        completed ==> (*final(phase)) is Done,
        !completed ==> *final(phase) == *old(phase),
{
    !held && phase.finish(work)
}

/// Carry the manager result through the exact retirement transition.
pub(super) fn report_retirement<R>(phase: &mut Phase, held: bool, work: Cleanup, result: R)
    -> (reported: Option<R>)
    ensures
        reported == if !held && (*old(phase)) is Draining && old(phase).name() == work.name()
            { Some(result) } else { None },
        reported.is_some() ==> (*final(phase)) is Done,
        reported.is_none() ==> *final(phase) == *old(phase),
{
    if finish_after_activation(phase, held, work) { Some(result) } else { None }
}
}
