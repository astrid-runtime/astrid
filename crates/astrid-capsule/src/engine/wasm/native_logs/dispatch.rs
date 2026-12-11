//! Dispatch a guest record while the caller retains its resolved file guard.
use vstd::prelude::*;

verus! {

/// Publish only after both native admissions, keeping their guards through the callback.
pub(crate) fn admitted_guest_log<R,E,O,D,T,Publish>(
    record:R, admission:Result<(O,D),E>, publish:Publish,
) -> (out:Result<T,E>)
    where Publish:FnOnce(R,O,D)->T,
    requires forall|operation:O, session:D| admission == Ok((operation,session))
        ==> publish.requires((record,operation,session)),
    ensures match admission {
        Err(error) => out == Err(error),
        Ok((operation,session)) => out matches Ok(receipt)
            && publish.ensures((record,operation,session),receipt),
    },
{
    let (operation,session) = admission?;
    Ok(publish(record,operation,session))
}

pub(crate) enum DaemonPolicy { Always, OnFailure }

impl DaemonPolicy {
    pub(crate) fn emit(&self, written: bool) -> (result: bool)
        ensures result == (!written || *self is Always),
    {
        !written || matches!(self, Self::Always)
    }
}

#[cfg(verus_keep_ghost)]
pub(crate) enum Event<F,G,R> { Write(F,Option<G>,R,bool), Daemon(R) }

pub(crate) trait Output<F,G,R> {
    spec fn events(&self) -> Seq<Event<F,G,R>>;

    fn write(&mut self, file: &F, guard: Option<&G>, record: &R) -> (written: bool)
        ensures final(self).events() == old(self).events().push(Event::Write(*file,match guard { Some(g) => Some(*g), None => None },*record,written));

    fn daemon(&mut self, record: &R)
        ensures final(self).events() == old(self).events().push(Event::Daemon(*record));
}

/// Managed files retain the destination owner's borrowed or owned operation.
pub(crate) enum Destination<F,G> {
    Managed(F,G),
    Explicit(F),
    Absent,
}

impl<F,G> Destination<F,G> {
    pub(crate) fn file(&self) -> (file: Option<&F>)
        ensures match self {
            Self::Managed(f,_) | Self::Explicit(f) => file == Some(f),
            Self::Absent => file.is_none(),
        },
    {
        match self {
            Self::Managed(f,_) | Self::Explicit(f) => Some(f),
            Self::Absent => None,
        }
    }
}

pub(crate) open spec fn callable<F,D,W:FnOnce(&F)->D,C:FnOnce()->Option<(Option<F>,D)>>(
    before: Option<F>, warm: W, cold: C,
) -> bool {
    match before { Some(file) => warm.requires((&file,)), None => cold.requires(()) }
}

pub(crate) open spec fn slot_outcome<F,D,W:FnOnce(&F)->D,C:FnOnce()->Option<(Option<F>,D)>>(
    before: Option<F>, after: Option<F>, out: Option<D>, warm: W, cold: C,
) -> bool {
    match before {
        Some(file) => after == before && (out matches Some(dest) && warm.ensures((&file,),dest)),
        None => match out {
            Some(dest) => cold.ensures((),Some((after,dest))),
            None => after.is_none() && cold.ensures((),None),
        },
    }
}

/// A present slot consumes the request even when warm admission returns Absent.
fn resolve_slot<F,D,W:FnOnce(&F)->D,C:FnOnce()->Option<(Option<F>,D)>>(
    slot: &mut Option<F>, warm: W, cold: C,
) -> (out: Option<D>)
    requires callable(*old(slot),warm,cold),
    ensures slot_outcome(*old(slot),*final(slot),out,warm,cold),
{
    if let Some(file) = slot.as_ref() {
        return Some(warm(file));
    }
    match cold() {
        Some((file,destination)) => {
            *slot = file;
            Some(destination)
        },
        None => None,
    }
}

/// A selected invocation leaves the owner cache untouched.
pub(crate) fn resolve_slots<F,D,I:FnOnce(&F)->D,J:FnOnce()->Option<(Option<F>,D)>,
    W:FnOnce(&F)->D,C:FnOnce()->Option<(Option<F>,D)>>(
    invocation: &mut Option<F>, owner: &mut Option<F>,
    invocation_warm: I, invocation_cold: J, owner_warm: W, owner_cold: C,
) -> (out: Option<D>)
    requires callable(*old(invocation),invocation_warm,invocation_cold),
        callable(*old(owner),owner_warm,owner_cold),
    ensures
        (out.is_some() && *final(owner) == *old(owner) &&
            slot_outcome(*old(invocation),*final(invocation),out,invocation_warm,invocation_cold))
        || (slot_outcome(*old(invocation),*final(invocation),None,invocation_warm,invocation_cold)
            && slot_outcome(*old(owner),*final(owner),out,owner_warm,owner_cold)),
{
    match resolve_slot(invocation,invocation_warm,invocation_cold) {
        Some(dest) => Some(dest),
        None => resolve_slot(owner,owner_warm,owner_cold),
    }
}

/// Recheck the live owner of a file that matches the selected managed binding.
pub(crate) trait Admission<B,G> {
    spec fn attempts(&self) -> Seq<(B,Option<G>)>;

    fn acquire(&mut self, binding: &B) -> (guard: Option<G>)
        ensures final(self).attempts() == old(self).attempts().push((*binding,guard));
}

pub(crate) fn resolve_warm<F,B,G,A:Admission<B,G>,C:FnOnce(&F,&F)->bool>(
    admission: &mut A, file: F, cached: Option<(&B,&F)>, same: C,
) -> (out: Destination<F,G>)
    requires cached matches Some((_,other)) ==> same.requires((other,&file)),
    ensures ({
        let before = old(admission).attempts();
        let after = final(admission).attempts();
        match out {
            Destination::Explicit(f) => f == file && after == before && match cached {
                None => true,
                Some((_,other)) => same.ensures((other,&file),false),
            },
            Destination::Managed(f,g) => f == file && (cached matches Some((b,other)) &&
                same.ensures((other,&file),true) && after == before.push((*b,Some(g)))),
            Destination::Absent => cached matches Some((b,other)) &&
                same.ensures((other,&file),true) && after == before.push((*b,None)),
        }
    }),
{
    match cached {
        Some((binding,other)) if same(other,&file) => match admission.acquire(binding) {
            Some(guard) => Destination::Managed(file,guard),
            None => Destination::Absent,
        },
        _ => Destination::Explicit(file),
    }
}

pub(crate) fn dispatch<F,G,R,O:Output<F,G,R>>(output: &mut O, destination: &Destination<F,G>, record: &R, policy: DaemonPolicy)
    ensures ({
        let prior = old(output).events();
        let after = final(output).events();
        let guard = match destination { Destination::Managed(_,g) => Some(*g), _ => None };
        match destination {
            Destination::Absent => after == prior.push(Event::Daemon(*record)),
            Destination::Managed(f,_) | Destination::Explicit(f) => match after[prior.len() as int] {
                Event::Write(target,held,line,written) => target == *f && held == guard && line == *record && {
                    let attempted = prior.push(Event::Write(*f,guard,*record,written));
                    after == if !written || policy is Always { attempted.push(Event::Daemon(*record)) } else { attempted }
                },
                _ => false,
            },
        }
    }),
{
    let written = match destination {
        Destination::Managed(file,guard) => output.write(file, Some(guard), record),
        Destination::Explicit(file) => output.write(file, None, record),
        Destination::Absent => false,
    };
    if policy.emit(written) {
        output.daemon(record);
    }
}

}
