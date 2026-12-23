//! Transfer a concrete effect and its serialization guard into synchronous execution.
use vstd::prelude::*;

verus! {

/// Keep the exact selected resources for handoff after the serializer wait.
pub(crate) fn after_sync_lock<W, E>(
    work: W, live: bool, retained_store: bool,
    stale: E, unavailable: E,
) -> (out: Result<W, E>)
    ensures out == if !live {
        Err(stale)
    } else if !retained_store {
        Err(unavailable)
    } else {
        Ok(work)
    },
{
    if !live {
        return Err(stale);
    }
    if !retained_store {
        return Err(unavailable);
    }
    Ok(work)
}

/// Retain the queued backing only if it still matches the issued allocation.
pub(crate) fn match_sync_backing<B, E, Match>(
    queued:B, issued:&B, matches:Match, stale:E,
) -> (out:Result<B,E>)
    where Match:FnOnce(&B,&B)->bool,
    requires matches.requires((&queued,issued)),
    ensures match out {
        Ok(backing)=>backing==queued && matches.ensures((&queued,issued),true),
        Err(error)=>error==stale && matches.ensures((&queued,issued),false),
    },
{
    if matches(&queued,issued) { Ok(queued) } else { Err(stale) }
}

/// Witness exhaustion only when the join set reports that it has no tasks.
#[cfg(any(unix,windows,verus_keep_ghost))]
pub(crate) struct JoinedConnections<S> { source: S }

#[cfg(any(unix,windows,verus_keep_ghost))]
impl<S> JoinedConnections<S> {
    pub(crate) closed spec fn joined_source(&self) -> S { self.source }

    pub(crate) fn observe<T, Empty: FnOnce(&S) -> bool>(
        source: S, next: Option<&T>, empty: Empty,
    ) -> (out: Result<Self, S>)
        requires next.is_none() ==> empty.requires((&source,)),
        ensures match out {
            Ok(joined) => next.is_none() && empty.ensures((&source,), true)
                && joined.joined_source() == source,
            Err(pending) => pending == source
                && (next.is_some() || empty.ensures((&source,), false)),
        },
    {
        match next {
            Some(_) => Err(source),
            None if empty(&source) => Ok(Self { source }),
            None => Err(source),
        }
    }

    pub(crate) fn close_listener<L,R,Close:FnOnce(S,L)->R>(self,listener:L,close:Close) -> (out:R)
        requires close.requires((self.joined_source(),listener)),
        ensures close.ensures((self.joined_source(),listener),out),
    {
        close(self.source,listener)
    }
}

/// Transfer owned work to the scheduler and return its waiting handle.
pub(crate) fn handoff<P, H, Spawn>(payload: P, spawn: Spawn) -> (handle: H)
    where Spawn: FnOnce(P) -> H,
    requires spawn.requires((payload,)),
    ensures spawn.ensures((payload,), handle),
{
    spawn(payload)
}

/// Queued work owns its resources ahead of the permit in Rust drop order.
pub(crate) struct Queued<P, C> {
    payload: P,
    callback: C,
}

impl<P, C> Queued<P, C> {
    pub(crate) closed spec fn binding(self) -> (P, C) { (self.payload, self.callback) }

    fn new(payload: P, callback: C) -> (work: Self)
        ensures work.binding() == (payload, callback),
    {
        Self { payload, callback }
    }

    /// Transfer the exact resources and counted permit as one scheduled value.
    pub(crate) fn schedule<H, Spawn>(payload: P, callback: C, spawn: Spawn) -> (handle: H)
        where Spawn: FnOnce(Self) -> H,
        requires forall|work: Self| work.binding() == (payload, callback)
            ==> #[trigger] spawn.requires((work,)),
        ensures exists|work: Self| work.binding() == (payload, callback)
            && #[trigger] spawn.ensures((work,), handle),
    {
        let work = Self::new(payload, callback);
        let ghost queued = work;
        let handle = work.submit(spawn);
        assert(spawn.ensures((queued,), handle));
        handle
    }

    /// Submit an already-admitted worker without rebuilding its owned payload.
    pub(crate) fn submit<H, Spawn>(self, spawn: Spawn) -> (handle: H)
        where Spawn: FnOnce(Self) -> H,
        requires spawn.requires((self,)),
        ensures spawn.ensures((self,), handle),
    {
        let ghost queued = self;
        let handle = handoff(self, spawn);
        assert(spawn.ensures((queued,), handle));
        handle
    }

    /// Construct the scheduler-owned value only after the post-wait fence.
    pub(crate) fn prepare_sync<E>(
        work: (P, C), live: bool, retained_store: bool,
        stale: E, unavailable: E,
    ) -> (out: Result<Self, E>)
        ensures
            out matches Ok(queued) ==> live && retained_store && queued.binding() == work,
            out matches Err(error) ==> (!live && error == stale)
                || (live && !retained_store && error == unavailable),
    {
        let (payload, callback) = after_sync_lock(work, live, retained_store, stale, unavailable)?;
        Ok(Self::new(payload, callback))
    }

    /// Keep the counted permit until the owned worker call returns or unwinds.
    pub(crate) fn run<R, Run>(self, run: Run) -> (result: R)
        where Run: FnOnce(P, &C) -> R,
        requires run.requires((self.binding().0, &self.binding().1)),
        ensures run.ensures((self.binding().0, &self.binding().1), result),
    {
        self.run_then_release(run, |_: C, value: R| -> (out: R)
            ensures out == value,
        { value })
    }

    /// On normal completion transfer the permit only after the effect returns.
    /// On unwind the local permit is still owned by this call.
    pub(crate) fn run_then_release<R, T, Run, Release>(self, run: Run, release: Release) -> (out: T)
        where Run: FnOnce(P, &C) -> R, Release: FnOnce(C, R) -> T,
        requires
            run.requires((self.binding().0, &self.binding().1)),
            forall|value: R| #[trigger] run.ensures((self.binding().0, &self.binding().1), value)
                ==> release.requires((self.binding().1, value)),
        ensures exists|value: R| #[trigger] run.ensures((self.binding().0, &self.binding().1), value)
            && release.ensures((self.binding().1, value), out),
    {
        let result = run(self.payload, &self.callback);
        release(self.callback, result)
    }
}

/// Only a successful backend completion produces a receipt for this mount.
pub(crate) fn sync_receipt<I, E, Lease, Complete>(
    id: I, lease: &Lease, completion: Result<(), E>, complete: Complete,
) -> (receipt: Result<I, E>)
    where Complete: FnOnce(&Lease),
    requires completion.is_ok() ==> complete.requires((lease,)),
    ensures receipt == match completion { Ok(()) => Ok(id), Err(error) => Err(error) },
        completion.is_ok() ==> complete.ensures((lease,), ()),
{
    match completion {
        Ok(()) => {
            complete(lease);
            Ok(id)
        },
        Err(error) => Err(error),
    }
}

/// Flush the retained store, refusing a backing without one.
pub(crate) fn flush_retained_store<S, T, E, Missing, Flush>(
    store: Option<&S>, target: T, missing: Missing, flush: Flush,
) -> (completion: Result<(), E>)
    where Missing: FnOnce() -> E, Flush: FnOnce(&S, T) -> Result<(), E>,
    requires
        store matches Some(retained) ==> flush.requires((retained, target)),
        store.is_none() ==> missing.requires(()),
    ensures match store {
        Some(retained) => flush.ensures((retained, target), completion),
        None => completion matches Err(error) && missing.ensures((), error),
    },
{
    match store {
        Some(retained) => flush(retained, target),
        None => Err(missing()),
    }
}

/// Flush the exact target and backing selected for this lease.
pub(crate) fn sync_selected<I, E, Lease, Target, Backing, Flush, Complete>(
    id: I, lease: &Lease, target: Target, backing: Backing, flush: Flush, complete: Complete,
) -> (receipt: Result<I, E>)
    where Flush: FnOnce(Target, Backing) -> Result<(), E>, Complete: FnOnce(&Lease),
    requires
        flush.requires((target, backing)),
        forall|out: Result<(), E>| flush.ensures((target, backing), out)
            && out.is_ok() ==> complete.requires((lease,)),
    ensures
        receipt matches Ok(value) ==> value == id
            && (exists|out: Result<(), E>| out.is_ok() && flush.ensures((target, backing), out))
            && complete.ensures((lease,), ()),
        receipt matches Err(error) ==> flush.ensures((target, backing), Err(error)),
{
    let completion = flush(target, backing);
    let ghost observed = completion;
    let receipt = sync_receipt(id, lease, completion, complete);
    proof {
        assert(flush.ensures((target, backing), observed));
        match observed {
            Ok(()) => {
                assert(observed.is_ok());
                assert(complete.ensures((lease,), ()));
            },
            Err(error) => {
                assert(observed == Err(error));
            },
        }
    }
    receipt
}

/// Project the mount identity and backing together from the admitted worker destination.
pub(crate) fn sync_destination<D,I,E,L,T,B,Project,Flush,Complete>(
    destination: D, project: Project, flush: Flush, complete: Complete,
) -> (receipt: Result<I,E>)
    where Project: FnOnce(D) -> (I,L,T,B),
        Flush: FnOnce(T,B) -> Result<(),E>, Complete: FnOnce(&L),
    requires project.requires((destination,)),
        forall|fields:(I,L,T,B)| #[trigger] project.ensures((destination,),fields)
            ==> flush.requires((fields.2,fields.3)),
        forall|fields:(I,L,T,B), completion:Result<(),E>|
            project.ensures((destination,),fields)
            && #[trigger] flush.ensures((fields.2,fields.3),completion)
            && completion.is_ok() ==> complete.requires((&fields.1,)),
    ensures exists|fields:(I,L,T,B)| #[trigger] project.ensures((destination,),fields)
        && match receipt {
            Ok(id) => id == fields.0
                && flush.ensures((fields.2,fields.3),Ok(()))
                && complete.ensures((&fields.1,),()),
            Err(error) => flush.ensures((fields.2,fields.3),Err(error)),
        },
{
    let fields=project(destination);
    let ghost selected=fields;
    assert(project.ensures((destination,),selected));
    let (id,lease,target,backing)=fields;
    let receipt=sync_selected(id,&lease,target,backing,flush,complete);
    proof {
        if receipt.is_ok() {
            let out=choose|out:Result<(),E>| out.is_ok()
                && #[trigger] flush.ensures((target,backing),out);
            match out { Ok(value)=>assert(value==()), Err(_)=>assert(false) }
        }
        assert(project.ensures((destination,),selected));
    }
    receipt
}

/// The blocking worker owns the guard. The sink can borrow it during execution.
pub(crate) struct Worker<G, E> {
    guard: G,
    effect: E,
}

impl<G, E> Worker<G, E> {
    pub(crate) closed spec fn binding(self) -> (G, E) { (self.guard, self.effect) }

    pub(crate) fn new(guard: G, effect: E) -> (worker: Self)
        ensures worker.binding() == (guard, effect),
    {
        Self { guard, effect }
    }

    /// Move the admission permit into the same worker as the effect.
    pub(crate) fn retain<P>(self, permit: P) -> (worker: Worker<(G, P), E>)
        ensures worker.binding() == ((self.binding().0, permit), self.binding().1),
    {
        Worker::new((self.guard, permit), self.effect)
    }

    /// Retain a queued permit only when it belongs to the selected effect.
    pub(crate) fn retain_matching<P, M>(
        self, permit: P, matches: M,
    ) -> (worker: Option<Worker<(G, P), E>>)
        where M: FnOnce(&P, &E) -> bool,
        requires matches.requires((&permit, &self.binding().1)),
        ensures
            matches.ensures((&permit, &self.binding().1), worker.is_some()),
            worker matches Some(kept) ==>
                kept.binding() == ((self.binding().0, permit), self.binding().1),
    {
        if matches(&permit, &self.effect) { Some(self.retain(permit)) } else { None }
    }

    #[cfg(verus_keep_ghost)]
    pub(crate) fn run<R, F>(self, sink: F) -> (result: R)
        where F: FnOnce(&G, E) -> R,
        requires sink.requires((&self.binding().0, self.binding().1)),
        ensures sink.ensures((&self.binding().0, self.binding().1), result),
    {
        sink(&self.guard, self.effect)
    }

    /// Acquire fresh admission for this worker's selected effect immediately before running it.
    pub(crate) fn acquire_and_run<P, R, Acquire, Match, Sink>(
        self, acquire: Acquire, matches: Match, sink: Sink,
    ) -> (result: (Ghost<Option<P>>, Option<R>))
        where Acquire: FnOnce(&E) -> Option<P>, Match: FnOnce(&P, &E) -> bool,
            Sink: FnOnce(&P, &G, E) -> R,
        requires
            acquire.requires((&self.binding().1,)),
            forall |permit: P| acquire.ensures((&self.binding().1,), Some(permit)) ==>
                matches.requires((&permit, &self.binding().1))
                && sink.requires((&permit, &self.binding().0, self.binding().1)),
        ensures
            acquire.ensures((&self.binding().1,), result.0@),
            match result.0@ {
                Some(permit) => matches.ensures((&permit, &self.binding().1), result.1.is_some()),
                None => result.1.is_none(),
            },
            match (result.0@, result.1) {
                (Some(permit), Some(value)) =>
                    sink.ensures((&permit, &self.binding().0, self.binding().1), value),
                _ => true,
            },
    {
        let admission = acquire(&self.effect);
        let ghost observed = admission;
        let result = self.run_matching(admission, matches, sink);
        (Ghost(observed), result)
    }

    /// Run the sink only while holding fresh admission for the effect.
    pub(crate) fn run_matching<P, R, F, M>(
        self, admission: Option<P>, matches: M, sink: F,
    ) -> (result: Option<R>)
        where F: FnOnce(&P, &G, E) -> R, M: FnOnce(&P, &E) -> bool,
        requires
            admission matches Some(permit) ==> matches.requires((&permit, &self.binding().1)),
            admission matches Some(permit) ==>
                sink.requires((&permit, &self.binding().0, self.binding().1)),
        ensures
            admission.is_none() ==> result.is_none(),
            match admission {
                Some(permit) => matches.ensures((&permit, &self.binding().1), result.is_some()),
                None => true,
            },
            match (result, admission) {
                (Some(value), Some(permit)) =>
                    sink.ensures((&permit, &self.binding().0, self.binding().1), value),
                _ => true,
            },
    {
        let admission = match admission {
            Some(permit) if matches(&permit, &self.effect) => Some(permit),
            _ => None,
        };
        self.run_admitted(admission, sink)
    }

    fn run_admitted<P, R, F>(self, admission: Option<P>, sink: F) -> (result: Option<R>)
        where F: FnOnce(&P, &G, E) -> R,
        requires admission matches Some(permit) ==>
            sink.requires((&permit, &self.binding().0, self.binding().1)),
        ensures
            result.is_some() == admission.is_some(),
            match (result, admission) {
                (Some(value), Some(permit)) =>
                    sink.ensures((&permit, &self.binding().0, self.binding().1), value),
                _ => true,
            },
    {
        match admission {
            Some(permit) => Some(sink(&permit, &self.guard, self.effect)),
            None => None,
        }
    }
}

}
