//! Consume the operation and operands released by the current directory binding.
use vstd::prelude::*;

verus! {
pub(super) fn dispatch<T,S,A,R,F: FnOnce(T,S,A) -> R>(
    cancelled: bool, retired: bool, table: T, input: (S,A,F),
) -> (out: Option<R>)
    requires !cancelled && !retired ==> input.2.requires((table,input.0,input.1)),
    ensures if cancelled || retired { out.is_none() }
        else { out matches Some(r) && input.2.ensures((table,input.0,input.1),r) },
{
    if cancelled || retired { return None; }
    let (stream,args,operation) = input;
    Some(operation(table,stream,args))
}
/// Release the exact typed operand only after resolving it in the selected table.
pub(super) fn resolve<T,S,E,F:FnOnce(&T,&S)->Result<(),E>>(
    table:&T, stream:S, lookup:F,
) -> (out:Result<S,E>)
    requires lookup.requires((table,&stream)),
    ensures match out {
        Ok(selected) => selected == stream && lookup.ensures((table,&stream),Ok(())),
        Err(error) => lookup.ensures((table,&stream),Err(error)),
    },
{
    lookup(table,&stream)?;
    Ok(stream)
}

/// A stream subscription creates a child of the selected parent without taking ownership of it.
pub(super) fn subscribe<T,H,E,F:FnOnce(T,u32,bool)->Result<H,E>>(
    table:T, parent:u32, create:F,
) -> (out:Result<H,E>)
    requires create.requires((table,parent,false)),
    ensures create.ensures((table,parent,false),out),
{
    create(table,parent,false)
}

/// A published watcher is the private parent owned by its pollable.
pub(crate) fn subscribe_owned<T,H,E,F:FnOnce(T,u32,bool)->Result<H,E>>(
    table:T, parent:u32, create:F,
) -> (out:Result<H,E>)
    requires create.requires((table,parent,true)),
    ensures create.ensures((table,parent,true),out),
{
    create(table,parent,true)
}

/// Release the original native result only while the caller remains live.
pub(super) fn disclose<R>(cancelled:bool, retired:bool, observed:R) -> (out:Option<R>)
    ensures out == if cancelled || retired { None } else { Some(observed) },
{
    if cancelled || retired { None } else { Some(observed) }
}

/// Validate every operand before any readiness callback may run.
pub(super) fn resolve_all<T,S,E,F:Fn(&T,&S)->Result<(),E>>(
    table:&T, requested:&[S], lookup:F,
) -> (out:Result<(),E>)
    requires forall|i:int| 0<=i<requested.len() ==> #[trigger] lookup.requires((table,&requested@[i])),
    ensures match out {
        Ok(()) => forall|i:int| 0<=i<requested.len() ==> #[trigger] lookup.ensures((table,&requested@[i]),Ok(())),
        Err(error) => exists|i:int| 0<=i<requested.len() && #[trigger] lookup.ensures((table,&requested@[i]),Err(error))
            && forall|j:int| 0<=j<i ==> #[trigger] lookup.ensures((table,&requested@[j]),Ok(())),
    },
{
    let mut i=0;
    while i<requested.len()
        invariant i<=requested.len(),
            forall|j:int| 0<=j<requested.len() ==> #[trigger] lookup.requires((table,&requested@[j])),
            forall|j:int| 0<=j<i ==> #[trigger] lookup.ensures((table,&requested@[j]),Ok(())),
        decreases requested.len()-i,
    {
        let handle=&requested[i];
        assert(*handle==requested@[i as int]);
        let observed=lookup(table,handle);
        assert(lookup.ensures((table,handle),observed));
        assert(lookup.ensures((table,&requested@[i as int]),observed));
        observed?;
        i+=1;
    }
    Ok(())
}

/// A successful wait discloses only indices into its original nonempty request.
pub(super) fn ready_indices(indices:Vec<u32>,count:usize) -> (out:Option<Vec<u32>>)
    ensures out == if indices@.len()>0 && (forall|i:int| 0<=i<indices@.len()
        ==> #[trigger] indices@[i]<count) {Some(indices)} else {None},
{
    if indices.is_empty() {return None;}
    let mut i=0;
    while i<indices.len()
        invariant i<=indices.len(),
            forall|j:int| 0<=j<i ==> #[trigger] indices@[j]<count,
        decreases indices.len()-i,
    {
        let index=indices[i] as usize;
        if index>=count {return None;}
        i+=1;
    }
    Some(indices)
}

/// Device custody kept by one Store's published poll caller.
/// A live session stays held until the poll returns or retirement is signalled.
pub(crate) enum PollDevice<D> { Absent, Denied, Live(D), Retired }

impl<D> PollDevice<D> {
    /// Release only the session whose retirement has been observed.
    pub(crate) fn retire_if_signalled<F:FnOnce(&D)->bool>(&mut self,signalled:F)
        requires *old(self) matches Self::Live(ref d) ==> signalled.requires((d,)),
        ensures match *old(self) {
            Self::Live(ref d) => (*final(self)==Self::Retired && signalled.ensures((d,),true))
                || (*final(self)==*old(self) && signalled.ensures((d,),false)),
            _ => *final(self)==*old(self),
        },
    {
        let Self::Live(session)=self else {return;};
        if signalled(session) { *self=Self::Retired; }
    }

    /// The Store releases the previous session when its poll returns.
    pub(crate) fn release(&mut self)
        ensures *final(self)==Self::Absent,
    {
        *self=Self::Absent;
    }
}

/// The principal, generation and device observation published by one poll entry.
pub(crate) struct PollCaller<P,D> {
    pub(crate) principal:P,
    pub(crate) generation:Option<u64>,
    pub(crate) device:PollDevice<D>,
}

impl<P,D> PollCaller<P,D> {
    pub(crate) fn capture(principal:P,generation:Option<u64>,device:Result<Option<D>,()>)
        -> (out:Self)
        ensures out.principal==principal && out.generation==generation,
            out.device==match device {
                Ok(Some(session))=>PollDevice::Live(session),
                Ok(None)=>PollDevice::Absent,
                Err(())=>PollDevice::Denied,
            },
    {
        let device=match device {
            Ok(Some(session))=>PollDevice::Live(session),
            Ok(None)=>PollDevice::Absent,
            Err(())=>PollDevice::Denied,
        };
        Self {principal,generation,device}
    }
}

/// Sample device admission only for the exact caller and generation.
pub(crate) fn poll_caller_admission<P,EqPrincipal:FnOnce(&P,&P)->bool,Device:FnOnce()->bool>(
    observed:&P,expected:&P,observed_generation:Option<u64>,expected_generation:Option<u64>,
    same:EqPrincipal,device:Device,
) -> (out:(bool,bool))
    requires same.requires((observed,expected)),
        forall|matched:bool| #[trigger] same.ensures((observed,expected),matched)
            && matched && observed_generation==expected_generation ==> device.requires(()),
    ensures exists|matched:bool| #[trigger] same.ensures((observed,expected),matched)
        && out.0==(matched && observed_generation==expected_generation)
        && (if out.0 {device.ensures((),out.1)} else {!out.1}),
{
    let matched=same(observed,expected) && observed_generation==expected_generation;
    (matched,matched && device())
}

/// Preserve a native error and withhold successful readiness after retirement.
pub(super) fn poll_result<T, E, Cancelled, Retired>(
    observed: Option<Result<T, E>>, retired: bool, cancel: Cancelled, retire: Retired,
) -> (out: Result<T, E>)
    where Cancelled: FnOnce() -> E, Retired: FnOnce() -> E,
    requires observed.is_none() ==> cancel.requires(()),
        observed matches Some(Ok(_)) && retired ==> retire.requires(()),
    ensures match observed {
        None => out matches Err(error) && cancel.ensures((), error),
        Some(Err(error)) => out == Err(error),
        Some(Ok(value)) => if retired {
            out matches Err(error) && retire.ensures((), error)
        } else { out == Ok(value) },
    },
{
    match observed {
        None => Err(cancel()),
        Some(Err(error)) => Err(error),
        Some(Ok(_)) if retired => Err(retire()),
        Some(Ok(value)) => Ok(value),
    }
}


/// Ready may disclose only a successful, live native observation.
pub(super) fn poll_ready<E>(observed: Result<bool, E>, retired: bool) -> (ready: bool)
    ensures ready == (!retired && observed == Ok(true)),
{
    matches!(disclose(false, retired, observed), Some(Ok(true)))
}


}
