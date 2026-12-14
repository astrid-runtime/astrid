//! The allowed pair, count and operation must reach the same table and guard.
use crate::io_splice::{Mode, Request};
use vstd::prelude::*;

verus! {
// A retired poll cannot publish ready indices. Preserve the earlier cancellation
// or backend error, and return the original result when the caller is live.
fn disclose_poll_result<T, E>(
    observed: Option<Result<T, E>>, retired: bool, cancelled: E, denied: E,
) -> (out: Result<T, E>)
    ensures out == match observed {
        None => Err(cancelled),
        Some(Err(error)) => Err(error),
        Some(Ok(value)) => if retired { Err(denied) } else { Ok(value) },
    },
{
    crate::io_dispatch::poll_result(
        observed, retired,
        || -> (error: E) ensures error == cancelled { cancelled },
        || -> (error: E) ensures error == denied { denied },
    )
}

/// Compose cancellation and retirement with bounds on the original request.
fn disclose_bounded_poll_result(observed:Option<Result<Vec<u32>,u8>>,retired:bool,count:usize)
    -> (out:Result<Vec<u32>,u8>)
    ensures out==match observed {
        None=>Err(1u8),Some(Err(e))=>Err(e),
        Some(Ok(indices))=>if retired {Err(2u8)} else if indices@.len()>0
            && (forall|i:int| 0<=i<indices@.len() ==> #[trigger] indices@[i]<count)
            {Ok(indices)} else {Err(3u8)},
    },
{
    let indices=disclose_poll_result(observed,retired,1u8,2u8)?;
    crate::io_dispatch::ready_indices(indices,count).ok_or(3u8)
}

/// Invalid poll operands are refused in order before the readiness adapter is called.
fn resolve_poll_request<L:Fn(&u64,&u32)->Result<(),u32>>(
    table:u64, operands:&[u32], Ghost(live):Ghost<Set<u32>>,lookup:L,
) -> (out:Result<(),u32>)
    requires forall|p:&u32| #[trigger] lookup.requires((&table,p)),
        forall|p:&u32,r:Result<(),u32>| #[trigger] lookup.ensures((&table,p),r)
            ==> r==if live.contains(*p) {Ok(())} else {Err(*p)},
    ensures match out {
        Ok(())=>forall|i:int| 0<=i<operands.len() ==> #[trigger] live.contains(operands@[i]),
        Err(rep)=>exists|i:int| 0<=i<operands.len() && operands@[i]==rep
            && !live.contains(rep)
            && forall|j:int| 0<=j<i ==> #[trigger] live.contains(operands@[j]),
    },
{
    let out=crate::io_dispatch::resolve_all(&table,operands,lookup);
    proof {
        match out {
            Ok(()) => {
                assert forall|i:int| 0<=i<operands.len() implies #[trigger] live.contains(operands@[i]) by {
                    assert(lookup.ensures((&table,&operands@[i]),Ok(())));
                }
            },
            Err(rep) => {
                let i=choose|i:int| 0<=i<operands.len() && #[trigger] lookup.ensures((&table,&operands@[i]),Err(rep))
                    && forall|j:int| 0<=j<i ==> #[trigger] lookup.ensures((&table,&operands@[j]),Ok(()));
                assert(lookup.ensures((&table,&operands@[i]),Err(rep)));
                assert(operands@[i]==rep && !live.contains(rep));
                assert forall|j:int| 0<=j<i implies #[trigger] live.contains(operands@[j]) by {
                    assert(lookup.ensures((&table,&operands@[j]),Ok(())));
                }
            },
        }
    }
    out
}

/// Native watcher publication transfers the exact private parent to its child.
fn watcher_parent_custody<E,F:FnOnce(u64,u32,bool)->Result<u32,E>>(
    table:u64, parent:u32, create:F,
) -> (out:Result<u32,E>)
    requires create.requires((table,parent,true)),
    ensures create.ensures((table,parent,true),out),
{
    crate::io_dispatch::subscribe_owned(table,parent,create)
}

/// The readiness gate consumes the principal and device result of one publication.
fn admission_from_published_poll(
    principal:u64,generation:Option<u64>,device:Result<Option<u64>,()>,
    expected:u64,expected_generation:Option<u64>,retired:Option<u64>,
) -> (out:(bool,bool))
    ensures ({
        let matches=principal==expected && generation==expected_generation;
        out==(matches,matches && match device {
            Ok(None)=>true,Ok(Some(session))=>retired!=Some(session),Err(())=>false,
        })
    }),
{
    use crate::io_dispatch::{PollCaller,PollDevice,poll_caller_admission};
    let caller=PollCaller::capture(principal,generation,device);
    poll_caller_admission(&caller.principal,&expected,caller.generation,expected_generation,
        |a:&u64,b:&u64| -> (same:bool) ensures same==(*a==*b), {*a==*b},
        || -> (allowed:bool)
            ensures allowed==match device {
                Ok(None)=>true,Ok(Some(session))=>retired!=Some(session),Err(())=>false,
            },
        {
            match caller.device {
                PollDevice::Absent=>true,
                PollDevice::Denied|PollDevice::Retired=>false,
                PollDevice::Live(session)=>retired!=Some(session),
            }
        })
}

/// The retirement observation can release only the exact live session.
fn retire_poll_session(stamp:&mut crate::io_dispatch::PollDevice<u64>,
    retired_id:Option<u64>)
    ensures *final(stamp)==match *old(stamp) {
        crate::io_dispatch::PollDevice::Live(id) if retired_id==Some(id) =>
            crate::io_dispatch::PollDevice::Retired,
        prior=>prior,
    },
{
    stamp.retire_if_signalled(
        |session:&u64| -> (retired:bool) ensures retired==(retired_id==Some(*session)),
        {retired_id==Some(*session)},
    );
}

fn disclose_immediate_readiness<E>(observed: Result<bool, E>, retired: bool) -> (ready: bool)
    ensures ready == (!retired && observed == Ok(true)),
{
    crate::io_dispatch::poll_ready(observed, retired)
}

fn transfer_chunk(length: u64, permit: usize, payload: Vec<u8>) -> (out: crate::io_splice::Chunk<Vec<u8>>)
    ensures match out {
        crate::io_splice::Chunk::Empty => payload@.len() == 0,
        crate::io_splice::Chunk::Oversized => payload@.len() > permit || payload@.len() > length,
        crate::io_splice::Chunk::Submitted(n, delivered) => 0 < n <= permit && n <= length
            && n == payload@.len() && delivered@ == payload@,
    },
{
    let limit = crate::io_splice::chunk_limit(length, permit);
    crate::io_splice::write_chunk(limit, payload,
        |b: &Vec<u8>| -> (n: usize) ensures n == b@.len(), { b.len() },
        |b: Vec<u8>| -> (r: Vec<u8>) ensures r == b, { b })
}

fn transfer(request: Request, dst: u32, src: u32, count: u64, owner: u64, table: u64, mode: Mode)
    -> (out: Result<(bool,u64,u64,u32,u32,u64),u8>)
    ensures out == if request.destination == dst && request.source == src && request.length == count {
        if mode == request.mode { Ok((mode == Mode::Blocking,owner,table,dst,src,count)) } else { Err(2u8) }
    } else { Err(1u8) },
{
    let operation = request.admit(|r: Request| -> (v: Result<u64,u8>)
        ensures v == if r.destination == dst && r.source == src && r.length == count {Ok(owner)} else {Err(1u8)},
    { if r.destination == dst && r.source == src && r.length == count {Ok(owner)} else {Err(1u8)} })?;
    let blocking = matches!(mode, Mode::Blocking);
    operation.start(mode, table,
        |g:&u64,t:u64,target:Request| -> (r:(bool,u64,u64,u32,u32,u64))
            ensures r == (blocking,*g,t,target.destination,target.source,target.length), { (blocking,*g,t,target.destination,target.source,target.length) })
        .ok_or(2u8)
}
fn bound_operands(alias: &[u8], uid: &[u8;32], forward: Option<&[u8;32]>, reverse: Option<&[u8]>,
    destination: u32, source:u32, count:u64) -> (out:Result<(u32,u32,u64),(u32,u32,u64)>)
    ensures out == if (forward matches Some(f) && f@ == uid@) && (reverse matches Some(r) && r@ == alias@) {
        Ok((destination,source,count))
    } else { Err((destination,source,count)) },
{
    crate::principal_binding::with_pair(alias,uid,forward,reverse,(destination,source,count),
        |args:(u32,u32,u64)| -> (r:(u32,u32,u64)) ensures r == args, { args })
}

// Model the native table by its identity. The directory observations come from
// the lookup performed at start, which may differ from those at admission.
type Operands = (u64, u32, u32, u64);

fn rebound_transfer<'a>(request: Request, mode: Mode, admitted: bool, cancelled: bool, retired: bool, table: u64,
    alias: &'a [u8], uid: &'a [u8;32], forward: Option<&[u8;32]>, reverse: Option<&[u8]>)
    -> (out: Option<Operands>)
    ensures out == if admitted && !cancelled && !retired && request.mode == mode
        && (forward matches Some(f) && f@ == uid@) && (reverse matches Some(r) && r@ == alias@) {
        Some((table,request.destination,request.source,request.length))
    } else { None },
{
    let operation = request.admit(|_:Request| -> (v:Result<(&'a [u8], &'a [u8;32]),()>)
        ensures v == if admitted { Ok((alias,uid)) } else { Err(()) },
    { if admitted { Ok((alias,uid)) } else { Err(()) } }).ok()?;
    operation.start(mode,table,
        |guard:&(&'a [u8], &'a [u8;32]), t:u64, r:Request| -> (value:Option<Operands>)
            ensures value == if !cancelled && !retired && (forward matches Some(f) && f@ == guard.1@)
                    && (reverse matches Some(a) && a@ == guard.0@) {
                Some((t,r.destination,r.source,r.length))
            } else { None },
        {
            stream_access(guard.0,guard.1,forward,reverse,cancelled,retired,t,r,(),
                |table:u64, target:Request, _:()| -> (value:Operands)
                    ensures value == (table,target.destination,target.source,target.length),
                { (table,target.destination,target.source,target.length) })
        })?
}

// Include the operation itself in the bound tuple. The operands and result can
// be any types, including a byte buffer or an error from the native table.
fn stream_access<T,S,A,R,F:FnOnce(T,S,A)->R>(
    alias:&[u8], uid:&[u8;32], forward:Option<&[u8;32]>, reverse:Option<&[u8]>,
    cancelled:bool, retired:bool, table:T, stream:S, args:A, op:F,
) -> (out:Option<R>)
    requires !cancelled && !retired ==> op.requires((table,stream,args)),
    ensures if !cancelled && !retired && (forward matches Some(f) && f@ == uid@)
        && (reverse matches Some(r) && r@ == alias@) {
        out matches Some(value) && op.ensures((table,stream,args),value)
    } else { out.is_none() },
{
    crate::principal_binding::with_pair(alias,uid,forward,reverse,(stream,args,op),
        |bound:(S,A,F)| -> (value:Option<R>)
            requires !cancelled && !retired ==> bound.2.requires((table,bound.0,bound.1)),
            ensures if cancelled || retired { value.is_none() }
                else { value matches Some(v) && bound.2.ensures((table,bound.0,bound.1),v) },
        { crate::io_dispatch::dispatch(cancelled,retired,table,bound) }).ok()?
}

/// An admitted call still has to resolve its exact stream in its own table.
fn with_resolved_stream<T,S,A,R,E,L:FnOnce(&T,&S)->Result<(),E>,F:FnOnce(T,S,A)->R>(
    alias:&[u8], uid:&[u8;32], forward:Option<&[u8;32]>, reverse:Option<&[u8]>,
    cancelled:bool, retired:bool, table:T, stream:S, args:A, lookup:L, op:F,
) -> (out:Option<Result<R,E>>)
    requires lookup.requires((&table,&stream)),op.requires((table,stream,args)),
    ensures if !cancelled && !retired && (forward matches Some(f) && f@==uid@)
        && (reverse matches Some(r) && r@==alias@) {
        match out {
            Some(Ok(value))=>lookup.ensures((&table,&stream),Ok(()))
                && op.ensures((table,stream,args),value),
            Some(Err(error))=>lookup.ensures((&table,&stream),Err(error)),
            None=>false,
        }
    } else {out.is_none()},
{
    stream_access(alias,uid,forward,reverse,cancelled,retired,table,stream,args,
        |t:T,s:S,a:A| -> (r:Result<R,E>)
            requires t==table && s==stream && a==args,
            ensures match r {
                Ok(value)=>lookup.ensures((&t,&s),Ok(())) && op.ensures((t,s,a),value),
                Err(error)=>lookup.ensures((&t,&s),Err(error)),
            },
        {
            let selected=crate::io_dispatch::resolve(&t,s,lookup)?;
            Ok(op(t,selected,a))
        })
}

/// After resolving the typed stream, subscribe with that table and parent in borrowed mode.
fn subscribe_resolved<H,E,L,F>(
    alias:&[u8],uid:&[u8;32],forward:Option<&[u8;32]>,reverse:Option<&[u8]>,
    cancelled:bool,retired:bool,table:u64,parent:u32,lookup:L,create:F,
) -> (out:Option<Result<Result<H,E>,E>>)
    where L:FnOnce(&u64,&u32)->Result<(),E>,F:FnOnce(u64,u32,bool)->Result<H,E>,
    requires lookup.requires((&table,&parent)),create.requires((table,parent,false)),
    ensures match out {
        Some(Ok(result)) => lookup.ensures((&table,&parent),Ok(())) && create.ensures((table,parent,false),result),
        Some(Err(error)) => lookup.ensures((&table,&parent),Err(error)),
        None => cancelled || retired || !(forward matches Some(f) && f@==uid@)
            || !(reverse matches Some(r) && r@==alias@),
    },
{
    with_resolved_stream(alias,uid,forward,reverse,cancelled,retired,table,parent,(),lookup,
        |t:u64,s:u32,():()| -> (out:Result<H,E>)
            requires t==table && s==parent,
            ensures create.ensures((t,s,false),out),
        { crate::io_dispatch::subscribe(t,s,create) })
}

// The completion snapshot may differ from both opening and start. Preserve the
// exact observed bytes or error only if the captured UID still owns the alias.
fn blocking_completion<R>(alias:&[u8],expected:Option<[u8;32]>, opening:[u8;32],
    forward:Option<&[u8;32]>,reverse:Option<&[u8]>,cancelled:bool,retired:bool,
    observed:R) -> (out:Option<R>)
    ensures out == if (expected matches Some(e) ==> e@ == opening@)
        && (forward matches Some(f) && f@ == opening@) && (reverse matches Some(r) && r@ == alias@)
        && !cancelled && !retired { Some(observed) } else { None },
{
    let uid = crate::principal_binding::select(expected,opening)?;
    crate::principal_binding::with_pair(alias,&uid,forward,reverse,observed,
        |result:R| -> (value:Option<R>) ensures value == if cancelled || retired { None } else { Some(result) },
        { crate::io_dispatch::disclose(cancelled,retired,result) }).ok()?
}

}
