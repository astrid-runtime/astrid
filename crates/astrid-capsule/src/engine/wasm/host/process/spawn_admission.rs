//! Admission before persistent process preparation. The native gate supplies
//! the live policy decisions, caller identity, cancellation and audit sink.
use std::collections::VecDeque;
use vstd::prelude::*;

verus! {

pub(super) const MISSING_HOST_GATE: &str = "no security gate configured";

/// Obtain a decision for the exact executable from the configured host gate.
pub(super) fn host_refusal<'a, G: ?Sized, Check: FnOnce(&'a G, &str, &str) -> Option<String>>(
    gate: Option<&'a G>, capsule: &str, command: &str, check: Check,
) -> (refusal: Option<String>)
    requires gate matches Some(gate) ==> check.requires((gate, capsule, command)),
    ensures match gate {
        None => refusal matches Some(reason) && reason@ == MISSING_HOST_GATE@,
        Some(gate) => check.ensures((gate, capsule, command), refusal),
    },
{
    match gate {
        Some(gate) => check(gate, capsule, command),
        None => Some(MISSING_HOST_GATE.to_owned()),
    }
}

/// Bind a typed process-table row to its creator before handing it back.
pub(super) enum HandleAdmission<T> { Closed, Foreign, Owned(T) }

pub(super) fn admit_handle<T, Owner: FnOnce(&T, &str) -> bool>(
    entry: Option<T>, principal: &str, owns: Owner,
) -> (out: HandleAdmission<T>)
    requires entry matches Some(entry) ==> owns.requires((&entry, principal)),
    ensures match (entry, out) {
        (None, HandleAdmission::Closed) => true,
        (Some(entry), HandleAdmission::Foreign) => owns.ensures((&entry, principal), false),
        (Some(entry), HandleAdmission::Owned(selected)) => selected == entry
            && owns.ensures((&entry, principal), true),
        _ => false,
    },
{
    let Some(entry) = entry else { return HandleAdmission::Closed; };
    if owns(&entry, principal) { HandleAdmission::Owned(entry) } else { HandleAdmission::Foreign }
}

/// Read the PID from the exact child reached through the admitted table row.
pub(super) fn observe_child_pid<'a, P: ?Sized, C: ?Sized + 'a, Child, Pid>(
    process: &'a P, child: Child, pid: Pid,
) -> (out: Option<u32>)
    where Child: FnOnce(&'a P) -> Option<&'a C>, Pid: FnOnce(&C) -> Option<u32>,
    requires child.requires((process,)),
        forall|target: &C| #[trigger] child.ensures((process,), Some(target))
            ==> pid.requires((target,)),
    ensures child.ensures((process,), None) && out.is_none()
        || exists|target: &C| #[trigger] child.ensures((process,), Some(target))
            && pid.ensures((target,), out),
{
    let target = child(process)?;
    pid(target)
}

/// Count both process tiers against the same principal's concurrent limit.
pub(super) fn background_quota_allows<P, Live: FnOnce(&P) -> usize>(
    creator: &P, background_live: usize, total: usize, principal_limit: usize,
    total_limit: usize, persistent_live: Live,
) -> (allowed: bool)
    requires persistent_live.requires((creator,)),
    ensures exists|live: usize| #[trigger] persistent_live.ensures((creator,), live)
        && allowed == ((background_live as int + live as int) < principal_limit as int
            && total < total_limit),
{
    let live = persistent_live(creator);
    match background_live.checked_add(live) {
        Some(combined) => combined < principal_limit && total < total_limit,
        None => false,
    }
}

/// Publish the managed child and charge its creator only after a successful insertion.
pub(super) fn publish_background<P, Child, Handle, E, Publish, Charge>(
    creator: P, child: Child, publish: Publish, charge: Charge,
) -> (out: Result<Handle, E>)
    where Publish: FnOnce(Child) -> Result<Handle, E>, Charge: FnOnce(P),
    requires publish.requires((child,)),
        forall|handle: Handle| #[trigger] publish.ensures((child,), Ok(handle))
            ==> charge.requires((creator,)),
    ensures publish.ensures((child,), out),
        out.is_ok() ==> charge.ensures((creator,), ()),
{
    let handle = publish(child)?;
    charge(creator);
    Ok(handle)
}

/// Deferred operations accept only guest replies, with no backend or route handle.
pub(super) fn deferred_attach<R, E>(active: bool, denied: E, unavailable: E) -> (out: Result<R, E>)
    ensures out == if active { Err(unavailable) } else { Err(denied) },
{
    Err(if active { unavailable } else { denied })
}

pub(super) fn deferred_watch<E>(unavailable: E) -> (out: Result<(), E>)
    ensures out == Err(unavailable),
{
    Err(unavailable)
}

pub(super) fn deferred_unwatch<E>() -> (out: Result<(), E>)
    ensures out == Ok(()),
{
    Ok(())
}

/// Dispatch a bounded process operation with its admitted guard and original request.
pub(super) fn run_admitted_operation<G, Input, R, E, Run: FnOnce(&G, Input) -> Option<Result<R, E>>>(
    admission: Result<G, E>, input: Input, run: Run, cancelled: E,
) -> (out: Result<(G, Result<R, E>), E>)
    requires admission matches Ok(guard) ==> run.requires((&guard, input)),
    ensures match admission {
        Err(error) => out == Err(error),
        Ok(guard) => out matches Ok((retained, result)) && retained == guard
            && (run.ensures((&guard, input), Some(result))
                || (run.ensures((&guard, input), None) && result == Err(cancelled))),
    },
{
    let guard = admission?;
    let result = run(&guard, input).unwrap_or(Err(cancelled));
    Ok((guard, result))
}

/// Dispatch a prepared command only after the final live authority observation.
pub(super) fn spawn_authorized<C, P, E, SpawnError, Authorize, Spawn>(
    command: C, authorize: Authorize, spawn: Spawn,
) -> (out: Result<Result<P, SpawnError>, E>)
    where Authorize: FnOnce() -> Result<(), E>, Spawn: FnOnce(C) -> Result<P, SpawnError>,
    requires authorize.requires(()),
        authorize.ensures((), Ok(())) ==> spawn.requires((command,)),
    ensures match out {
        Ok(observation) => authorize.ensures((), Ok(()))
            && spawn.ensures((command,), observation),
        Err(error) => authorize.ensures((), Err(error)),
    },
{
    authorize()?;
    Ok(spawn(command))
}

/// Spawn only after tracking and the final authority check, then retain the reservation.
pub(super) fn spawn_reserved<R, C, P, E, Authorize, Spawn>(
    reservation: Result<R, E>, command: Result<C, E>, authorize: Authorize, spawn: Spawn,
) -> (out: Result<(R, P), E>)
    where Authorize: FnOnce() -> Result<(), E>, Spawn: FnOnce(C) -> Result<P, E>,
    requires reservation.is_ok() && command.is_ok() ==> authorize.requires(()),
        match command {
            Ok(prepared) => reservation.is_ok() && authorize.ensures((), Ok(()))
                ==> spawn.requires((prepared,)),
            Err(_) => true,
        },
    ensures match reservation {
        Err(error) => out == Err(error),
        Ok(original) => match command {
            Err(error) => out == Err(error),
            Ok(prepared) => match out {
                Ok((retained, child)) => retained == original && authorize.ensures((), Ok(()))
                    && spawn.ensures((prepared,), Ok(child)),
                Err(error) => authorize.ensures((), Err(error))
                    || (authorize.ensures((), Ok(())) && spawn.ensures((prepared,), Err(error))),
            },
        },
    },
{
    let original = reservation?;
    let prepared = command?;
    authorize()?;
    let child = spawn(prepared)?;
    Ok((original, child))
}

/// Keep custody on success and hand the exact pending launch to retirement on refusal.
pub(super) fn finish_prepublication<C, P, E, Retire: FnOnce(C)>(
    custody: C, prepared: Result<P, E>, retire: Retire,
) -> (out: Result<(C, P), E>)
    requires prepared.is_err() ==> retire.requires((custody,)),
    ensures match prepared {
        Ok(fields) => out == Ok((custody, fields)),
        Err(error) => out == Err(error) && retire.ensures((custody,), ()),
    },
{
    match prepared {
        Ok(fields) => Ok((custody, fields)),
        Err(error) => {
            retire(custody);
            Err(error)
        },
    }
}

/// Read the newly spawned child's PID and reject an unusable value before publication.
pub(super) fn persistent_child_pid<C, Pid: FnOnce(&C) -> Option<u32>>(
    child: &C, observed_pid: Pid,
) -> (out: Option<u32>)
    requires observed_pid.requires((child,)),
    ensures exists|observed: Option<u32>| #[trigger] observed_pid.ensures((child,), observed)
        && out == match observed { Some(pid) if pid != 0 => Some(pid), _ => None },
{
    let pid = observed_pid(child)?;
    if pid == 0 { None } else { Some(pid) }
}

/// Build a tracked reaper with the same child, mount and injection guard.
pub(super) fn reaper_work<C, M, I, W, Build: FnOnce(C, Option<M>, Option<I>) -> W>(
    child: C, mount: Option<M>, injection: Option<I>, build: Build,
) -> (work: W)
    requires build.requires((child, mount, injection)),
    ensures build.ensures((child, mount, injection), work),
{
    build(child, mount, injection)
}

/// Transfer cleanup only after the wait observes successful child exit.
pub(super) fn complete_wait<C, M>(
    exited: bool, child: &mut Option<C>, mount: &mut Option<M>, pid: Option<u32>,
) -> (out: (Option<M>, Option<u32>))
    ensures if exited {
        final(child).is_none() && final(mount).is_none() && out == (*old(mount), pid)
    } else {
        *final(child) == *old(child) && *final(mount) == *old(mount)
            && out == (None, None)
    },
{
    if exited {
        let _ = child.take();
        (mount.take(), pid)
    } else {
        (None, None)
    }
}

/// Drain the two log streams from the same admitted process row.
pub(super) fn read_log_pair<P, T, Out, Err>(
    process: &P, stdout: Out, stderr: Err,
) -> (out: (T, T))
    where Out: FnOnce(&P) -> T, Err: FnOnce(&P) -> T,
    requires stdout.requires((process,)), stderr.requires((process,)),
    ensures stdout.ensures((process,), out.0), stderr.ensures((process,), out.1),
{
    (stdout(process), stderr(process))
}

/// Drain the locked stream in order, leaving no retained bytes.
pub(super) fn drain_log_bytes(buffer: &mut VecDeque<u8>) -> (out: Vec<u8>)
    ensures out@ == old(buffer)@, final(buffer)@.len() == 0,
{
    let ghost original = buffer@;
    let mut remaining = buffer.len();
    let mut bytes = Vec::with_capacity(remaining);
    while remaining > 0
        invariant bytes@ + buffer@ == original, remaining == buffer@.len(),
        decreases remaining,
    {
        let byte = buffer.pop_front().expect("nonempty buffer");
        bytes.push(byte);
        remaining -= 1;
        assert(bytes@ + buffer@ =~= original);
    }
    assert(bytes@ =~= original);
    bytes
}

/// Keep the newest bytes of the stream, in production arrival order.
pub(super) fn append_log_bytes(buffer: &mut VecDeque<u8>, incoming: &[u8], capacity: usize)
    -> (evicted: usize)
    ensures ({
        let joined = old(buffer)@ + incoming@;
        evicted == if joined.len() > capacity { (joined.len() - capacity) as int } else { 0 }
            && final(buffer)@ == joined.skip(evicted as int)
    }),
{
    let ghost old_bytes = buffer@;
    let mut i = 0;
    while i < incoming.len()
        invariant i <= incoming.len(), buffer@ == old_bytes + incoming@.take(i as int),
        decreases incoming.len() - i,
    {
        buffer.push_back(incoming[i]);
        i += 1;
        assert(buffer@ =~= old_bytes + incoming@.take(i as int));
    }
    assert(buffer@ =~= old_bytes + incoming@);
    let ghost joined = buffer@;
    let excess = buffer.len().saturating_sub(capacity);
    let mut removed = 0;
    while removed < excess
        invariant removed <= excess, excess <= joined.len(),
            buffer@ == joined.skip(removed as int),
        decreases excess - removed,
    {
        let _ = buffer.pop_front();
        removed += 1;
        assert(buffer@ =~= joined.skip(removed as int));
    }
    excess
}

#[cfg(verus_keep_ghost)]
pub(super) enum Check<P,E,M> {
    Principal(Seq<char>, bool),
    Host(Seq<char>, Seq<char>, Option<String>),
    Owner(Option<P>),
    Cancelled(bool),
    Audit(Seq<char>, Option<E>),
    Prepare(P, Seq<char>, Result<M,E>),
}

pub(super) trait Gate<P,E,M> {
    spec fn checks(&self) -> Seq<Check<P,E,M>>;

    fn principal(&mut self, command: &str) -> (allowed: bool)
        ensures final(self).checks() == old(self).checks().push(Check::Principal(command@, allowed));
    fn host(&mut self, capsule: &str, command: &str) -> (result: Option<String>)
        ensures final(self).checks() == old(self).checks().push(Check::Host(capsule@, command@, result));
    fn owner(&mut self) -> (principal: Option<P>)
        ensures final(self).checks() == old(self).checks().push(Check::Owner(principal));
    fn cancelled(&mut self) -> (stopped: bool)
        ensures final(self).checks() == old(self).checks().push(Check::Cancelled(stopped));
    fn audit(&mut self, command: &str) -> (result: Option<E>)
        ensures final(self).checks() == old(self).checks().push(Check::Audit(command@, result));
    fn prepare(&mut self, owner: &P, command: &str) -> (result: Result<M,E>)
        ensures final(self).checks() == old(self).checks().push(Check::Prepare(*owner,command@,result));

}

pub(super) enum Refusal<E> {
    Principal, Host(String), Persistence, Unauthenticated, IdleTimeout, Cancelled, Audit(E), Prepare(E),
}

pub(super) open spec fn declared(names: Seq<String>) -> bool {
    exists|i:int| 0 <= i < names.len() && (#[trigger] names[i])@ == "allow_persistent"@
}

fn allows_persistence(names: &[String]) -> (yes: bool)
    ensures yes == declared(names@),
{
    let mut i = 0;
    while i < names.len()
        invariant i <= names.len(),
            forall|j:int| 0 <= j < i ==> (#[trigger] names@[j])@ != "allow_persistent"@,
        decreases names.len() - i,
    {
        if names[i].as_str() == "allow_persistent" { return true; }
        i = i.saturating_add(1);
    }
    false
}

pub(super) fn authorize<P,E,M,G:Gate<P,E,M>>(gate:&mut G, names:&[String],
    capsule:&str, command:&str, idle:Option<u64>) -> (out:Result<(P,M),Refusal<E>>)
    ensures ({
        let before = old(gate).checks();
        let after = final(gate).checks();
        let principal = before.push(Check::Principal(command@,true));
        let host = principal.push(Check::Host(capsule@,command@,None));
        let granted = declared(names@);
        match out {
            Err(Refusal::Principal) => after == before.push(Check::Principal(command@,false)),
            Err(Refusal::Host(reason)) => after == principal.push(Check::Host(capsule@,command@,Some(reason))),
            Err(Refusal::Persistence) => !granted && after == host,
            Err(Refusal::Unauthenticated) => granted && after == host.push(Check::Owner(None)),
            Err(Refusal::IdleTimeout) => granted && idle == Some(0) && exists|p:P| after == host.push(Check::Owner(Some(p))),
            Err(Refusal::Cancelled) => granted && idle != Some(0) && exists|p:P|
                after == host.push(Check::Owner(Some(p))).push(Check::Cancelled(true)),
            Err(Refusal::Audit(e)) => granted && idle != Some(0) && exists|p:P|
                after == host.push(Check::Owner(Some(p))).push(Check::Cancelled(false)).push(Check::Audit(command@,Some(e))),
            Err(Refusal::Prepare(e)) => granted && idle != Some(0) && exists|p:P|
                after == host.push(Check::Owner(Some(p))).push(Check::Cancelled(false)).push(Check::Audit(command@,None))
                    .push(Check::Prepare(p,command@,Err(e))),
            Ok((p,m)) => granted && idle != Some(0) &&
                after == host.push(Check::Owner(Some(p))).push(Check::Cancelled(false)).push(Check::Audit(command@,None))
                    .push(Check::Prepare(p,command@,Ok(m))),
        }
    }),
{
    if !gate.principal(command) { return Err(Refusal::Principal); }
    if let Some(reason) = gate.host(capsule, command) { return Err(Refusal::Host(reason)); }
    if !allows_persistence(names) { return Err(Refusal::Persistence); }
    let Some(principal) = gate.owner() else { return Err(Refusal::Unauthenticated); };
    if idle == Some(0) { return Err(Refusal::IdleTimeout); }
    if gate.cancelled() { return Err(Refusal::Cancelled); }
    if let Some(e) = gate.audit(command) { return Err(Refusal::Audit(e)); }
    match gate.prepare(&principal, command) {
        Ok(mount) => Ok((principal,mount)),
        Err(e) => Err(Refusal::Prepare(e)),
    }
}

}
