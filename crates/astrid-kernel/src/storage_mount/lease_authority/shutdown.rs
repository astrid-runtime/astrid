//! Seal the complete mount snapshot before handing it to async retirement.
#[cfg(not(verus_keep_ghost))]
use super::retirement::joined_worker_result;
#[cfg(verus_keep_ghost)]
use crate::mount_retirement::joined_worker_result;
#[cfg(any(not(target_family = "wasm"), verus_keep_ghost))]
use std::collections::HashSet;
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::std_specs::hash::{group_hash_axioms, hash_set_inv};

verus! {

/// Signal shutdown only after sealing both admission gates for this lease.
pub(crate) fn seal_before_signal<L, Callbacks, Connections, Signal>(
    lease: &L, callbacks: Callbacks, connections: Connections, signal: Signal,
)
    where Callbacks: FnOnce(&L), Connections: FnOnce(&L), Signal: FnOnce(&L),
    requires
        callbacks.requires((lease,)),
        callbacks.ensures((lease,), ()) ==> connections.requires((lease,)),
        callbacks.ensures((lease,), ()) && connections.ensures((lease,), ())
            ==> signal.requires((lease,)),
    ensures callbacks.ensures((lease,), ()), connections.ensures((lease,), ()),
        signal.ensures((lease,), ()),
{
    callbacks(lease);
    connections(lease);
    signal(lease);
}

/// Refuse a receipt for a different subject before counting retirement as done.
pub(crate) fn check_retirement<I: Eq, R, E, Subject: FnOnce(&R) -> I, Mismatch: FnOnce() -> E>(
    expected: &I, receipt: Result<R,E>, subject: Subject, mismatch: Mismatch,
) -> (result: Result<R,E>)
    requires vstd::laws_eq::obeys_concrete_eq::<I>(),
        receipt matches Ok(ref value) ==> subject.requires((value,)),
        receipt matches Ok(ref value) ==> forall|id: I| subject.ensures((value,), id)
            && id != *expected ==> mismatch.requires(()),
    ensures match receipt {
        Err(error) => result == Err(error),
        Ok(value) => exists|id: I| subject.ensures((&value,), id)
            && if id == *expected { result == Ok(value) }
               else { result matches Err(error) && mismatch.ensures((), error) },
    },
{
    proof { reveal(vstd::laws_eq::obeys_concrete_eq); }
    let value = receipt?;
    if I::eq(&subject(&value), expected) { Ok(value) } else { Err(mismatch()) }
}

/// A sync response preserves a worker error and admits only the requested ID.
pub(crate) fn finish_sync_join<I:Eq+Copy,E,J,Failed,Mismatch>(
    expected:&I,joined:Result<Result<I,E>,J>,failed:Failed,mismatch:Mismatch,
) -> (out:Result<I,E>)
    where Failed:FnOnce(J)->E,Mismatch:FnOnce()->E,
    requires vstd::laws_eq::obeys_concrete_eq::<I>(),
        joined matches Err(error) ==> failed.requires((error,)),
        joined matches Ok(Ok(id)) && id != *expected ==> mismatch.requires(()),
    ensures match joined {
        Ok(Ok(id)) if id==*expected => out==Ok(id),
        Ok(Ok(_)) => out matches Err(error) && mismatch.ensures((),error),
        Ok(Err(error)) => out==Err(error),
        Err(error) => out matches Err(ref refusal) && failed.ensures((error,),*refusal),
    },
{
    let receipt=joined_worker_result(joined,failed);
    check_retirement(expected,receipt,
        |id:&I| -> (observed:I) ensures observed==*id, { *id },mismatch)
}

/// Authorize only the exact lease carried by the requested live registry row.
pub(crate) fn authorize_registry_row<I:Eq,L,E,Subject,Mismatch,Authorize>(
    expected:&I,row:L,subject:Subject,mismatch:Mismatch,authorize:Authorize,
) -> (out:Result<L,E>)
    where Subject:FnOnce(&L)->I,Mismatch:FnOnce()->E,Authorize:FnOnce(L)->Result<L,E>,
    requires vstd::laws_eq::obeys_concrete_eq::<I>(),
        subject.requires((&row,)),
        forall|id:I| subject.ensures((&row,),id) && id!=*expected ==> mismatch.requires(()),
        subject.ensures((&row,),*expected) ==> authorize.requires((row,)),
    ensures
        out matches Ok(_) ==> subject.ensures((&row,),*expected) && authorize.ensures((row,),out),
        exists|id:I| #[trigger] subject.ensures((&row,),id)
            && if id == *expected { authorize.ensures((row,),out) }
                else { out matches Err(error) && mismatch.ensures((),error) },
        (forall|id:I| subject.ensures((&row,),id) ==> id!=*expected)
            ==> (out matches Err(error) && mismatch.ensures((),error)),
{
    let selected=check_retirement(expected,Ok(row),subject,mismatch)?;
    authorize(selected)
}

/// Identify the mount returned by a completed retirement.
#[derive(Debug)]
pub(crate) struct MountRevocation<I> {
    mount_id: I,
}

impl<I> MountRevocation<I> {
    pub(crate) closed spec fn identity(&self) -> I { self.mount_id }

    pub(crate) fn from_retirement<E>(retired: Result<I, E>) -> (receipt: Result<Self, E>)
        ensures match retired {
            Ok(id) => receipt matches Ok(value) && value.identity() == id,
            Err(error) => receipt == Err(error),
        },
    {
        match retired {
            Ok(mount_id) => Ok(Self { mount_id }),
            Err(error) => Err(error),
        }
    }

    pub(crate) fn mount_id(self) -> (out: I)
        ensures out == self.identity(),
    {
        self.mount_id
    }

    pub(crate) fn receipt_id(&self) -> (out: I)
        where I: Copy,
        ensures out == self.identity(),
    {
        self.mount_id
    }
}

/// Keep the expected receipt identity with the operation while it completes.
pub(crate) struct RetirementWork<I, Work> {
    expected: I,
    work: Work,
}

impl<I, Work> RetirementWork<I, Work> {
    pub(crate) closed spec fn identity(&self) -> I { self.expected }

    pub(crate) closed spec fn operation(&self) -> Work { self.work }

    pub(crate) fn new(expected: I, work: Work) -> (out: Self)
        ensures out.identity() == expected, out.operation() == work,
    {
        Self { expected, work }
    }

    /// Move only the operation through the native await; retain its identity.
    pub(crate) fn into_parts(self) -> (parts: (I, Work))
        ensures parts == (self.identity(), self.operation()),
    {
        (self.expected, self.work)
    }

}

impl<I: Eq, R, E> RetirementWork<I, Result<R, E>> {
    /// Check the returned receipt against the identity carried across await.
    pub(crate) fn record<Subject, Mismatch>(
        self, failures: &mut Vec<E>, subject: Subject, mismatch: Mismatch,
    )
        where Subject: FnOnce(&R) -> I, Mismatch: FnOnce(&I) -> E,
        requires vstd::laws_eq::obeys_concrete_eq::<I>(),
            self.operation() matches Ok(ref value) ==> subject.requires((&value,)),
            self.operation() matches Ok(ref value) ==> forall|id: I| subject.ensures((&value,), id)
                && id != self.identity() ==> mismatch.requires((&self.identity(),)),
        ensures match self.operation() {
            Err(error) => final(failures)@ == old(failures)@.push(error),
            Ok(value) => exists|id: I| subject.ensures((&value,), id)
                && if id == self.identity() { final(failures)@ == old(failures)@ }
                   else { exists|error: E| mismatch.ensures((&self.identity(),), error)
                       && final(failures)@ == old(failures)@.push(error) },
        },
    {
        let expected = &self.expected;
        record_checked_retirement(failures, expected, self.work, subject,
            || -> (error: E)
                requires mismatch.requires((expected,)),
                ensures mismatch.ensures((expected,), error),
            { mismatch(expected) },
        );
    }
}

/// Retain the errors in retirement order while successful receipts add nothing.
pub(crate) fn record_retirement<R, E>(failures: &mut Vec<E>, result: Result<R,E>)
    ensures final(failures)@ == match result {
        Ok(_) => old(failures)@,
        Err(error) => old(failures)@.push(error),
    },
{
    if let Err(error) = result {
        failures.push(error);
    }
}

/// Record the result of retiring this exact snapshot entry.
pub(crate) fn record_checked_retirement<I: Eq, R, E, Subject, Mismatch>(
    failures: &mut Vec<E>, expected: &I, receipt: Result<R, E>, subject: Subject, mismatch: Mismatch,
)
    where Subject: FnOnce(&R) -> I, Mismatch: FnOnce() -> E,
    requires vstd::laws_eq::obeys_concrete_eq::<I>(),
        receipt matches Ok(ref value) ==> subject.requires((value,)),
        receipt matches Ok(ref value) ==> forall|id: I| subject.ensures((value,), id)
            && id != *expected ==> mismatch.requires(()),
    ensures match receipt {
        Err(error) => final(failures)@ == old(failures)@.push(error),
        Ok(value) => exists|id: I| subject.ensures((&value,), id)
            && if id == *expected { final(failures)@ == old(failures)@ }
               else { exists|error: E| mismatch.ensures((), error)
                   && final(failures)@ == old(failures)@.push(error) },
    },
{
    let checked = check_retirement(expected, receipt, subject, mismatch);
    record_retirement(failures, checked);
}

/// Report success only when every retirement completed successfully.
pub(crate) fn finish_retirement<E, Report: FnOnce(Vec<E>) -> String>(
    failures: Vec<E>, report: Report,
) -> (result: Result<(),String>)
    requires failures@.len() > 0 ==> report.requires((failures,)),
    ensures if failures@.len() == 0 { result == Ok(()) }
        else { result matches Err(error) && report.ensures((failures,), error) },
{
    if failures.is_empty() {
        Ok(())
    } else {
        Err(report(failures))
    }
}

/// Finish cleanup custody before releasing the admission that gates shutdown.
pub(crate) fn release_projection_cleanup<P, K, Record, DropOwner, Release>(
    permit: P,
    owner: K,
    finished: bool,
    record: Record,
    drop_owner: DropOwner,
    release: Release,
)
    where Record: FnOnce(&K), DropOwner: FnOnce(K), Release: FnOnce(P),
    requires
        !finished ==> record.requires((&owner,)),
        (finished || record.ensures((&owner,), ())) ==> drop_owner.requires((owner,)),
        drop_owner.ensures((owner,), ()) ==> release.requires((permit,)),
    ensures
        !finished ==> record.ensures((&owner,), ()),
        drop_owner.ensures((owner,), ()),
        release.ensures((permit,), ()),
{
    if !finished {
        record(&owner);
    }
    drop_owner(owner);
    release(permit);
}

/// An observed interruption prevents shutdown from reporting cleanup success.
pub(crate) fn projection_cleanup_result<E, Error: FnOnce() -> E>(
    interrupted: bool,
    error: Error,
) -> (result: Result<(), E>)
    requires interrupted ==> error.requires(()),
    ensures
        !interrupted ==> result == Ok(()),
        interrupted ==> (result matches Err(cause) && error.ensures((), cause)),
{
    if interrupted { Err(error()) } else { Ok(()) }
}

/// Preserve a single producer error and report both when both fail.
pub(crate) fn combine_producer_results<E, Both: FnOnce(E,E) -> E>(
    mounts: Result<(),E>, mcp: Result<(),E>, both: Both,
) -> (result: Result<(),E>)
    requires match (mounts, mcp) {
        (Err(first), Err(second)) => both.requires((first,second)),
        _ => true,
    },
    ensures match (mounts, mcp) {
        (Err(first), Err(second)) => result matches Err(error) && both.ensures((first,second), error),
        (Err(error), Ok(())) | (Ok(()), Err(error)) => result == Err(error),
        (Ok(()), Ok(())) => result == Ok(()),
    },
{
    match (mounts, mcp) {
        (Err(first), Err(second)) => Err(both(first, second)),
        (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
        (Ok(()), Ok(())) => Ok(()),
    }
}

/// Supply all issued projection lease IDs to the snapshot in role order.
pub(crate) fn projection_ids<I: Copy>(branch: I, owner: Option<I>, shared: Option<I>)
    -> (ids: [Option<I>; 3])
    ensures ids@[0] == Some(branch), ids@[1] == owner, ids@[2] == shared,
{
    [Some(branch), owner, shared]
}

/// Resolve an issued slot without treating an absent slot as a lookup.
pub(crate) fn projection_slot<I, L, E, Read: FnOnce(I) -> Result<Option<L>,E>>(
    id: Option<I>, read: Read,
) -> (result: Result<Option<L>,E>)
    requires id matches Some(key) ==> read.requires((key,)),
    ensures match id {
        None => result == Ok(None),
        Some(key) => read.ensures((key,), result),
    },
{
    match id {
        Some(key) => read(key),
        None => Ok(None),
    }
}

/// Bind an observed registry allocation to the requested mount identity.
#[cfg(any(unix, windows, verus_keep_ghost))]
pub(crate) fn check_projection_row<I: Eq, L, E, Subject, Mismatch>(
    expected: &I, row: Option<L>, subject: Subject, mismatch: Mismatch,
) -> (result: Result<Option<L>, E>)
    where Subject: FnOnce(&L) -> I, Mismatch: FnOnce() -> E,
    requires vstd::laws_eq::obeys_concrete_eq::<I>(),
        row matches Some(ref value) ==> subject.requires((value,)),
        row matches Some(ref value) ==> forall|id: I| subject.ensures((value,), id)
            && id != *expected ==> mismatch.requires(()),
    ensures match row {
        None => result == Ok(None),
        Some(value) => exists|id: I| subject.ensures((&value,), id)
            && if id == *expected { result == Ok(Some(value)) }
               else { result matches Err(error) && mismatch.ensures((), error) },
    },
{
    let Some(value) = row else { return Ok(None); };
    match check_retirement(expected, Ok(value), subject, mismatch) {
        Ok(selected) => Ok(Some(selected)),
        Err(error) => Err(error),
    }
}

/// Collect every issued slot before any selected row can be sealed.
#[cfg(any(unix, windows, verus_keep_ghost))]
pub(crate) fn select_projection_snapshot<I: Copy, L, E, Read>(
    branch: I, owner: Option<I>, shared: Option<I>, read: Read,
) -> (result: Result<Vec<L>, E>)
    where Read: Fn(I) -> Result<Option<L>, E>,
    requires read.requires((branch,)),
        owner matches Some(id) ==> read.requires((id,)),
        shared matches Some(id) ==> read.requires((id,)),
    ensures match result {
        Err(error) => read.ensures((branch,), Err(error))
            || (owner matches Some(id) && read.ensures((id,), Err(error)))
            || (shared matches Some(id) && read.ensures((id,), Err(error))),
        Ok(rows) => exists|b: Option<L>, o: Option<L>, s: Option<L>|
            read.ensures((branch,), Ok(b))
            && (match owner { None => o.is_none(), Some(id) => read.ensures((id,), Ok(o)) })
            && (match shared { None => s.is_none(), Some(id) => read.ensures((id,), Ok(s)) })
            && rows@ == option_entries(b) + option_entries(o) + option_entries(s),
    },
{
    let ids = projection_ids(branch, owner, shared);
    let branch_row = read(branch)?;
    let owner_row = projection_slot(ids[1], |id: I| -> (result: Result<Option<L>, E>)
        requires owner == Some(id),
        ensures read.ensures((id,), result),
    { read(id) })?;
    let shared_row = projection_slot(ids[2], |id: I| -> (result: Result<Option<L>, E>)
        requires shared == Some(id),
        ensures read.ensures((id,), result),
    { read(id) })?;
    let rows = projection_snapshot(branch_row, owner_row, shared_row);
    proof {
        assert(exists|b: Option<L>, o: Option<L>, s: Option<L>|
            read.ensures((branch,), Ok(b))
            && (match owner { None => o.is_none(), Some(id) => read.ensures((id,), Ok(o)) })
            && (match shared { None => s.is_none(), Some(id) => read.ensures((id,), Ok(s)) })
            && rows@ == option_entries(b) + option_entries(o) + option_entries(s))
            by { assert(rows@ == option_entries(branch_row) + option_entries(owner_row) + option_entries(shared_row)); }
    }
    Ok(rows)
}

/// Append every present lease in role order after a successful snapshot.
pub(crate) fn projection_snapshot<L>(branch: Option<L>, owner: Option<L>, shared: Option<L>)
    -> (snapshot: Vec<L>)
    ensures snapshot@ == option_entries(branch) + option_entries(owner) + option_entries(shared),
{
    let mut snapshot = Vec::new();
    if let Some(lease) = branch { snapshot.push(lease); }
    if let Some(lease) = owner { snapshot.push(lease); }
    if let Some(lease) = shared { snapshot.push(lease); }
    assert(snapshot@ =~= option_entries(branch) + option_entries(owner) + option_entries(shared));
    snapshot
}

pub(crate) open spec fn option_entries<L>(slot: Option<L>) -> Seq<L> {
    match slot { Some(lease) => seq![lease], None => Seq::empty() }
}

/// A complete snapshot whose admission gates have been sealed.
pub(crate) struct SealedSnapshot<L> { leases: Vec<L> }

impl<L> SealedSnapshot<L> {
    pub(crate) closed spec fn entries(&self) -> Seq<L> { self.leases@ }

    /// Borrow the next exact allocation from the sealed retirement snapshot.
    pub(crate) fn lease_at(&self, index: usize) -> (lease: Option<&L>)
        ensures match lease {
            Some(selected) => index < self.entries().len() && *selected == self.entries()[index as int],
            None => index >= self.entries().len(),
        },
    {
        if index < self.leases.len() { Some(&self.leases[index]) } else { None }
    }

    /// Advance once per selected allocation and stop at the end of the snapshot.
    pub(crate) fn next_lease(&self, index: &mut usize) -> (lease: Option<&L>)
        ensures match lease {
            Some(selected) => *old(index) < self.entries().len()
                && *selected == self.entries()[*old(index) as int]
                && *final(index) as int == *old(index) as int + 1,
            None => *old(index) >= self.entries().len() && *final(index) == *old(index),
        },
    {
        let len = self.leases.len();
        if *index >= len { return None; }
        let selected = self.lease_at(*index)?;
        *index = index.checked_add(1)?;
        Some(selected)
    }

    /// Bind a retirement operation to the next sealed allocation.
    pub(crate) fn next_retirement<'a, Work, Start>(
        &'a self, index: &mut usize, start: Start,
    ) -> (work: Option<Work>)
        where Start: FnOnce(&'a L) -> Work,
        requires *old(index) < self.entries().len()
            ==> start.requires((&self.entries()[*old(index) as int],)),
        ensures match work {
            Some(selected) => *old(index) < self.entries().len()
                && *final(index) as int == *old(index) as int + 1
                && start.ensures((&self.entries()[*old(index) as int],), selected),
            None => *old(index) >= self.entries().len() && *final(index) == *old(index),
        },
    {
        let lease = self.next_lease(index)?;
        Some(start(lease))
    }

    #[cfg(verus_keep_ghost)]
    pub(crate) fn len(&self) -> (len: usize)
        ensures len == self.entries().len(),
    {
        self.leases.len()
    }

    #[cfg(verus_keep_ghost)]
    pub(crate) fn into_leases(self) -> (leases: Vec<L>)
        ensures leases@ == self.entries(),
    {
        self.leases
    }
}

/// Seal each selected allocation before handing the snapshot to retirement.
pub(crate) fn prepare_retirement<L, Seal: Fn(&L)>(
    leases: Vec<L>, seal: Seal,
) -> (snapshot: SealedSnapshot<L>)
    requires forall|i: int| 0 <= i < leases@.len() ==> seal.requires((&leases[i],)),
    ensures snapshot.entries() == leases@,
        forall|i: int| 0 <= i < leases@.len() ==> seal.ensures((&leases[i],), ()),
{
    SealedSnapshot { leases: seal_snapshot(leases, seal) }
}

/// Collect unique keyed allocations from one guarded registry traversal.
#[cfg(any(not(target_family = "wasm"), verus_keep_ghost))]
pub(crate) struct SnapshotRows<K, L> {
    keys: HashSet<u128>,
    rows: Vec<(K, L)>,
    expected: usize,
}

#[cfg(any(not(target_family = "wasm"), verus_keep_ghost))]
impl<K, L> SnapshotRows<K, L> {
    pub(crate) closed spec fn rows(&self) -> Seq<(K, L)> { self.rows@ }

    pub(crate) closed spec fn keys(&self) -> Set<u128> { self.keys@ }

    pub(crate) closed spec fn expected(&self) -> usize { self.expected }

    pub(crate) closed spec fn valid(&self) -> bool {
        hash_set_inv(&self.keys) && self.rows@.len() == self.keys@.len()
    }

    pub(crate) fn new(expected: usize) -> (out: Self)
        ensures out.valid(), out.rows().len() == 0, out.keys().is_empty(), out.expected() == expected,
    {
        Self { keys: HashSet::with_capacity(expected), rows: Vec::with_capacity(expected), expected }
    }

    /// Reject a mismatched issuing key or duplicate before retaining the lease.
    pub(crate) fn retain<Keep: FnOnce() -> L>(
        &mut self, key: K, identity: u128, issuing_identity: u128, keep: Keep,
    ) -> (accepted: bool)
        requires old(self).valid(), identity == issuing_identity && !old(self).keys().contains(identity)
            ==> keep.requires(()),
        ensures
            final(self).valid(), final(self).expected() == old(self).expected(),
            accepted == (identity == issuing_identity && !old(self).keys().contains(identity)),
            !accepted ==> final(self).rows() == old(self).rows() && final(self).keys() == old(self).keys(),
            accepted ==> final(self).keys() == old(self).keys().insert(identity)
                && final(self).rows().len() == old(self).rows().len() + 1
                && final(self).rows().drop_last() == old(self).rows()
                && final(self).rows().last().0 == key
                && keep.ensures((), final(self).rows().last().1),
    {
        broadcast use group_hash_axioms;
        if identity != issuing_identity || !self.keys.insert(identity) {
            return false;
        }
        let value = keep();
        assert(keep.ensures((), value));
        self.rows.push((key, value));
        assert(self.rows@.last() == (key, value));
        assert(self.rows@.drop_last() =~= old(self).rows());
        true
    }

    pub(crate) fn finish(self) -> (out: Option<Vec<(K, L)>>)
        ensures out.is_some() == (self.rows().len() == self.expected()),
            out matches Some(rows) ==> rows@ == self.rows(),
    {
        finish_snapshot_rows(self.rows, self.expected)
    }
}

/// A guarded snapshot is usable only when its count matches the table count.
#[cfg(any(not(target_family = "wasm"), verus_keep_ghost))]
pub(crate) fn finish_snapshot_rows<Row>(rows: Vec<Row>, expected: usize) -> (out: Option<Vec<Row>>)
    ensures out == if rows@.len() == expected { Some(rows) } else { None },
{
    if rows.len() == expected { Some(rows) } else { None }
}

/// Preserve the order and allocation of each row while projecting keys away.
#[cfg(any(not(target_family = "wasm"), verus_keep_ghost))]
#[expect(clippy::needless_range_loop, reason = "Verus checks each retained lease against its source index")]
pub(crate) fn snapshot_allocations<'a, K, L, Retain>(
    rows: &'a [(K, L)], retain: Retain,
) -> (leases: Vec<L>)
    where Retain: Fn(&'a L) -> L,
    requires forall|value: &'a L| retain.requires((value,)),
        forall|value: &'a L, out: L| #[trigger] retain.ensures((value,), out) ==> out == *value,
    ensures leases@.len() == rows@.len(),
        forall|i: int| 0 <= i < rows@.len() ==> #[trigger] leases@[i] == rows@[i].1,
{
    let mut leases = Vec::with_capacity(rows.len());
    for i in 0..rows.len()
        invariant leases@.len() == i,
            forall|j: int| 0 <= j < i ==> #[trigger] leases@[j] == rows@[j].1,
            forall|value: &'a L| #[trigger] retain.requires((value,)),
            forall|value: &'a L, out: L| #[trigger] retain.ensures((value,), out) ==> out == *value,
    {
        let row: &'a (K, L) = &rows[i];
        assert(*row == rows@[i as int]);
        let value: &'a L = &row.1;
        let kept = retain(value);
        assert(kept == row.1);
        leases.push(kept);
    }
    leases
}

/// Project and seal the exact allocations in the guarded keyed rows.
#[cfg(any(not(target_family = "wasm"), verus_keep_ghost))]
pub(crate) fn seal_keyed_snapshot<'a, K, L, Retain, Seal>(
    rows: &'a [(K, L)], retain: Retain, seal: Seal,
) -> (sealed: SealedSnapshot<L>)
    where Retain: Fn(&'a L) -> L, Seal: Fn(&L),
    requires
        forall|lease: &'a L| retain.requires((lease,)),
        forall|lease: &'a L, out: L| #[trigger] retain.ensures((lease,), out) ==> out == *lease,
        forall|i: int| 0 <= i < rows@.len() ==> seal.requires((&rows@[i].1,)),
    ensures
        sealed.entries().len() == rows@.len(),
        forall|i: int| 0 <= i < rows@.len() ==> #[trigger] sealed.entries()[i] == rows@[i].1,
        forall|i: int| 0 <= i < rows@.len() ==> seal.ensures((&rows@[i].1,), ()),
{
    let leases = snapshot_allocations(rows, retain);
    assert forall|i: int| 0 <= i < leases@.len() implies seal.requires((&leases@[i],)) by {
        assert(leases@[i] == rows@[i].1);
    };
    let sealed = prepare_retirement(leases, seal);
    assert forall|i: int| 0 <= i < rows@.len() implies
        #[trigger] seal.ensures((&rows@[i].1,), ()) by {
        assert(sealed.entries()[i] == rows@[i].1);
        assert(seal.ensures((&sealed.entries()[i],), ()));
    };
    sealed
}

/// Seal exactly the mounts returned by a modeled snapshot adapter.
#[cfg(verus_keep_ghost)]
pub(crate) fn select_and_seal<K, L, Snapshot: FnOnce(K) -> Vec<L>, Seal: Fn(&L)>(
    kernel: K,
    snapshot: Snapshot,
    seal: Seal,
) -> (sealed: SealedSnapshot<L>)
    requires
        snapshot.requires((kernel,)),
        forall|leases: Vec<L>, i: int| snapshot.ensures((kernel,), leases)
            && 0 <= i < leases@.len() ==> seal.requires((&leases[i],)),
    ensures
        exists|leases: Vec<L>| snapshot.ensures((kernel,), leases) && sealed.entries() == leases@,
        forall|i: int| 0 <= i < sealed.entries().len() ==> seal.ensures((&sealed.entries()[i],), ()),
{
    let leases = snapshot(kernel);
    let ghost selected = leases;
    let sealed = prepare_retirement(leases, seal);
    assert(snapshot.ensures((kernel,), selected) && sealed.entries() == selected@);
    sealed
}

#[expect(clippy::arithmetic_side_effects, reason = "Verus checks the cursor remains below the snapshot length")]
pub(crate) fn seal_snapshot<L, Seal: Fn(&L)>(
    leases: Vec<L>,
    seal: Seal,
) -> (sealed: Vec<L>)
    requires forall|i: int| 0 <= i < leases@.len() ==> seal.requires((&leases[i],)),
    ensures
        sealed@ == leases@,
        forall|i: int| 0 <= i < sealed@.len() ==> seal.ensures((&sealed[i],), ()),
{
    let mut i = 0;
    while i < leases.len()
        invariant
            0 <= i <= leases@.len(),
            forall|j: int| 0 <= j < leases@.len() ==> seal.requires((&leases[j],)),
            forall|j: int| 0 <= j < i ==> seal.ensures((&leases[j],), ()),
        decreases leases@.len() - i,
    {
        seal(&leases[i]);
        i += 1;
    }
    leases
}

}
