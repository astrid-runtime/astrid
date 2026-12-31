//! Compare durable roots by their generation and the full commit identity.
use super::RootState;
#[cfg(all(not(target_family = "wasm"), verus_keep_ghost))]
use crate::commit_outcome::Acknowledged;
use crate::engine::CommitOutcome;
#[cfg(all(not(target_family = "wasm"), not(verus_keep_ghost)))]
use crate::engine::commit_outcome::Acknowledged;
use std::collections::{BTreeMap, BTreeSet};
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::{
    laws_cmp::{obeys_cmp, obeys_cmp_concrete_eq},
    pervasive::obeys_clone_eq,
    std_specs::btree::{btree_map_inv, btree_set_inv},
};

verus! {

#[derive(Clone, Copy)]
pub(super) struct Version {
    pub(super) generation: u64,
    pub(super) commit: [u8; 32],
}

pub(super) open spec fn represents(v:Version,r:RootState) -> bool {
    v.generation == r.generation.value() && v.commit@ == r.commit.digest()
}

pub(super) fn version(r:RootState) -> (v:Version)
    ensures represents(v,r),
{
    Version { generation:r.generation.get(), commit:*r.commit.as_bytes() }
}

pub(super) fn optional(root:Option<RootState>) -> (v:Option<Version>)
    ensures match root {
        Some(r) => v matches Some(v) && represents(v,r),
        None => v.is_none(),
    },
{
    root.map(|r:RootState| -> (v:Version) ensures represents(v,r) { version(r) })
}

pub(super) enum SelectionError {
    Conflict { expected:Option<RootState>, actual:Option<RootState> },
    Overflow,
}

/// CAS selection retains the complete root transition during object validation.
pub(super) struct SelectedRoot<P> {
    owner:P,
    expected:Option<RootState>,
    replacement:RootState,
}

impl<P> SelectedRoot<P> {
    pub(super) closed spec fn binding(&self) -> (P,Option<RootState>,RootState) {
        (self.owner,self.expected,self.replacement)
    }

    pub(super) fn replacement(&self) -> (r:RootState)
        ensures r == self.binding().2,
    { self.replacement }

    pub(super) fn encode<E,F:FnOnce(&P,Option<RootState>,RootState)->Result<Vec<u8>,E>>(self,encoder:F)
        -> (out:Result<PreparedRoot<P,RootState>,E>)
        requires encoder.requires((&self.binding().0,self.binding().1,self.binding().2)),
        ensures match out {
            Ok(prepared) => {
                let (owner,expected,root,bytes) = prepared.binding();
                &&& (owner,expected,root) == self.binding()
                &&& encoder.ensures((&owner,expected,root),Ok(bytes))
            },
            Err(e) => encoder.ensures((&self.binding().0,self.binding().1,self.binding().2),Err(e)),
        },
    {
        PreparedRoot::encode(self.owner,self.expected,self.replacement,encoder)
    }

    /// Construct the actual checkpoint journal for this selected CAS transition.
    pub(super) fn encode_journal<F:FnOnce(&P)->Vec<u8>>(self,scheme:super::root_wire::Scheme,name:F)
        -> (out:Option<PreparedRoot<P,RootState>>)
        requires name.requires((&self.binding().0,)),
        ensures match out {
            Some(prepared)=>{
                let (owner,prior,next,bytes)=prepared.binding();
                &&& (owner,prior,next)==self.binding()
                &&& exists|n:Vec<u8>| #[trigger] name.ensures((&owner,),n) &&
                    bytes@==super::journal_transition::wire(n@,scheme,prior,next)
            },
            None=>exists|n:Vec<u8>| #[trigger] name.ensures((&self.binding().0,),n) && n.len()>=u64::MAX,
        },
    {
        let n=name(&self.owner);
        let encoded=self.encode(|_:&P,prior:Option<RootState>,next:RootState| -> (v:Result<Vec<u8>,()>)
            ensures match v {
                Ok(bytes)=>bytes@==super::journal_transition::wire(n@,scheme,prior,next),
                Err(())=>n.len()>=u64::MAX,
            },
        { super::journal_transition::encode(&n,scheme,prior,next).ok_or(()) });
        encoded.ok()
    }
}

type DeclaredRows = Vec<(super::ObjectId,super::ObjectRecord)>;

pub(super) fn select_update<P:Ord>(pending:&BTreeMap<P,RootState>,published:&BTreeMap<P,RootState>,
    update:super::root_declaration::Update<P>) -> (out:Result<(SelectedRoot<P>,DeclaredRows),SelectionError>)
    requires obeys_cmp::<P>(), obeys_cmp_concrete_eq::<P>(), btree_map_inv(pending), btree_map_inv(published),
    ensures ({
        let owner = update.principal;
        let actual = if pending@.contains_key(owner) {Some(pending@[owner])}
            else if published@.contains_key(owner) {Some(published@[owner])} else {None};
        match out {
            Err(SelectionError::Conflict {expected,actual:a}) => expected == update.expected && a == actual && expected != a,
            Err(SelectionError::Overflow) => actual == update.expected && (actual matches Some(r) && r.generation.value() == u64::MAX),
            Ok((selected,rows)) => {
                let (p,e,root) = selected.binding();
                &&& p == owner && e == update.expected && rows == update.records
                &&& actual == update.expected && root.commit == update.commit
                &&& match actual {
                None => root.generation.value() == 0,
                Some(old) => root.generation.value() == old.generation.value() + 1,
                }
            },
        }
    }),
{
    let (actual,decision) = admit_current(pending,published,&update.principal,update.expected);
    match decision {
        Advance::Conflict => Err(SelectionError::Conflict {expected:update.expected,actual}),
        Advance::Overflow => Err(SelectionError::Overflow),
        Advance::Next(n) => Ok((SelectedRoot { owner:update.principal,expected:update.expected,
            replacement:RootState {generation:super::RootGeneration::new(n),commit:update.commit} },update.records)),
    }
}

#[derive(Clone, Copy)]
pub(super) enum Advance { Conflict, Overflow, Next(u64) }

pub(super) open spec fn matches_root(a: Option<Version>, b: Option<Version>) -> bool {
    match (a,b) {
        (None, None) => true,
        (Some(a), Some(b)) => a.generation == b.generation && a.commit@ == b.commit@,
        _ => false,
    }
}

fn same_root(a: Option<Version>, b: Option<Version>) -> (same: bool)
    ensures same == matches_root(a,b),
{
    match (a,b) {
        (None, None) => true,
        (Some(a), Some(b)) => {
            if a.generation != b.generation || a.commit.as_slice() != b.commit.as_slice() { return false; }
            assert(a.commit@ =~= b.commit@);
            true
        },
        _ => false,
    }
}

pub(super) fn advance(actual: Option<Version>, expected: Option<Version>) -> (decision: Advance)
    ensures
        (decision is Conflict) == !matches_root(actual,expected),
        (decision is Overflow) == (matches_root(actual,expected) && (actual matches Some(v) && v.generation == u64::MAX)),
        decision matches Advance::Next(next) ==> matches_root(actual,expected) && match actual {
            None => next == 0,
            Some(v) => next as int == v.generation as int + 1,
        },
{
    if !same_root(actual, expected) { return Advance::Conflict; }
    match actual {
        None => Advance::Next(0),
        Some(v) => match v.generation.checked_add(1) {
            Some(next) => Advance::Next(next),
            None => Advance::Overflow,
        },
    }
}

/// Read only the slot selected by the requested principal from this map snapshot.
pub(super) fn sample<P:Ord,S,R,F:FnOnce(&S)->R>(roots:&BTreeMap<P,S>,owner:&P,read:F) -> (out:Option<R>)
    requires obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),btree_map_inv(roots),
        roots@.contains_key(*owner) ==> read.requires((&roots@[*owner],)),
    ensures out.is_some() == roots@.contains_key(*owner),
        out matches Some(value) ==> read.ensures((&roots@[*owner],),value),
{
    roots.get(owner).map(read)
}

/// Publish to the existing cell, or supply the complete current map to the
/// new-principal builder. Both receive the writer's exact replacement root.
pub(super) fn publish_slot<P:Ord,S,T,U,N>(slots:&BTreeMap<P,S>,owner:&P,root:RootState,update:U,new:N) -> (out:T)
    where U:FnOnce(&S,RootState)->T, N:FnOnce(&BTreeMap<P,S>,&P,RootState)->T,
    requires obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),btree_map_inv(slots),
        if slots@.contains_key(*owner) { update.requires((&slots@[*owner],root)) }
        else { new.requires((slots,owner,root)) },
    ensures if slots@.contains_key(*owner) { update.ensures((&slots@[*owner],root),out) }
        else { new.ensures((slots,owner,root),out) },
{
    match slots.get(owner) {
        Some(slot) => update(slot,root),
        None => new(slots,owner,root),
    }
}

/// Read the entry for this principal from the published root map.
pub(super) fn published<P:Ord,R:Copy>(roots:&BTreeMap<P,R>, owner:&P) -> (root:Option<R>)
    requires obeys_cmp::<P>(), obeys_cmp_concrete_eq::<P>(), btree_map_inv(roots),
    ensures root == if roots@.contains_key(*owner) { Some(roots@[*owner]) } else { None },
{
    sample(roots,owner,|slot:&R| -> (value:R) ensures value == *slot, {*slot})
}

pub(super) enum GuardState {
    Closed,
    Recover,
    Ready,
}

/// Classify a lifecycle observation while its writer guard is held.
pub(super) fn guard_state(closed: bool, recovery_requested: bool, poisoned: bool)
    -> (out: GuardState)
    ensures out == if closed { GuardState::Closed }
        else if recovery_requested || poisoned { GuardState::Recover }
        else { GuardState::Ready },
{
    if closed { GuardState::Closed }
    else if recovery_requested || poisoned { GuardState::Recover }
    else { GuardState::Ready }
}

/// Check the final guarded state before exposing any durable root or files.
pub(super) fn require_live_media<E>(poisoned: bool, has_files: bool, recovery: E, closed: E)
    -> (out: Result<(), E>)
    ensures out == if poisoned { Err(recovery) } else if !has_files { Err(closed) } else { Ok(()) },
{
    if poisoned { Err(recovery) } else if !has_files { Err(closed) } else { Ok(()) }
}

/// Initialize the published view before handing the same roots to the writer.
pub(super) fn install_open_roots<R,V,E,Publish:FnOnce(&R)->Result<V,E>>(
    recovered:R, publish:Publish,
) -> (out:Result<(R,V),E>)
    requires publish.requires((&recovered,)),
    ensures match out {
        Ok((roots,view)) => roots == recovered && publish.ensures((&recovered,),Ok(view)),
        Err(error) => publish.ensures((&recovered,),Err(error)),
    },
{
    let view = publish(&recovered)?;
    Ok((recovered,view))
}

/// Sample under the acquired writer guard, or propagate the acquisition error.
pub(super) fn read_guarded<P, G, R, E, Read: FnOnce(G, &P) -> Option<R>>(
    owner: &P, acquired: Result<G, E>, read: Read,
) -> (out: Result<Option<R>, E>)
    requires acquired matches Ok(guard) ==> read.requires((guard, owner)),
    ensures match acquired {
        Err(error) => out == Err(error),
        Ok(guard) => out matches Ok(root) && read.ensures((guard, owner), root),
    },
{
    let guard = acquired?;
    Ok(read(guard, owner))
}

/// Keep the acquired guard in the closure that selects and materializes the root.
pub(super) fn snapshot_guarded<P,G,R,E,Read>(
    owner:&P,acquired:Result<G,E>,read:Read,
) -> (out:Result<Option<R>,E>)
    where Read:FnOnce(G,&P)->Result<Option<R>,E>,
    requires acquired matches Ok(guard) ==> read.requires((guard,owner)),
    ensures match acquired {
        Err(error) => out == Err(error),
        Ok(guard) => read.ensures((guard,owner),out),
    },
{
    let guard = acquired?;
    read(guard,owner)
}

/// Group preparation observes the latest accepted entry for this owner.
pub(super) fn current<P:Ord,R:Copy>(pending:&BTreeMap<P,R>, published:&BTreeMap<P,R>, owner:&P)
    -> (root:Option<R>)
    requires obeys_cmp::<P>(), obeys_cmp_concrete_eq::<P>(), btree_map_inv(pending), btree_map_inv(published),
    ensures root == if pending@.contains_key(*owner) { Some(pending@[*owner]) }
        else if published@.contains_key(*owner) { Some(published@[*owner]) } else { None },
{
    if let Some(root) = pending.get(owner) { Some(*root) } else { self::published(published,owner) }
}

/// Compare the full root selected for this owner with the caller's sampled root.
pub(super) fn admit_current<P:Ord>(pending:&BTreeMap<P,RootState>,published:&BTreeMap<P,RootState>,
    owner:&P, expected:Option<RootState>) -> (out:(Option<RootState>,Advance))
    requires obeys_cmp::<P>(), obeys_cmp_concrete_eq::<P>(), btree_map_inv(pending), btree_map_inv(published),
    ensures out.0 == if pending@.contains_key(*owner) {Some(pending@[*owner])}
        else if published@.contains_key(*owner) {Some(published@[*owner])} else {None},
        (out.1 is Conflict) == (out.0 != expected),
        (out.1 is Overflow) == (out.0 == expected && (expected matches Some(r) && r.generation.value() == u64::MAX)),
        out.1 matches Advance::Next(n) ==> out.0 == expected && match expected {
            None => n == 0, Some(r) => n as int == r.generation.value() as int + 1,
        },
{
    let actual = current(pending,published,owner);
    (actual,compare(actual,expected))
}

pub(super) fn compare(actual:Option<RootState>,expected:Option<RootState>) -> (decision:Advance)
    ensures (decision is Conflict) == (actual != expected),
        (decision is Overflow) == (actual == expected && (expected matches Some(r) && r.generation.value() == u64::MAX)),
        decision matches Advance::Next(next) ==> actual == expected && match expected {
            None => next == 0, Some(r) => next as int == r.generation.value() as int + 1,
        },
{
    let a = optional(actual);
    let e = optional(expected);
    let decision = advance(a,e);
    proof {
        if let (Some(x),Some(y)) = (actual,expected) {
            if matches_root(a,e) {
                super::ObjectId::same_digest(x.commit,y.commit);
                x.generation.same_value(y.generation);
            }
        }
    }
    decision
}

/// A WAL descriptor must name the successor permitted at preparation.
pub(super) fn valid_generation(expected: Option<Version>, replacement: u64) -> (valid: bool)
    ensures valid == match expected {
        None => replacement == 0,
        Some(v) => replacement as int == v.generation as int + 1,
    },
{
    match advance(expected, expected) {
        Advance::Next(next) => next == replacement,
        Advance::Conflict | Advance::Overflow => false,
    }
}

/// Check the generation of a root transition decoded or prepared for the WAL.
pub(super) fn valid_successor(expected: Option<RootState>, replacement: RootState) -> (valid: bool)
    ensures valid == match expected {
        None => replacement.generation.value() == 0,
        Some(r) => replacement.generation.value() as int == r.generation.value() as int + 1,
    },
{
    valid_generation(optional(expected), replacement.generation.get())
}

/// A previously published WAL transition can be replayed idempotently.
pub(super) enum Replay { AlreadyPublished, Apply, Conflict }

pub(super) fn replay(actual: Option<Version>, expected: Option<Version>, replacement: Version)
    -> (decision: Replay)
    ensures
        (decision is AlreadyPublished) == matches_root(actual, Some(replacement)),
        (decision is Apply) == (!matches_root(actual, Some(replacement)) && matches_root(actual, expected)),
        (decision is Conflict) == (!matches_root(actual, Some(replacement)) && !matches_root(actual, expected)),
{
    if same_root(actual, Some(replacement)) { Replay::AlreadyPublished }
    else if same_root(actual, expected) { Replay::Apply }
    else { Replay::Conflict }
}

/// Only an older replacement before this owner's catch-up point may consult
/// canonical history. Current transitions continue to the ordinary fold.
pub(super) enum Overlap { Current, HistoricalCandidate, Conflict }

pub(super) fn classify_overlap<P:Ord+Clone>(caught_up:&mut BTreeSet<P>,owner:&P,actual:Option<Version>,
    expected:Option<Version>,replacement:Version) -> (out:Overlap)
    requires btree_set_inv(old(caught_up)),obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),obeys_clone_eq::<P>(),
    ensures btree_set_inv(final(caught_up)), ({
        let current=matches_root(actual,Some(replacement)) || matches_root(actual,expected);
        let historical=!current && !old(caught_up)@.contains(*owner) &&
            (actual matches Some(head) && head.generation>replacement.generation);
        &&& final(caught_up)@ == (if current {old(caught_up)@.insert(*owner)} else {old(caught_up)@})
        &&& (out is Current)==current
        &&& (out is HistoricalCandidate)==historical
        &&& (out is Conflict)==(!current && !historical)
    }),
{
    broadcast use vstd::std_specs::btree::lemma_btree_set_contains_ensures_if_obeys_cmp_concrete_eq;
    broadcast use vstd::std_specs::btree::lemma_btree_set_insert_ensures_if_obeys_cmp_concrete_eq;
    match replay(actual,expected,replacement) {
        Replay::AlreadyPublished | Replay::Apply => {
            proof { reveal(obeys_clone_eq); }
            let ghost before=caught_up@;
            if !caught_up.contains(owner) {
                let copy=P::clone(owner);
                assert(vstd::pervasive::cloned(*owner,copy));
                caught_up.insert(copy);
            }
            assert(caught_up@ =~= before.insert(*owner));
            Overlap::Current
        },
        Replay::Conflict => match actual {
            Some(head) if !caught_up.contains(owner) && head.generation>replacement.generation => Overlap::HistoricalCandidate,
            _ => Overlap::Conflict,
        },
    }
}

/// The journal payload and the root publication it describes travel together.
#[derive(Debug)]
pub(super) struct PreparedRoot<P, R> {
    owner: P,
    expected: Option<R>,
    replacement: R,
    journal: Vec<u8>,
}

impl<P,R: Copy> PreparedRoot<P,R> {
    pub(super) closed spec fn binding(&self) -> (P, Option<R>, R, Vec<u8>) {
        (self.owner, self.expected, self.replacement, self.journal)
    }

    pub(super) fn encode<E,F>(owner: P, expected: Option<R>, replacement: R, encode: F)
        -> (result: Result<Self,E>) where F: FnOnce(&P,Option<R>,R) -> Result<Vec<u8>,E>,
        requires encode.requires((&owner, expected, replacement)),
        ensures
            result matches Ok(prepared) ==> {
                let (p,e,r,bytes) = prepared.binding();
                &&& (p,e,r) == (owner,expected,replacement)
                &&& encode.ensures((&owner,expected,replacement), Ok(bytes))
            },
            result matches Err(error) ==> encode.ensures((&owner,expected,replacement), Err(error)),
    {
        let journal = encode(&owner,expected,replacement)?;
        Ok(Self {owner,expected,replacement,journal})
    }

    pub(super) fn owner(&self) -> (p: &P) ensures *p == self.binding().0 { &self.owner }
    pub(super) fn journal(&self) -> (j: &Vec<u8>) ensures *j == self.binding().3 { &self.journal }

    /// Retain the accepted root and its encoded journal together until checkpoint folding.
    #[cfg(verus_keep_ghost)]
    pub(super) fn retain(&self,pending:&mut Vec<Self>) where P:Clone,
        requires obeys_clone_eq::<P>(),
        ensures final(pending)@.drop_last()==old(pending)@,final(pending).len()==old(pending).len()+1,
            ({
                let kept=final(pending)@.last().binding();
                let submitted=self.binding();
                (kept.0,kept.1,kept.2)==(submitted.0,submitted.1,submitted.2) && kept.3@==submitted.3@
            }),
    {
        pending.push(self.retained_copy());
        assert(pending@.drop_last() =~= old(pending)@);
    }

    pub(super) fn retained_copy(&self) -> (copy:Self) where P:Clone,
        requires obeys_clone_eq::<P>(),
        ensures ({
            let (owner,expected,replacement,journal)=self.binding();
            let (kept_owner,kept_expected,kept_replacement,kept_journal)=copy.binding();
            (kept_owner,kept_expected,kept_replacement)==(owner,expected,replacement)
                && kept_journal@==journal@
        }),
    {
        proof { reveal(obeys_clone_eq); }
        let owner=self.owner.clone();
        assert(vstd::pervasive::cloned(self.owner,owner));
        let journal=self.journal.clone();
        assert(journal@ =~= self.journal@);
        Self {owner,expected:self.expected,replacement:self.replacement,journal}
    }

    pub(super) fn journal_bytes(&self) -> (bytes:&[u8])
        ensures bytes@==self.binding().3@,
    { self.journal.as_slice() }

    /// Make this accepted replacement visible to subsequent preparations in the batch.
    pub(super) fn stage(&self, pending:&mut BTreeMap<P,R>) where P:Ord+Clone,
        requires obeys_cmp::<P>(), obeys_cmp_concrete_eq::<P>(), obeys_clone_eq::<P>(), btree_map_inv(old(pending)),
        ensures btree_map_inv(final(pending)),
            final(pending)@ == old(pending)@.insert(self.binding().0,self.binding().2),
    {
        proof { reveal(obeys_clone_eq); }
        let owner = P::clone(&self.owner);
        assert(vstd::pervasive::cloned(self.owner,owner));
        assert(owner == self.owner);
        pending.insert(owner,self.replacement);
    }

    /// Stage or append this owner's prepared transition in the WAL.
    pub(super) fn write_wal<T,F>(&self, write: F) -> (result: T)
        where F: FnOnce(&P,Option<R>,R,&Vec<u8>) -> T,
        requires write.requires((&self.binding().0,self.binding().1,self.binding().2,&self.binding().3)),
        ensures write.ensures((&self.binding().0,self.binding().1,self.binding().2,&self.binding().3),result),
    {
        write(&self.owner,self.expected,self.replacement,&self.journal)
    }

    /// Install the writer root before publishing its optional memo and visible root.
    pub(super) fn publish<T,F,V>(&self,writer:&mut BTreeMap<P,R>,memo:F,visible:V) -> (result:(R,T))
        where P:Ord+Clone,F:FnOnce(&BTreeMap<P,R>,&P,R)->T,V:FnOnce(&P,R,&T),
        requires obeys_cmp::<P>(), obeys_cmp_concrete_eq::<P>(), obeys_clone_eq::<P>(), btree_map_inv(old(writer)),
            forall|w:&BTreeMap<P,R>| w@ == old(writer)@.insert(self.binding().0,self.binding().2)
                ==> #[trigger] memo.requires((w,&self.binding().0,self.binding().2)),
            forall|w:&BTreeMap<P,R>,t:&T| w@ == old(writer)@.insert(self.binding().0,self.binding().2) &&
                #[trigger] memo.ensures((w,&self.binding().0,self.binding().2),*t)
                ==> visible.requires((&self.binding().0,self.binding().2,t)),
        ensures result.0 == self.binding().2, btree_map_inv(final(writer)),
            final(writer)@ == old(writer)@.insert(self.binding().0,self.binding().2),
            memo.ensures((&*final(writer),&self.binding().0,self.binding().2),result.1),
            visible.ensures((&self.binding().0,self.binding().2,&result.1),()),
    {
        self.stage(writer);
        let retired = memo(writer,&self.owner,self.replacement);
        visible(&self.owner,self.replacement,&retired);
        (self.replacement,retired)
    }
}

/// Apply an admitted checkpoint token to the root installed by this acknowledgement.
#[cfg(not(target_family = "wasm"))]
pub(super) fn publish_checkpoint<T,R,F:FnOnce(T,RootState)->Option<R>>(
    token:Option<T>, replacement:RootState, publish:F,
) -> (out:Option<R>)
    requires token matches Some(admitted) ==> publish.requires((admitted,replacement)),
    ensures match token {
        None => out.is_none(),
        Some(admitted) => publish.ensures((admitted,replacement),out),
    },
{
    publish(token?,replacement)
}

#[cfg(not(target_family = "wasm"))]
impl<P:Ord+Clone> PreparedRoot<P,RootState> {
    /// Acknowledge the same root installed in the writer and made visible.
    pub(super) fn publish_outcome<T,F,V>(&self,writer:&mut BTreeMap<P,RootState>,
        objects_inserted:u64,memo:F,visible:V) -> (out:(CommitOutcome,T))
        where F:FnOnce(&BTreeMap<P,RootState>,&P,RootState)->T,V:FnOnce(&P,RootState,&T),
        requires obeys_cmp::<P>(), obeys_cmp_concrete_eq::<P>(), obeys_clone_eq::<P>(), btree_map_inv(old(writer)),
            forall|w:&BTreeMap<P,RootState>| w@ == old(writer)@.insert(self.binding().0,self.binding().2)
                ==> #[trigger] memo.requires((w,&self.binding().0,self.binding().2)),
            forall|w:&BTreeMap<P,RootState>,t:&T| w@ == old(writer)@.insert(self.binding().0,self.binding().2) &&
                #[trigger] memo.ensures((w,&self.binding().0,self.binding().2),*t)
                ==> visible.requires((&self.binding().0,self.binding().2,t)),
        ensures out.0.binding() == (self.binding().2,objects_inserted), btree_map_inv(final(writer)),
            final(writer)@ == old(writer)@.insert(self.binding().0, self.binding().2),
            memo.ensures((&*final(writer),&self.binding().0,self.binding().2),out.1),
            visible.ensures((&self.binding().0,self.binding().2,&out.1),()),
    {
        let (root,retired) = self.publish(writer,memo,visible);
        (CommitOutcome::published(root,objects_inserted),retired)
    }

    /// Keep this entry's publication descriptor beside the root installed for its owner.
    pub(super) fn acknowledge<T,F,V,W>(&self,writer:&mut BTreeMap<P,RootState>,
        objects_inserted:u64,publication:Option<W>,memo:F,visible:V) -> (out:(Acknowledged<W>,T))
        where F:FnOnce(&BTreeMap<P,RootState>,&P,RootState)->T,V:FnOnce(&P,RootState,&T),
        requires obeys_cmp::<P>(), obeys_cmp_concrete_eq::<P>(), obeys_clone_eq::<P>(), btree_map_inv(old(writer)),
            forall|w:&BTreeMap<P,RootState>| w@ == old(writer)@.insert(self.binding().0,self.binding().2)
                ==> #[trigger] memo.requires((w,&self.binding().0,self.binding().2)),
            forall|w:&BTreeMap<P,RootState>,t:&T| w@ == old(writer)@.insert(self.binding().0,self.binding().2) &&
                #[trigger] memo.ensures((w,&self.binding().0,self.binding().2),*t)
                ==> visible.requires((&self.binding().0,self.binding().2,t)),
        ensures out.0.binding().0.binding() == (self.binding().2,objects_inserted),
            out.0.binding().1 == publication, btree_map_inv(final(writer)),
            final(writer)@ == old(writer)@.insert(self.binding().0, self.binding().2),
            memo.ensures((&*final(writer),&self.binding().0,self.binding().2),out.1),
            visible.ensures((&self.binding().0,self.binding().2,&out.1),()),
    {
        let (outcome,retired) = self.publish_outcome(writer,objects_inserted,memo,visible);
        assert(outcome.binding() == (self.binding().2,objects_inserted));
        (Acknowledged::new(outcome,publication),retired)
    }
}

}

impl From<RootState> for Version {
    fn from(root: RootState) -> Self {
        version(root)
    }
}
