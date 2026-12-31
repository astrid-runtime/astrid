//! Immutable owner selection for staged principal operations.

use std::{collections::HashMap, hash::Hash};
#[cfg(verus_keep_ghost)]
use vstd::{
    laws_eq::obeys_concrete_eq,
    pervasive::{cloned, obeys_clone_eq},
    std_specs::hash::{hash_map_inv, obeys_key_model},
};

use vstd::prelude::*;

verus! {

/// Read the requested alias while the selected directory guard is held.
pub(super) fn observe_alias_uid<'a,A:Eq+Hash+'a,U:Copy+'a,Guard,Aliases>(
    held: &'a Guard, alias: &A, aliases: Aliases,
    Ghost(view): Ghost<spec_fn(Guard)->Map<A,U>>,
) -> (out: Option<U>)
    where Aliases: FnOnce(&'a Guard) -> &'a HashMap<A,U>,
    requires aliases.requires((held,)), obeys_key_model::<A>(), obeys_concrete_eq::<A>(),
        forall|observed: &'a HashMap<A,U>| #[trigger] aliases.ensures((held,),observed)
            ==> hash_map_inv(observed) && observed@ == view(*held),
    ensures out == view(*held).get(*alias),
{
    let observed = aliases(held);
    observed.get(alias).copied()
}

pub(super) fn select(expected: Option<[u8; 32]>, observed: [u8; 32]) -> (owner: Option<[u8; 32]>)
    ensures
        owner.is_some() == (match expected { None => true, Some(uid) => uid@ == observed@ }),
        owner matches Some(uid) ==> uid@ == observed@ && (match expected { None => true, Some(pinned) => pinned@ == uid@ }),
{
    match expected {
        Some(uid) if uid.as_slice() != observed.as_slice() => None,
        Some(uid) => { assert(uid@ =~= observed@); Some(uid) },
        None => Some(observed),
    }
}

pub(super) fn matches_pair(
    alias: &[u8], uid: &[u8; 32], forward: Option<&[u8; 32]>, reverse: Option<&[u8]>,
) -> (accepted: bool)
    ensures accepted == ((forward matches Some(f) && f@ == uid@)
        && (reverse matches Some(r) && r@ == alias@)),
{
    let (Some(f), Some(r)) = (forward, reverse) else { return false; };
    if f.as_slice() != uid.as_slice() || r != alias { return false; }
    assert(f@ =~= uid@);
    assert(r@ =~= alias@);
    true
}

/// Retain the same read view only when the binding check on that view succeeds.
pub(super) fn retain_matching_view<Guard, Check>(
    held: Guard, check: Check,
) -> (out: Option<Guard>)
    where Check: FnOnce(&Guard) -> bool,
    requires check.requires((&held,)),
    ensures
        out matches Some(retained) ==> retained == held && check.ensures((&held,), true),
        out.is_none() ==> check.ensures((&held,), false),
{
    if check(&held) { Some(held) } else { None }
}

/// Forward and reverse observations from a single directory read guard.
pub(super) struct BindingView<'a> {
    pub(super) alias: &'a [u8],
    pub(super) uid: &'a [u8; 32],
    pub(super) forward: Option<&'a [u8; 32]>,
    pub(super) reverse: Option<&'a [u8]>,
}

impl BindingView<'_> {
    pub(super) open spec fn live(&self) -> bool {
        (self.forward matches Some(uid) && uid@ == self.uid@)
            && (self.reverse matches Some(alias) && alias@ == self.alias@)
    }

    pub(super) fn matches(self) -> (live: bool)
        ensures live == self.live(),
    {
        matches_pair(self.alias, self.uid, self.forward, self.reverse)
    }
}

/// Authorize the operation only when both admitted bindings are still live.
pub(super) fn with_access<T,R,F:FnOnce(T)->R>(
    caller: Option<BindingView<'_>>, target: &BindingView<'_>, input: T, operation: F,
) -> (out: Result<R,T>)
    requires operation.requires((input,)),
    ensures
        if (match caller { Some(binding) => binding.live(), None => true }) && target.live() {
            out matches Ok(result) && operation.ensures((input,),result)
        } else { out == Err(input) },
{
    let caller_live = match caller {
        Some(binding) => binding.matches(),
        None => true,
    };
    if !caller_live {
        return Err(input);
    }
    with_pair(target.alias,target.uid,target.forward,target.reverse,input,operation)
}

/// Supply the original operand only under a matching forward and reverse binding.
pub(super) fn with_pair<T,R,F:FnOnce(T)->R>(
    alias: &[u8], uid: &[u8; 32], forward: Option<&[u8; 32]>, reverse: Option<&[u8]>,
    input: T, operation: F,
) -> (out: Result<R,T>)
    requires operation.requires((input,)),
    ensures if (forward matches Some(f) && f@ == uid@) && (reverse matches Some(r) && r@ == alias@) {
        out matches Ok(value) && operation.ensures((input,),value)
    } else { out == Err(input) },
{
    if matches_pair(alias,uid,forward,reverse) { Ok(operation(input)) } else { Err(input) }
}

}

verus! {
broadcast use vstd::std_specs::hash::group_hash_axioms;

/// Read both sides of the requested alias and UID from the same directory snapshot.
pub(super) fn observations<'a,U:Eq+Hash,A:Eq+Hash>(
    aliases:&'a HashMap<A,U>, principals:&'a HashMap<U,A>, alias:&A, uid:&U,
) -> (out:(Option<&'a U>,Option<&'a A>))
    requires hash_map_inv(aliases), hash_map_inv(principals), obeys_key_model::<U>(), obeys_concrete_eq::<U>(),
        obeys_key_model::<A>(), obeys_concrete_eq::<A>(),
    ensures out.0 == (if aliases@.contains_key(*alias) { Some(&aliases@[*alias]) } else { None }),
        out.1 == (if principals@.contains_key(*uid) { Some(&principals@[*uid]) } else { None }),
{
    (aliases.get(alias),principals.get(uid))
}

/// Use the captured binding only when the locked directory still agrees.
pub(super) fn with_captured_alias<U:Copy+Eq+Hash,A:Eq+Hash,R,F:FnOnce(Option<U>)->R>(
    aliases:&HashMap<A,U>,principals:&HashMap<U,A>,alias:&A,expected:Option<U>,operation:F,
) -> (out:Option<R>)
    requires hash_map_inv(aliases), hash_map_inv(principals),
        obeys_key_model::<U>(), obeys_concrete_eq::<U>(),
        obeys_key_model::<A>(), obeys_concrete_eq::<A>(),
        operation.requires((expected,)),
    ensures
        out.is_some() == (aliases@.get(*alias)==expected
            && (expected matches Some(uid) ==> principals@.get(uid)==Some(*alias))),
        out matches Some(value) ==> operation.ensures((expected,),value),
{
    reveal(obeys_concrete_eq);
    match (expected, aliases.get(alias)) {
        (None,None)=>{},
        (Some(uid),Some(observed)) if U::eq(&uid,observed)=>{
            let owner=principals.get(&uid)?;
            if !A::eq(owner,alias) { return None; }
        },
        _=>return None,
    }
    Some(operation(expected))
}

/// Select the alias from the reverse map, then confirm its forward UID
/// before passing that exact alias to an operation under the directory guard.
pub(super) fn with_live_alias<U:Eq+Hash,A:Eq+Hash,R,F:FnOnce(&A)->R>(
    aliases:&HashMap<A,U>,principals:&HashMap<U,A>,uid:&U,operation:F,
) -> (out:Result<R,F>)
    requires hash_map_inv(aliases), hash_map_inv(principals),
        obeys_key_model::<U>(), obeys_concrete_eq::<U>(),
        obeys_key_model::<A>(), obeys_concrete_eq::<A>(),
        forall|alias:&A| #[trigger] operation.requires((alias,)),
    ensures match principals@.get(*uid) {
        None => out == Err(operation),
        Some(alias) => if aliases@.get(alias) == Some(*uid) {
            out matches Ok(r) && operation.ensures((&alias,),r)
        } else { out == Err(operation) },
    },
{
    reveal(obeys_concrete_eq);
    let Some(alias) = principals.get(uid) else { return Err(operation); };
    let Some(current) = aliases.get(alias) else { return Err(operation); };
    if !U::eq(current,uid) { return Err(operation); }
    Ok(operation(alias))
}

/// Return the retained name and any distinct live name of this generation.
pub(crate) fn recovery_aliases<U: Eq + Hash, A: Eq + Clone>(directory: &HashMap<U,A>, uid: &U, retained: Option<A>)
    -> (targets: [Option<A>;2])
    requires hash_map_inv(directory), obeys_key_model::<U>(), obeys_concrete_eq::<U>(),
        obeys_concrete_eq::<A>(), obeys_clone_eq::<A>(),
    ensures targets[0] == retained,
        targets[1] == if directory@.get(*uid) == retained { None } else { directory@.get(*uid) },
{
    proof { reveal(obeys_concrete_eq); reveal(obeys_clone_eq); }
    let live = match directory.get(uid) {
        Some(current) => {
            match &retained {
                Some(prior) if A::eq(prior,current) => return [retained,None],
                _ => {},
            }
            let alias = A::clone(current);
            assert(cloned(*current,alias));
            Some(alias)
        },
        None => None,
    };
    [retained,live]
}
}
