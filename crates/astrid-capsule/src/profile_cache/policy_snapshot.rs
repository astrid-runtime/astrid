//! Preserve the selected profile while sampling the group configuration.

use vstd::prelude::*;

verus! {

/// Project the selected profile before returning control to the guard owner.
// The explicit match exposes each callback outcome to Verus.
#[allow(clippy::manual_map)]
pub(super) fn snapshot_cached_profile<'a,Table,K,P: 'a,Out,Get,Snapshot>(
    held: &'a Table, caller: &K, get: Get, snapshot: Snapshot,
    Ghost(selected): Ghost<Option<P>>,
    Ghost(projects): Ghost<spec_fn(P,Out) -> bool>,
) -> (out: Option<Out>)
    where Get: FnOnce(&'a Table,&K) -> Option<&'a P>,
        Snapshot: FnOnce(&'a P) -> Out,
    requires get.requires((held,caller)),
        forall|found: Option<&'a P>| #[trigger] get.ensures((held,caller),found)
            ==> selected == match found { Some(value) => Some(*value), None => None },
        forall|profile: &'a P| selected == Some(*profile)
            ==> #[trigger] snapshot.requires((profile,)),
        forall|profile: &'a P,value: Out| #[trigger] snapshot.ensures((profile,),value)
            ==> projects(*profile,value),
    ensures out.is_some() == selected.is_some(),
        out matches Some(value) ==> projects(selected.unwrap(),value),
{
    match get(held,caller) {
        Some(profile) => Some(snapshot(profile)),
        None => None,
    }
}

/// Return the first completed observation for this caller. A stale load
/// returns no snapshot and the next attempt obtains fresh cache views.
#[verifier::exec_allows_no_decreases_clause]
pub(super) fn resolve_current_profile<K,S,Out,E,Attempt>(
    caller: &K, initial: S, attempt: Attempt,
    Ghost(valid): Ghost<spec_fn(S) -> bool>,
    Ghost(completed): Ghost<spec_fn(Result<Out,E>) -> bool>,
) -> (out: Result<Out,E>)
    where Attempt: Fn(&K,S) -> Result<(S,Option<Out>),E>,
    requires valid(initial),
        forall|state:S| valid(state) ==> #[trigger] attempt.requires((caller,state)),
        forall|state:S,next:S,value:Out| valid(state)
            && #[trigger] attempt.ensures((caller,state),Ok((next,Some(value))))
            ==> completed(Ok(value)),
        forall|state:S,next:S| valid(state) && #[trigger] attempt.ensures((caller,state),Ok((next,None)))
            ==> valid(next),
        forall|state:S,error:E| valid(state) && #[trigger] attempt.ensures((caller,state),Err(error))
            ==> completed(Err(error)),
    ensures completed(out),
{
    let mut state = initial;
    loop
        invariant valid(state),
            forall|s:S| valid(s) ==> #[trigger] attempt.requires((caller,s)),
            forall|s:S,next:S,value:Out| valid(s)
                && #[trigger] attempt.ensures((caller,s),Ok((next,Some(value))))
                ==> completed(Ok(value)),
            forall|s:S,next:S| valid(s) && #[trigger] attempt.ensures((caller,s),Ok((next,None)))
                ==> valid(next),
            forall|s:S,error:E| valid(s) && #[trigger] attempt.ensures((caller,s),Err(error))
                ==> completed(Err(error)),
    {
        match attempt(caller,state) {
            Ok((_,Some(value))) => return Ok(value),
            Ok((next,None)) => state = next,
            Err(error) => return Err(error),
        }
    }
}

/// Only the designated default caller may use the compatibility reader.
pub(super) fn read_profile_for<K,Out,E,IsDefault,Compatibility,Required>(
    caller:&K, is_default:IsDefault, compatibility:Compatibility, required:Required,
    Ghost(default_caller):Ghost<bool>,
    Ghost(expected):Ghost<spec_fn(Result<Out,E>) -> bool>,
) -> (out:Result<Out,E>)
    where IsDefault:FnOnce(&K) -> bool,
        Compatibility:FnOnce(&K) -> Result<Out,E>, Required:FnOnce(&K) -> Result<Out,E>,
    requires is_default.requires((caller,)),
        forall|value:bool| #[trigger] is_default.ensures((caller,),value) ==> value == default_caller,
        default_caller ==> compatibility.requires((caller,)),
        !default_caller ==> required.requires((caller,)),
        forall|value:Result<Out,E>| default_caller
            && #[trigger] compatibility.ensures((caller,),value) ==> expected(value),
        forall|value:Result<Out,E>| !default_caller
            && #[trigger] required.ensures((caller,),value) ==> expected(value),
    ensures expected(out),
{
    if is_default(caller) {
        compatibility(caller)
    } else {
        required(caller)
    }
}

/// Remove both observations for the exact caller while retaining the guard.
pub(super) fn invalidate_profile<H,K,RemoveProfile,RemoveLoad>(
    held:H, caller:&K, remove_profile:RemoveProfile, remove_load:RemoveLoad,
    Ghost(after_profile):Ghost<spec_fn(H) -> bool>,
    Ghost(after_both):Ghost<spec_fn(H) -> bool>,
) -> (out:H)
    where RemoveProfile: FnOnce(H,&K) -> H, RemoveLoad: FnOnce(H,&K) -> H,
    requires remove_profile.requires((held,caller)),
        forall|next:H| #[trigger] remove_profile.ensures((held,caller),next) ==> after_profile(next),
        forall|next:H| after_profile(next) ==> #[trigger] remove_load.requires((next,caller)),
        forall|next:H,finished:H| after_profile(next)
            && #[trigger] remove_load.ensures((next,caller),finished) ==> after_both(finished),
    ensures after_both(out),
{
    let held = remove_profile(held,caller);
    remove_load(held,caller)
}

/// Reuse a live token for the same caller, or install a new token under
/// the guard that observed the missing or expired entry.
pub(super) fn begin_profile_load<H,K,T,Read,Install>(
    held: H, caller: &K, read: Read, install: Install,
    Ghost(existing): Ghost<Option<T>>, Ghost(fresh): Ghost<spec_fn(T) -> bool>,
) -> (out:T)
    where Read: FnOnce(&H,&K) -> Option<T>, Install: FnOnce(H,&K) -> T,
    requires read.requires((&held,caller)),
        forall|value: Option<T>| #[trigger] read.ensures((&held,caller),value) ==> value == existing,
        existing.is_none() ==> install.requires((held,caller)),
        forall|value:T| #[trigger] install.ensures((held,caller),value) ==> fresh(value),
    ensures match existing { Some(token) => out == token, None => fresh(out) },
{
    if let Some(token) = read(&held,caller) {
        return token;
    }
    install(held,caller)
}

/// Match a retained load token to the entry for its own caller.
pub(super) fn current_load_token<K,T,Entry,Read,Same>(
    caller: &K, token: Option<&T>, read: Read, same: Same,
    Ghost(expected): Ghost<bool>,
) -> (current: bool)
    where Read: FnOnce(&K) -> Option<Entry>, Same: FnOnce(Entry,&T) -> bool,
    requires token.is_some() ==> read.requires((caller,)),
        forall|entry: Entry| #[trigger] read.ensures((caller,),Some(entry))
            ==> (token matches Some(retained) ==> same.requires((entry,retained))),
        (token.is_none() || read.ensures((caller,),None)) ==> !expected,
        forall|entry: Entry,retained: &T,matched: bool|
            #[trigger] same.ensures((entry,retained),matched)
            && token == Some(retained) && read.ensures((caller,),Some(entry))
            ==> matched == expected,
    ensures current == expected,
{
    let Some(retained) = token else { return false; };
    let Some(entry) = read(caller) else { return false; };
    same(entry,retained)
}

/// Use the same held view for load validation and publication.
pub(super) fn publish_current_profile<H,L,P,Out,Current,Publish>(
    held: H, load: L, loaded: P, current: Current, publish: Publish,
    Ghost(is_current): Ghost<bool>,
    Ghost(published): Ghost<spec_fn(Out) -> bool>,
) -> (out: Option<Out>)
    where Current: FnOnce(&H,&L) -> bool, Publish: FnOnce(H,L,P) -> Out,
    requires current.requires((&held,&load)),
        forall|view: &H,ticket: &L,b: bool| #[trigger] current.ensures((view,ticket),b)
            && *view == held && *ticket == load ==> b == is_current,
        is_current ==> publish.requires((held,load,loaded)),
        forall|value: Out| #[trigger] publish.ensures((held,load,loaded),value)
            ==> published(value),
    ensures out.is_some() == is_current,
        out matches Some(value) ==> published(value),
{
    if !current(&held,&load) {
        return None;
    }
    Some(publish(held,load,loaded))
}

/// Capture groups from within the callback for the resolved profile.
pub(super) fn bind_profile_groups<P,G,Capture,ReadGroups>(
    profile: &P, capture: Capture, read_groups: ReadGroups,
) -> (snapshot: (P,G))
    where Capture: FnOnce(&P) -> P, ReadGroups: FnOnce() -> G,
    requires capture.requires((profile,)), read_groups.requires(()),
    ensures capture.ensures((profile,),snapshot.0),
        read_groups.ensures((),snapshot.1),
{
    let retained = capture(profile);
    let groups = read_groups();
    (retained,groups)
}

}
