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
pub(super) fn resolve_current_profile<K,Out,E,Attempt>(
    caller: &K, attempt: Attempt, Ghost(completed): Ghost<spec_fn(Result<Out,E>) -> bool>,
) -> (out: Result<Out,E>)
    where Attempt: Fn(&K) -> Result<Option<Out>,E>,
    requires attempt.requires((caller,)),
        forall|value: Out| #[trigger] attempt.ensures((caller,),Ok(Some(value)))
            ==> completed(Ok(value)),
        forall|error: E| #[trigger] attempt.ensures((caller,),Err(error))
            ==> completed(Err(error)),
    ensures completed(out),
{
    loop
        invariant attempt.requires((caller,)),
            forall|value: Out| #[trigger] attempt.ensures((caller,),Ok(Some(value)))
                ==> completed(Ok(value)),
            forall|error: E| #[trigger] attempt.ensures((caller,),Err(error))
                ==> completed(Err(error)),
    {
        match attempt(caller) {
            Ok(Some(value)) => return Ok(value),
            Ok(None) => {},
            Err(error) => return Err(error),
        }
    }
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
