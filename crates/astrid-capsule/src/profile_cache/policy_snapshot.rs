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
