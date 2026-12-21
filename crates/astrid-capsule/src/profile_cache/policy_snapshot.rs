//! Preserve the selected profile while sampling the group configuration.

use vstd::prelude::*;

verus! {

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
