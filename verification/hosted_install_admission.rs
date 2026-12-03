//! Exercise the admission gate used by the durable package worker.
use crate::device_session_phase::poll_deferred_live;
use crate::install_admission_decision::run;
use crate::package_publication_identity::CapsulePublicationIdentity;
use crate::{ObjectId, RootState};
use vstd::prelude::*;

verus! {

fn admit_exact_owner(owner: u64, allowed: bool) -> (operation: Option<u64>)
    ensures operation == if allowed { Some(owner) } else { None },
{
    run(owner,
        |candidate: u64| -> (result: Option<u64>)
            requires candidate == owner,
            ensures result == if allowed { Some(owner) } else { None },
        { if allowed { Some(owner) } else { None } },
        |candidate: u64| -> (effect_owner: u64)
            requires candidate == owner,
            ensures effect_owner == candidate,
        { candidate })
}

// The adapter supplies whether this was the exact envelope and whether its
// original authority remained observable. Other connection state is irrelevant.
fn native_install_receipt(
    owner: u64,
    exact_envelope: bool,
    live_policy: bool,
    closed: bool,
    retired: bool,
) -> (operation: Option<u64>)
    ensures operation == if exact_envelope && live_policy && !closed && !retired {
        Some(owner)
    } else {
        None
    },
{
    run(owner,
        |candidate: u64| -> (permit: Option<u64>)
            requires candidate == owner,
            ensures permit == if exact_envelope && live_policy && !closed && !retired {
                Some(owner)
            } else { None },
        {
            if !exact_envelope || !live_policy {
                None
            } else {
                poll_deferred_live(closed, retired, || -> (selected: u64)
                    ensures selected == candidate,
                { candidate })
            }
        },
        |candidate: u64| -> (effect_owner: u64)
            requires candidate == owner,
            ensures effect_owner == candidate,
        { candidate })
}

/// Compose production admission with the exact receipt entries and the
/// durable root observed again while the writer guard is held.
fn admit_install_route(
    owner: u64,
    permitted: bool,
    binding_matches: bool,
    receipt: CapsulePublicationIdentity,
    catalog: [Option<ObjectId>; 4],
    root: RootState,
    guarded: Option<RootState>,
) -> (published: Option<u64>)
    ensures
        published == if permitted && binding_matches
            && catalog[0] == Some(receipt.files().0)
            && catalog[1] == Some(receipt.files().1)
            && catalog[2] == Some(receipt.files().2)
            && catalog[3] == receipt.files().3
            && guarded == Some(root) { Some(owner) } else { None },
{
    let expected = receipt.entries();
    let result = run(owner,
        |actual: u64| -> (permit: Option<()>)
            requires actual == owner,
            ensures permit.is_some() == permitted,
        { if permitted { Some(()) } else { None } },
        |actual: u64| -> (published: Option<u64>)
            requires actual == owner,
            ensures
                published == if binding_matches && guarded == Some(root)
                    && catalog[0] == expected[0] && catalog[1] == expected[1]
                    && catalog[2] == expected[2] && catalog[3] == expected[3]
                { Some(owner) } else { None },
        {
            if !binding_matches || !RootState::matches_entries(&expected, &catalog) {
                return None;
            }
            root.while_current(guarded, || -> (selected: u64)
                ensures selected == actual,
            { actual })
        });
    match result {
        Some(publication) => publication,
        None => None,
    }
}

/// Exercise the concrete package comparison and pair guard with a selected
/// runtime generation that must pass through the guarded callback unchanged.
fn attach_shared_runtime(
    runtime: u64,
    packages: (CapsulePublicationIdentity, CapsulePublicationIdentity),
    viewer: (RootState, Option<RootState>),
    source: (RootState, Option<RootState>),
) -> (attached: Option<u64>)
    ensures attached == if packages.0.content_generation() == packages.1.content_generation()
        && viewer.1 == Some(viewer.0) && source.1 == Some(source.0)
        { Some(runtime) } else { None },
{
    if !packages.0.same_content(packages.1) {
        return None;
    }
    viewer.0.while_pair_current(viewer.1, source.0, source.1,
        || -> (selected: u64)
            ensures selected == runtime,
        { runtime })
}

}
