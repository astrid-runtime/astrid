//! Exercise the admission gate used by the durable package worker.
use crate::bearer_lifetime::Lifetime;
use crate::device_session_phase::{poll_deferred_live, poll_live};
use crate::install_admission_decision::run;
use crate::install_envelope::{Envelope, matches as envelope_matches};
use crate::principal_binding::{BindingView, with_access};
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

/// Compose the checked envelope, caller and target bindings, bearer
/// observations and retirement gate. Only the captured target reaches the
/// admitted callback. Native code supplies the clock and fence observations.
fn gateway_install_receipt(
    caller: BindingView<'_>,
    target: BindingView<'_>,
    expected: Envelope<u64, u64, u64, u64>,
    actual: Envelope<u64, u64, u64, u64>,
    policy_live: bool,
    retired: bool,
    epochs: (u64, u64, u64),
    fences: (Option<u64>, bool),
) -> (operation: Option<[u8; 32]>)
    ensures operation == if caller.live() && target.live()
        && expected.route == actual.route && expected.payload == actual.payload
        && expected.subject == actual.subject && expected.owner == actual.owner
        && policy_live && !retired && epochs.2 < epochs.1
        && !(fences.0 matches Some(epoch) && epochs.0 <= epoch) && !fences.1
        { Some(*target.uid) } else { None },
{
    let exact = envelope_matches(&expected, &actual);
    let original = Lifetime { principal: caller.uid, device: Some("device"), issued: epochs.0, expires: epochs.1 };
    let live = original.live(epochs.2,
        |_: &[u8; 32]| -> (epoch: Option<u64>) ensures epoch == fences.0, { fences.0 },
        |_: &[u8; 32], _: &str, _: u64| -> (denied: bool) ensures denied == fences.1, { fences.1 });
    let owner = *target.uid;
    let bound = with_access(Some(caller), &target, owner,
        |selected: [u8; 32]| -> (result: Option<[u8; 32]>)
            requires selected == owner,
            ensures result == if exact && live && policy_live && !retired { Some(owner) } else { None },
        {
            run(selected,
                |candidate: [u8; 32]| -> (permit: Option<[u8; 32]>)
                    requires candidate == owner,
                    ensures permit == if exact && live && policy_live && !retired
                        { Some(owner) } else { None },
                {
                    if !exact || !live || !policy_live {
                        None
                    } else {
                        poll_live(retired, || -> (admitted: [u8; 32])
                            ensures admitted == candidate, { candidate })
                    }
                },
                |candidate: [u8; 32]| -> (effect_target: [u8; 32])
                    requires candidate == owner,
                    ensures effect_target == candidate,
                { candidate })
        });
    match bound {
        Ok(effect) => effect,
        Err(_) => None,
    }
}

/// Compose the initial source worker decision with exact copy acceptance.
fn admit_install_archive_snapshot(
    owner: u64,
    policy_live: bool,
    waiting: bool,
    measured: u64,
    copied: u64,
    exact_snapshot: u64,
) -> (out: Option<u64>)
    ensures out == if policy_live && waiting
        && measured <= crate::install_source_snapshot::MAX_SOURCE_BYTES && measured == copied {
        Some(exact_snapshot)
    } else { None },
{
    let selected = run(owner,
        |candidate: u64| -> (permit: Option<u64>)
            requires candidate == owner,
            ensures permit == if policy_live { Some(owner) } else { None },
        { if policy_live { Some(owner) } else { None } },
        |candidate: u64| -> (effect: Option<u64>)
            requires candidate == owner,
            ensures effect == if waiting && measured <= crate::install_source_snapshot::MAX_SOURCE_BYTES
                && measured == copied { Some(exact_snapshot) } else { None },
        {
            let copy = crate::install_source_snapshot::queued_read(waiting,
                || -> (snapshot: Option<u64>)
                    ensures snapshot == if measured <= crate::install_source_snapshot::MAX_SOURCE_BYTES
                        && measured == copied { Some(exact_snapshot) } else { None },
                {
                    if crate::install_source_snapshot::read_limit(measured).is_none() {
                        None
                    } else {
                        crate::install_source_snapshot::accept(measured, copied, exact_snapshot)
                    }
                });
            match copy { Some(snapshot) => snapshot, None => None }
        });
    match selected { Some(snapshot) => snapshot, None => None }
}

/// The worker keeps the staging guard that supplied the manifest. Neither
/// caller revocation nor queued cancellation can mint a second selection.
fn admit_install_directory_snapshot(
    owner: u64,
    policy_live: bool,
    waiting: bool,
    staging_guard: u64,
    selected_manifest: u64,
) -> (out: Option<crate::install_directory_source_snapshot::SelectedTree<u64, u64>>)
    ensures match out {
        Some(tree) => policy_live && waiting
            && tree.guard == staging_guard && tree.manifest == selected_manifest,
        None => !policy_live || !waiting,
    },
{
    use crate::install_directory_source_snapshot::{SelectedTree, read_manifest};
    let selected = run(owner,
        |candidate: u64| -> (permit: Option<u64>)
            requires candidate == owner,
            ensures permit == if policy_live { Some(owner) } else { None },
        { if policy_live { Some(owner) } else { None } },
        |candidate: u64| -> (effect: Option<Result<SelectedTree<u64, u64>, ()>>)
            requires candidate == owner,
            ensures match effect {
                Some(Ok(tree)) => waiting
                    && tree.guard == staging_guard && tree.manifest == selected_manifest,
                Some(Err(_)) => false,
                None => !waiting,
            },
        {
            crate::install_source_snapshot::queued_read(waiting,
                || -> (result: Result<SelectedTree<u64, u64>, ()>)
                    ensures result matches Ok(tree)
                        && tree.guard == staging_guard && tree.manifest == selected_manifest,
                {
                    read_manifest(staging_guard,
                        |guard: &u64| -> (manifest: Result<u64, ()>)
                            ensures manifest == Ok(selected_manifest),
                        { Ok(selected_manifest) })
                })
        });
    match selected { Some(Some(Ok(tree))) => Some(tree), _ => None }
}

/// Closing the runtime leaves the exact attached install counted even when
/// its observer is gone. The owner releases its permit after compensation.
fn drain_detached_install(owner: u64, source: u64, generation: u64) -> (out: (bool, (u64, u64, u64)))
    ensures out == (true, (owner, source, generation)),
{
    let mut work = crate::runtime_work_state::State::new();
    let admitted = work.admit();
    let attached = crate::install_transaction_owner::attach(
        (owner, source, generation),
        if admitted { Some(()) } else { None },
    );
    work.close();
    let denied = work.admit();
    let early_drain = work.drained();
    assert(!denied && !early_drain);
    let Some((request, _permit)) = attached else { return (false, (0, 0, 0)); };
    let _ = work.release();
    (work.drained(), request)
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

/// Compose release, device admission, owner binding, package entries and guarded root.
fn released_install_route_requires_current_publication(
    owner: u64, required: bool, authorized: bool, permitted: bool, binding_matches: bool,
    receipt: CapsulePublicationIdentity, catalog: [Option<ObjectId>; 4],
    root: RootState, guarded: Option<RootState>,
) -> (out: Result<u64, u8>)
    ensures out == if required && !authorized { Err(1u8) }
        else if permitted && binding_matches
            && catalog[0] == Some(receipt.files().0)
            && catalog[1] == Some(receipt.files().1)
            && catalog[2] == Some(receipt.files().2)
            && catalog[3] == receipt.files().3
            && guarded == Some(root) { Ok(owner) } else { Err(2u8) },
{
    let route = (owner, receipt, root);
    crate::install_env_edit::with_route_release(required, authorized, route,
        |selected: (u64, CapsulePublicationIdentity, RootState)| -> (published: Result<u64, u8>)
            ensures published == if permitted && binding_matches
                && catalog[0] == Some(selected.1.files().0)
                && catalog[1] == Some(selected.1.files().1)
                && catalog[2] == Some(selected.1.files().2)
                && catalog[3] == selected.1.files().3
                && guarded == Some(selected.2) { Ok(selected.0) } else { Err(2u8) },
        {
            admit_install_route(selected.0, permitted, binding_matches, selected.1,
                catalog, selected.2, guarded).ok_or(2u8)
        },
        || -> (error: u8) ensures error == 1u8, { 1u8 },
    )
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
