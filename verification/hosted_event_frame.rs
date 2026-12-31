//! Independently varying lifetime observations surround the suspended body poll.
use crate::bearer_lifetime::Lifetime;
use crate::frame_poll::{self, BodyStep};
use vstd::prelude::*;
use vstd::string::StringSliceAdditionalSpecFns;

verus! {
/// Use the checked recovery request and decode the exact bytes the reader
/// supplies, refusing a row tagged with any other namespace.
fn scan_fence(visited_namespace: &str, value: &[u8]) -> (out: (&'static str, Option<u64>))
    ensures out.0 == crate::gateway_record::REVOCATION_NAMESPACE,
        out.1 == if visited_namespace@ == crate::gateway_record::REVOCATION_NAMESPACE@ && value.len() == 8 {
            Some(vstd::bytes::spec_u64_from_le_bytes(value@))
        } else { None },
{
    let fetch = |requested: &'static str, _: ()| -> (row: (&'static str, Option<u64>))
        ensures row.0 == requested,
            row.1 == if visited_namespace@ == crate::gateway_record::REVOCATION_NAMESPACE@ && value.len() == 8 {
                Some(vstd::bytes::spec_u64_from_le_bytes(value@))
            } else { None },
    {
        (requested, crate::gateway_record::decode_row(visited_namespace, value))
    };
    crate::gateway_record::scan((), fetch)
}

/// A different owner, fingerprint or registration cannot admit this bearer.
fn check_registered_bearer(
    principal: &str, key: &str, id: u128,
    registered_principal: &str, registered_key: &str, registered_id: u128,
) -> (allowed: bool)
    ensures allowed == (principal@ == registered_principal@ && key@ == registered_key@ && id == registered_id),
{
    crate::bearer_lifetime::registration_is_live(&principal,Some(key),Some(id),
        |owner: &&str, fingerprint: &str, generation: u128| -> (found: bool)
            ensures found == ((*owner)@ == registered_principal@ && fingerprint@ == registered_key@ && generation == registered_id),
        { *owner == registered_principal && fingerprint == registered_key && generation == registered_id })
}

/// The issued alias and owner remain bound to the live observation.
fn check_principal_owner(
    alias: &str, uid: u128, observed_alias: &str, observed_uid: Option<u128>,
) -> (allowed: bool)
    ensures allowed == (alias@ == observed_alias@ && observed_uid == Some(uid)),
{
    crate::bearer_lifetime::principal_is_live(&alias,Some(uid),
        |requested: &&str, expected: u128| -> (found: bool)
            ensures found == ((*requested)@ == observed_alias@ && observed_uid == Some(expected)),
        { *requested == observed_alias && observed_uid == Some(expected) })
}

/// Recheck the same gateway owner before management can use its authorization.
fn management_owner_at_admission(caller: &str, uid: u128, mapped_owner: Option<u128>, alias: &str)
    -> (allowed: bool)
    ensures allowed == (caller@ == alias@ && mapped_owner == Some(uid)),
{
    crate::management_caller_uid::check(&caller, Some(uid),
        |observed: &&str, signed: u128| -> (accept: bool)
            ensures accept == ((*observed)@ == alias@ && mapped_owner == Some(signed)),
        { *observed == alias && mapped_owner == Some(signed) })
}

fn environment_owner(requested: &str, captured: &str, uid: u128) -> (owner: Option<u128>)
    ensures owner == if requested@ == captured@ { Some(uid) } else { None },
{
    crate::management_caller_uid::target(&requested, &captured, uid,
        |a: &&str,b: &&str| -> (same:bool) ensures same == ((*a)@ == (*b)@), { *a == *b })
}

fn pair_token_owner(alias: &str, expected: Option<[u8; 32]>, observed: [u8; 32])
    -> (owner: Option<[u8; 32]>)
    ensures owner.is_some() == (match expected { None => true, Some(uid) => uid@ == observed@ }),
        owner matches Some(uid) ==> uid@ == observed@,
{
    crate::management_caller_uid::resolve(&alias, expected,
        |_: &&str, pinned: Option<[u8; 32]>| -> (selected: Option<[u8; 32]>)
            ensures selected.is_some() == (match pinned { None => true, Some(uid) => uid@ == observed@ }),
                selected matches Some(uid) ==> uid@ == observed@,
        { crate::principal_binding::select(pinned, observed) })
}

/// The profile operation preserves the admitted target and can enter only
/// while all captured durable identity bindings are live.
fn pair_profile_target<'a>(
    requested: &'a [u8], captured: &[u8], owner: [u8; 32],
    caller: Option<crate::principal_binding::BindingView<'_>>,
    forward: Option<&[u8; 32]>, reverse: Option<&[u8]>,
) -> (target: Option<&'a [u8]>)
    ensures
        target.is_some() == (requested@ == captured@
            && (match caller { Some(binding) => binding.live(), None => true })
            && (forward matches Some(uid) && uid@ == owner@)
            && (reverse matches Some(alias) && alias@ == requested@)),
        target matches Some(alias) ==> alias@ == requested@ && alias@ == captured@,
{
    let Some(uid) = crate::management_caller_uid::target(&requested, &captured, owner,
        |a: &&[u8], b: &&[u8]| -> (equal: bool)
            ensures equal == ((*a)@ == (*b)@),
        {
            if *a != *b {
                return false;
            }
            assert((*a)@ =~= (*b)@);
            true
        },
    ) else {
        return None;
    };
    let target = crate::principal_binding::BindingView {
        alias: requested, uid: &uid, forward, reverse,
    };
    let matched = crate::principal_binding::with_access(
        caller, &target, requested,
        |alias: &'a [u8]| -> (target: &'a [u8]) ensures target == alias, { alias },
    );
    match matched {
        Ok(target) => Some(target),
        Err(_) => None,
    }
}

/// Compose target selection with both policy decisions and the actual effect operand.
fn pair_profile_policy_effect<'a>(
    requested: &'a [u8], captured: &[u8], owner: [u8; 32],
    caller: Option<crate::principal_binding::BindingView<'_>>,
    forward: Option<&[u8; 32]>, reverse: Option<&[u8]>,
    admitted: bool, live: bool,
) -> (effect: Option<&'a [u8]>)
    ensures
        effect.is_some() == (admitted && live && requested@ == captured@
            && (match caller { Some(binding) => binding.live(), None => true })
            && (forward matches Some(uid) && uid@ == owner@)
            && (reverse matches Some(alias) && alias@ == requested@)),
        effect matches Some(alias) ==> alias@ == requested@ && alias@ == captured@,
{
    let alias = pair_profile_target(requested, captured, owner, caller, forward, reverse)?;
    let effect = crate::pair_profile_effect::run(
        &alias,
        |_: &&[u8]| -> (decision: Result<(), u8>)
            ensures decision == if admitted { Ok(()) } else { Err(1) },
        { if admitted { Ok(()) } else { Err(1) } },
        |_: &&[u8]| -> (decision: Result<(), u8>)
            ensures decision == if live { Ok(()) } else { Err(2) },
        { if live { Ok(()) } else { Err(2) } },
        |target: &&'a [u8]| -> (actual: &'a [u8])
            ensures actual == *target,
        { *target },
    );
    match effect {
        Ok(target) => Some(target),
        Err(_) => None,
    }
}

/// A failure preserves its error. Success can settle only the current ticket
/// at the key supplied by the write.
fn settle_environment_refresh(
    key: (u128, u64), ticket: u64, current: Option<u64>, reload: Result<(), u8>,
) -> (result: Result<Option<(u128, u64)>, u8>)
    ensures result == match reload {
        Err(error) => Err(error),
        Ok(()) => Ok(if current == Some(ticket) { Some(key) } else { None }),
    },
{
    crate::env_refresh_ticket::finish(&key, &ticket, reload,
        |saved: &(u128, u64), expected: &u64| -> (cleared: Option<(u128, u64)>)
            ensures cleared == if current == Some(*expected) { Some(*saved) } else { None },
        {
            match current {
                Some(id) if id == *expected => Some(*saved),
                _ => None,
            }
        })
}

/// The reserved owner selects the configuration, and both observations must
/// match that UID and alias in both directions before release.
fn activation_environment(
    uid: [u8; 32], alias: &[u8], capsule: u64,
    before: (Option<&[u8; 32]>, Option<&[u8]>),
    after: (Option<&[u8; 32]>, Option<&[u8]>),
) -> (out: Option<([u8; 32], u64)>)
    ensures out == if (before.0 matches Some(forward) && forward@ == uid@)
        && (before.1 matches Some(reverse) && reverse@ == alias@)
        && (after.0 matches Some(forward) && forward@ == uid@)
        && (after.1 matches Some(reverse) && reverse@ == alias@)
    { Some((uid, capsule)) } else { None },
{
    let owner = crate::activation_env_owner::ActivationOwner::admit(
        uid, |selected: [u8; 32]| -> (live: bool)
            ensures live == ((before.0 matches Some(forward) && forward@ == selected@)
                && (before.1 matches Some(reverse) && reverse@ == alias@)),
        { crate::principal_binding::matches_pair(alias, &selected, before.0, before.1) },
    )?;
    let scoped_configuration = (owner.uid(), capsule);
    owner.finish(
        scoped_configuration,
        |selected: [u8; 32]| -> (live: bool)
            ensures live == ((after.0 matches Some(forward) && forward@ == selected@)
                && (after.1 matches Some(reverse) && reverse@ == alias@)),
        { crate::principal_binding::matches_pair(alias, &selected, after.0, after.1) },
    )
}

// Publication receives the reserved generation and the exact predecessor after
// drain, and transfers the candidate only after its activated readiness succeeds.
fn drained_generation_matches_current(
    drained: u64, observed: Option<&u64>, pending: &[u64], lock: u64,
    reserved: u64, runtime: u64, permit: u64, activated: bool, ready: bool, runtime_drained: bool,
) -> (out: (Option<(u64, u64, u64)>, Option<(u64, u64)>))
    ensures out == if pending@.len() == 0 && observed == Some(&drained) && activated && ready && runtime_drained {
        (Some((drained, reserved, runtime)), None)
    } else {
        (None, Some((runtime, permit)))
    },
{
    use crate::capsule_candidate_ownership::{Readiness, transfer};

    let mut slot = Some((runtime, permit));
    let observation: Result<(), ()> = if runtime_drained { Ok(()) } else { Err(()) };
    let Ok(quiesced) = crate::drained_generation::QuiescedGeneration::observe(drained, observation)
        else { return (None, slot); };
    let Ok(receipt) = crate::drained_generation::DrainedGeneration::after_viewer_check(quiesced, lock, pending)
        else { return (None, slot); };
    let Some((current, replacement)) = receipt.with_replacement(observed, &reserved,
        |current: &u64, replacement: &u64| -> (selected: (u64, u64))
            ensures selected == (*current, *replacement),
        { (*current, *replacement) },
    ) else { return (None, slot); };
    let mut readiness = if activated { Readiness::Activated } else { Readiness::Pending };
    let _ = readiness.observe(ready);
    let published = transfer(&mut slot, &readiness,
        |selected: u64| -> (result: Result<(u64, u64, u64), (u64, ())>)
            ensures result == Ok((current, replacement, selected)),
        { Ok((current, replacement, selected)) },
    ).unwrap();
    (published, slot)
}

fn restart_environment_preparation_keeps_drained_generation(
    drained: u64, observed: Option<&u64>, activation: u64, lock: u64,
) -> (out: Option<(u64, u64)>)
    ensures out == if observed == Some(&drained) { Some((activation, drained)) } else { None },
{
    use crate::drained_generation::{DrainedGeneration, QuiescedGeneration};
    let done = QuiescedGeneration::observe(drained, Ok::<(), ()>(())).unwrap();
    let receipt = DrainedGeneration::after_viewer_check(done, lock, &[] as &[u64]).unwrap();
    receipt.prepare_current(observed, activation,
        |route: u64, generation: &u64| -> (prepared: (u64, u64))
            ensures prepared == (route, *generation),
        { (route, *generation) },
    )
}

fn restart_publication_reuses_prepared_install_route(
    drained: u64, before: Option<&u64>, after: Option<&u64>, activation: u64, lock: u64,
    release: Result<(), u8>, reserved: u64,
) -> (out: Result<Option<(u64, u64, u64)>, u8>)
    ensures out == if before != Some(&drained) { Ok(None) } else {
        match release {
            Err(error) => Err(error),
            Ok(()) => if after == Some(&drained) {
                Ok(Some((activation, drained, reserved)))
            } else { Ok(None) },
        }
    },
{
    use crate::drained_generation::{DrainedGeneration, QuiescedGeneration, prepared_install};
    let done = QuiescedGeneration::observe(drained, Ok::<(), ()>(())).unwrap();
    let receipt = DrainedGeneration::after_viewer_check(done, lock, &[] as &[u64]).unwrap();
    let Some((route, prepared)) = receipt.prepare_current(before, activation,
        |route: u64, _: &u64| -> (out: (u64, Result<(), u8>))
            ensures out == (route, release),
        { (route, release) },
    ) else { return Ok(None); };
    let selected = prepared_install(route, prepared)?.unwrap();
    Ok(receipt.with_replacement(after, &reserved,
        |generation: &u64, replacement: &u64| -> (published: (u64, u64, u64))
            ensures published == (selected, *generation, *replacement),
        { (selected, *generation, *replacement) },
    ))
}

fn released_install_publication_uses_the_same_route(
    install: u64, required: bool, authorized: bool, current: bool,
) -> (out: Result<u64, u8>)
    ensures out == if required && !authorized { Err(1u8) }
        else if current { Ok(install) } else { Err(2u8) },
{
    crate::install_env_edit::with_route_release(required, authorized, install,
        |route: u64| -> (result: Result<u64, u8>)
            ensures result == if current { Ok(route) } else { Err(2u8) },
        { if current { Ok(route) } else { Err(2u8) } },
        || -> (error: u8) ensures error == 1u8, { 1u8 },
    )
}

enum RouteStep {
    Unexpected,
    Retired(u64),
    Cancelled(u64),
    Resumed(u64, u64),
    Published(u64, u64),
}

/// Move the routes only through the current owner, preserving both generations
/// through the native callback order.
fn guarded_replacement_handoff(
    alias: &[u8], uid: &[u8; 32], forward: Option<&[u8; 32]>, reverse: Option<&[u8]>,
    previous: u64, next: u64,
) -> (out: Result<(u64, u64, RouteStep), (u64, u64)>)
    ensures out == if (forward matches Some(f) && f@ == uid@)
        && (reverse matches Some(r) && r@ == alias@)
    { Ok((previous, next, RouteStep::Published(previous, next))) } else { Err((previous, next)) },
{
    crate::principal_binding::with_pair(alias, uid, forward, reverse, (previous, next),
        |pair: (u64, u64)| -> (handles: (u64, u64, RouteStep))
            ensures handles == (pair.0, pair.1, RouteStep::Published(pair.0, pair.1)),
        {
            crate::route_handoff::handoff(pair.0, pair.1,
                |old: &u64| -> (out: RouteStep)
                    ensures out == RouteStep::Retired(*old),
                { RouteStep::Retired(*old) },
                |old: &u64, retired: RouteStep| -> (out: RouteStep)
                    ensures out == if retired == RouteStep::Retired(*old)
                        { RouteStep::Cancelled(*old) } else { RouteStep::Unexpected },
                {
                    match retired {
                        RouteStep::Retired(id) if id == *old => RouteStep::Cancelled(*old),
                        _ => RouteStep::Unexpected,
                    }
                },
                |new: &u64, cancelled: RouteStep| -> (out: RouteStep)
                    ensures out == if cancelled == RouteStep::Cancelled(pair.0)
                        { RouteStep::Resumed(pair.0, *new) } else { RouteStep::Unexpected },
                {
                    match cancelled {
                        RouteStep::Cancelled(id) if id == pair.0 => RouteStep::Resumed(pair.0, *new),
                        _ => RouteStep::Unexpected,
                    }
                },
                |new: &u64, resumed: RouteStep| -> (out: RouteStep)
                    ensures out == if resumed == RouteStep::Resumed(pair.0, *new)
                        { RouteStep::Published(pair.0, *new) } else { RouteStep::Unexpected },
                {
                    match resumed {
                        RouteStep::Resumed(old, current) if old == pair.0 && current == *new =>
                            RouteStep::Published(pair.0, *new),
                        _ => RouteStep::Unexpected,
                    }
                },
            )
        },
    )
}

fn replacement_notification_keeps_the_installed_handle(previous: u64, installed: u64)
    -> (notified: u64)
    ensures notified == installed,
{
    let (_, installed, ()) = crate::route_handoff::handoff(previous, installed,
        |_: &u64| {},
        |_: &u64, _: ()| {},
        |_: &u64, _: ()| {},
        |_: &u64, _: ()| {},
    );
    crate::route_handoff::notify_installed(&installed,
        |handle: &u64| -> (selected: u64) ensures selected == *handle,
        { *handle },
    )
}

fn callerless_restart_invocation_keeps_its_runtime_owner(owner: Option<&u64>, default: u64)
    -> (principal: u64)
    ensures principal == match owner { Some(owner) => *owner, None => default },
{
    match crate::invocation_owner_admission::select_principal(None, owner) {
        Some(selected) => *selected,
        None => default,
    }
}

/// A caller selection and principal check admit the same principal to tracking.
fn admit_hook_caller(caller:Option<&u64>,owner:Option<&u64>,system:bool,default:u64,retired:bool)
    -> (out:Option<u64>)
    ensures ({
        let selected=if caller.is_some() {caller} else {owner};
        let principal=match selected {Some(p)=>*p,None=>default};
        out==if !retired && (system || !(owner matches Some(p) && *p!=principal)) {
            Some(principal)
        } else {None}
    }),
{
    use crate::invocation_owner_admission as admission;
    let principal=match admission::select_principal(caller,owner) {
        Some(p)=>*p,None=>default,
    };
    if !admission::allows_caller(system,owner,&principal) {return None;}
    let guard=admission::begin_tracked(Some(&()),&principal,
        |_:&(),p:&u64| -> (out:Option<u64>)
            ensures out==if retired {None} else {Some(*p)},
        {if retired {None} else {Some(*p)}})?;
    guard
}

fn restart_hook_admits_its_owner_on_the_selected_tracker(
    owner: Option<&u64>, default: u64, tracker: Option<&u64>, retired: bool,
) -> (out: Option<Option<(u64, u64)>>)
    ensures out == match tracker {
        None => Some(None),
        Some(tracker) => if retired { None }
            else { Some(Some((*tracker, match owner { Some(owner) => *owner, None => default }))) },
    },
{
    let principal = callerless_restart_invocation_keeps_its_runtime_owner(owner, default);
    crate::invocation_owner_admission::begin_tracked(tracker, &principal,
        |selected: &u64, principal: &u64| -> (guard: Option<(u64, u64)>)
            ensures guard == if retired { None } else { Some((*selected, *principal)) },
        { if retired { None } else { Some((*selected, *principal)) } },
    )
}

fn callerless_hook_profiles_the_same_owner(
    owner: Option<&u64>, default: u64, cache: Option<&u64>, available: bool, enabled: bool,
) -> (out: Result<Option<(u64, u64)>, u8>)
    ensures out == match cache {
        None => Ok(None),
        Some(cache) => if !available { Err(1u8) }
            else if !enabled { Err(2u8) }
            else { Ok(Some((*cache, match owner { Some(owner) => *owner, None => default }))) },
    },
{
    let principal = callerless_restart_invocation_keeps_its_runtime_owner(owner, default);
    crate::invocation_owner_admission::admitted_profile(cache, &principal,
        |cache: &u64, owner: &u64| -> (result: Result<(u64, u64), u8>)
            ensures result == if available { Ok((*cache, *owner)) } else { Err(1u8) },
        { if available { Ok((*cache, *owner)) } else { Err(1u8) } },
        |profile: &(u64, u64), owner: &u64| -> (result: Result<(), u8>)
            ensures result == if enabled && profile.1 == *owner { Ok(()) } else { Err(2u8) },
        { if enabled && profile.1 == *owner { Ok(()) } else { Err(2u8) } },
    )
}

fn callerless_hook_uses_its_admitted_environment_uid(
    owner: Option<&u64>, default: u64, expected: Option<[u8; 32]>,
    binding_principal: u64, binding: Option<[u8; 32]>,
) -> (out: Option<Option<[u8; 32]>>)
    ensures crate::invocation_owner_admission::environment_selection(
        expected,
        if binding_principal == match owner { Some(owner) => *owner, None => default } {
            binding
        } else { None },
        out,
    ),
{
    let principal = callerless_restart_invocation_keeps_its_runtime_owner(owner, default);
    crate::invocation_owner_admission::environment_owner(
        false, None, expected, &principal,
        |selected: &u64, uid: Option<[u8; 32]>| -> (observed: Option<[u8; 32]>)
            ensures observed == if *selected == binding_principal { binding } else { None },
        { if *selected == binding_principal { binding } else { None } },
    )
}

fn callerless_hook_reads_environment_for_admitted_uid(
    owner: Option<&u64>, expected: [u8; 32], binding_principal: u64,
    binding: Option<[u8; 32]>, backend: u64, capsule: u64,
) -> (out: Option<(u64, [u8; 32], u64)>)
    ensures out == if (owner.unwrap_or(&0u64) == &binding_principal)
        && (binding matches Some(uid) && uid@ == expected@) {
        Some((backend, binding.unwrap(), capsule))
    } else { None },
{
    let Some(uid) = callerless_hook_uses_its_admitted_environment_uid(
        owner, 0, Some(expected), binding_principal, binding,
    ) else { return None; };
    crate::invocation_owner_admission::read_environment(uid, backend, &capsule,
        |backend: u64, uid: [u8; 32], capsule: &u64| -> (request: (u64, [u8; 32], u64))
            ensures request == (backend, uid, *capsule),
        { (backend, uid, *capsule) },
    )
}

struct Observation<'a> {
    now: u64,
    principal: &'a str,
    principal_epoch: Option<u64>,
    key: &'a str,
    key_epoch: Option<u64>,
}

impl Observation<'_> {
    spec fn allows(self, b: &Lifetime<&str>) -> bool {
        &&& self.now < b.expires
        &&& !(self.principal@ == (*b.principal)@ && (self.principal_epoch matches Some(at) && b.issued <= at))
        &&& !(b.device matches Some(key) && key@ == self.key@ && (self.key_epoch matches Some(at) && b.issued <= at))
    }

    fn observe(&self, b: &Lifetime<&str>) -> (live: bool)
        ensures live == self.allows(b),
    {
        b.live(self.now,
            |subject: &&str| -> (epoch: Option<u64>)
                ensures epoch == if (*subject)@ == self.principal@ { self.principal_epoch } else { None },
            { if *subject == self.principal { self.principal_epoch } else { None } },
            |_: &&str, key: &str, issued: u64| -> (denied: bool)
                ensures denied == (key@ == self.key@ && (self.key_epoch matches Some(at) && issued <= at)),
            { match self.key_epoch {
                Some(at) => key == self.key && issued <= at,
                None => false,
            } })
    }
}

fn observed_poll<T>(bearer: &Lifetime<&str>, input: BodyStep<T>,
    first: &Observation, last: &Observation) -> (out: BodyStep<T>)
    ensures out == if !first.allows(bearer) { BodyStep::Denied } else {
        match input {
            BodyStep::Frame(frame) if last.allows(bearer) => BodyStep::Frame(frame),
            BodyStep::Frame(_) | BodyStep::Denied => BodyStep::Denied,
            BodyStep::Closed => BodyStep::Closed,
            BodyStep::Pending => BodyStep::Pending,
        }
    },
{
    frame_poll::drive(bearer,
        |b: &Lifetime<&str>| -> (live: bool) ensures live == first.allows(b), { first.observe(b) },
        || -> (polled: BodyStep<T>) ensures polled == input, { input },
        |b: &Lifetime<&str>| -> (live: bool) ensures live == last.allows(b), { last.observe(b) })
}

/// Observe the same prior bytes as the writer. On an unchanged fence the store
/// retains those bytes; the other branch models a successful CAS of the encoded epoch.
fn reopened_principal_poll<T>(alias: &str, bearer: &Lifetime<&str>, input: BodyStep<T>, requested: u64,
    previous: Option<&[u8]>, now: u64) -> (out: Result<(u64, BodyStep<T>), ()>)
    requires alias.is_ascii(), 1 <= alias@.len() <= 64,
        forall|i:int| 0 <= i < alias.spec_bytes().len() ==> crate::principal_syntax::allowed(#[trigger] alias.spec_bytes()[i]),
    ensures
        out.is_err() == (previous matches Some(raw) && raw.len() != 8),
        out matches Ok((epoch, step)) ==> step == (if now >= bearer.expires || (alias@ == (*bearer.principal)@ && bearer.issued <= epoch) { BodyStep::Denied } else { input }),
        out matches Ok((epoch, _)) ==> epoch == match previous {
            Some(raw) if vstd::bytes::spec_u64_from_le_bytes(raw@) > requested
                => vstd::bytes::spec_u64_from_le_bytes(raw@),
            _ => requested,
        },
{
    use crate::revocation_epoch::{self as epoch, Update};
    use crate::gateway_principal_key::{encode, owner, PREFIX};
    let stored_key = encode(alias);
    let record = crate::gateway_record::Record::at(stored_key.as_str());
    assert(record.namespace == "system:gateway:revocations");
    proof {
        assert(PREFIX == "principal/");
        reveal_strlit("principal/");
        vstd::string::is_ascii_concat(record.key, PREFIX, alias);
        assert(record.key@.take(PREFIX@.len() as int) =~= PREFIX@);
    }
    let recovered_owner = owner(record.key).ok_or(())?;
    assert(record.key@.skip(PREFIX@.len() as int) =~= alias@);
    assert(record.key@.skip(PREFIX@.len() as int) =~= recovered_owner@);
    let (ns, key) = record.read(|ns, key| -> (at: (&str, &str)) ensures at == (ns, key), { (ns, key) });
    assert((ns, key) == (record.namespace, record.key));
    let syntax = crate::principal_syntax::classify(recovered_owner.as_bytes());
    proof { vstd::string::is_ascii_spec_bytes(alias); }
    assert(syntax is Valid);
    let old = match previous {
        Some(bytes) => Some(epoch::decode(bytes).ok_or(())?),
        None => None,
    };
    let encoded;
    let (acknowledged, durable) = match epoch::update(old, requested) {
        Update::Keep(at) => (at, previous.ok_or(())?),
        Update::Compare(next) => {
            let (ns, key, expected, bytes) = record.replace(previous, next,
                |ns, key, expected, bytes| -> (op: (&str, &str, Option<&[u8]>, Vec<u8>))
                    ensures op == (ns, key, expected, bytes), { (ns, key, expected, bytes) });
            assert((ns, key, expected) == (record.namespace, record.key, previous));
            encoded = bytes;
            (next, encoded.as_slice())
        },
    };
    proof { vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes(); }
    let restored = epoch::decode(durable).ok_or(())?;
    assert(restored == acknowledged);
    let observation = Observation {
        now, principal: recovered_owner, principal_epoch: Some(restored), key: "", key_epoch: None,
    };
    Ok((restored, observed_poll(bearer, input, &observation, &observation)))
}

/// A successful fallback set carries MAX at the same record as the recovery
/// read. Under that storage premise every issue epoch is fenced.
fn reopened_tombstone<T>(record: &crate::gateway_record::Record, bearer: &Lifetime<&str>,
    input: BodyStep<T>, now: u64) -> (out: BodyStep<T>)
    ensures out is Denied,
{
    let (written_ns, written_key, bytes) = record.tombstone(
        |ns, key, bytes| -> (op: (&str, &str, Vec<u8>))
            ensures op == (ns, key, bytes), { (ns, key, bytes) });
    let (read_ns, read_key) = record.read(|ns, key| -> (at: (&str, &str))
        ensures at == (ns, key), { (ns, key) });
    assert((written_ns, written_key) == (read_ns, read_key));
    assert((read_ns, read_key) == (record.namespace, record.key));
    proof { vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes(); }
    let restored = crate::revocation_epoch::decode(&bytes);
    let observation = Observation {
        now, principal: *bearer.principal, principal_epoch: restored, key: "", key_epoch: None,
    };
    observed_poll(bearer, input, &observation, &observation)
}

/// Success and retry do not consume a fallback result. After a CAS error,
/// acknowledgement requires a successful tombstone, and carries its full fence.
fn principal_write_reply<E>(next: u64, cas: Result<bool, E>, set: Result<(), E>)
    -> (ack: Result<Option<u64>, (E, E)>)
    ensures ack == match cas {
        Ok(true) => Ok(Some(next)),
        Ok(false) => Ok(None),
        Err(cause) => match set {
            Ok(()) => Ok(Some(u64::MAX)),
            Err(failure) => Err((cause, failure)),
        },
    },
{
    use crate::gateway_record::{complete, finish_fallback, Completion};
    match complete(next, cas) {
        Completion::Acknowledged(at) => Ok(Some(at)),
        Completion::Retry => Ok(None),
        Completion::Fallback(cause) => match finish_fallback(set) {
            Ok(at) => Ok(Some(at)), Err(failure) => Err((cause, failure)),
        },
    }
}

/// Merge the recovered observations with live fences before authentication.
fn publish_and_check<K: Eq + std::hash::Hash>(
    live: &mut std::collections::HashMap<K,u64>, mut recovered: std::collections::HashMap<K,u64>,
    row: K, epoch: u64, bearer: &Lifetime<K>, now: u64,
) -> (allowed: bool)
    requires vstd::std_specs::hash::hash_map_inv(old(live)), vstd::std_specs::hash::hash_map_inv(&recovered),
        vstd::std_specs::hash::obeys_key_model::<K>(), vstd::laws_eq::obeys_concrete_eq::<K>(),
        bearer.device.is_none(),
    ensures forall|key:K| #[trigger] final(live)@.get(key) == crate::gateway_fences::merged(old(live)@.get(key), recovered@.insert(row,epoch).get(key)),
        old(live)@.contains_key(*bearer.principal) && bearer.issued <= old(live)@[*bearer.principal] ==> !allowed,
        allowed == (now < bearer.expires && !(final(live)@.contains_key(*bearer.principal)
            && bearer.issued <= final(live)@[*bearer.principal])),
{
    use crate::gateway_fences::{install_row, publish, lookup};
    install_row(&mut recovered, row, epoch);
    publish(live, recovered);
    assert(live@.get(*bearer.principal) == crate::gateway_fences::merged(old(live)@.get(*bearer.principal),recovered@.get(*bearer.principal)));
    bearer.live(now, |principal: &K| -> (at: Option<u64>)
        ensures at == if live@.contains_key(*principal) { Some(live@[*principal]) } else { None },
    { lookup(live,principal) }, |_: &K, _: &str, _: u64| false)
}

/// Publishing the acknowledged epoch for this signed owner refuses the
/// bearer through the production map-backed lifetime check.
fn publish_device_and_check<'a, K: Eq + std::hash::Hash>(
    live: &mut std::collections::HashMap<String,u64>,
    principals: &std::collections::HashMap<K,u64>,
    bearer: &Lifetime<'a,K>, owner: &'a str, fingerprint: &str, epoch: u64, now: u64,
) -> (allowed: bool)
    requires vstd::std_specs::hash::hash_map_inv(old(live)),
        vstd::std_specs::hash::hash_map_inv(principals),
        vstd::std_specs::hash::obeys_key_model::<K>(), vstd::laws_eq::obeys_concrete_eq::<K>(),
        bearer.device == Some(fingerprint), bearer.issued <= epoch,
    ensures !allowed,
{
    use crate::gateway_device_address::{device_address, device_rejected, fenced_at, publish_device_epoch};
    let row = device_address(owner, fingerprint);
    let ghost address = row@;
    publish_device_epoch(live,row,epoch);
    proof {
        assert(fenced_at(live,address,epoch));
        let key = choose |key: String| #[trigger] live@.contains_key(key)
            && key@ == address && epoch <= live@[key];
        assert( bearer.issued <= live@[key]);
        assert(fenced_at(live,address,bearer.issued));
        assert(device_rejected(live,owner@,fingerprint@,bearer.issued));
    }
    let spelling = |_: &'a K| -> (at: &'a str) ensures at == owner, { owner };
    let allowed = bearer.live_in_maps(now, principals, live, spelling);
    proof {
        if allowed {
            let witness = choose |at: &'a str| spelling.ensures((bearer.principal,),at)
                && !device_rejected(live,at@,fingerprint@,bearer.issued);
            assert(witness == owner);
        }
    }
    allowed
}

/// Success starts the same captured observers for the hydrated state.
fn listener_handoff<'a, S, O: Copy, E>(gateway: &'a S, observers: O, observed: Result<(), E>)
    -> (out: Result<(&'a S, O),E>)
    ensures out == match observed { Ok(()) => Ok((gateway, observers)), Err(e) => Err(e) },
{
    let (pending, requested) = crate::gateway_startup::begin(gateway,
        |state: &'a S| -> (captured: O)
            requires state == gateway,
            ensures captured == observers,
        { observers },
        |state: &'a S| -> (at: &'a S) ensures at == state, { state });
    assert(requested == gateway);
    let ready = pending.finish(observed)?;
    Ok(ready.start(
        |state: &'a S, captured: O| -> (installed: O)
            requires state == gateway, captured == observers,
            ensures installed == captured,
        { captured }
    ))
}
}

verus! {
/// A completion can release only this request's fixed empty acknowledgement.
fn self_revocation_ack(request: u64, completed: Option<u64>) -> (out: Option<(u16, usize)>)
    ensures out == if completed == Some(request) { Some((204, 0)) } else { None },
{
    crate::gateway_revocation_ack::select(&request, completed,
        |expected: &u64, actual: &u64| -> (matches: bool)
            ensures matches == (*expected == *actual),
        { *expected == *actual },
        || -> (empty: (u16, usize)) ensures empty == (204u16, 0usize) { (204, 0) })
}
}
