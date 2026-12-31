//! Select the exact expected and replacement operands for an install KV edit.
use vstd::prelude::*;

verus! {

// Install-time text belongs to the selected principal. A site secret has
// no principal namespace and cannot inherit an installation target's UID.
pub(super) enum Destination<Owner, Capsule, Field> {
    PrincipalText { owner: Owner, capsule: Capsule, field: Field },
    SharedSecret { capsule: Capsule, field: Field },
}

pub(super) fn destination<Owner, Capsule, Field>(
    is_secret: bool,
    owner: Owner,
    capsule: Capsule,
    field: Field,
) -> (out: Destination<Owner, Capsule, Field>)
    ensures
        out == if is_secret {
            Destination::<Owner, Capsule, Field>::SharedSecret { capsule, field }
        } else {
            Destination::<Owner, Capsule, Field>::PrincipalText { owner, capsule, field }
        },
{
    if is_secret {
        Destination::SharedSecret { capsule, field }
    } else {
        Destination::PrincipalText { owner, capsule, field }
    }
}

#[derive(Clone, Copy)]
pub(super) enum EnvEdit {
    Stage,
    Restore,
}

impl EnvEdit {
    pub(super) fn operands<K, T>(self, key: K, previous: T, staged: T) -> (values: (K, T, T))
        ensures
            self is Stage ==> values == (key, previous, staged),
            self is Restore ==> values == (key, staged, previous),
    {
        match self {
            Self::Stage => (key, previous, staged),
            Self::Restore => (key, staged, previous),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Recovery {
    Clear,
    Inspect,
}

pub(super) enum DecisionReadback {
    Adopt,
    Previous,
    Refuse,
}

pub(super) fn resolve_decision(exact_previous: bool, exact_candidate: bool) -> (out: DecisionReadback)
    ensures
        (out is Adopt) == exact_candidate,
        (out is Previous) == (!exact_candidate && exact_previous),
        (out is Refuse) == (!exact_candidate && !exact_previous),
{
    if exact_candidate { DecisionReadback::Adopt }
    else if exact_previous { DecisionReadback::Previous }
    else { DecisionReadback::Refuse }
}

pub(crate) fn route_release_allowed(required: bool, authorized: bool) -> (allowed: bool)
    ensures allowed == (!required || authorized),
{
    !required || authorized
}

/// Execute the guarded publication with its original route after release admission.
pub(crate) fn with_route_release<A, T, E, Publish, Refuse>(
    required: bool, authorized: bool, route: A, publish: Publish, refuse: Refuse,
) -> (out: Result<T, E>)
    where Publish: FnOnce(A) -> Result<T, E>, Refuse: FnOnce() -> E,
    requires
        (!required || authorized) ==> publish.requires((route,)),
        required && !authorized ==> refuse.requires(()),
    ensures if !required || authorized { publish.ensures((route,), out) }
        else { out matches Err(error) && refuse.ensures((), error) },
{
    if route_release_allowed(required, authorized) { publish(route) }
    else { Err(refuse()) }
}

pub(super) enum BootAction {
    Finish,
    Compensate,
    Refuse,
}

pub(super) fn boot_action(receipt: bool, authorized: Option<bool>, exact: bool) -> (out: BootAction)
    ensures
        (out is Refuse) == (if receipt { !exact || authorized.is_none() } else { authorized == Some(true) }),
        (out is Compensate) == (receipt && exact && authorized == Some(false)),
{
    if receipt {
        if !exact || authorized.is_none() {
            BootAction::Refuse
        } else if authorized == Some(false) {
            BootAction::Compensate
        } else {
            BootAction::Finish
        }
    } else if authorized == Some(true) {
        BootAction::Refuse
    } else {
        BootAction::Finish
    }
}

pub(super) fn recovery(committed: bool) -> (out: Recovery)
    ensures (out is Clear) == committed,
{
    if committed { Recovery::Clear } else { Recovery::Inspect }
}

pub(super) fn restoration<K, T>(
    current_matches_staged: bool,
    key: K,
    previous: T,
    staged: T,
) -> (out: Option<(K, T, T)>)
    ensures out == if current_matches_staged { Some((key, staged, previous)) } else { None },
{
    if current_matches_staged { Some(EnvEdit::Restore.operands(key, previous, staged)) } else { None }
}

}
