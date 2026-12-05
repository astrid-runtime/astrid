//! Guest audit queue admission composes the alias scope and the UID guard.
use crate::route_scope::{Scope, accepts_audit};
use vstd::prelude::*;

verus! {

fn self_audit_admission(
    subscriber: &[u8],
    publisher: Option<&[u8]>,
    authenticated: bool,
    owner: Option<&[u8; 32]>,
    actor: Option<&[u8; 32]>,
) -> (admitted: bool)
    ensures admitted == (
        authenticated
        && (publisher matches Some(alias) && alias@ == subscriber@)
        && (owner matches Some(expected) && (actor matches Some(actual) && expected@ == actual@))
    ),
{
    // Runtime routes also allow system messages in the general IPC scope.
    // A hosted self-only audit record must nevertheless have a named actor.
    publisher.is_some()
        && Scope::PrincipalOrSystem(subscriber).accepts(publisher)
        && accepts_audit(authenticated, false, owner, actor)
}

}
