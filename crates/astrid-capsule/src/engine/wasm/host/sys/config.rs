//! Select the declared configuration source for a guest key.
use vstd::prelude::*;

verus! {

pub(super) fn config_value<K: Copy, T, Secret, Overlay, Default>(
    key: K, secret: bool, read_secret: Secret, read_overlay: Overlay, read_default: Default,
) -> (out: Option<T>)
    where Secret: FnOnce(K) -> Option<T>, Overlay: FnOnce(K) -> Option<T>,
          Default: FnOnce(K) -> Option<T>,
    requires read_secret.requires((key,)), read_overlay.requires((key,)), read_default.requires((key,)),
    ensures if secret {
        read_secret.ensures((key,), out)
    } else {
        (out.is_some() && read_overlay.ensures((key,), out)) ||
        (read_overlay.ensures((key,), None) && read_default.ensures((key,), out))
    },
{
    if secret {
        read_secret(key)
    } else {
        match read_overlay(key) {
            Some(value) => Some(value),
            None => read_default(key),
        }
    }
}

/// Register the exact disclosed secret with the audit redaction adapter.
pub(super) fn note_disclosure<T, R, Note>(
    secret: bool, value: &Option<T>, note: Note,
) -> (receipt: Option<R>)
    where Note: FnOnce(&T) -> R,
    requires forall|disclosed: &T| secret && value == &Some(*disclosed)
        ==> note.requires((disclosed,)),
    ensures match (secret, value) {
        (true, Some(disclosed)) => receipt matches Some(recorded)
            && note.ensures((disclosed,), recorded),
        _ => receipt.is_none(),
    },
{
    match (secret, value) {
        (true, Some(disclosed)) => Some(note(disclosed)),
        _ => None,
    }
}

/// Read the same key in capsule system scope only after the principal adapter returns no value.
pub(super) fn secret_in_scope<K: Copy, T, Principal, System>(
    key: K, principal: Principal, system: System,
) -> (out: Option<T>)
    where Principal: FnOnce(K) -> Option<T>, System: FnOnce(K) -> Option<T>,
    requires principal.requires((key,)), system.requires((key,)),
    ensures (out.is_some() && principal.ensures((key,), out))
        || (principal.ensures((key,), None) && system.ensures((key,), out)),
{
    match principal(key) {
        Some(value) => Some(value),
        None => system(key),
    }
}

}
