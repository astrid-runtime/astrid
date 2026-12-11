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

}
