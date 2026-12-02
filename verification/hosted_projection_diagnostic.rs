//! Consume the actual directory binding with the diagnostic worker's operands.
use vstd::prelude::*;

verus! {

fn authorized_catalog_read<P, R, F: FnOnce(([u8; 32], P)) -> R>(
    alias: &[u8],
    owner: &[u8; 32],
    forward: Option<&[u8; 32]>,
    reverse: Option<&[u8]>,
    policy: P,
    read: F,
) -> (result: Result<R, ([u8; 32], P)>)
    requires read.requires(((*owner, policy),)),
    ensures
        if (forward matches Some(uid) && uid@ == owner@)
            && (reverse matches Some(current) && current@ == alias@) {
            result matches Ok(report) && read.ensures(((*owner, policy),), report)
        } else {
            result == Err((*owner, policy))
        },
{
    crate::principal_binding::with_pair(alias, owner, forward, reverse, (*owner, policy), read)
}

}
