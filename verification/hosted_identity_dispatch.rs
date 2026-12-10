//! Compose the manifest decision and exact dispatch for every identity operation.
use crate::manifest_identity::{IdentityDispatch, IdentityEffect, IdentityOperation};
use vstd::prelude::*;

verus! {

fn selected_identity_effect(
    store: u64, effect: IdentityEffect, grants: &[String], denied: u8,
) -> (out: Result<(u64, IdentityEffect), u8>)
    ensures out == if exists|i: int| 0 <= i < grants.len()
        && effect.operation_spec().accepts(grants[i]@) {
        Ok((store, effect))
    } else {
        Err(denied)
    },
{
    let request = IdentityDispatch::new(store, effect);
    let operation = request.operation();
    let permission = if operation.permitted_by(grants) { Ok(()) } else { Err(denied) };
    request.after_check(permission,
        |selected: u64, admitted: IdentityEffect| -> (work: (u64, IdentityEffect))
            ensures work == (selected, admitted),
        { (selected, admitted) })
}

fn denied_link_does_not_dispatch(
    store: u64, platform: String, platform_user: String, user: [u8; 16],
    method: String, grants: &[String], denied: u8,
) -> (out: Result<(u64, IdentityEffect), u8>)
    requires forall|i: int| 0 <= i < grants.len()
        ==> !IdentityOperation::Link.accepts(grants[i]@),
    ensures out == Err(denied),
{
    selected_identity_effect(store, IdentityEffect::Link {
        platform, platform_user_id: platform_user, user_id: user, method,
    }, grants, denied)
}

fn new_named_user_rows(user: u128, name: u64) -> (out: (u128, (u128, u64)))
    ensures out == (user, (user, name)),
{
    crate::identity_create_commit::named_rows(
        &user, name,
        |id: &u128| -> (row: u128) ensures row == *id, { *id },
        |id: &u128, key: u64| -> (index: (u128, u64))
            ensures index == (*id, key), { (*id, key) },
        |row: u128, index: (u128,u64)| -> (batch: (u128,(u128,u64)))
            ensures batch == (row,index), { (row,index) },
    )
}

}
