//! Compose retirement selection, the scoped fence and the request marker.
use std::{collections::HashMap, hash::BuildHasher};
use vstd::prelude::*;
use vstd::std_specs::hash::{builds_valid_hashers, hash_map_inv};

use crate::gateway_device_address::{DEVICE_OWNER_PREFIX, fenced_at, rejects_owned_device_bearer};
use crate::gateway_revocation_ack::{
    CallerBinding, RetiredBinding, Retirement, matches_retirement,
};

verus! {

fn retirement_marker_requires_scoped_fence<S: BuildHasher>(
    request: u64, owner: &str, route_key: &str, retired_key: &str,
    caller: &CallerBinding, retired: Option<RetiredBinding>,
    issued: u64, live: &HashMap<String, u64, S>, publish_ok: bool,
) -> (marker: Option<u64>)
    requires hash_map_inv(live), builds_valid_hashers::<S>(),
    ensures marker == if retired_key@ == route_key@ && caller.same_owner
        && (caller.key matches Some(key) && key@ == route_key@)
        && (retired matches Some(receipt) && receipt.alias@ == owner@
            && receipt.generation == caller.generation
            && (caller.uid matches Some(uid) ==> uid@ == receipt.uid@))
        && publish_ok
        && fenced_at(live, DEVICE_OWNER_PREFIX@ + owner@ + "/"@ + route_key@, issued)
    { Some(request) } else { None },
{
    let bound = Retirement::bind(
        request, (&owner, route_key), owner, caller, retired_key, retired,
    )?;
    let (actual_owner, actual_key) = bound.target();
    let fenced = if publish_ok && (!bound.needs_self_ack()
        || rejects_owned_device_bearer(live, *actual_owner, actual_key, issued))
    { Ok(()) } else { Err(()) };
    match bound.finish(fenced) {
        Ok(marker) => marker,
        Err(_) => None,
    }
}

fn standalone_cutoff_requires_matching_retirement(
    owner: &str, key: &str, echoed: &str, caller: &CallerBinding, retired: Option<RetiredBinding>,
    now: Option<u64>, issued: u64,
) -> (cutoff: Option<u64>)
    ensures cutoff == if key@ == echoed@ {
        Some(match now {
            None => u64::MAX,
            Some(clock) => if matches_retirement(caller, owner, key, retired) && issued > clock {
                issued
            } else {
                clock
            },
        })
    } else { None },
{
    let bound = Retirement::bind((), (&owner, key), owner, caller, echoed, retired)?;
    Some(bound.standalone_cutoff(now, issued))
}

}
