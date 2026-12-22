//! Show that cache invalidation cuts off the in-flight load for the same caller.

use super::{profile_policy_snapshot, restart_begin_profile_load, restart_publish_loaded_profile};
use std::collections::BTreeMap;
use vstd::prelude::*;
use vstd::std_specs::btree::btree_map_inv;

verus! {

/// Invalidation removes both caller rows and leaves every other caller intact.
fn invalidate_then_refuse_load(
    profiles:BTreeMap<u64,u64>, loads:BTreeMap<u64,u64>, caller:u64, ticket:u64, loaded:u64,
) -> (out:(BTreeMap<u64,u64>,BTreeMap<u64,u64>,Option<u64>))
    requires btree_map_inv(&profiles), btree_map_inv(&loads),
        vstd::laws_cmp::obeys_cmp::<u64>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
    ensures btree_map_inv(&out.0), btree_map_inv(&out.1),
        out.0@ == profiles@.remove(caller), out.1@ == loads@.remove(caller),
        out.2.is_none(),
{
    let ghost before_profiles = profiles@;
    let ghost before_loads = loads@;
    let (profiles,loads) = profile_policy_snapshot::invalidate_profile(
        (profiles,loads),&caller,
        |held:(BTreeMap<u64,u64>,BTreeMap<u64,u64>), alias:&u64|
            -> (next:(BTreeMap<u64,u64>,BTreeMap<u64,u64>))
            requires btree_map_inv(&held.0), btree_map_inv(&held.1), *alias == caller,
                held.0@ == before_profiles, held.1@ == before_loads,
            ensures btree_map_inv(&next.0), btree_map_inv(&next.1),
                next.0@ == before_profiles.remove(caller), next.1@ == before_loads,
        {
            let (mut profiles,loads) = held;
            profiles.remove(alias);
            (profiles,loads)
        },
        |held:(BTreeMap<u64,u64>,BTreeMap<u64,u64>), alias:&u64|
            -> (next:(BTreeMap<u64,u64>,BTreeMap<u64,u64>))
            requires btree_map_inv(&held.0), btree_map_inv(&held.1), *alias == caller,
                held.0@ == before_profiles.remove(caller), held.1@ == before_loads,
            ensures btree_map_inv(&next.0), btree_map_inv(&next.1),
                next.0@ == before_profiles.remove(caller), next.1@ == before_loads.remove(caller),
        {
            let (profiles,mut loads) = held;
            loads.remove(alias);
            (profiles,loads)
        },
        Ghost(|held:(BTreeMap<u64,u64>,BTreeMap<u64,u64>)| btree_map_inv(&held.0)
            && btree_map_inv(&held.1) && held.0@ == before_profiles.remove(caller)
            && held.1@ == before_loads),
        Ghost(|held:(BTreeMap<u64,u64>,BTreeMap<u64,u64>)| btree_map_inv(&held.0)
            && btree_map_inv(&held.1) && held.0@ == before_profiles.remove(caller)
            && held.1@ == before_loads.remove(caller)),
    );
    let refused = restart_publish_loaded_profile(&profiles,&loads,caller,ticket,loaded);
    (profiles,loads,refused)
}

/// A fresh allocation for the same alias cannot revive the retained ticket.
/// The allocator supplies a distinct identity while the old ticket is held.
fn replace_invalidated_load(
    profiles:BTreeMap<u64,u64>, loads:BTreeMap<u64,u64>, caller:u64,
    retired:u64, allocated:u64, old_profile:u64, new_profile:u64,
) -> (out:(Option<u64>,Option<u64>))
    requires btree_map_inv(&profiles), btree_map_inv(&loads),
        vstd::laws_cmp::obeys_cmp::<u64>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        loads@.get(caller) == Some(retired), retired != allocated,
    ensures out == (None,Some(new_profile)),
{
    let (profiles,mut loads,_) =
        invalidate_then_refuse_load(profiles,loads,caller,retired,old_profile);
    let replacement = restart_begin_profile_load(&loads,caller,allocated);
    loads.insert(caller,replacement);
    let stale = restart_publish_loaded_profile(&profiles,&loads,caller,retired,old_profile);
    let current = restart_publish_loaded_profile(&profiles,&loads,caller,replacement,new_profile);
    (stale,current)
}

/// The caller-keyed reader reports a missing profile as an error, except
/// for the explicit compatibility identity. Other read errors still fail.
pub(super) fn restart_read_profile<P:Copy>(
    caller:u64, default_caller:u64, persisted:Result<Option<P>,u8>,
    fallback:P, missing:u8,
) -> (out:Result<P,u8>)
    ensures out == match persisted {
        Ok(Some(profile)) => Ok(profile),
        Ok(None) => if caller == default_caller { Ok(fallback) } else { Err(missing) },
        Err(error) => Err(error),
    },
{
    profile_policy_snapshot::read_profile_for(
        &caller,
        |alias:&u64| -> (is_default:bool)
            requires *alias == caller,
            ensures is_default == (caller == default_caller),
        { *alias == default_caller },
        |_:&u64| -> (loaded:Result<P,u8>)
            requires caller == default_caller,
            ensures loaded == match persisted {
                Ok(Some(profile)) => Ok(profile),
                Ok(None) => Ok(fallback),
                Err(error) => Err(error),
            },
        {
            match persisted {
                Ok(Some(profile)) => Ok(profile),
                Ok(None) => Ok(fallback),
                Err(error) => Err(error),
            }
        },
        |_:&u64| -> (loaded:Result<P,u8>)
            requires caller != default_caller,
            ensures loaded == match persisted {
                Ok(Some(profile)) => Ok(profile),
                Ok(None) => Err(missing),
                Err(error) => Err(error),
            },
        {
            match persisted {
                Ok(Some(profile)) => Ok(profile),
                Ok(None) => Err(missing),
                Err(error) => Err(error),
            }
        },
        Ghost(caller == default_caller),
        Ghost(|loaded:Result<P,u8>| loaded == match persisted {
            Ok(Some(profile)) => Ok(profile),
            Ok(None) => if caller == default_caller { Ok(fallback) } else { Err(missing) },
            Err(error) => Err(error),
        }),
    )
}

}
