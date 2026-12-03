//! Connect the observed profile disposition with one exact environment undo.
use crate::profile_inheritance_recovery::{Recovery, select, undo_value};
use vstd::prelude::*;

verus! {

fn recover_field<K, V>(
    owner_present: bool,
    before: bool,
    after: bool,
    key: K,
    current: Option<V>,
    staged_equal: bool,
) -> (out: Option<(K, V)>)
    ensures out == if (!owner_present || (before && !after)) && staged_equal {
        match current { Some(value) => Some((key, value)), None => None }
    } else { None },
{
    if let Recovery::Undo = select(owner_present, before, after) {
        undo_value(key, current, staged_equal)
    } else {
        None
    }
}

}
