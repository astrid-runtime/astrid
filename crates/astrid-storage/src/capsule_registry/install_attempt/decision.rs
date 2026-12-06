//! Decide whether an exact, owner-scoped install publication may be recovered.
use vstd::prelude::*;

verus! {

pub(super) fn prior_file_count<T>(prior: &[Option<T>; 4]) -> (count: Option<u8>)
    ensures count == if prior[0].is_none() && prior[1].is_none() && prior[2].is_none() && prior[3].is_none() {
        Some(0u8)
    } else if prior[0].is_some() && prior[1].is_some() && prior[2].is_some() {
        if prior[3].is_some() { Some(4u8) } else { Some(3u8) }
    } else {
        None
    },
{
    match prior {
        [None, None, None, None] => Some(0),
        [Some(_), Some(_), Some(_), None] => Some(3),
        [Some(_), Some(_), Some(_), Some(_)] => Some(4),
        _ => None,
    }
}

pub(super) enum AttemptAction {
    Nothing,
    Refuse,
    Restore,
    Forget,
}

pub(super) fn recover_action(ours: bool, retained: bool, released: bool) -> (out: AttemptAction)
    ensures
        (out is Restore) == (ours && retained && !released),
        (out is Forget) == (ours && retained && released),
        (out is Refuse) == (!ours && retained || ours && !retained && !released),
{
    if retained {
        if !ours { AttemptAction::Refuse }
        else if released { AttemptAction::Forget }
        else { AttemptAction::Restore }
    } else if ours && !released {
        AttemptAction::Refuse
    } else {
        AttemptAction::Nothing
    }
}

}
