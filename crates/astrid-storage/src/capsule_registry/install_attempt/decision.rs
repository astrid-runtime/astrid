//! Decide whether an exact, owner-scoped install publication may be recovered.
use vstd::prelude::*;

verus! {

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
