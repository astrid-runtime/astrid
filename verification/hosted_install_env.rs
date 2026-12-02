//! Compose the production stage and restore selectors on one addressed value.
use crate::install_env_edit::EnvEdit;
use vstd::prelude::*;

verus! {

fn stage_then_restore<T>(previous: T, staged: T) -> (restore: (T, T))
    ensures restore == (staged, previous),
{
    let (expected, replacement) = EnvEdit::Stage.operands(previous, staged);
    EnvEdit::Restore.operands(expected, replacement)
}

}
