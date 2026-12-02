//! Compose the production stage and restore selectors on one addressed value.
use crate::install_env_edit::EnvEdit;
use vstd::prelude::*;

verus! {

fn stage_then_restore<K, T>(key: K, previous: T, staged: T) -> (restore: (K, T, T))
    ensures restore == (key, staged, previous),
{
    let (stage_key, expected, replacement) = EnvEdit::Stage.operands(key, previous, staged);
    EnvEdit::Restore.operands(stage_key, expected, replacement)
}

}
