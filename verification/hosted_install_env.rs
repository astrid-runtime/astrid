//! Compose the production stage and restore selectors on one addressed value.
use crate::install_env_edit::{
    Destination, EnvEdit, Recovery, admit_recovery, destination, recovery, restoration,
};
use vstd::prelude::*;

verus! {

fn stage_then_restore<K, T>(key: K, previous: T, staged: T) -> (restore: (K, T, T))
    ensures restore == (key, staged, previous),
{
    let (stage_key, expected, replacement) = EnvEdit::Stage.operands(key, previous, staged);
    EnvEdit::Restore.operands(stage_key, expected, replacement)
}

fn restore_selected_install_value(
    is_secret: bool,
    owner: u64,
    capsule: u64,
    field: u64,
    previous: Option<u64>,
    staged: Option<u64>,
) -> (restore: (Destination<u64, u64, u64>, Option<u64>, Option<u64>))
    ensures restore == (
        if is_secret { Destination::SharedSecret { capsule, field } }
        else { Destination::PrincipalText { owner, capsule, field } },
        staged,
        previous,
    ),
{
    let address = destination(is_secret, owner, capsule, field);
    let (address, expected, replacement) = EnvEdit::Stage.operands(address, previous, staged);
    EnvEdit::Restore.operands(address, expected, replacement)
}

fn recover_install_value<K, T>(
    committed: bool,
    exact_staged_value: bool,
    key: K,
    previous: T,
    staged: T,
) -> (restore: Option<(K, T, T)>)
    ensures restore == if !committed && exact_staged_value {
        Some((key, staged, previous))
    } else {
        None
    },
{
    match recovery(committed) {
        Recovery::Clear => None,
        Recovery::Inspect => restoration(exact_staged_value, key, previous, staged),
    }
}

fn prepared_recovery_refuses_a_replaced_publication<K, T>(
    prepared: bool,
    exact_publication: bool,
    key: K,
    previous: T,
    staged: T,
) -> (out: Option<Option<(K, T, T)>>)
    ensures out == if prepared {
        if exact_publication { Some(None) } else { None }
    } else { Some(Some((key, staged, previous))) },
{
    if !admit_recovery(prepared, exact_publication) {
        return None;
    }
    Some(recover_install_value(prepared, true, key, previous, staged))
}

}
