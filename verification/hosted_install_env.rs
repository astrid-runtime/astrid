//! Compose the production stage and restore selectors on one addressed value.
use crate::install_attempt_decision::{AttemptAction, recover_action};
use crate::install_env_edit::{
    BootAction, Destination, EnvEdit, Recovery, boot_action, destination, recovery, restoration,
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

fn decide_boot_install_restore<K, T>(
    receipt: bool,
    authorized: Option<bool>,
    exact_publication: bool,
    key: K,
    previous: T,
    staged: T,
) -> (out: Option<Option<(K, T, T)>>)
    ensures out == if receipt && (!exact_publication || authorized.is_none())
                      || !receipt && authorized == Some(true) {
        None
    } else if authorized == Some(true) {
        Some(None)
    } else { Some(Some((key, staged, previous))) },
{
    match boot_action(receipt, authorized, exact_publication) {
        BootAction::Refuse => None,
        BootAction::Compensate => Some(recover_install_value(false, true, key, previous, staged)),
        BootAction::Finish => Some(recover_install_value(authorized == Some(true), true, key, previous, staged)),
    }
}

fn decide_catalogue_and_environment_recovery(
    receipt: bool,
    authorized: Option<bool>,
    exact_publication: bool,
    our_attempt: bool,
    retained: bool,
) -> (out: Option<(bool, bool)>)
    ensures
        (!our_attempt && retained) ==> out is None,
        match out {
            Some((restore_package, restore_env)) =>
                restore_package == (our_attempt && retained && authorized != Some(true))
                    && restore_env == (authorized != Some(true)),
            None => true,
        },
{
    match boot_action(receipt, authorized, exact_publication) {
        BootAction::Refuse => None,
        BootAction::Compensate | BootAction::Finish => {
            let released = authorized == Some(true);
            match recover_action(our_attempt, retained, released) {
                AttemptAction::Refuse => None,
                AttemptAction::Restore => Some((true, !released)),
                AttemptAction::Nothing | AttemptAction::Forget => Some((false, !released)),
            }
        }
    }
}

}
