//! Select exactly the recorded entry and its retained current generation.
use vstd::prelude::*;

verus! {

/// A catalogued staging name is still durable content and cannot be removed.
pub(super) fn staging_cleanup_operand<T>(operand: T, catalogued: bool)
    -> (selected: Option<T>)
    ensures selected == if catalogued { None } else { Some(operand) },
{
    if catalogued { None } else { Some(operand) }
}

/// Only a matching native identity releases an operand for directory removal.
#[cfg(any(unix, windows, verus_keep_ghost))]
pub(super) fn directory_operand<T>(operand: T, matches_record: bool) -> (selected: Option<T>)
    ensures selected == if matches_record { Some(operand) } else { None },
{
    if matches_record { Some(operand) } else { None }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    ReplaceFile,
    CreateDirectory,
    RemoveFile,
    RemoveDirectory,
}

pub(super) enum Recovery<P,F> {
    Unchanged,
    RestoreFile(P,F),
    EnsureDirectory(P,F),
    RemoveFile(P),
    RemoveDirectory(P),
    Unexpected,
}

impl<P, F> Recovery<P, F> {
    /// Unexpected catalog state must retain the intent and perform no repair.
    /// An unchanged edit clears its intent without replacing the active receipt.
    pub(super) fn requires_receipt(&self) -> (decision: Option<bool>)
        ensures decision == match self {
            Self::Unexpected => None,
            Self::Unchanged => Some(false),
            _ => Some(true),
        },
    {
        match self {
            Self::Unexpected => None,
            Self::Unchanged => Some(false),
            _ => Some(true),
        }
    }
}

pub(super) fn select<P,F>(target:P,mode:Mode,previous:Option<[u8;32]>,current:Option<([u8;32],F)>)
    -> (result:Recovery<P,F>)
    ensures match result {
        Recovery::Unchanged => match current {
            None => previous.is_none(),
            Some((id,_)) => previous == Some(id),
        },
        Recovery::RestoreFile(path,file) => mode == Mode::ReplaceFile && path == target &&
            (current matches Some((id,value)) && previous != Some(id) && file == value),
        Recovery::EnsureDirectory(path,file) => mode == Mode::CreateDirectory && path == target &&
            previous.is_none() && (current matches Some((_,value)) && file == value),
        Recovery::RemoveFile(path) => mode == Mode::RemoveFile && path == target &&
            previous.is_some() && current.is_none(),
        Recovery::RemoveDirectory(path) => mode == Mode::RemoveDirectory && path == target &&
            previous.is_some() && current.is_none(),
        Recovery::Unexpected => true,
    },
{
    match current {
        None => match previous {
            None => Recovery::Unchanged,
            Some(_) => match mode {
                Mode::RemoveFile => Recovery::RemoveFile(target),
                Mode::RemoveDirectory => Recovery::RemoveDirectory(target),
                _ => Recovery::Unexpected,
            }
        },
        Some((id,file)) => match previous {
            None => match mode {
                Mode::ReplaceFile => Recovery::RestoreFile(target,file),
                Mode::CreateDirectory => Recovery::EnsureDirectory(target,file),
                Mode::RemoveFile | Mode::RemoveDirectory => Recovery::Unexpected,
            },
            Some(old) => {
                if old.as_slice() == id.as_slice() {
                    assert(old =~= id);
                    Recovery::Unchanged
                } else {
                    assert(old != id);
                    match mode {
                        Mode::ReplaceFile => Recovery::RestoreFile(target,file),
                        _ => Recovery::Unexpected,
                    }
                }
            },
        }
    }
}

}
