//! Custody of the selected persistent process's stdin pipe.
use vstd::prelude::*;

verus! {

/// Configure a pipe only when the request needs a prelude or retained stdin.
pub(crate) fn requires_pipe(keep:Option<bool>, prelude:bool) -> (out:bool)
    ensures out == (keep == Some(true) || prelude),
{
    matches!(keep, Some(true)) || prelude
}

/// Retention grants access to the original pipe only on explicit opt-in.
pub(crate) fn retain_pipe<P>(keep:Option<bool>, pipe:Option<P>) -> (out:Option<P>)
    ensures out == if keep == Some(true) { pipe } else { None },
{
    if matches!(keep, Some(true)) { pipe } else { None }
}

/// Resolve the exact caller-owned row only for a payload within the write limit.
pub(super) fn admit_write<'a, Principal, Row, E, Resolve, TooLarge>(
    id: &str, principal: &Principal, capsule: &str, bytes: &'a [u8], limit: usize,
    resolve: Resolve, too_large: TooLarge,
) -> (out: Result<(Row, &'a [u8]), E>)
    where Resolve: FnOnce(&str, &Principal, &str) -> Result<Row, E>, TooLarge: FnOnce() -> E,
    requires bytes.len() <= limit ==> resolve.requires((id, principal, capsule)),
        bytes.len() > limit ==> too_large.requires(()),
    ensures match out {
        Ok((row, payload)) => bytes.len() <= limit && payload == bytes
            && resolve.ensures((id, principal, capsule), Ok(row)),
        Err(error) => if bytes.len() > limit { too_large.ensures((), error) }
            else { resolve.ensures((id, principal, capsule), Err(error)) },
    },
{
    if bytes.len() > limit {
        return Err(too_large());
    }
    let row = resolve(id, principal, capsule)?;
    Ok((row, bytes))
}

/// Restore the exact checked-out pipe only on successful native write completion.
pub(super) fn complete_write<P, E>(
    slot: &mut Stdin<P>, pipe: P, written: Result<(), E>, bytes: &[u8],
) -> (out: Result<usize, E>)
    ensures out == match written { Ok(()) => Ok(bytes.len()), Err(error) => Err(error) },
        *final(slot) == if written.is_ok() && *old(slot) is Writing {
            Stdin::Idle(pipe)
        } else {
            Stdin::Closed
        },
{
    slot.finish(pipe, written.is_ok());
    match written { Ok(()) => Ok(bytes.len()), Err(error) => Err(error) }
}

/// Close the selected slot before disposing of the cancelled writer's pipe.
pub(super) fn cancel_checkout<Row, Pipe, Close, Dispose>(
    row: &Row, pipe: Option<Pipe>, close: Close, dispose: Dispose,
)
    where Close: FnOnce(&Row), Dispose: FnOnce(Pipe),
    requires pipe.is_some() ==> close.requires((row,)),
        pipe matches Some(checked_out) ==> dispose.requires((checked_out,)),
    ensures pipe matches Some(checked_out) ==>
        close.ensures((row,), ()) && dispose.ensures((checked_out,), ()),
{
    if let Some(checked_out) = pipe {
        close(row);
        dispose(checked_out);
    }
}

pub(super) enum Stdin<P> {
    Closed,
    Idle(P),
    Writing,
}

impl<P> Stdin<P> {
    pub(super) fn new(pipe: Option<P>) -> (out: Self)
        ensures out == match pipe { Some(pipe) => Self::Idle(pipe), None => Self::Closed },
    {
        match pipe {
            Some(pipe) => Self::Idle(pipe),
            None => Self::Closed,
        }
    }

    pub(super) fn is_open(&self) -> (open: bool)
        ensures open == !(*self is Closed),
    {
        !matches!(self, Self::Closed)
    }

    pub(super) fn checkout(&mut self) -> (pipe: Option<P>)
        ensures match *old(self) {
            Self::Idle(selected) => pipe == Some(selected) && *final(self) == Self::Writing,
            _ => pipe.is_none() && *final(self) == *old(self),
        },
    {
        if !matches!(&*self, Self::Idle(_)) {
            return None;
        }
        let mut previous = Self::Writing;
        std::mem::swap(self, &mut previous);
        match previous {
            Self::Idle(pipe) => Some(pipe),
            _ => None,
        }
    }

    /// A successful writer can restore its pipe only while it owns the slot.
    pub(super) fn finish(&mut self, pipe: P, written: bool)
        ensures *final(self) == if written && *old(self) is Writing {
            Self::Idle(pipe)
        } else {
            Self::Closed
        },
    {
        *self = if written && matches!(&*self, Self::Writing) {
            Self::Idle(pipe)
        } else {
            Self::Closed
        };
    }

    pub(super) fn close(&mut self)
        ensures *final(self) == Self::Closed,
    {
        *self = Self::Closed;
    }
}

}
