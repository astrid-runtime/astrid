//! Independent consumer of the native sandbox command payload contract.
use crate::command_payload::{self, CommandSink, Payload};
use vstd::prelude::*;

verus! {

fn require_native_payload<'a, A: ?Sized, D: ?Sized, S: CommandSink<'a, A, D>>(
    outer: &mut S, inner: &Payload<'a, A, D>,
)
    ensures
        final(outer).argv() == old(outer).argv().push(inner.program) + inner.args@,
        final(outer).environment() == old(outer).environment() + inner.environment@,
        inner.directory.is_some() ==> final(outer).directory() == inner.directory,
{
    command_payload::append_payload(outer, inner)
}

}
