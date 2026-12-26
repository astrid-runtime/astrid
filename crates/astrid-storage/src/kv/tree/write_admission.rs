//! Bind the admitted operation to the worker that owns its permit.

use vstd::prelude::*;

verus! {
pub(super) fn run<Permit, Command, Output, Write: FnOnce(Command) -> Output>(
    permit: Option<Permit>,
    command: Command,
    write: Write,
) -> (out: Option<Output>)
    requires permit.is_some() ==> write.requires((command,)),
    ensures
        permit.is_none() ==> out.is_none(),
        permit.is_some() ==> (out matches Some(result) && write.ensures((command,), result)),
{
    if let Some(_permit) = permit {
        return Some(write(command));
    }
    None
}
}
