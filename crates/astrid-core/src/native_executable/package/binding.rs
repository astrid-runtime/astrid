//! Record a package operand only after checking the descriptor's name.

use vstd::prelude::*;

verus! {

pub(super) fn bind<T, E>(names_match: bool, selected: T, refused: E) -> (out: Result<T, E>)
    ensures out == if names_match { Ok(selected) } else { Err(refused) },
{
    if names_match {
        Ok(selected)
    } else {
        Err(refused)
    }
}

}
