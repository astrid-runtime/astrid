//! Choose which executable source the launcher can use.

use vstd::prelude::*;

verus! {

pub(super) enum Choice<P, E> {
    Package(P),
    SearchPath,
    Missing,
    Refused(E),
}

pub(super) fn select<P, E>(observed: Result<Option<P>, E>, bare: bool) -> (choice: Choice<P, E>)
    ensures match observed {
        Ok(Some(path)) => choice == Choice::Package(path),
        Ok(None) => choice == (if bare { Choice::SearchPath } else { Choice::Missing }),
        Err(error) => choice == Choice::Refused(error),
    },
{
    match observed {
        Ok(Some(path)) => Choice::Package(path),
        Ok(None) if bare => Choice::SearchPath,
        Ok(None) => Choice::Missing,
        Err(error) => Choice::Refused(error),
    }
}

}
