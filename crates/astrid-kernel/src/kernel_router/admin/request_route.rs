//! Dispatch only a request whose operation matches the exact subscribed topic.
use vstd::prelude::*;

verus! {

pub(super) fn select<T>(actual: &str, expected: &str, request: T) -> (out: Result<T, T>)
    ensures out == if actual@ == expected@ { Ok(request) } else { Err(request) },
{
    if actual == expected { Ok(request) } else { Err(request) }
}

}
