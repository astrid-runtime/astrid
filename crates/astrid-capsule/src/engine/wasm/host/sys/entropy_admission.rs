//! Public ambient entropy has a fixed per-call allocation bound.

use vstd::prelude::*;

verus! {
/// Select the exact guest-visible allocation length before calling the OS CSPRNG.
/// This does not prove the OS primitive or total repeated-call resource use.
pub(super) fn random_length(requested: u64) -> (out: Option<usize>)
    ensures match out {
        Some(length) => requested <= 4096 && length as int == requested as int && length <= 4096,
        None => requested > 4096,
    },
{
    if requested > 4096 {
        None
    } else {
        Some(requested as usize)
    }
}

/// Pass the selected allocation size to the native entropy adapter exactly once.
pub(super) fn admitted_random<T, E, Generate>(
    requested: u64, too_large: E, generate: Generate,
) -> (result: Result<T, E>)
    where Generate: FnOnce(usize) -> Result<T, E>,
    requires forall|length: usize| requested <= 4096 && length as int == requested as int
        ==> generate.requires((length,)),
    ensures
        requested > 4096 ==> result == Err(too_large),
        requested <= 4096 ==> generate.ensures((requested as usize,), result),
{
    match random_length(requested) {
        None => Err(too_large),
        Some(length) => generate(length),
    }
}


/// Return the successful fill's exact buffer, after checking its length.
pub(super) fn fill_random<E, Fill, Invalid>(length: usize, invalid_fill: Invalid, fill: Fill)
    -> (result: Result<Vec<u8>, E>)
    where Fill: FnOnce(Vec<u8>) -> Result<Vec<u8>, E>, Invalid: FnOnce() -> E,
    requires forall|buffer: Vec<u8>| buffer@ == Seq::new(length as nat, |_: int| 0u8)
            ==> fill.requires((buffer,)),
        invalid_fill.requires(()),
    ensures exists|buffer: Vec<u8>, observation: Result<Vec<u8>, E>|
        buffer@ == Seq::new(length as nat, |_: int| 0u8)
        && #[trigger] fill.ensures((buffer,), observation)
        && match observation {
            Err(error) => result == Err(error),
            Ok(bytes) if bytes@.len() == length => result == Ok(bytes),
            Ok(_) => result matches Err(error) && invalid_fill.ensures((), error),
        },
{
    let buffer = vec![0u8; length];
    let buffer = fill(buffer)?;
    if buffer.len() != length { return Err(invalid_fill()); }
    Ok(buffer)
}

}
