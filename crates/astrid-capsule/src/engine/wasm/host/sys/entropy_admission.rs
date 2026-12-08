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


/// Fill only the selected buffer and disclose it only after successful fill.
pub(super) fn fill_random<E, Fill, Invalid>(length: usize, invalid_fill: Invalid, fill: Fill)
    -> (result: Result<Vec<u8>, E>)
    where Fill: FnOnce(&mut [u8]) -> Result<(), E>, Invalid: FnOnce() -> E,
    requires invalid_fill.requires(()),
        forall|buffer: &mut [u8]| buffer@.len() == length ==> fill.requires((buffer,)),
    ensures result matches Ok(bytes) ==> bytes@.len() == length,
{
    let mut buffer = vec![0u8; length];
    fill(buffer.as_mut_slice())?;
    if buffer.len() != length { return Err(invalid_fill()); }
    Ok(buffer)
}

}
