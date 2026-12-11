//! Select and decode the root sampled for the requested owner.
use vstd::prelude::*;

verus! {

pub(super) open spec fn captured<P, M, R, H, E, Pin, Sample, Empty, Decode>(
    owner: P, pin: Pin, sample: Sample, empty: Empty, decode: Decode, out: Result<H, E>,
) -> bool
    where Pin: FnOnce(&P) -> M, Sample: FnOnce(&P) -> Result<Option<R>, E>,
        Empty: FnOnce(P) -> H, Decode: FnOnce(P, R, M) -> Result<H, E>,
{
    (exists|error: E| #[trigger] sample.ensures((&owner,), Err(error)) && out == Err(error))
    || (exists|header: H| #[trigger] sample.ensures((&owner,), Ok(None))
        && #[trigger] empty.ensures((owner,), header) && out == Ok(header))
    || (exists|root: R, memo: M| #[trigger] sample.ensures((&owner,), Ok(Some(root)))
        && #[trigger] pin.ensures((&owner,), memo) && #[trigger] decode.ensures((owner, root, memo), out))
}

/// Pin the owner's memo before sampling, then use exactly that sample for decoding.
pub(super) fn read<P, M, R, H, E, Pin, Sample, Empty, Decode>(
    owner: P, pin: Pin, sample: Sample, empty: Empty, decode: Decode,
) -> (out: Result<H, E>)
    where Pin: FnOnce(&P) -> M, Sample: FnOnce(&P) -> Result<Option<R>, E>,
        Empty: FnOnce(P) -> H, Decode: FnOnce(P, R, M) -> Result<H, E>,
    requires pin.requires((&owner,)), sample.requires((&owner,)),
        sample.ensures((&owner,), Ok(None)) ==> empty.requires((owner,)),
        forall|root: R, memo: M| #[trigger] sample.ensures((&owner,), Ok(Some(root)))
            && #[trigger] pin.ensures((&owner,), memo) ==> decode.requires((owner, root, memo)),
    ensures captured(owner, pin, sample, empty, decode, out),
{
    let memo = pin(&owner);
    let out = match sample(&owner) {
        Err(error) => Err(error),
        Ok(None) => Ok(empty(owner)),
        Ok(Some(root)) => decode(owner, root, memo),
    };
    assert(captured(owner, pin, sample, empty, decode, out));
    out
}

}
