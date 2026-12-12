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

/// Run a read at the captured header, or propagate the capture failure.
pub(super) fn with_header<P, H, T, E, Capture, Read>(
    owner: P, capture: Capture, read: Read,
) -> (out: Result<T, E>)
    where Capture: FnOnce(P) -> Result<H, E>, Read: FnOnce(&H) -> Result<T, E>,
    requires capture.requires((owner,)),
        forall|header: &H| #[trigger] capture.ensures((owner,), Ok(*header))
            ==> read.requires((header,)),
    ensures (out matches Err(error) && capture.ensures((owner,), Err(error))) ||
        (exists|header: &H| #[trigger] capture.ensures((owner,), Ok(*header))
            && #[trigger] read.ensures((header,), out)),
{
    let header = capture(owner)?;
    let header_ref = &header;
    let result = read(header_ref);
    assert(capture.ensures((owner,), Ok(*header_ref)));
    assert(read.ensures((header_ref,), result));
    assert(exists|captured: &H| capture.ensures((owner,), Ok(*captured))
        && read.ensures((captured,), result)) by {
        assert(capture.ensures((owner,), Ok(*header_ref)) && read.ensures((header_ref,), result));
    }
    result
}

/// Derive the read context from the same header supplied to the operation.
pub(super) fn with_context<'a, H, C, T, E, Context, Read>(
    header: &'a H, context: Context, read: Read,
) -> (out: Result<T, E>)
    where Context: FnOnce(&'a H) -> C, Read: FnOnce(C, &'a H) -> Result<T, E>,
    requires context.requires((header,)),
        forall|selected: C| #[trigger] context.ensures((header,), selected)
            ==> read.requires((selected, header)),
    ensures exists|selected: C| #[trigger] context.ensures((header,), selected)
        && #[trigger] read.ensures((selected, header), out),
{
    let selected = context(header);
    let out = read(selected, header);
    assert(context.ensures((header,), selected));
    out
}

}
