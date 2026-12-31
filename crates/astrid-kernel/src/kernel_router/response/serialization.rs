//! Publish successful reply serialization through the supplied adapter.

use vstd::prelude::*;

verus! {

/// Publish only the value produced by the response serializer.
pub(crate) fn publish_serialized_reply<Envelope, Payload, Error, Encode, Publish>(
    envelope: Envelope, encode: Encode, publish: Publish,
) -> (sent: bool)
    where Encode: FnOnce(Envelope) -> Result<Payload, Error>, Publish: FnOnce(Payload),
    requires encode.requires((envelope,)),
        forall|payload: Payload| #[trigger] encode.ensures((envelope,), Ok(payload))
            ==> publish.requires((payload,)),
    ensures
        sent ==> exists|payload: Payload| #[trigger] encode.ensures((envelope,), Ok(payload))
            && #[trigger] publish.ensures((payload,), ()),
        !sent ==> exists|error: Error| #[trigger] encode.ensures((envelope,), Err(error)),
{
    match encode(envelope) {
        Ok(payload) => {
            publish(payload);
            proof {
                assert(exists|value: Payload| #[trigger] encode.ensures((envelope,), Ok(value))
                    && #[trigger] publish.ensures((value,), ())) by {
                    assert(encode.ensures((envelope,), Ok(payload)) && publish.ensures((payload,), ()));
                }
            }
            true
        },
        Err(_error) => {
            proof {
                assert(exists|failure: Error| #[trigger] encode.ensures((envelope,), Err(failure))) by {
                    assert(encode.ensures((envelope,), Err(_error)));
                }
            }
            false
        },
    }
}

}
