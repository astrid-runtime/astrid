//! Preserve a carried transport UID only with its original attribution.
use vstd::prelude::*;

verus! {

pub(super) fn carried_uid<T>(
    incoming: Option<T>,
    named_principal: bool,
    attested_transport: bool,
) -> (out: Result<Option<T>, ()>)
    ensures out == if incoming.is_none() || (named_principal && attested_transport) {
        Ok(incoming)
    } else { Err(()) },
{
    if incoming.is_none() || (named_principal && attested_transport) {
        Ok(incoming)
    } else {
        Err(())
    }
}

}
