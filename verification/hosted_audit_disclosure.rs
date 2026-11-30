//! A selected audit record retains the payload and owner presented to the filter.
use crate::audit_disclosure::select;
use vstd::prelude::*;

verus! {
struct Entry<'a> {
    principal: Option<&'a str>,
    payload: &'a [u8],
}

fn subscriber_view<'a>(entry: &'a Entry<'a>, subscriber: &str, firehose: bool)
    -> (visible: Option<&'a [u8]>)
    ensures
        visible.is_some() <==> firehose ||
            (entry.principal matches Some(owner) && owner@ == subscriber@),
        visible matches Some(bytes) ==> bytes@ == entry.payload@,
{
    let chosen = select(entry, subscriber, firehose, |record: &'a Entry<'a>| -> (field: Option<&'a str>)
        ensures field == record.principal,
    { record.principal });
    match chosen {
        Some(record) => Some(record.payload),
        None => None,
    }
}
}
