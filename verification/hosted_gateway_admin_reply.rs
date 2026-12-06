//! Gateway response correlation uses the production selector.
use crate::gateway_admin_reply::ExpectedReply;
use vstd::prelude::*;

verus! {

fn admin_body_with_exact_response_context(
    configured: u64, publisher: Option<u64>,
    source: u128, topic: &str, request_id: &str, actual_source: u128, actual_topic: &str,
    payload: (Option<&str>, u64),
) -> (out: Option<u64>)
    ensures out == if publisher == Some(configured) && source == actual_source && topic@ == actual_topic@
        && (payload.0 matches Some(id) && id@ == request_id@) {
        Some(payload.1)
    } else {
        None
    },
{
    let native = crate::kernel_reply_stamp::select(
        Some(&configured), publisher.as_ref(),
        |expected: &u64, actual: &u64| -> (equal: bool)
            ensures equal == (*expected == *actual),
        { *expected == *actual },
    ).is_some();
    let expected = ExpectedReply { source, topic, request_id };
    expected.select(
        native, actual_source, actual_topic, &payload,
        |value: &(Option<&str>, u64)| -> (id: Option<&str>)
            ensures id == value.0,
        { value.0 },
        |value: &(Option<&str>, u64)| -> (body: Option<u64>)
            ensures body == Some(value.1),
        { Some(value.1) },
    )
}

}
