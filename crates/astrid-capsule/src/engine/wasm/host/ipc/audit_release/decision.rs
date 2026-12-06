//! Release policy for a hosted guest audit firehose record.
use vstd::prelude::*;

verus! {

pub(crate) fn may_prepare_firehose(granted_at_subscription: bool, invocation: bool)
    -> (allowed: bool)
    ensures allowed == (granted_at_subscription && !invocation),
{
    granted_at_subscription && !invocation
}

pub(crate) fn release_firehose<T>(pending: T, current_groups: bool, current_runtime: bool)
    -> (selected: Option<T>)
    ensures selected == if current_groups && current_runtime { Some(pending) } else { None },
{
    if current_groups && current_runtime { Some(pending) } else { None }
}

}
