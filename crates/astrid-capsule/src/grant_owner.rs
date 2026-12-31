//! Select the captured principal for a hosted grant offer.
use vstd::prelude::*;

verus! {

/// External ingress must carry the host's earlier principal UID. Internal
/// events may sample the local directory only without an external stamp.
pub(super) fn expected_uid(external: bool, stamp: Option<[u8; 32]>)
    -> (out: Result<Option<[u8; 32]>, ()>)
    ensures out == if external == stamp.is_some() { Ok(stamp) } else { Err(()) },
{
    if external == stamp.is_some() { Ok(stamp) } else { Err(()) }
}

}
