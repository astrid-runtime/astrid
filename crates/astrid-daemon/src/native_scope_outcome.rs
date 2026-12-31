//! Translate the kernel's authorization outcome into the native writer's retry signal.
use super::{GatewayResponseAuthorization, WriteScopeOutcome};
use vstd::prelude::*;

verus! {

pub(super) fn native_write_scope(decision: GatewayResponseAuthorization) -> (out: WriteScopeOutcome)
    ensures
        (out is ProfileContended) == (decision is ProfileContended),
        (out is Checked) == !(decision is ProfileContended),
{
    match decision {
        GatewayResponseAuthorization::ProfileContended => WriteScopeOutcome::ProfileContended,
        GatewayResponseAuthorization::Released | GatewayResponseAuthorization::Refused => WriteScopeOutcome::Checked,
    }
}

}
