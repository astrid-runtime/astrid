//! Compose grant offer admission with the later profile writer binding.
use crate::grant_owner::expected_uid;
use crate::grant_response_authority::matches;
use crate::native_device_fence_address::release_pair;
use crate::principal_binding::{matches_pair, select};
use vstd::prelude::*;

verus! {

/// The writer can receive the original capsule operand only if the original
/// alias still denotes the UID pinned by the prompt.
fn admitted_grant<T, R, F: FnOnce(T) -> R>(
    external: bool,
    stamp: Option<[u8; 32]>,
    at_offer: [u8; 32],
    alias: &[u8],
    live_forward: Option<&[u8; 32]>,
    live_reverse: Option<&[u8]>,
    capsule: T,
    write: F,
) -> (out: Option<R>)
    requires write.requires((capsule,)),
    ensures
        if external == stamp.is_some()
            && (stamp matches Some(uid) ==> uid@ == at_offer@)
            && (live_forward matches Some(uid) && uid@ == at_offer@)
            && (live_reverse matches Some(name) && name@ == alias@) {
            out matches Some(result) && write.ensures((capsule,), result)
        } else { out.is_none() },
{
    let Ok(expected) = expected_uid(external, stamp) else { return None; };
    let Some(captured) = select(expected, at_offer) else { return None; };
    if matches_pair(alias, &captured, live_forward, live_reverse) {
        Some(write(capsule))
    } else {
        None
    }
}

/// Correlate the transport response before releasing the profile operation.
/// The current-registration and retirement observations are supplied by the
/// native profile and fence guards.
fn responsive_grant<R, F: FnOnce() -> R>(
    same_origin: bool,
    external: bool,
    offered_uid: &[u8; 32],
    response_uid: Option<&[u8; 32]>,
    offered: (Option<&str>, Option<u128>),
    response: (Option<&str>, Option<u128>),
    current_registration: bool,
    retired_registration: bool,
    apply: F,
) -> (out: Option<R>)
    requires apply.requires(()),
    ensures
        if same_origin
            && (if external { response_uid matches Some(uid) && uid@ == offered_uid@ }
                else { response_uid.is_none() })
            && (match (offered.0, response.0) {
                (None, None) => true,
                (Some(a), Some(b)) => a@ == b@,
                _ => false,
            })
            && offered.1 == response.1
            && current_registration && !retired_registration {
            out matches Some(result) && apply.ensures((), result)
        } else { out.is_none() },
{
    if !matches(same_origin, external, offered_uid, response_uid, offered, response)
        || !current_registration {
        return None;
    }
    release_pair(false, retired_registration, apply)
}

/// Reopen only the original response's authority after the writer wait.
/// The close, retirement and bearer observations come from native guards.
fn deferred_response<T, F: FnOnce() -> T>(
    expected: &crate::install_envelope::Envelope<u64, u64, u64, u64>,
    attached: &crate::install_envelope::Envelope<u64, u64, u64, u64>,
    response: &crate::install_envelope::Envelope<u64, u64, u64, u64>,
    native: bool,
    closed_at_write: bool,
    retired_at_write: bool,
    bearer_live: bool,
    effect: F,
) -> (out: Option<T>)
    requires effect.requires(()),
    ensures
        if expected.route == attached.route && expected.payload == attached.payload
            && expected.subject == attached.subject && expected.owner == attached.owner
            && expected.route == response.route && expected.payload == response.payload
            && expected.subject == response.subject && expected.owner == response.owner
            && (if native { !closed_at_write && !retired_at_write }
                else { bearer_live }) {
            out matches Some(value) && effect.ensures((), value)
        } else { out.is_none() },
{
    if !crate::install_envelope::matches(expected, attached)
        || !crate::install_envelope::matches(expected, response) {
        return None;
    }
    if native {
        crate::device_session_phase::poll_deferred_live(closed_at_write, retired_at_write, effect)
    } else {
        crate::bearer_lifetime::release(bearer_live, || -> (result:T)
            ensures effect.ensures((), result)
        {
            let mut pending = Some(effect);
            let original = crate::grant_reply_once::take(&mut pending);
            assert(pending.is_none());
            original.unwrap()()
        })
    }
}

spec fn uid_projection(uid: Option<&[u8; 32]>, address: Option<&[u8]>) -> bool {
    match (uid, address) {
        (Some(uid), Some(address)) => uid@ == address@,
        (None, None) => true,
        _ => false,
    }
}

/// Check the exact result envelope and recipient, then check the live native
/// binding again at the queue-to-writer handoff. Missing stamps follow the same
/// explicit cases as the production queue and transport selectors.
fn hosted_result_recipient(
    offered: &crate::native_recipient::Address<'_>,
    socket: &crate::native_recipient::Address<'_>,
    offer_uid: Option<&[u8; 32]>,
    socket_uid: Option<&[u8; 32]>,
    live_uid: Option<&[u8; 32]>,
    must_capture: bool,
    source: u128,
    stamp: Option<u128>,
    socket_owner: u128,
    owner: (&[u8], &[u8]),
    request: (Option<&[u8]>, &[u8]),
    payload_principal: &[u8],
) -> (admitted: bool)
    requires uid_projection(offer_uid, offered.uid), uid_projection(socket_uid, socket.uid),
    ensures admitted == (
        source == 0 && stamp == Some(socket_owner) && owner.0@ == owner.1@
        && crate::grant_result_selection::present_equal(request.0, request.1)
        && crate::grant_result_selection::present_equal(offered.principal, payload_principal)
        && crate::native_recipient::present_equal(offered.principal, socket.principal)
        && (match offered.device {
            Some(_) => crate::native_recipient::present_equal(offered.device, socket.device)
                && offered.registration == socket.registration,
            None => offered.registration.is_none(),
        })
        && (match socket_uid {
            Some(captured) => (live_uid matches Some(uid) && uid@ == captured@) &&
                (match offer_uid { Some(target) => target@ == captured@, None => true }),
            None => !must_capture && offer_uid.is_none(),
        })
    ),
{
    crate::grant_result_selection::owner_matches(
        source, stamp, socket_owner, owner, request, (offered.principal, payload_principal),
    ) && crate::native_recipient::admits(
        offered, socket, true, false, crate::native_recipient::FrameKind::Ordinary,
    ) && crate::native_transport_identity::allows(
        socket_uid, live_uid, offer_uid, must_capture,
    )
}

/// A result never enters ordinary publication. A native handoff uses only
/// an eligible transport and an intact kernel envelope.
fn terminal_result_lane<T, F: FnOnce() -> T>(
    origin: crate::grant_result_selection::ResultOrigin,
    topic: bool,
    payload: bool,
    exact: bool,
    uid: bool,
    key: bool,
    generation: bool,
    send: F,
) -> (out: Option<T>)
    requires exact ==> topic && payload,
        exact && ((origin is LocalSocket && uid && key)
            || (origin is System && !uid && (key || !generation))) ==> send.requires(()),
    ensures
        if exact && ((origin is LocalSocket && uid && key)
            || (origin is System && !uid && (key || !generation))) {
            out matches Some(result) && send.ensures((), result)
        } else { out.is_none() },
{
    let reserved = crate::grant_result_selection::reserves_result(topic, payload);
    let native = crate::grant_result_selection::accepts_native(origin, uid, key, generation);
    crate::grant_result_selection::deliver_native(native, exact && reserved, send)
}

/// Two different captured owners of one alias cannot give a loss summary
/// either owner's UID, including after another call joins that summary.
fn mixed_grant_loss_stays_unresolved<F: FnOnce() -> Option<u64>>(
    first: u64,
    second: u64,
    later: crate::audit_principal_uid::UidAttribution<u64>,
    resolve_now: F,
) -> (attributed: Option<u64>)
    requires first != second,
    ensures attributed.is_none(),
{
    use crate::audit_principal_uid::UidAttribution;
    let first = UidAttribution::Pinned(Some(first));
    let second = UidAttribution::Pinned(Some(second));
    let lost = first.merge_loss(second);
    assert(lost == UidAttribution::Pinned(None));
    let merged = lost.merge_loss(later);
    merged.resolve(resolve_now)
}

}
