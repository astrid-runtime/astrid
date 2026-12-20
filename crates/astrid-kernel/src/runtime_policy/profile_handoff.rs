//! Pass one profile snapshot to an effect while retaining its authority guards.
use vstd::prelude::*;

verus! {

/// Outcome of the synchronous kernel response authorization check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GatewayResponseAuthorization {
    /// The authorized handoff was invoked.
    Released,
    /// A profile-cache writer prevented sampling the exact snapshot.
    ProfileContended,
    /// The required authority was unavailable or did not match.
    Refused,
}

/// A cache writer may cause a retry. Invalid snapshots refuse the effect.
pub(super) fn snapshot_authorization<T>(
    result: Result<T, super::SnapshotGuardError>,
) -> (out: Result<T, GatewayResponseAuthorization>)
    ensures match result {
        Ok(guard) => out == Ok(guard),
        Err(super::SnapshotGuardError::Contended) => out == Err(GatewayResponseAuthorization::ProfileContended),
        _ => out == Err(GatewayResponseAuthorization::Refused),
    },
{
    match result {
        Ok(guard) => Ok(guard),
        Err(super::SnapshotGuardError::Contended) => Err(GatewayResponseAuthorization::ProfileContended),
        Err(_) => Err(GatewayResponseAuthorization::Refused),
    }
}

/// Record release only along the callback path that actually invokes the effect.
pub(super) fn invoke_response_callback<Input, T, Effect>(
    released: &mut bool, input: Input, effect: Effect,
) -> (out: T)
    where Effect: FnOnce(Input) -> T,
    requires effect.requires((input,)),
    ensures *final(released), effect.ensures((input,), out),
{
    *released = true;
    effect(input)
}

/// A successful acquisition releases nothing unless its callback was invoked.
pub(super) fn response_authorization(
    acquired: Result<(), GatewayResponseAuthorization>, released: bool,
) -> (decision: GatewayResponseAuthorization)
    ensures
        released ==> decision is Released,
        !released && acquired is Ok ==> decision is Refused,
        forall|reason: GatewayResponseAuthorization| !released && acquired == Err(reason) ==> decision == reason,
{
    if released {
        GatewayResponseAuthorization::Released
    } else {
        match acquired {
            Ok(()) => GatewayResponseAuthorization::Refused,
            Err(reason) => reason,
        }
    }
}

#[expect(clippy::needless_pass_by_value, reason = "The helper owns the authority guards until the effect returns")]
pub(super) fn with_profile_guards<'a, Uid, Profile: ?Sized, Guards, Snapshot, Effect, Output>(
    guards: Guards,
    snapshot: Result<Snapshot, GatewayResponseAuthorization>,
    uid: Uid,
    profile: &'a Profile,
    effect: Effect,
) -> (output: Result<Output, GatewayResponseAuthorization>)
    where Effect: FnOnce(&Guards, &Snapshot, Uid, &'a Profile) -> Output,
    requires snapshot matches Ok(held) ==> effect.requires((&guards, &held, uid, profile)),
    ensures match snapshot {
        Ok(held) => output matches Ok(value) && effect.ensures((&guards, &held, uid, profile), value),
        Err(reason) => output == Err(reason),
    },
{
    let held = snapshot?;
    Ok(effect(&guards, &held, uid, profile))
}

}
