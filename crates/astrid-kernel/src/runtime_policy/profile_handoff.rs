//! Pass one profile snapshot to an effect while retaining its authority guards.
use vstd::prelude::*;

verus! {

#[expect(clippy::needless_pass_by_value, reason = "The helper keeps ownership of the authority guards until the effect returns")]
pub(super) fn with_profile_guards<'a, Uid, Profile: ?Sized, Guards, Effect, Output>(
    guards: Guards, uid: Uid, profile: &'a Profile, effect: Effect,
) -> (output: Output)
    where Effect: FnOnce(&Guards, Uid, &'a Profile) -> Output,
    requires effect.requires((&guards, uid, profile)),
    ensures effect.ensures((&guards, uid, profile), output),
{
    effect(&guards, uid, profile)
}

}
