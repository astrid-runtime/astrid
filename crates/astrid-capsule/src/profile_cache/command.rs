//! Admit the persistent consent update on the profile selected inside the write lock.
use vstd::prelude::*;

verus! {

/// Validate a newly loaded snapshot against the profile pinned at consent.
pub(super) fn admit_loaded<P>(loaded: P, expected: Option<&P>,
    equivalent: impl FnOnce(&P,&P)->bool,
) -> (out: Option<P>)
    requires expected matches Some(pinned) ==> equivalent.requires((pinned,&loaded)),
    ensures match expected {
        None => out == Some(loaded),
        Some(pinned) => (out == Some(loaded) && equivalent.ensures((pinned,&loaded),true))
            || (out.is_none() && equivalent.ensures((pinned,&loaded),false)),
    },
{
    match expected {
        Some(pinned) if !equivalent(pinned,&loaded) => None,
        _ => Some(loaded),
    }
}

pub(super) fn on_current_profile<P, S: Copy, R, Check, Commit>(
    profile: P, devices: [S; 2], current: Check, commit: Commit,
) -> (result: Option<R>)
    where Check: Fn(&P, S) -> bool, Commit: FnOnce(P) -> R,
    requires
        current.requires((&profile, devices[0])),
        current.requires((&profile, devices[1])),
        commit.requires((profile,)),
    ensures
        match result {
            Some(r) => current.ensures((&profile, devices[0]), true)
                && current.ensures((&profile, devices[1]), true)
                && commit.ensures((profile,), r),
            None => current.ensures((&profile, devices[0]), false)
                || current.ensures((&profile, devices[1]), false),
        },
{
    if current(&profile, devices[0]) && current(&profile, devices[1]) {
        Some(commit(profile))
    } else {
        None
    }
}

/// Reuse the loaded profile on an exact duplicate, otherwise save that profile with the grant.
pub(super) fn publish_grant<P,G,R>(profile: P, grant: G,
    contains: impl FnOnce(&P,&G)->bool,
    reuse: impl FnOnce(P)->R,
    save: impl FnOnce(P,G)->R,
) -> (result:R)
    requires contains.requires((&profile,&grant)), reuse.requires((profile,)), save.requires((profile,grant)),
    ensures
        (contains.ensures((&profile,&grant),true) && reuse.ensures((profile,),result))
        || (contains.ensures((&profile,&grant),false) && save.ensures((profile,grant),result)),
{
    let present = contains(&profile,&grant);
    assert(contains.ensures((&profile,&grant),present));
    if present {
        let out = reuse(profile);
        assert(reuse.ensures((profile,),out));
        out
    } else {
        let out = save(profile,grant);
        assert(save.ensures((profile,grant),out));
        out
    }
}

/// Confirm the directory selected from the publication target.
#[cfg(any(unix, verus_keep_ghost))]
pub(super) fn confirm_parent<T: ?Sized, P: ?Sized, E>(
    target: &T,
    parent_of: impl FnOnce(&T) -> Option<&P>,
    missing: impl FnOnce() -> E,
    sync: impl FnOnce(&P) -> Result<(), E>,
) -> (result: Result<(), E>)
    requires
        parent_of.requires((target,)),
        missing.requires(()),
        forall|parent: &P| parent_of.ensures((target,), Some(parent)) ==> #[trigger] sync.requires((parent,)),
    ensures
        (parent_of.ensures((target,), None) && exists|error: E| #[trigger] missing.ensures((), error)
            && result == Err(error))
        || (exists|parent: &P| #[trigger] parent_of.ensures((target,), Some(parent))
            && sync.ensures((parent,), result)),
{
    let selected = parent_of(target);
    assert(parent_of.ensures((target,), selected));
    match selected {
        Some(parent) => {
            let result = sync(parent);
            assert(sync.ensures((parent,), result));
            result
        },
        None => {
            let error = missing();
            assert(missing.ensures((), error));
            Err(error)
        },
    }
}

/// Keep the selected profile only after confirming its existing publication.
pub(super) fn confirm_existing<P, T, E>(
    profile: P,
    target: &T,
    confirm: impl FnOnce(&T) -> Result<(), E>,
) -> (result: Result<P, E>)
    requires confirm.requires((target,)),
    ensures match result {
        Ok(selected) => selected == profile && confirm.ensures((target,), Ok(())),
        Err(error) => confirm.ensures((target,), Err(error)),
    },
{
    let confirmed = confirm(target);
    assert(confirm.ensures((target,), confirmed));
    confirmed?;
    Ok(profile)
}

/// Once the profile image is visible, discard the old cache before confirming durability.
pub(super) fn save_and_confirm<P, T, E>(
    profile: P,
    target: &T,
    save: impl FnOnce(P, &T) -> Result<(), E>,
    invalidate: impl FnOnce(&T),
    confirm: impl FnOnce(&T) -> Result<(), E>,
) -> (result: Result<(), E>)
    requires
        save.requires((profile, target)),
        invalidate.requires((target,)),
        confirm.requires((target,)),
    ensures
        (result matches Err(_) && save.ensures((profile, target), result))
        || (save.ensures((profile, target), Ok(()))
            && invalidate.ensures((target,), ())
            && confirm.ensures((target,), result)),
{
    let saved = save(profile, target);
    assert(save.ensures((profile, target), saved));
    match saved {
        Ok(_value) => {
            assert(_value == ());
            assert(save.ensures((profile, target), Ok(_value)));
            invalidate(target);
            assert(invalidate.ensures((target,), ()));
            let confirmed = confirm(target);
            assert(confirm.ensures((target,), confirmed));
            confirmed
        },
        Err(_) => saved,
    }
}

}
