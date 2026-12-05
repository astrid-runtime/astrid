//! Carry an admitted lifetime through one guest-triggered native callback.
use vstd::prelude::*;

verus! {

/// The callback runs only after admission and observes that exact guard.
/// The caller supplies the concrete meaning of admission and the native effect.
pub(crate) fn with_guard<G, E, T, A, F>(admit: A, effect: F) -> (out: Result<T, E>)
    where A: FnOnce() -> Result<G, E>, F: FnOnce(&G) -> T,
    requires admit.requires(()),
        forall|guard: G| #[trigger] effect.requires((&guard,)),
    ensures match out {
        Ok(value) => exists|guard: G|
            admit.ensures((), Ok(guard)) && effect.ensures((&guard,), value),
        Err(error) => admit.ensures((), Err(error)),
    },
{
    let guard = admit()?;
    Ok(effect(&guard))
}

}
