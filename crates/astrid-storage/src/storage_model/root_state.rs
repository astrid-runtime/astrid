//! Principal root identity and generation.
use super::ObjectId;
use vstd::prelude::*;

verus! {
/// Monotonic generation of one principal root.
///
/// A generation is scoped by principal and advances only after a successful
/// compare-and-swap. The newtype prevents generations from being confused
/// with byte counts, epochs, or other numeric storage fields.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RootGeneration(u64);

impl RootGeneration {
    pub closed spec fn value(self) -> u64 { self.0 }

    pub(crate) proof fn same_value(self,other:Self)
        requires self.value() == other.value(), ensures self == other,
    {}

    /// Construct a root generation from its persisted value.
    #[must_use]
    pub const fn new(value: u64) -> (generation:Self) ensures generation.value() == value {
        Self(value)
    }

    /// Return the persisted numeric generation.
    #[must_use]
    pub const fn get(self) -> (n:u64) ensures n == self.value() {
        self.0
    }

    /// Advance to the next generation.
    #[must_use]
    pub const fn checked_next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(next) => Some(Self(next)),
            None => None,
        }
    }
}

fn same_entry(expected: Option<ObjectId>, observed: Option<ObjectId>) -> (equal: bool)
    ensures equal == (expected == observed),
{
    match (expected, observed) {
        (Some(left), Some(right)) => left.same(&right),
        (None, None) => true,
        _ => false,
    }
}

/// Current committed root of a principal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RootState {
    /// Monotonically increasing compare-and-swap generation.
    pub generation: RootGeneration,
    /// Immutable commit object naming the principal state.
    pub commit: ObjectId,
}

impl RootState {
    /// Match an immutable catalog entry by identity, including required absence.
    pub(crate) fn matches_entry(
        expected: Option<ObjectId>, observed: Option<ObjectId>,
    ) -> (matched: bool)
        ensures matched == (expected == observed),
    {
        same_entry(expected, observed)
    }

    #[cfg(not(target_family = "wasm"))]
    /// Compare all package entries, including the recorded installation identity.
    pub(crate) fn matches_entries(
        expected: &[Option<ObjectId>; 4],
        observed: &[Option<ObjectId>; 4],
    ) -> (matched: bool)
        ensures matched == (
            observed[0] == expected[0] &&
            observed[1] == expected[1] &&
            observed[2] == expected[2] &&
            observed[3] == expected[3]
        ),
    {
        same_entry(expected[0], observed[0])
            && same_entry(expected[1], observed[1])
            && same_entry(expected[2], observed[2])
            && same_entry(expected[3], observed[3])
    }

    #[cfg(not(target_family = "wasm"))]
    /// Supply the effect only when the complete root matches.
    pub(crate) fn while_current<T,F:FnOnce()->T>(self, observed:Option<Self>, effect:F)
        -> (out:Option<T>)
        requires observed == Some(self) ==> effect.requires(()),
        ensures match out {
            Some(value) => observed == Some(self) && effect.ensures((), value),
            None => observed != Some(self),
        },
    {
        match observed {
            Some(root) if self.same(root) => Some(effect()),
            _ => None,
        }
    }

    /// Run an effect only if both owners still have their observed roots.
    #[cfg(not(target_family = "wasm"))]
    pub(crate) fn while_pair_current<T, F: FnOnce() -> T>(
        self,
        observed_viewer: Option<Self>,
        source: Self,
        observed_source: Option<Self>,
        effect: F,
    ) -> (result: Option<T>)
        requires observed_viewer == Some(self) && observed_source == Some(source) ==> effect.requires(()),
        ensures match result {
            Some(value) => observed_viewer == Some(self) && observed_source == Some(source)
                && effect.ensures((), value),
            None => observed_viewer != Some(self) || observed_source != Some(source),
        },
    {
        match observed_viewer {
            Some(current_viewer) if self.same(current_viewer) => {
                source.while_current(observed_source, effect)
            }
            _ => None,
        }
    }

    /// Compare the generation and full immutable commit identity.
    pub(crate) fn same(self,other:Self) -> (equal:bool)
        ensures equal == (self == other),
    {
        if self.generation.get() != other.generation.get() ||
            self.commit.as_bytes().as_slice() != other.commit.as_bytes().as_slice() { return false; }
        proof {
            self.generation.same_value(other.generation);
            assert(self.commit.digest() =~= other.commit.digest());
            ObjectId::same_digest(self.commit,other.commit);
        }
        true
    }
}
}

impl RootGeneration {
    /// Generation assigned to a principal's first committed root.
    pub const INITIAL: Self = Self(0);
}
