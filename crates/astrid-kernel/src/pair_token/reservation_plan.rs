//! Exact durable keys and recorded value for a token reservation transition.

use vstd::prelude::*;

verus! {

pub(super) const RECORD_PREFIX: &str = "record:";
pub(super) const RESERVATION_PREFIX: &str = "reservation:";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ReservationState {
    Redeemable,
    Reserved,
}

impl ReservationState {
    pub(super) open spec fn address(self, hash: Seq<char>) -> Seq<char> {
        match self {
            Self::Redeemable => RECORD_PREFIX@ + hash,
            Self::Reserved => RESERVATION_PREFIX@ + hash,
        }
    }

    pub(super) fn key(self, hash: &str) -> (key: String)
        ensures key@ == self.address(hash@),
    {
        let prefix = match self {
            Self::Redeemable => RECORD_PREFIX,
            Self::Reserved => RESERVATION_PREFIX,
        };
        let mut key = prefix.to_owned();
        key.push_str(hash);
        key
    }
}

pub(super) struct Transfer<T> {
    pub(super) source: String,
    pub(super) destination: String,
    pub(super) expected: T,
}

/// Reserve or release a token. Both addresses name the original hash; only
/// their state differs. The conditional write receives the original value.
pub(super) fn transfer<T>(from: ReservationState, hash: &str, expected: T) -> (plan: Transfer<T>)
    ensures
        plan.source@ == from.address(hash@),
        plan.destination@ == match from {
            ReservationState::Redeemable => ReservationState::Reserved.address(hash@),
            ReservationState::Reserved => ReservationState::Redeemable.address(hash@),
        },
        plan.source@ != plan.destination@,
        plan.expected == expected,
{
    let to = match from {
        ReservationState::Redeemable => ReservationState::Reserved,
        ReservationState::Reserved => ReservationState::Redeemable,
    };
    let source = from.key(hash);
    let destination = to.key(hash);
    proof {
        reveal_strlit("record:");
        reveal_strlit("reservation:");
        assert(RECORD_PREFIX@.len() > 2 && RESERVATION_PREFIX@.len() > 2);
        assert(RECORD_PREFIX@[2] == 'c' && RESERVATION_PREFIX@[2] == 's');
        assert((RECORD_PREFIX@ + hash@)[2] == 'c');
        assert((RESERVATION_PREFIX@ + hash@)[2] == 's');
    }
    Transfer { source, destination, expected }
}
pub(super) struct Commit<T> {
    pub(super) reservation: String,
    pub(super) expected: T,
}

/// Select the exact reserved record to consume after profile preparation.
pub(super) fn consume<T>(hash: &str, expected: T) -> (commit: Commit<T>)
    ensures
        commit.reservation@ == ReservationState::Reserved.address(hash@),
        commit.expected == expected,
{
    Commit {
        reservation: ReservationState::Reserved.key(hash),
        expected,
    }
}

pub(super) const ACTIVATION_PREFIX: &str = "activation:";

pub(super) fn activation_key(hash: &str) -> (key: String)
    ensures key@ == ACTIVATION_PREFIX@ + hash@,
{
    let mut key = ACTIVATION_PREFIX.to_owned();
    key.push_str(hash);
    key
}

pub(super) struct Activation<T, P> {
    pub(super) reservation: String,
    pub(super) journal: String,
    pub(super) expected: T,
    pub(super) payload: P,
}

pub(super) fn activate<T, P>(hash: &str, expected: T, payload: P) -> (plan: Activation<T, P>)
    ensures
        plan.reservation@ == ReservationState::Reserved.address(hash@),
        plan.journal@ == ACTIVATION_PREFIX@ + hash@,
        plan.reservation@ != plan.journal@,
        plan.expected == expected,
        plan.payload == payload,
{
    let commit = consume(hash, expected);
    let activation = activation_key(hash);
    proof {
        reveal_strlit("reservation:");
        reveal_strlit("activation:");
        assert((RESERVATION_PREFIX@ + hash@)[0] == 'r');
        assert((ACTIVATION_PREFIX@ + hash@)[0] == 'a');
    }
    Activation { reservation: commit.reservation, journal: activation, expected: commit.expected, payload }
}

#[derive(Clone)]
pub(super) struct JournalRemoval<T> {
    pub(super) journal: String,
    pub(super) expected: T,
}

/// Retire the activation for this exact token and previously observed value.
pub(super) fn retire<T>(hash: &str, expected: T) -> (plan: JournalRemoval<T>)
    ensures
        plan.journal@ == ACTIVATION_PREFIX@ + hash@,
        plan.expected == expected,
{
    JournalRemoval { journal: activation_key(hash), expected }
}

}
