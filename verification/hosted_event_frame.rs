//! Independently varying lifetime observations surround the suspended body poll.
use crate::bearer_lifetime::Lifetime;
use crate::frame_poll::{self, BodyStep};
use vstd::prelude::*;

verus! {
struct Observation<'a> {
    now: u64,
    principal: u128,
    principal_epoch: Option<u64>,
    key: &'a str,
    key_epoch: Option<u64>,
}

impl Observation<'_> {
    spec fn allows(self, b: &Lifetime<u128>) -> bool {
        &&& self.now < b.expires
        &&& !(self.principal == *b.principal && (self.principal_epoch matches Some(at) && b.issued <= at))
        &&& !(b.device matches Some(key) && key@ == self.key@ && (self.key_epoch matches Some(at) && b.issued <= at))
    }

    fn observe(&self, b: &Lifetime<u128>) -> (live: bool)
        ensures live == self.allows(b),
    {
        b.live(self.now,
            |subject: &u128| -> (epoch: Option<u64>)
                ensures epoch == if *subject == self.principal { self.principal_epoch } else { None },
            { if *subject == self.principal { self.principal_epoch } else { None } },
            |_: &u128, key: &str, issued: u64| -> (denied: bool)
                ensures denied == (key@ == self.key@ && (self.key_epoch matches Some(at) && issued <= at)),
            { match self.key_epoch {
                Some(at) => key == self.key && issued <= at,
                None => false,
            } })
    }
}

fn observed_poll<T>(bearer: &Lifetime<u128>, input: BodyStep<T>,
    first: &Observation, last: &Observation) -> (out: BodyStep<T>)
    ensures out == if !first.allows(bearer) { BodyStep::Closed } else {
        match input {
            BodyStep::Frame(frame) if last.allows(bearer) => BodyStep::Frame(frame),
            BodyStep::Frame(_) | BodyStep::Closed => BodyStep::Closed,
            BodyStep::Pending => BodyStep::Pending,
        }
    },
{
    frame_poll::drive(bearer,
        |b: &Lifetime<u128>| -> (live: bool) ensures live == first.allows(b), { first.observe(b) },
        || -> (polled: BodyStep<T>) ensures polled == input, { input },
        |b: &Lifetime<u128>| -> (live: bool) ensures live == last.allows(b), { last.observe(b) })
}

/// Observe the same prior bytes as the writer. On an unchanged fence the store
/// retains those bytes; the other branch models a successful CAS of the encoded epoch.
fn reopened_principal_poll<T>(record: &crate::gateway_record::Record, bearer: &Lifetime<u128>, input: BodyStep<T>, requested: u64,
    previous: Option<&[u8]>, now: u64) -> (out: Result<(u64, BodyStep<T>), ()>)
    requires bearer.issued <= requested,
    ensures
        out.is_err() == (previous matches Some(raw) && raw.len() != 8),
        out matches Ok((epoch, step)) ==> step is Closed && epoch == match previous {
            Some(raw) if vstd::bytes::spec_u64_from_le_bytes(raw@) > requested
                => vstd::bytes::spec_u64_from_le_bytes(raw@),
            _ => requested,
        },
{
    use crate::revocation_epoch::{self as epoch, Update};
    let (ns, key) = record.read(|ns, key| -> (at: (&str, &str)) ensures at == (ns, key), { (ns, key) });
    assert((ns, key) == (record.namespace, record.key));
    let old = match previous {
        Some(bytes) => Some(epoch::decode(bytes).ok_or(())?),
        None => None,
    };
    let encoded;
    let (acknowledged, durable) = match epoch::update(old, requested) {
        Update::Keep(at) => (at, previous.ok_or(())?),
        Update::Compare(next) => {
            let (ns, key, expected, bytes) = record.replace(previous, next,
                |ns, key, expected, bytes| -> (op: (&str, &str, Option<&[u8]>, Vec<u8>))
                    ensures op == (ns, key, expected, bytes), { (ns, key, expected, bytes) });
            assert((ns, key, expected) == (record.namespace, record.key, previous));
            encoded = bytes;
            (next, encoded.as_slice())
        },
    };
    proof { vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes(); }
    let restored = epoch::decode(durable).ok_or(())?;
    assert(restored == acknowledged);
    let observation = Observation {
        now, principal: *bearer.principal, principal_epoch: Some(restored), key: "", key_epoch: None,
    };
    Ok((restored, observed_poll(bearer, input, &observation, &observation)))
}

/// A successful fallback set carries MAX at the same record as the recovery
/// read. Under that storage premise every issue epoch is fenced.
fn reopened_tombstone<T>(record: &crate::gateway_record::Record, bearer: &Lifetime<u128>,
    input: BodyStep<T>, now: u64) -> (out: BodyStep<T>)
    ensures out is Closed,
{
    let (written_ns, written_key, bytes) = record.tombstone(
        |ns, key, bytes| -> (op: (&str, &str, Vec<u8>))
            ensures op == (ns, key, bytes), { (ns, key, bytes) });
    let (read_ns, read_key) = record.read(|ns, key| -> (at: (&str, &str))
        ensures at == (ns, key), { (ns, key) });
    assert((written_ns, written_key) == (read_ns, read_key));
    assert((read_ns, read_key) == (record.namespace, record.key));
    proof { vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes(); }
    let restored = crate::revocation_epoch::decode(&bytes);
    let observation = Observation {
        now, principal: *bearer.principal, principal_epoch: restored, key: "", key_epoch: None,
    };
    observed_poll(bearer, input, &observation, &observation)
}

/// Success and retry do not consume a fallback result. After a CAS error,
/// acknowledgement requires a successful tombstone, and carries its full fence.
fn principal_write_reply<E>(next: u64, cas: Result<bool, E>, set: Result<(), E>)
    -> (ack: Result<Option<u64>, (E, E)>)
    ensures ack == match cas {
        Ok(true) => Ok(Some(next)),
        Ok(false) => Ok(None),
        Err(cause) => match set {
            Ok(()) => Ok(Some(u64::MAX)),
            Err(failure) => Err((cause, failure)),
        },
    },
{
    use crate::gateway_record::{complete, finish_fallback, Completion};
    match complete(next, cas) {
        Completion::Acknowledged(at) => Ok(Some(at)),
        Completion::Retry => Ok(None),
        Completion::Fallback(cause) => match finish_fallback(set) {
            Ok(at) => Ok(Some(at)), Err(failure) => Err((cause, failure)),
        },
    }
}
}
