//! A selected audit record retains the payload and owner presented to the filter.
use crate::audit_disclosure::select;
use vstd::prelude::*;

verus! {
struct Entry<'a> {
    principal: Option<&'a str>,
    payload: &'a [u8],
}

fn subscriber_view<'a>(entry: &'a Entry<'a>, subscriber: &str, firehose: bool)
    -> (visible: Option<(&'a [u8], bool)>)
    ensures
        visible.is_some() <==> firehose ||
            (entry.principal matches Some(owner) && owner@ == subscriber@),
        visible matches Some((bytes, required)) ==> bytes@ == entry.payload@
            && required == !(entry.principal matches Some(owner) && owner@ == subscriber@),
{
    let chosen = select(entry, subscriber, firehose, |record: &'a Entry<'a>| -> (field: Option<&'a str>)
        ensures field == record.principal,
    { record.principal });
    match chosen {
        Some((record, required)) => Some((record.payload, required)),
        None => None,
    }
}

/// Compose exact device registration and policy with record selection. The
/// profile belongs to the authenticated subscriber and the policy callback
/// interprets its grants and device scope; both are adapter assumptions.
fn registered_view<'a, F>(entry: &'a Entry<'a>, subscriber: &str,
    enabled: bool, keypair: bool, rows: &[crate::hosted_device_profile::Registration],
    fingerprint: &str, generation: Option<u128>, policy: F) -> (visible: Option<(&'a [u8], bool)>)
    where F: FnOnce(&str, &crate::hosted_device_profile::Registration, &str) -> bool,
    requires forall|record: &crate::hosted_device_profile::Registration|
        #[trigger] policy.requires((subscriber, record, "audit:read_all")),
    ensures
        visible matches Some((bytes, required)) ==> bytes@ == entry.payload@
            && required == !(entry.principal matches Some(owner) && owner@ == subscriber@),
        (entry.principal matches Some(owner) && owner@ == subscriber@) ==> visible.is_some(),
        !(entry.principal matches Some(owner) && owner@ == subscriber@) && enabled && keypair &&
            (exists|i:int| crate::hosted_device_profile::eligible(rows@, fingerprint, generation, i))
            ==> exists|i:int| crate::hosted_device_profile::eligible(rows@, fingerprint, generation, i)
                && policy.ensures((subscriber, &rows@[i], "audit:read_all"), visible.is_some()),
        !(entry.principal matches Some(owner) && owner@ == subscriber@) && visible.is_some()
            ==> enabled && keypair && exists|i:int|
                crate::hosted_device_profile::eligible(rows@, fingerprint, generation, i)
                && policy.ensures((subscriber, &rows@[i], "audit:read_all"), true),
{
    let selected = crate::hosted_device_profile::resolve(enabled, keypair, rows, fingerprint, generation);
    let firehose = match selected {
        Some(record) => policy(subscriber, record, "audit:read_all"),
        None => false,
    };
    subscriber_view(entry, subscriber, firehose)
}


/// Compose the production owner comparator and authenticated selection.
fn hosted_view<'a>(
    entry: &'a Entry<'a>,
    subscriber: &str,
    subscriber_uid: Option<&[u8; 32]>,
    entry_uid: Option<&[u8; 32]>,
    authenticated: bool,
    firehose: bool,
) -> (visible: Option<(&'a [u8], bool)>)
    ensures
        visible.is_some() <==> authenticated && (firehose ||
            (entry.principal matches Some(alias) && alias@ == subscriber@
                && (subscriber_uid matches Some(caller)
                    && (entry_uid matches Some(actor) && caller@ == actor@)))),
        visible matches Some((bytes, required)) ==> bytes@ == entry.payload@
            && required == !(entry.principal matches Some(alias) && alias@ == subscriber@
                && (subscriber_uid matches Some(caller)
                    && (entry_uid matches Some(actor) && caller@ == actor@))),
{
    let required = crate::historical_audit_owner::requires_firehose(
        subscriber, subscriber_uid, entry.principal, true, entry_uid,
    );
    match crate::audit_disclosure::select_hosted(entry, authenticated, firehose, required) {
        Some((record, required)) => Some((record.payload, required)),
        None => None,
    }
}
}
