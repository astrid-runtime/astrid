//! Read the profile admission contract as an exact predicate on live rows.
use crate::device_registration::{self, observed, unique_at};
use crate::device_session_phase::{self as registry, Binding, Entry, Phase};
use vstd::prelude::*;

verus! {

pub(super) struct Registration { fingerprint:String, generation:Option<u128> }

fn fingerprint(record:&Registration) -> (key:&str)
    ensures key@ == record.fingerprint@,
{ record.fingerprint.as_str() }

fn generation(record:&Registration) -> (g:Option<u128>)
    ensures g == record.generation,
{ record.generation }

pub(super) closed spec fn eligible(rows:Seq<Registration>,key:&str,expected:Option<u128>,i:int) -> bool {
    &&& 0 <= i < rows.len()
    &&& rows[i].generation == expected
    &&& forall|j:int| 0 <= j < rows.len() ==> ((#[trigger] rows[j]).fingerprint@ == key@) == (i == j)
}

pub(super) fn resolve<'a>(enabled:bool, keypair:bool,rows:&'a [Registration],key:&str,expected:Option<u128>)
    -> (result:Option<&'a Registration>)
    ensures
        result.is_some() == (enabled && keypair && exists|i:int| eligible(rows@,key,expected,i)),
        result matches Some(record) ==> exists|i:int| eligible(rows@,key,expected,i) && *record == rows@[i],
{
    let result = device_registration::active(enabled,keypair,rows,key,expected,fingerprint,generation);
    assert forall|j:int,b:bool| 0 <= j < rows.len() && #[trigger] observed(fingerprint,rows@[j],key,b)
        implies (rows@[j].fingerprint@ == key@) == b by {};
    if let Some(record) = result {
        let ghost i = choose|i:int| unique_at(rows@,key,fingerprint,i) && *record == rows@[i];
        assert(eligible(rows@,key,expected,i));
    } else if enabled && keypair {
        assert forall|i:int| !eligible(rows@,key,expected,i) by {
            if eligible(rows@,key,expected,i) {
                assert(rows@[i].fingerprint@ == key@);
                assert(!observed(fingerprint,rows@[i],key,false));
                assert forall|a:int,b:int| 0 <= a < b < rows.len() implies
                    !(observed(fingerprint,rows@[a],key,true) && observed(fingerprint,rows@[b],key,true)) by {};
                assert forall|j:int,g:Option<u128>| unique_at(rows@,key,fingerprint,j)
                    && generation.ensures((&rows@[j],),g) implies g == expected by {
                    assert(observed(fingerprint,rows@[j],key,true));
                }
            }
        }
    }
    result
}

/// Generation mismatch leaves both the replacement and all unrelated rows intact.
fn remove_admitted_registration(
    rows:&mut Vec<Registration>, key:&str, expected:Option<u128>,
) -> (removed:Option<Registration>)
    ensures match removed {
        Some(record) => exists|i:int| eligible(old(rows)@,key,expected,i)
            && record == old(rows)@[i] && final(rows)@ == old(rows)@.remove(i),
        None => final(rows)@ == old(rows)@,
    },
{
    let ghost before = rows@;
    let removed = device_registration::remove_at_generation(rows,key,expected,fingerprint,generation);
    if let Some(record) = &removed {
        assert forall|j:int,b:bool| 0 <= j < before.len() && #[trigger] observed(fingerprint,before[j],key,b)
            implies (before[j].fingerprint@ == key@) == b by {};
        let ghost i = choose|i:int| unique_at(before,key,fingerprint,i)
            && *record == before[i] && record.generation == expected;
        assert(eligible(before,key,expected,i));
    }
    removed
}

/// Conditional round trip across the production profile I/O adapters. The codec
/// relation and the filesystem returning the last written UTF-8 image are inputs.
fn roundtrip_document<T, E, W, R, D>(
    path: u64, profile: T, encode: E, write: W, read: R, decode: D,
    Ghost(image): Ghost<Seq<u8>>, stages: (bool, bool, bool, bool),
) -> (out: Result<T, ()>)
    where E: FnOnce(&T) -> Result<String, ()>, W: FnOnce(&u64, &[u8]) -> Result<(), ()>,
          R: FnOnce(&u64) -> Result<String, ()>, D: FnOnce(&str) -> Result<T, ()>,
    requires
        encode.requires((&profile,)),
        forall|r: Result<String, ()>| #[trigger] encode.ensures((&profile,), r) ==>
            r.is_ok() == stages.0 && (r matches Ok(t) ==> vstd::utf8::encode_utf8(t@) == image),
        forall|data: &[u8]| data@ == image ==> #[trigger] write.requires((&path, data)),
        forall|data: &[u8], r: Result<(), ()>| data@ == image && #[trigger] write.ensures((&path, data), r)
            ==> r.is_ok() == stages.1,
        read.requires((&path,)),
        forall|r: Result<String, ()>| #[trigger] read.ensures((&path,), r) ==>
            r.is_ok() == stages.2 && (r matches Ok(t) ==> vstd::utf8::encode_utf8(t@) == image),
        forall|t: &str| vstd::utf8::encode_utf8(t@) == image ==> #[trigger] decode.requires((t,)),
        forall|t: &str, r: Result<T, ()>| vstd::utf8::encode_utf8(t@) == image && #[trigger] decode.ensures((t,), r)
            ==> r.is_ok() == stages.3 && (r matches Ok(p) ==> p == profile),
    ensures out.is_ok() == (stages.0 && stages.1 && stages.2 && stages.3),
            out matches Ok(p) ==> p == profile,
{
    crate::document_io::save(&path, &profile, encode, write)?;
    crate::document_io::load(&path, read, decode)
}

struct ReopenedProfile {
    enabled: bool,
    keypair: bool,
    rows: Vec<Registration>,
}

/// A successful reopen delivers precisely the registration rows published for this
/// owner. A failed reopen supplies no native-input admission. The disk adapter and
/// ownership of the profile path remain assumptions at this boundary.
fn reopen_after_removal<E,F>(rows:&mut Vec<Registration>, owner:&str, removed:&str, queried:&str,
    generation:Option<u128>,reopen:F) -> (out:Result<Option<(bool,Ghost<ReopenedProfile>)>,E>)
    where F:FnOnce(&str,&Vec<Registration>)->Result<ReopenedProfile,E>,
    requires forall|saved:&Vec<Registration>| #[trigger] reopen.requires((owner,saved)),
        forall|saved:&Vec<Registration>,loaded:ReopenedProfile|
            #[trigger] reopen.ensures((owner,saved),Ok(loaded)) ==> loaded.rows@==saved@,
    ensures ({
        let prior=old(rows)@;
        let saved=final(rows)@;
        &&& if out matches Ok(None) {
            saved==prior && !(exists|i:int| unique_at(prior,removed,fingerprint,i))
        } else {
            exists|i:int| unique_at(prior,removed,fingerprint,i) && saved==prior.remove(i)
        }
        &&& match out {
            Ok(None)=>true,
            Err(e)=>reopen.ensures((owner,&*final(rows)),Err(e)),
            Ok(Some((admitted,image)))=> {
                let loaded=image@;
                &&& reopen.ensures((owner,&*final(rows)),Ok(loaded)) && loaded.rows@==saved
                &&& queried@==removed@ ==> !admitted
                &&& admitted==(loaded.enabled && loaded.keypair && exists|j:int| eligible(saved,queried,generation,j))
            },
        }
    }),
{
    let ghost before=rows@;
    let deleted=device_registration::remove_unique(rows,removed,fingerprint);
    let Some(record)=deleted else {
        assert forall|i:int| !unique_at(before,removed,fingerprint,i) by {
            if unique_at(before,removed,fingerprint,i) {
                assert(observed(fingerprint,before[i],removed,true));
                assert forall|j:int| 0<=j<before.len() implies
                    (before[j].fingerprint@==removed@)==(j==i) by {
                    assert(observed(fingerprint,before[j],removed,j==i));
                }
                assert forall|a:int,b:int| 0<=a<b<before.len() implies
                    !(observed(fingerprint,before[a],removed,true) && observed(fingerprint,before[b],removed,true)) by {};
            }
        }
        return Ok(None);
    };
    let ghost index=choose|i:int| 0<=i<before.len() && record==before[i] && rows@==before.remove(i) &&
        forall|j:int| 0<=j<before.len() ==> observed(fingerprint,#[trigger] before[j],removed,j==i);
    assert(unique_at(before,removed,fingerprint,index));
    assert forall|j:int| 0<=j<rows.len() implies (#[trigger] rows@[j]).fingerprint@!=removed@ by {
        let orig=if j<index {j} else {j+1};
        assert(rows@[j]==before[orig]);
        assert(observed(fingerprint,before[orig],removed,false));
    }
    let loaded=match reopen(owner,rows) {
        Ok(loaded)=>loaded,
        Err(e)=>{assert(reopen.ensures((owner,&*rows),Err(e))); return Err(e);}
    };
    assert(reopen.ensures((owner,&*rows),Ok(loaded)));
    let admitted=resolve(loaded.enabled,loaded.keypair,loaded.rows.as_slice(),queried,generation).is_some();
    if queried==removed && admitted {
        let ghost j=choose|j:int| eligible(loaded.rows@,queried,generation,j);
        assert(loaded.rows@[j].fingerprint@==queried@);
    }
    Ok(Some((admitted,Ghost(loaded))))
}

/// Both signed parties must still occur in the single snapshot held by the
/// update. A successful callback returns the very rows it was given to publish.
struct CommandProfile<'a> { enabled:bool, keypair:bool, rows:&'a [Registration] }

spec fn current(profile:CommandProfile, stamp:(&str,Option<u128>)) -> bool {
    profile.enabled && profile.keypair
        && exists|i:int| eligible(profile.rows@,stamp.0,stamp.1,i)
}

fn current_stamp(profile:&CommandProfile, stamp:(&str,Option<u128>)) -> (r:bool)
    ensures r == current(*profile,stamp),
{
    resolve(profile.enabled,profile.keypair,profile.rows,stamp.0,stamp.1).is_some()
}

fn publish_rows<'a>(profile:CommandProfile<'a>) -> (rows:&'a [Registration])
    ensures rows == profile.rows,
{ profile.rows }

fn command_publication<'a>(profile:CommandProfile<'a>, caller:(&str,Option<u128>),
    responder:(&str,Option<u128>)) -> (published:Option<&'a [Registration]>)
    ensures published == if current(profile,caller) && current(profile,responder) {
        Some(profile.rows)
    } else { None },
{
    crate::profile_command::on_current_profile(profile,[caller,responder],current_stamp,publish_rows)
}

/// A duplicate reuses the selected profile; a new grant reaches save unchanged.
#[derive(PartialEq, Eq)]
enum GrantPublication<P,G> {
    Reuse(P),
    Save(P,G,Result<(),u8>),
}

fn grant_transaction<P:Copy,G:Copy>(profile:P, grant:G, present:bool, saved:Result<(),u8>)
    -> (out:GrantPublication<P,G>)
    ensures out == if present { GrantPublication::Reuse(profile) }
        else { GrantPublication::Save(profile,grant,saved) },
{
    crate::profile_command::publish_grant(profile,grant,
        |_:&P, _:&G| -> (r:bool) ensures r == present { present },
        |selected:P| -> (r:GrantPublication<P,G>) ensures r == GrantPublication::Reuse(selected) {
            GrantPublication::Reuse(selected)
        },
        |selected:P, candidate:G| -> (r:GrantPublication<P,G>)
            ensures r == GrantPublication::Save(selected,candidate,saved),
        { GrantPublication::Save(selected,candidate,saved) })
}

/// The same loaded registration snapshot gates both cache reuse and the save callback.
fn admitted_command_transaction<'a>(
    profile:CommandProfile<'a>, caller:(&str,Option<u128>), responder:(&str,Option<u128>),
    grant:u64, existing:Option<u64>, saved:Result<(),u8>,
) -> (out:Option<GrantPublication<&'a [Registration],u64>>)
    ensures out == if current(profile,caller) && current(profile,responder) {
        Some(if existing == Some(grant) { GrantPublication::Reuse(profile.rows) }
            else { GrantPublication::Save(profile.rows,grant,saved) })
    } else { None },
{
    crate::profile_command::on_current_profile(profile,[caller,responder],current_stamp,
        |loaded:CommandProfile<'a>| -> (result:GrantPublication<&'a [Registration],u64>)
            ensures result == if existing == Some(grant) { GrantPublication::Reuse(loaded.rows) }
                else { GrantPublication::Save(loaded.rows,grant,saved) },
        { grant_transaction(loaded.rows,grant,existing == Some(grant),saved) })
}

/// The egress grant is selected as a capsule and endpoint pair, never as a
/// profile-wide endpoint. The callback models the native endpoint comparison.
fn egress_transaction(profile:u64, capsule:u64, endpoint:u64, existing:Option<(u64,u64)>, saved:Result<(),u8>)
    -> (out:GrantPublication<u64,(u64,u64)>)
    ensures out == if existing == Some((capsule,endpoint)) { GrantPublication::Reuse(profile) }
        else { GrantPublication::Save(profile,(capsule,endpoint),saved) },
{
    let present = match existing {
        Some((stored_capsule,stored_endpoint)) => stored_capsule == capsule && stored_endpoint == endpoint,
        None => false,
    };
    grant_transaction(profile,(capsule,endpoint),present,saved)
}

/// The selected egress snapshot must still equal the pinned snapshot's value.
fn pinned_egress_profile(loaded:u64,pinned:Option<&u64>) -> (out:Option<u64>)
    ensures out == if pinned matches Some(expected) && *expected != loaded { None } else { Some(loaded) },
{
    crate::profile_command::admit_loaded(loaded,pinned,
        |expected:&u64,current:&u64| -> (r:bool) ensures r == (*expected == *current) {
            *expected == *current
        })
}

/// Follow the disk snapshot through pinned consent, both device checks, and
/// dispatch of the exact egress grant to either the reuse or save callback.
fn admitted_egress_transaction<'a>(
    profile:CommandProfile<'a>, loaded_id:u64, pinned:Option<&(CommandProfile<'a>,u64)>,
    caller:(&str,Option<u128>), responder:(&str,Option<u128>),
    grant:(u64,u64), existing:Option<(u64,u64)>, saved:Result<(),u8>,
) -> (out:Option<GrantPublication<&'a [Registration],(u64,u64)>>)
    ensures out == if (pinned matches Some(expected) && expected.1 != loaded_id)
        || !current(profile,caller) || !current(profile,responder) { None }
        else if existing == Some(grant) { Some(GrantPublication::Reuse(profile.rows)) }
        else { Some(GrantPublication::Save(profile.rows,grant,saved)) },
{
    let admitted = crate::profile_command::admit_loaded((profile,loaded_id),pinned,
        |expected:&(CommandProfile<'a>,u64), loaded:&(CommandProfile<'a>,u64)| -> (r:bool)
            ensures r == (expected.1 == loaded.1),
        { expected.1 == loaded.1 })?;
    let present = match existing {
        Some((capsule,endpoint)) => capsule == grant.0 && endpoint == grant.1,
        None => false,
    };
    crate::profile_command::on_current_profile(admitted.0,[caller,responder],current_stamp,
        |selected:CommandProfile<'a>| -> (r:GrantPublication<&'a [Registration],(u64,u64)>)
            ensures r == if present { GrantPublication::Reuse(selected.rows) }
                else { GrantPublication::Save(selected.rows,grant,saved) },
        { grant_transaction(selected.rows,grant,present,saved) })
}

spec fn fenced(owner:&str,key:&str,retire:Option<(&str,&str)>) -> bool {
    retire matches Some((who,which)) && who@ == owner@ && which@ == key@
}

fn same_channel(a:&u64,b:&u64) -> (same:bool)
    ensures same == (*a == *b),
{ *a == *b }

/// Append one fresh challenge to a consistent registry. Other channels may
/// already be serving or pending for this principal or any other principal.
fn bind_after_lookup(mut entries:Vec<Entry<u64>>, channel:u64, owner:&str, key:&str,
    retire:Option<(&str,&str)>) -> (accepted:bool)
    requires forall|i:int| 0 <= i < entries.len() ==> (#[trigger] entries@[i]).phase.consistent()
        && entries@[i].signal != channel,
    ensures accepted == !fenced(owner,key,retire),
{
    let ghost n = entries@.len() as int;
    entries.push(Entry { owner:owner.to_string(), phase:Phase::challenge(), signal:channel });
    let ghost before = entries@;
    if let Some((who,which)) = retire {
        let _drains = registry::retire_entries(entries.as_mut_slice(),who,which,registry::RetirementScope::Fingerprint);
        assert(registry::updated(before[n],entries@[n],who,which));
    }
    assert(entries@[n].phase.excludes(key@) == fenced(owner,key,retire));
    assert forall|j:int| 0 <= j < n implies (#[trigger] entries@[j]).signal != channel by {
        if let Some((who,which)) = retire {
            assert(registry::updated(before[j],entries@[j],who,which));
        }
    }
    let ghost prior = entries@;
    let outcome = registry::bind_registered(entries.as_mut_slice(),&channel,key.to_string(),None,same_channel);
    assert forall|i:int| 0 <= i < prior.len() && prior[i].signal == channel implies i == n by {};
    let binding = match outcome { Binding::Bound => Ok(()), _ => Err(()) };
    let serving = registry::finish_bound_channel(binding, channel,
        |receiver: u64| -> (session: u64) ensures session == receiver { receiver });
    proof {
        if let Ok(receiver) = serving {
            assert(receiver == channel);
            assert(entries@[n].signal == channel);
            assert(entries@[n].phase.bound() == Some(key@));
        }
    }
    serving.is_ok()
}

// A retired watch observation cannot commit any change to the registry
// or pass the original receiver into a serving session.
fn bind_retired_challenge(
    entries: &mut [Entry<u64>], channel: u64, key: String, generation: Option<u128>,
) -> (out: Result<u64, (u64, ())>)
    requires forall|i: int| 0 <= i < old(entries).len() ==> old(entries)@[i].phase.consistent(),
    ensures out == Err((channel, ())), final(entries)@ == old(entries)@,
{
    let state = registry::bind_live_registered(entries, true, &channel, key, generation, same_channel);
    let binding = match state { Binding::Bound => Ok(()), _ => Err(()) };
    registry::finish_bound_channel(binding, channel,
        |receiver: u64| -> (session: u64) ensures session == receiver { receiver })
}

/// Exact-generation retirement captures the same registered channel that
/// a guarded session poll will read. Other channels cannot appear in the batch.
pub(crate) fn retire_exact_session_channel<'a>(
    entries: &mut [Entry<u64>], owner: &'a str, key: &'a str, generation: Option<u128>,
) -> (batch: registry::DrainBatch<'a, u64>)
    requires forall|i: int| 0 <= i < old(entries).len() ==> old(entries)@[i].phase.consistent(),
    ensures
        batch.identity() == (owner, key),
        batch.scope() == registry::RetirementScope::Registration(generation),
        forall|channel: u64| #[trigger] batch.handles().contains(channel) == (
            exists|i: int| 0 <= i < old(entries).len()
                && (#[trigger] old(entries)@[i]).signal == channel
                && old(entries)@[i].owner@ == owner@
                && old(entries)@[i].phase.bound() == Some(key@)
                && old(entries)@[i].phase.generation() == generation
        ),
{
    let batch = registry::retire_and_capture(entries, owner, key,
        registry::RetirementScope::Registration(generation),
        |signal: &u64| -> (captured: u64) ensures captured == *signal { *signal });
    proof {
        let scope = registry::RetirementScope::Registration(generation);
        let slots = choose|slots: Seq<usize>| slots.len() == batch.handles().len() && slots.no_duplicates()
            && (forall|j: usize| #[trigger] slots.contains(j) ==
                (j < old(entries).len() && registry::target(old(entries)@[j as int], owner, key, scope)))
            && (forall|k: int| 0 <= k < slots.len() ==>
                batch.handles()[k] == old(entries)@[slots[k] as int].signal);
        assert forall|channel: u64| #[trigger] batch.handles().contains(channel) == (
            exists|i: int| 0 <= i < old(entries).len()
                && (#[trigger] old(entries)@[i]).signal == channel
                && old(entries)@[i].owner@ == owner@
                && old(entries)@[i].phase.bound() == Some(key@)
                && old(entries)@[i].phase.generation() == generation
        ) by {
            if batch.handles().contains(channel) {
                let k = choose|k: int| 0 <= k < batch.handles().len() && batch.handles()[k] == channel;
                let i = slots[k];
                assert(slots.contains(i));
                assert(registry::target(old(entries)@[i as int], owner, key, scope));
            } else if exists|i: int| 0 <= i < old(entries).len()
                && (#[trigger] old(entries)@[i]).signal == channel
                && old(entries)@[i].owner@ == owner@
                && old(entries)@[i].phase.bound() == Some(key@)
                && old(entries)@[i].phase.generation() == generation {
                let i = choose|i: int| 0 <= i < old(entries).len()
                    && (#[trigger] old(entries)@[i]).signal == channel
                    && old(entries)@[i].owner@ == owner@
                    && old(entries)@[i].phase.bound() == Some(key@)
                    && old(entries)@[i].phase.generation() == generation;
                assert(slots.contains(i as usize));
                let k = choose|k: int| 0 <= k < slots.len() && slots[k] == i as usize;
                assert(batch.handles().contains(batch.handles()[k]));
            }
        }
    }
    batch
}

/// One signed envelope and the profile observed when re-entering its authority.
/// The two sides of a reply can observe different snapshots.
pub(super) struct SignedLookup<'a> {
    enabled:bool, keypair:bool, rows:&'a [Registration], fingerprint:&'a str,
    generation:Option<u128>, principal:&'a str, retirement:Option<(&'a str,&'a str)>,
}

impl SignedLookup<'_> {
    pub(super) closed spec fn permitted(&self) -> bool {
        self.enabled && self.keypair && !fenced(self.principal,self.fingerprint,self.retirement)
            && exists|i:int| eligible(self.rows@,self.fingerprint,self.generation,i)
    }

    pub(super) fn admission(&self) -> (r:Result<Option<u128>,()>)
        ensures r.is_ok() == self.permitted(),
    {
        if resolve(self.enabled,self.keypair,self.rows,self.fingerprint,self.generation).is_some()
            && bind_after_lookup(Vec::new(),0,self.principal,self.fingerprint,self.retirement) { Ok(self.generation) } else { Err(()) }
    }
}

/// Profile removal receives the selected subject only after each fence stage
/// succeeds. The gateway publication uses the durable epoch returned for it.
fn checked_retirement_subject<T: Copy, E: Copy>(
    subject: T, requested: u64, first_live: Result<(),E>, native: Result<(),E>,
    compatibility: Result<u64,E>, last_live: Result<(),E>,
) -> (out: Result<T,E>)
    ensures out == match first_live {
        Err(error) => Err(error),
        Ok(()) => match native {
            Err(error) => Err(error),
            Ok(()) => match compatibility {
                Err(error) => Err(error),
                Ok(_) => match last_live {
                    Err(error) => Err(error),
                    Ok(()) => Ok(subject),
                },
            },
        },
    },
{
    use crate::device_retirement_sequence::LiveFence;
    let live = LiveFence::publish(subject, requested,
        |selected: &T, epoch: u64| -> (published: Result<(),E>)
            requires *selected == subject, epoch == requested,
            ensures published == first_live,
        { first_live })?;
    let ready = live.native_persisted(native)?;
    let durable = ready.record(
        |selected: &T, epoch: u64| -> (stored: Result<u64,E>)
            requires *selected == subject, epoch == requested,
            ensures stored == compatibility,
        { compatibility });
    ready.finish(durable,
        |selected: &T, epoch: u64| -> (published: Result<(),E>)
            requires *selected == subject, compatibility == Ok(epoch),
            ensures published == last_live,
        { last_live })
}

}
