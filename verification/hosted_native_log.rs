//! Compose the native UID lookup and log admission with the locked tracker transition.
use std::collections::HashMap;
use vstd::{prelude::*,std_specs::hash::hash_map_inv};
use crate::native_log_admission::Operation;
use crate::native_log_dispatch::{DaemonPolicy,Destination,Event,Output};
use crate::windows_append_confirmation::{Call,Failure};
use crate::principal_invocation_state::{PrincipalInvocation,acquire,binding};

verus! {

/// Interpret a warm refusal as a selected destination with no file. Cold misses
/// permit fallback. Both cache results identify the exact callback's file.
fn select_log_file(
    invocation: &mut Option<u64>, owner: &mut Option<u64>, invocation_open: Option<u64>,
    owner_open: Option<u64>, invocation_allowed: bool, owner_allowed: bool,
) -> (out: Option<Option<u64>>)
    ensures *final(invocation) == (if old(invocation).is_some() { *old(invocation) } else { invocation_open }),
        *final(owner) == (if final(invocation).is_some() || old(owner).is_some() { *old(owner) } else { owner_open }),
        out == match *old(invocation) {
            Some(f) => Some(if invocation_allowed { Some(f) } else { None }),
            None => match invocation_open {
                Some(f) => Some(Some(f)),
                None => match *old(owner) {
                    Some(f) => Some(if owner_allowed { Some(f) } else { None }),
                    None => match owner_open { Some(f) => Some(Some(f)), None => None },
                },
            },
        },
{
    crate::native_log_dispatch::resolve_slots(invocation,owner,
        |f:&u64| -> (r:Option<u64>) ensures r == (if invocation_allowed {Some(*f)} else {None})
            { if invocation_allowed {Some(*f)} else {None} },
        || -> (r:Option<(Option<u64>,Option<u64>)>)
            ensures r == match invocation_open {Some(f) => Some((Some(f),Some(f))), None => None}
            { match invocation_open {Some(f) => Some((Some(f),Some(f))), None => None} },
        |f:&u64| -> (r:Option<u64>) ensures r == (if owner_allowed {Some(*f)} else {None})
            { if owner_allowed {Some(*f)} else {None} },
        || -> (r:Option<(Option<u64>,Option<u64>)>)
            ensures r == match owner_open {Some(f) => Some((Some(f),Some(f))), None => None}
            { match owner_open {Some(f) => Some((Some(f),Some(f))), None => None} })
}

spec fn available(entries:Map<u64,PrincipalInvocation>,owner:u64) -> bool {
    let (retired,count) = binding(entries,owner);
    !retired && count < usize::MAX
}

/// A managed log's UID supplies its current bidirectional directory binding
/// before reusing or requesting the selected alias's lifecycle admission.
fn log_for_uid<'a>(aliases:&HashMap<u64,u64>,principals:&HashMap<u64,u64>,
    uid:u64,tracker:u64,held:Option<&'a (u64,Option<u64>)>,entries:HashMap<u64,PrincipalInvocation>)
    -> (out:Option<(u64,bool)>)
    requires hash_map_inv(aliases), hash_map_inv(principals), hash_map_inv(&entries),
    ensures match principals@.get(uid) {
        None => out.is_none(),
        Some(alias) => if aliases@.get(alias) == Some(uid) {
            out == Some((alias, available(entries@,alias) || (held matches Some(g) && g.0 == tracker && g.1 == Some(alias))))
        } else {out.is_none()},
    },
{
    let operation = move |alias:&u64| -> (r:(u64,bool))
        ensures r == (*alias,available(entries@,*alias) || (held matches Some(g) && g.0 == tracker && g.1 == Some(*alias)))
    { (*alias,log_operation(&tracker,alias,held,entries).is_some()) };
    crate::principal_binding::with_live_alias(aliases,principals,&uid,operation).ok()
}

/// Reusing an outstanding log operation after retirement requires the same
/// tracker and owner. Otherwise opening a managed log needs a new guard.
fn log_operation<'a>(tracker:&u64,owner:&u64,held:Option<&'a (u64,Option<u64>)>,entries:HashMap<u64,PrincipalInvocation>)
    -> (out:Option<crate::native_log_admission::Operation<'a,(u64,Option<u64>)>>)
    requires hash_map_inv(&entries),
    ensures ({
        let live = available(entries@,*owner);
        let matches = held matches Some(g) && g.0 == *tracker && g.1 == Some(*owner);
        match out {
            Some(crate::native_log_admission::Operation::Borrowed{_borrowed:g}) => matches && held == Some(g),
            Some(crate::native_log_admission::Operation::Owned{_owned:g}) => !matches && live && g == (*tracker,Some(*owner)),
            None => !matches && !live,
        }
    }),
{
    let covers = |g:&(u64,Option<u64>),t:&u64,p:&u64| -> (ok:bool)
        ensures ok == (g.0 == *t && g.1 == Some(*p))
    {
        crate::principal_invocation_state::covers(&g.0,g.1.as_ref(),t,p,
            |a:&u64,b:&u64| -> (same:bool) ensures same == (*a == *b) { *a == *b })
    };
    let begin = move |t:&u64,p:&u64| -> (g:Option<(u64,Option<u64>)>)
        ensures g == (if available(entries@,*p) {Some((*t,Some(*p)))} else {None})
    {
        let mut tracked = entries;
        match acquire(&mut tracked,p) {
            Some(key) => Some((*t,Some(key))),
            None => None,
        }
    };
    crate::native_log_admission::admit(tracker,owner,held,covers,begin)
}

/// Compose the locked tracker decision with dispatch for a single managed file.
/// The native resolver supplies the candidate and classifies injected files.
fn managed_write<'a,F,R,O:Output<F,Operation<'a,(u64,Option<u64>)>,R>>(
    output:&mut O, file:F, record:&R, policy:DaemonPolicy, tracker:u64, owner:u64,
    held:Option<&'a (u64,Option<u64>)>, entries:HashMap<u64,PrincipalInvocation>,
)
    requires hash_map_inv(&entries),
    ensures ({
        let prior = old(output).events();
        let after = final(output).events();
        let covers = held matches Some(g) && *g == (tracker,Some(owner));
        if !covers && !available(entries@,owner) {
            after == prior.push(Event::Daemon(*record))
        } else {
            match after[prior.len() as int] {
                Event::Write(f,Some(guard),line,written) => {
                    &&& f == file && line == *record
                    &&& match guard {
                        Operation::Borrowed{_borrowed:g} => covers && held == Some(g),
                        Operation::Owned{_owned:g} => !covers && available(entries@,owner) && g == (tracker,Some(owner)),
                    }
                    &&& {
                        let first = prior.push(Event::Write(file,Some(guard),*record,written));
                        after == if !written || policy is Always { first.push(Event::Daemon(*record)) } else { first }
                    }
                },
                _ => false,
            }
        }
    }),
{
    let destination = match log_operation(&tracker,&owner,held,entries) {
        Some(guard) => Destination::Managed(file,guard),
        None => Destination::Absent,
    };
    crate::native_log_dispatch::dispatch(output,&destination,record,policy);
}

/// Once a public file slot is populated, compare its identity to the selected
/// binding before writing. The concrete Arc pointer comparison and observation
/// of the eager or OnceLock slot supply these identities in the native host.
fn warm_write<B,G,R,A:crate::native_log_dispatch::Admission<B,G>,O:Output<u64,G,R>>(
    admission:&mut A, output:&mut O, file:u64, cached:Option<(&B,&u64)>,
    record:&R, policy:DaemonPolicy,
)
    ensures ({
        let attempts = final(admission).attempts();
        let old_attempts = old(admission).attempts();
        let before = old(output).events();
        let after = final(output).events();
        let matched = cached matches Some((_,other)) && *other == file;
        &&& if matched {
            cached matches Some((binding,_)) && attempts == old_attempts.push((*binding,attempts.last().1))
        } else { attempts == old_attempts }
        &&& if matched && attempts.last().1.is_none() {
            after == before.push(Event::Daemon(*record))
        } else {
            let guard = if matched { attempts.last().1 } else { None };
            match after[before.len() as int] {
                Event::Write(f,g,line,written) => {
                    &&& f == file && g == guard && line == *record
                    &&& {
                        let first = before.push(Event::Write(file,guard,*record,written));
                        after == if !written || policy is Always { first.push(Event::Daemon(*record)) } else { first }
                    }
                },
                _ => false,
            }
        }
    }),
{
    let destination = crate::native_log_dispatch::resolve_warm(admission,file,cached,
        |a:&u64,b:&u64| -> (same:bool) ensures same == (*a == *b) { *a == *b });
    crate::native_log_dispatch::dispatch(output,&destination,record,policy);
}

/// On Unix, either exclusive creation returned this handle, or the open
/// of the same parent and leaf returned it and identity confirmation passed.
fn append_handle<T,I,H,E,A:crate::private_append_leaf::LeafAccess<T,I,H,E>>(io:&mut A,target:&T)
    -> (out:Result<H,E>)
    ensures ({
        let prior = old(io).calls().len();
        let calls = final(io).calls();
        &&& prior < calls.len() <= prior + 5
        &&& match out {
            Ok(h) => match calls.last() {
                crate::private_append_leaf::Call::Create(t,Ok(created)) => t == *target && created == h,
                crate::private_append_leaf::Call::Confirm(t,id,opened,Ok(())) => t == *target && opened == h &&
                    calls[calls.len()-2] == crate::private_append_leaf::Call::Open(*target,Ok(h)) &&
                    calls[calls.len()-3] == crate::private_append_leaf::Call::Observe(*target,Ok(id)),
                _ => false,
            },
            Err(_) => true,
        }
    }),
{
    let out = crate::private_append_leaf::open(io,target);
    out
}


/// A returned Windows handle is the leaf whose volume matched the retained
/// root. The parent and root-directory checks precede the final recapture.
fn windows_handle<H,D,P,E,A:crate::windows_append_confirmation::Checks<H,D,P,E>>(
    io:&mut A,file:H,root:&H,parent:&D,root_directory:&D,path:&P,
) -> (out:Result<H,crate::windows_append_confirmation::Failure<E>>)
    ensures ({
        let prior = old(io).calls().len() as int;
        let calls = final(io).calls();
        match out {
            Ok(h) => {
                &&& h == file
                &&& calls.len() == prior + 5
                &&& (calls[prior] matches Call::Volume(leaf,Ok(v)) &&
                    leaf == h && calls[prior+1] == Call::Volume(*root,Ok(v)))
                &&& calls[prior+2] == Call::Directory(*parent,None)
                &&& calls[prior+3] == Call::Directory(*root_directory,None)
                &&& calls[prior+4] == Call::Recapture(*path,*root,None)
            },
            Err(Failure::CrossVolume) => {
                &&& calls.len() == prior + 2
                &&& (calls[prior] matches Call::Volume(leaf,Ok(v)) && leaf == file &&
                    (calls[prior+1] matches Call::Volume(r,Ok(w)) && r == *root && v != w))
            },
            Err(Failure::Native(error)) => {
                let n = calls.len() - prior;
                if n == 1 {
                    calls[prior] == Call::Volume(file,Err(error))
                } else {
                    calls[prior] matches Call::Volume(h,Ok(volume)) && h == file && (
                        if n == 2 {
                            calls[prior+1] == Call::Volume(*root,Err(error))
                        } else {
                            &&& calls[prior+1] == Call::Volume(*root,Ok(volume))
                            &&& if n == 3 {
                                calls[prior+2] == Call::Directory(*parent,Some(error))
                            } else {
                                &&& calls[prior+2] == Call::Directory(*parent,None)
                                &&& if n == 4 {
                                    calls[prior+3] == Call::Directory(*root_directory,Some(error))
                                } else {
                                    &&& n == 5
                                    &&& calls[prior+3] == Call::Directory(*root_directory,None)
                                    &&& calls[prior+4] == Call::Recapture(*path,*root,Some(error))
                                }
                            }
                        }
                    )
                }
            },
        }
    }),
{
    crate::windows_append_confirmation::finish(io,file,root,parent,root_directory,path)
}

fn guest_log_publication_requires_both_guards(
    record:(u64,u8,u64), principal_live:bool, device_live:bool,
) -> (out:Result<((u64,u8,u64),u64,u64),u8>)
    ensures out == if !principal_live { Err(1) } else if !device_live { Err(2) }
        else { Ok((record,11,22)) },
{
    let admission = if !principal_live { Err(1) } else if !device_live { Err(2) }
        else { Ok((11,22)) };
    crate::native_log_dispatch::admitted_guest_log(record,admission,
        |value:(u64,u8,u64), operation:u64, session:u64| -> (receipt:((u64,u8,u64),u64,u64))
            ensures receipt == (value,operation,session),
        { (value,operation,session) },
    )
}

}
