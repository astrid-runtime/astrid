//! Read the peer identity from the specific registration observed under the manager lock.
use crate::peer_selection::{select, LookupError};
use std::collections::HashMap;
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::std_specs::hash::hash_map_inv;
#[cfg(verus_keep_ghost)]
use vstd::string::StringSliceAdditionalSpecFns;

verus! {
/// Route the same prepared operation through the reserved owner at native start.
fn principal_stdio_start(
    owner: u8,
    alias: &[u8],
    forward: Option<&[u8; 32]>,
    reverse: Option<&[u8]>,
    start: (u64, u64),
) -> (out: Result<(u64, (u64, u64)), (u64, u64)>)
    ensures out == if (forward matches Some(uid) && uid@ == Seq::new(32, |_: int| owner))
        && (reverse matches Some(current) && current@ == alias@)
    { Ok((owner as u64, start)) } else { Err(start) },
{
    crate::mcp_launch_scope::dispatch(
        crate::RuntimeScope::Principal(owner as u64), start,
        |system: (u64, u64)| -> (out: Result<(u64, (u64, u64)), (u64, u64)>)
            ensures out == Err(system),
        { Err(system) },
        |uid: u64, prepared: (u64, u64)| -> (out: Result<(u64, (u64, u64)), (u64, u64)>)
            requires uid <= u8::MAX,
            ensures out == if (forward matches Some(selected) && selected@ == Seq::new(32, |_: int| uid as u8))
                && (reverse matches Some(current) && current@ == alias@)
            { Ok((uid, prepared)) } else { Err(prepared) },
        {
            let encoded = [uid as u8; 32];
            assert(encoded@ =~= Seq::new(32, |_: int| uid as u8));
            crate::principal_binding::with_pair(alias, &encoded, forward, reverse, prepared,
                |native_start: (u64, u64)| -> (out: (u64, (u64, u64)))
                    ensures out == (uid, native_start),
                { (uid, native_start) },
            )
        },
    )
}

/// A modeled registration carries its insertion identity and prepared target.
/// Native code compares Arc identity and retains the live manager observation.
fn start_current_principal_registration(
    registrations: &HashMap<String, (u64, u64)>,
    name: &str,
    insertion: u64,
    owner: u8,
    alias: &[u8],
    forward: Option<&[u8; 32]>,
    reverse: Option<&[u8]>,
) -> (out: Result<Result<(u64, (u64, u64)), (u64, u64)>, LookupError>)
    requires hash_map_inv(registrations),
    ensures match out {
        Err(LookupError::Missing) =>
            forall|k: String| #[trigger] registrations@.contains_key(k) ==> k@ != name@,
        Err(LookupError::Disconnected) =>
            exists|k: String| #[trigger] registrations@.contains_key(k)
                && k@ == name@ && registrations@[k].0 != insertion,
        Ok(authorized) =>
            exists|k: String| #[trigger] registrations@.contains_key(k)
                && k@ == name@ && registrations@[k].0 == insertion
                && authorized == if (forward matches Some(uid)
                    && uid@ == Seq::new(32, |_: int| owner))
                    && (reverse matches Some(current) && current@ == alias@)
                { Ok((owner as u64, registrations@[k])) } else { Err(registrations@[k]) },
    },
{
    let registration = select(registrations, name,
        |row: &(u64, u64)| -> (chosen: Option<(u64, u64)>)
            ensures chosen == if row.0 == insertion { Some(*row) } else { None },
        { if row.0 == insertion { Some(*row) } else { None } },
    )?;
    Ok(principal_stdio_start(owner, alias, forward, reverse, registration))
}

/// Compose the current insertion and owner decisions at deferred payload release.
fn release_parked_principal_registration<R, F: FnOnce((u64, u64)) -> Result<R, ()>>(
    registrations: &HashMap<String, u64>,
    name: &str,
    insertion: u64,
    alias: &[u8],
    uid: &[u8; 32],
    forward: Option<&[u8; 32]>,
    reverse: Option<&[u8]>,
    live: bool,
    parked: (u64, u64),
    release: F,
) -> (out: Result<Result<R, ()>, LookupError>)
    requires hash_map_inv(registrations), live ==> release.requires((parked,)),
    ensures match out {
        Err(LookupError::Missing) =>
            forall|k: String| #[trigger] registrations@.contains_key(k) ==> k@ != name@,
        Err(LookupError::Disconnected) =>
            exists|k: String| #[trigger] registrations@.contains_key(k)
                && k@ == name@ && registrations@[k] != insertion,
        Ok(decision) =>
            (exists|k: String| #[trigger] registrations@.contains_key(k)
                && k@ == name@ && registrations@[k] == insertion)
                && if live && (forward matches Some(current) && current@ == uid@)
                    && (reverse matches Some(current) && current@ == alias@)
                { release.ensures((parked,), decision) } else { decision == Err(()) },
    },
{
    select(registrations, name, |row: &u64| -> (chosen: Option<()>)
        ensures chosen == if *row == insertion { Some(()) } else { None },
    {
        if *row == insertion { Some(()) } else { None }
    })?;
    let authorized = crate::principal_binding::with_pair(
        alias, uid, forward, reverse, parked,
        |process: (u64, u64)| -> (result: Result<R, ()>)
            requires process == parked,
            ensures if live { release.ensures((process,), result) } else { result == Err(()) },
        {
            crate::launch_release_policy::release_if_live(process, live, (), release)
        },
    );
    Ok(match authorized {
        Ok(released) => released,
        Err(_) => Err(()),
    })
}

/// A missing, unopened or replaced connection cannot change the installed tools.
fn publish_installed_tool_list(
    installed: Option<&u64>, origin: &u64, old_tools: u64, notice: u64,
) -> (out: (bool, u64))
    ensures out == if installed matches Some(connection) && *connection == *origin
        { (true, notice) } else { (false, old_tools) },
{
    let mut visible = old_tools;
    let accepted = crate::mcp_catalog_update::publish(installed, origin, &mut visible, notice,
        |a: &u64, b: &u64| -> (same: bool) ensures same == (*a == *b), { *a == *b },
    );
    (accepted, visible)
}

fn publish_live_tool_list(
    retired: bool, installed: Option<&u64>, origin: &u64, old_tools: u64, notice: u64,
) -> (out: (bool, u64))
    ensures out == if !retired && (installed matches Some(connection) && *connection == *origin)
        { (true, notice) } else { (false, old_tools) },
{
    let mut slot = crate::mcp_receipt_slot::ReceiptSlot::<u64>::new();
    if retired {
        slot.retire(|_: &u64| {});
    }
    match slot.while_live(notice, |incoming: u64| -> (result: (bool, u64))
        ensures result == if installed matches Some(connection) && *connection == *origin
            { (true, incoming) } else { (false, old_tools) }
        { publish_installed_tool_list(installed, origin, old_tools, incoming) }) {
        Ok(result) => result,
        Err(_) => (false, old_tools),
    }
}

/// A directly requested stop and transport drop share one sticky request.
fn owned_child_cleanup_request(graceful: bool) -> (out: (Option<bool>, bool, bool))
    ensures out == (Some(graceful), true, false),
{
    let mut pending = None;
    let first = crate::mcp_cleanup_handoff::request(&mut pending, graceful);
    let later_drop = crate::mcp_cleanup_handoff::request(&mut pending, false);
    (pending, first, later_drop)
}

/// Recording the receipt keeps the child and its actor endpoints intact on
/// both pipe outcomes. The native adapter creates the channel pairs.
fn retained_launch_observation(child: u64, receipt: u64, writer: u64, requests: u64, pipes_ready: bool)
    -> (out: (Result<u64, u64>, u64, u64, u64))
    ensures out == ((if pipes_ready { Ok(child) } else { Err(child) }), receipt, writer, requests),
{
    let (spawned, recorded) = crate::mcp_registration_receipt::retain((child, receipt, writer, requests),
        |spawned: &(u64, u64, u64, u64)| -> (observed: u64)
            ensures observed == spawned.1,
        { spawned.1 },
    );
    let configured = if pipes_ready { Ok(spawned.0) } else { Err(spawned.0) };
    (configured, recorded, spawned.2, spawned.3)
}

/// Sealing detaches the exact registry and observes every retained child,
/// including children that no longer have a registry row.
fn sealed_mcp_supervisor<'a>(
    running: &mut HashMap<String, u64>, receipts: &'a [u64], child: u64,
) -> (result: (HashMap<String, u64>, &'a [u64], Option<u64>))
    ensures
        result.0@ == old(running)@,
        final(running)@ == Map::<String, u64>::empty(),
        result.1@ == receipts@,
        result.2.is_none(),
{
    let mut shutdown = None;
    let (rows, observed) =
        crate::mcp_supervision_policy::seal_and_detach(&mut shutdown, (), running, receipts);
    let late = crate::mcp_supervision_policy::admit(
        shutdown.is_none(), || -> (out: u64) ensures out == child, { child },
    );
    (rows, observed, late)
}

/// A replacement under the same key cannot shelter an older child.
fn request_detached_child(batch: Option<&u64>, recorded: &(u64, u64)) -> (out: Option<u64>)
    ensures out == if batch.is_none() || *batch.unwrap() != recorded.0 {
        Some(recorded.1)
    } else {
        None
    },
{
    crate::mcp_supervision_policy::request_detached(batch, recorded,
        |slot: &u64, receipt: &(u64, u64)| -> (same: bool) ensures same == (*slot == receipt.0),
        { *slot == receipt.0 },
        |receipt: &(u64, u64)| -> (child: u64) ensures child == receipt.1,
        { receipt.1 },
    )
}

/// The observed child receipt joins the existing pending receipts.
fn supervise_mcp_child(mut pending: Vec<u64>, receipt: u64) -> (out: Vec<u64>)
    ensures out@ == pending@.push(receipt),
{
    crate::mcp_supervision_policy::remember(&mut pending, receipt);
    pending
}

/// Compose manifest admission with the two authority fields read by stdio
/// command preparation. The native ServerConfig assembly transfers the fields.
fn native_capsule_command<D,L,P,C,T,E,B:crate::stdio_policy::Builder<C,T,E>>(
    builder:&mut B, domains:&[D], listeners:&[L], peers:&[P], program:&str, config:&C,
) -> (out:Option<Result<T,E>>)
    ensures if domains.len() > 0 || listeners.len() > 0 || peers.len() > 0 {
        out.is_none() && final(builder).calls() == old(builder).calls()
    } else {
        out matches Some(result) && final(builder).calls() == old(builder).calls().push(
            crate::stdio_policy::Build::Sandboxed(program@,*config,false,result))
    },
{
    let settings = crate::capsule_stdio_network::admit(domains,listeners,peers)?;
    Some(crate::stdio_policy::prepare(builder,program,config,settings.trusted,settings.allow_network))
}

/// Compose platform path validation and wrapper selection with native command
/// assembly. Config is the prepared sandbox configuration and child is the
/// resolved executable plus its arguments. The host translates native errors.
fn sandbox_child<C,P,E,H,T,B:crate::prefix_policy::Platform<C,P,E>,A:crate::stdio_policy::Assembler<P,H,T>>(
    platform:&mut B, assembler:&mut A, config:&C, child:&H, policy:crate::prefix_policy::SandboxPolicy,
) -> (out:Result<T,E>)
    ensures ({
        let checks = old(platform).checks();
        let commands = old(assembler).commands();
        let valid = checks.push(crate::prefix_policy::Check::Paths(*config,None));
        let observed = final(platform).checks();
        let built = final(assembler).commands();
        match out {
            Err(e) => built == commands && (
                observed == checks.push(crate::prefix_policy::Check::Paths(*config,Some(e))) ||
                (policy is Required && observed == valid.push(crate::prefix_policy::Check::Platform(*config,Err(e))))),
            Ok(cmd) => match policy {
                crate::prefix_policy::SandboxPolicy::Required => {
                    observed.last() matches crate::prefix_policy::Check::Platform(c,Ok(p)) &&
                    c == *config && observed == valid.push(crate::prefix_policy::Check::Platform(*config,Ok(p))) &&
                    built == commands.push(crate::stdio_policy::Assembly::Wrapped(p,*child,cmd))
                },
                crate::prefix_policy::SandboxPolicy::Off => observed == valid &&
                    built == commands.push(crate::stdio_policy::Assembly::Bare(*child,cmd)),
            },
        }
    }),
{
    let prefix = crate::prefix_policy::select(platform,config,policy);
    crate::stdio_policy::assemble(assembler,prefix,child)
}

/// After native path shape checks, no forbidden byte can enter a quoted field.
/// Successful encoding preserves the selected operation and the exact path.
fn sandbox_path_rule(kind:&crate::seatbelt_profile::PathRule, path:&str) -> (out:Option<String>)
    ensures
        out.is_none() == (exists|i:int| 0 <= i < path.spec_bytes().len() &&
            ({ let byte = #[trigger] path.spec_bytes()[i]; byte == 0 || byte == 34 || byte == 92 })),
        out matches Some(rule) ==> rule@ == match kind {
            crate::seatbelt_profile::PathRule::Literal => "    (literal \""@ + path@ + "\")"@,
            crate::seatbelt_profile::PathRule::Subpath => "    (subpath \""@ + path@ + "\")"@,
            crate::seatbelt_profile::PathRule::DenyWrite => "(deny file-write* (literal \""@ + path@ + "\"))"@,
            crate::seatbelt_profile::PathRule::Hide => "(deny file-read* (subpath \""@ + path@ +
                "\"))\n(deny file-write* (subpath \""@ + path@ + "\"))"@,
        },
{
    let value = crate::path_literal::checked(path)?;
    Some(kind.render(value))
}

spec fn hidden_classification<'a,C:crate::seatbelt_profile::Components>(rules:&crate::seatbelt_profile::Rules<'a>)
    -> Seq<(&'a str,bool)> {
    rules.hidden@.map(|_, root| (root,
        C::parts(root).is_prefix_of(C::parts(rules.writable_root)) ||
        (exists|i:int| 0 <= i < rules.extra_reads.len() &&
            C::parts(root).is_prefix_of(C::parts(#[trigger] rules.extra_reads@[i]))) ||
        (exists|i:int| 0 <= i < rules.extra_writes.len() &&
            C::parts(root).is_prefix_of(C::parts(#[trigger] rules.extra_writes@[i]))) ||
        (exists|i:int| 0 <= i < rules.injections.len() &&
            C::parts(root).is_prefix_of(C::parts(#[trigger] rules.injections@[i])))))
}

/// Specify the authority of every ordered rule group independently of the renderer.
spec fn seatbelt_file_policy<C:crate::seatbelt_profile::Components>(rules:&crate::seatbelt_profile::Rules) -> Seq<char> {
    use crate::seatbelt_profile::{BASE_RULES, hidden_group, PathRule};
    let classified = hidden_classification::<C>(rules);
    let early = hidden_group(classified, true, rules.hidden@.len());
    let late = hidden_group(classified, false, rules.hidden@.len());
    BASE_RULES@ + PathRule::Hide.group(early, early.len()) +
        "\n(allow file-read-metadata\n"@ +
        PathRule::Literal.group(rules.ancestors@, rules.ancestors@.len()) +
        "\n)\n(allow file-read*\n    (subpath \""@ + rules.writable_root@ + "\")\n"@ +
        PathRule::Subpath.group(rules.extra_reads@, rules.extra_reads@.len()) + seq!['\n'] +
        PathRule::Literal.group(rules.injections@, rules.injections@.len()) +
        "\n)\n(allow file-write*\n    (subpath \""@ + rules.writable_root@ + "\")\n"@ +
        PathRule::Subpath.group(rules.extra_writes@, rules.extra_writes@.len()) +
        "\n)\n"@ + PathRule::Hide.group(late, late.len()) + seq!['\n'] +
        PathRule::DenyWrite.group(rules.injections@, rules.injections@.len())
}

/// Compare both native policy encodings for the same network setting. The
/// Linux prefix supplied by the mount builder and Seatbelt file-rule inputs
/// remain explicit parameters of this result.
fn platform_network<C:crate::seatbelt_profile::Components>(network:bool, rules:&crate::seatbelt_profile::Rules, mut mounts:Vec<&'static str>)
    -> (out:(String,Vec<&'static str>))
    ensures
        out.0@ == "(version 1)\n(deny default)\n(allow process-exec*)\n(allow process-fork)\n"@ +
            (if network { "(allow network*)"@ } else { seq![] }) + seatbelt_file_policy::<C>(rules),
        out.1@ == if network {
            mounts@ + seq!["--unshare-all","--share-net","--die-with-parent","--"]
        } else { mounts@ + seq!["--unshare-all","--die-with-parent","--"] },
{
    let ghost before = mounts@;
    assert(rules.classified::<C>() =~= hidden_classification::<C>(rules));
    let profile = rules.render::<C>(network);
    crate::bwrap_flags::finish(&mut mounts,network,
        |s:&'static str| -> (v:&'static str) ensures v == s { s });
    assert(mounts@ =~= if network {
        before + seq!["--unshare-all","--share-net","--die-with-parent","--"]
    } else { before + seq!["--unshare-all","--die-with-parent","--"] });
    (profile,mounts)
}

fn capsule_platform_network<D,L,P,C:crate::seatbelt_profile::Components>(domains:&[D], listeners:&[L], peers:&[P], rules:&crate::seatbelt_profile::Rules, mounts:Vec<&'static str>)
    -> (out:Option<(String,Vec<&'static str>)>)
    ensures match out {
        None => domains.len() > 0 || listeners.len() > 0 || peers.len() > 0,
        Some((profile,args)) => domains.len() == 0 && listeners.len() == 0 && peers.len() == 0 &&
            profile@ == "(version 1)\n(deny default)\n(allow process-exec*)\n(allow process-fork)\n"@ + seatbelt_file_policy::<C>(rules) &&
            args@ == mounts@ + seq!["--unshare-all","--die-with-parent","--"],
    },
{
    let settings = crate::capsule_stdio_network::admit(domains,listeners,peers)?;
    Some(platform_network::<C>(settings.allow_network,rules,mounts))
}

fn registered_peer(servers: &HashMap<String,Option<u64>>, name: &str)
    -> (result: Result<u64,LookupError>)
    requires hash_map_inv(servers),
    ensures match result {
        Ok(id) => exists|k:String| #[trigger] servers@.contains_key(k) && k@ == name@ && servers@[k] == Some(id),
        Err(LookupError::Disconnected) => exists|k:String| #[trigger] servers@.contains_key(k) && k@ == name@ && servers@[k].is_none(),
        Err(LookupError::Missing) => forall|k:String| #[trigger] servers@.contains_key(k) ==> k@ != name@,
    },
{
    select(servers,name,|entry:&Option<u64>| -> (out:Option<u64>) ensures out == *entry { *entry })
}

proof fn different_incarnations(c1: Seq<char>, s1: Seq<char>, p1: Option<Seq<char>>, g1:u64,
    c2: Seq<char>, s2: Seq<char>, p2: Option<Seq<char>>, g2:u64)
    requires g1 != g2,
    ensures crate::mcp_registration::registration(c1,s1,p1,g1) != crate::mcp_registration::registration(c2,s2,p2,g2),
{
    use crate::mcp_registration::{registration,prefix,distinct_generations};
    if registration(c1,s1,p1,g1) == registration(c2,s2,p2,g2) {
        distinct_generations(prefix(c1,s1,p1),prefix(c2,s2,p2),g1,g2);
    }
}

/// Compose the native encoder with manager lookup for a registry-issued incarnation.
fn capsule_peer<'a>(servers: &HashMap<String,Option<u64>>,
    runtime: &'a crate::runtime_generation::RuntimeId<&'a str,u64,Option<&'a str>>, server: &str)
    -> (result: Result<u64,LookupError>)
    requires hash_map_inv(servers),
    ensures ({
        let (key, generation) = runtime.identity();
        let name = crate::mcp_registration::registration(key.0@, server@,
            match key.2 { Some(uid) => Some(uid@), None => None }, generation);
        match result {
            Ok(id) => exists|k:String| #[trigger] servers@.contains_key(k) && k@ == name && servers@[k] == Some(id),
            Err(LookupError::Disconnected) => exists|k:String| #[trigger] servers@.contains_key(k) && k@ == name && servers@[k].is_none(),
            Err(LookupError::Missing) => forall|k:String| #[trigger] servers@.contains_key(k) ==> k@ != name,
        }
    }),
{
    let name = crate::mcp_registration::runtime_name(runtime, server,
        |value: &&'a str| -> (text: &'a str) ensures text == *value { *value },
        |scope: Option<&'a str>| -> (text: Option<String>)
            ensures match scope {
                Some(uid) => text matches Some(t) && t@ == uid@,
                None => text.is_none(),
            }
        { match scope { Some(uid) => Some(uid.to_owned()), None => None } });

    registered_peer(servers, name.as_str())
}

/// A teardown worker and every observer retain the encoded target until completion.
fn retirement_target(capsule: &str, server: &str, scope: Option<&str>, generation: u64,
    replacement: String) -> (target: String)
    ensures target@ == crate::mcp_registration::registration(capsule@,server@,
        match scope { Some(s) => Some(s@), None => None },generation),
{
    use crate::mcp_cleanup::Phase;
    let mut phase = Phase::Open(None);
    let encoded = crate::mcp_registration::name(capsule, server, scope, generation);
    let ghost expected = encoded@;
    let accepted = phase.register(encoded);
    assert(accepted);
    let worker = phase.begin().unwrap();
    let replaced = phase.register(replacement);
    assert(!replaced);
    let duplicate = phase.begin();
    assert(duplicate.is_none());
    let observed = phase.target().unwrap();
    let target = worker.target().unwrap();
    assert(target@ == expected && observed@ == target@);
    let done = phase.finish(worker);
    assert(done && phase is Done);
    let after = phase.target();
    assert(after.is_none());
    observed
}

/// Retirement freezes the registered target and observes the activation release.
fn held_retirement(target: String, foreign: String) -> (out: (bool, bool))
    ensures out == (true, false),
{
    use crate::mcp_cleanup::{Phase, hold_activation, release_activation, finish_after_activation};
    let mut phase = Phase::Open(None);
    let mut held = false;
    let guard = hold_activation(&mut phase, &mut held, target).unwrap();
    assert(held);
    let retained = phase.begin().unwrap();
    let duplicate = hold_activation(&mut phase, &mut held, foreign);
    assert(duplicate.is_none());
    release_activation(&mut held, guard);
    let done = finish_after_activation(&mut phase, held, retained);
    (done, held)
}

fn cannot_finish_held_retirement(target: String) -> (completed: bool)
    ensures !completed,
{
    use crate::mcp_cleanup::{Phase, hold_activation, finish_after_activation};
    let mut phase = Phase::Open(None);
    let mut held = false;
    let _guard = hold_activation(&mut phase, &mut held, target).unwrap();
    let retained = phase.begin().unwrap();
    finish_after_activation(&mut phase, held, retained)
}

/// Native cleanup outcomes stay intact when the capsule acknowledges retirement.
fn reported_retirement_result(target: String, result: Result<(), u64>)
    -> (reported: Option<Result<(), u64>>)
    ensures reported == Some(result),
{
    use crate::mcp_cleanup::{Phase, hold_activation, release_activation, report_retirement};
    let mut phase = Phase::Open(None);
    let mut held = false;
    let guard = hold_activation(&mut phase, &mut held, target).unwrap();
    let worker = phase.begin().unwrap();
    release_activation(&mut held, guard);
    report_retirement(&mut phase, held, worker, result)
}

/// Even a completed worker for another generation cannot retire this one.
fn foreign_cleanup(capsule: &str, server: &str, generation: u64, other: u64)
    requires generation != other,
{
    use crate::mcp_cleanup::Phase;
    let mut current = Phase::Open(None);
    let mut foreign = Phase::Open(None);
    current.register(crate::mcp_registration::name(capsule, server, None, generation));
    foreign.register(crate::mcp_registration::name(capsule, server, None, other));
    let own_worker = current.begin().unwrap();
    let other_worker = foreign.begin().unwrap();
    proof { different_incarnations(capsule@,server@,None,generation,capsule@,server@,None,other); }
    let wrong = current.finish(other_worker);
    assert(!wrong && current is Draining);
    let right = current.finish(own_worker);
    assert(right && current is Done);
}

/// Every successful hook send carries the selected handle, fixed tool and caller-supplied arguments.
fn registered_hook<'a>(servers: &HashMap<String,(u64,Option<u64>)>, capsule: &str, server: &str,
    scope: Option<&str>, generation:u64, insertion:u64, action: &'a str, payload:u64)
    -> (result: Result<(u64,&'static str,(&'a str,u64)),LookupError>)
    requires hash_map_inv(servers),
    ensures ({
        let key = crate::mcp_registration::registration(capsule@,server@,
            match scope { Some(uid) => Some(uid@), None => None },generation);
        match result {
            Ok((handle,tool,args)) => tool@ == "astrid_hook_intercept"@ && args == (action,payload)
                && exists|k:String| #[trigger] servers@.contains_key(k)
                    && k@ == key && servers@[k] == (insertion,Some(handle)),
            Err(LookupError::Disconnected) => exists|k:String| #[trigger] servers@.contains_key(k)
                && k@ == key && (servers@[k].0 != insertion || servers@[k].1.is_none()),
            Err(LookupError::Missing) => forall|k:String| #[trigger] servers@.contains_key(k) ==> k@ != key,
        }
    }),
{
    let key = crate::mcp_registration::name(capsule,server,scope,generation);
    let call = crate::tool_call::ToolCall::hook(action,payload,
        |name: &'a str, value:u64| -> (args:(&'a str,u64)) ensures args == (name,value) { (name,value) });
    let bound = crate::tool_call::bind(servers,key.as_str(),call,
        |entry: &(u64,Option<u64>)| -> (p:Option<u64>)
            ensures p == if entry.0 == insertion { entry.1 } else { None }
        {
            crate::tool_call::current_peer(entry, entry.0 == insertion,
                |row: &(u64,Option<u64>)| -> (p:Option<u64>) ensures p == row.1 { row.1 })
        })?;
    Ok(bound.send(|peer:u64, tool:&'static str, args:(&'a str,u64)| -> (sent:(u64,&'static str,(&'a str,u64)))
        ensures sent == (peer,tool,args) { (peer,tool,args) }))
}

fn observed_reaper_binding(
    descriptor: u32,
    ticks: u64,
    monitor: u32,
    observation: Result<bool, u8>,
) -> (bound: Result<(u64, u32), u8>)
    ensures bound == match observation {
        Err(error) => Err(error),
        Ok(true) => Err(0),
        Ok(false) => Ok((ticks, descriptor)),
    },
{
    crate::linux_scope_policy::bind_reaper(
        descriptor, ticks, monitor, true, Some(monitor), 0,
        |selected: &u32| -> (seen: Result<bool, u8>)
            requires *selected == descriptor
            ensures seen == observation
        { observation },
    )
}
}
