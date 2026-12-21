//! Native listener lifetime, expiry and accepted connection authority.
use crate::storage_callback;
use vstd::prelude::*;

verus! {

fn listener_exit_selects_the_receiver_for_the_same_lease<L, R, Select>(lease: &L, select: Select)
    -> (selected: (&L, R))
    where Select: FnOnce(&L) -> R,
    requires select.requires((lease,)),
    ensures selected.0 == lease, select.ensures((lease,), selected.1),
{
    crate::mount_retirement::select_listener_exit(lease, select)
}

fn listener_exit_evidence_names_the_closed_lease(lease: u64, wait: Result<(), ()>)
    -> (observed: Option<u64>)
    ensures observed.is_some() == wait.is_err(), observed matches Some(id) ==> id == lease,
{
    match crate::mount_retirement::ListenerExited::observe(lease, &wait) {
        Some(exit) => Some(exit.into_lease()),
        None => None,
    }
}

// Orderly listener retirement closes its own endpoint before releasing its
// exit sender. The native adapters supply the handle destruction semantics.
fn listener_exit_sender_follows_endpoint_close<S, E, Receipt, Close, Release>(
    endpoint: S, sender: E, close: Close, release: Release,
)
    where Close: FnOnce(S) -> Receipt, Release: FnOnce(E, Receipt),
    requires close.requires((endpoint,)),
        forall|receipt: Receipt| close.ensures((endpoint,), receipt)
            ==> release.requires((sender, receipt)),
    ensures exists|receipt: Receipt| close.ensures((endpoint,), receipt)
        && release.ensures((sender, receipt), ()),
{
    crate::mount_retirement::close_before_release(endpoint, sender, close, release);
}

// A listener sender or a connection permit is released only once, against
// the same socket, even when explicit close is followed by destruction.
fn mount_transport_is_closed_once(
    transport: &mut Option<(u64, u64)>,
) -> (observed: (Option<(u64, u64)>, Option<(u64, u64)>))
    ensures observed == (*old(transport), None), final(transport).is_none(),
{
    use crate::mount_retirement::close_transport_once;
    let first = close_transport_once(
        transport,
        |socket: u64| -> (closed: u64) ensures closed == socket { socket },
        |sender: u64, socket: u64| -> (pair: (u64, u64)) ensures pair == (socket, sender)
        { (socket, sender) },
    );
    let second = close_transport_once(
        transport,
        |socket: u64| -> (closed: u64) ensures closed == socket { socket },
        |sender: u64, socket: u64| -> (pair: (u64, u64)) ensures pair == (socket, sender)
        { (socket, sender) },
    );
    (first, second)
}

// The native wrapper can retire only the lease it held alongside the
// transport and sender. A later destructor cannot publish a second exit.
fn closed_listener_retires_its_bound_lease(
    transport: &mut Option<(u64, u64)>, lease: &u64,
) -> (retired: Option<u64>)
    ensures
        retired == if old(transport).is_some() { Some(*lease) } else { None },
        final(transport).is_none(),
{
    use crate::mount_retirement::close_bound_listener;
    let ghost original = *transport;
    let first = close_bound_listener(
        transport, lease,
        |socket: u64| -> (closed: u64) ensures closed == socket { socket },
        |sender: u64, closed: u64|
            requires original matches Some((socket, exit))
                && sender == exit && closed == socket
        {},
    );
    let second = close_bound_listener(transport, lease, |_socket: u64| (), |_sender: u64, ()| ());
    assert(second.is_none());
    match first { Some(selected) => Some(*selected), None => None }
}

/// Normal listener completion is emitted only after join reports exhaustion.
fn joined_connections_close_the_listener<T>(
    next:Option<T>,transport:&mut Option<(u64,u64)>,lease:&u64,
) -> (out:Option<u64>)
    ensures out == if next.is_none() && old(transport).is_some() {Some(*lease)} else {None},
        *final(transport) == if next.is_none() {None} else {*old(transport)},
{
    let joined = crate::worker::JoinedConnections::observe(next.as_ref())?;
    joined.close_listener(transport,
        |socket:&mut Option<(u64,u64)>| -> (out:Option<u64>)
            ensures out == if old(socket).is_some() {Some(*lease)} else {None},
                final(socket).is_none(),
        {closed_listener_retires_its_bound_lease(socket,lease)},
    )
}

/// Compose normal join exhaustion with the sender-closure observation.
fn joined_listener_exit_binds_retirement_subject<T,Wait>(
    next:Option<T>,transport:&mut Option<(u64,u64)>,lease:&u64,wait:Wait,
) -> (out:Option<crate::mount_retirement::ListenerExited<u64>>)
    where Wait:FnOnce(u64)->Result<(),()>,
    requires next.is_none() && old(transport).is_some() ==> wait.requires((*lease,)),
        forall|value:Result<(),()>| #[trigger] wait.ensures((*lease,),value) ==> value == Err(()),
    ensures out.is_some() == (next.is_none() && old(transport).is_some()),
        out matches Some(exit) ==> exit.subject() == *lease,
        *final(transport) == if next.is_none() {None} else {*old(transport)},
{
    let subject = joined_connections_close_the_listener(next,transport,lease)?;
    let observed = wait(subject);
    crate::mount_retirement::ListenerExited::observe(subject,&observed)
}

/// The closed sender and the receiver selected for retirement name the same lease.
fn joined_listener_exit_uses_selected_channel<T,Select,Wait>(
    next: Option<T>, transport: &mut Option<(u64,u64)>, lease: &u64,
    select: Select, wait: Wait,
) -> (out: Option<crate::mount_retirement::ListenerExited<u64>>)
    where Select: FnOnce(&u64) -> u64, Wait: FnOnce(u64) -> Result<(),()>,
    requires select.requires((lease,)),
        forall|channel: u64| #[trigger] select.ensures((lease,),channel)
            ==> wait.requires((channel,)),
        forall|channel: u64, observation: Result<(),()>|
            #[trigger] wait.ensures((channel,),observation) && observation.is_err()
            ==> (*old(transport) matches Some((_,sender)) && channel == sender),
    ensures *final(transport) == if next.is_none() {None} else {*old(transport)},
        out matches Some(exit) ==> exit.subject() == *lease && next.is_none()
            && (*old(transport) matches Some((_,sender))
                && select.ensures((lease,),sender)
                && exists|observation: Result<(),()>| #[trigger] wait.ensures((sender,),observation)
                    && observation.is_err()),
{
    let subject = joined_connections_close_the_listener(next,transport,lease)?;
    let (_,receiver) = crate::mount_retirement::select_listener_exit(lease,select);
    let (subject,observed) = crate::mount_retirement::SelectedListenerExit::new(subject,receiver).begin(wait);
    if observed.is_ok() {
        return None;
    }
    assert(wait.ensures((receiver,),observed));
    assert(*old(transport) matches Some((_,sender)) && receiver == sender);
    assert(select.ensures((lease,),receiver));
    crate::mount_retirement::ListenerExited::observe(subject,&observed)
}

/// Send matching listener and work observations through the native cleanup gate.
fn retire_selected_mount_after_exit<R,Retire>(
    listener: Option<crate::mount_retirement::ListenerExited<u64>>,
    lease: u64, id: u128, endpoint_matches: bool,
    callbacks: &crate::runtime_work_state::State, connections: &crate::runtime_work_state::State,
    callback_matches: bool, connection_matches: bool, refused: u8, retire: Retire,
) -> (out: Result<R,u8>)
    where Retire: FnOnce((u128,u64)) -> Result<R,u8>,
    requires retire.requires(((id,lease),)),
    ensures out.is_ok() ==>
            (listener matches Some(exit) && exit.subject() == lease)
            && endpoint_matches && callback_matches && connection_matches
            && callbacks.parts() == (true,0usize) && connections.parts() == (true,0usize)
            && retire.ensures(((id,lease),),out),
        (listener.is_none() || !endpoint_matches || !callback_matches || !connection_matches
            || callbacks.parts() != (true,0usize) || connections.parts() != (true,0usize))
            ==> out == Err(refused),
{
    crate::mount_retirement::retire_observed_drain(
        listener,(&lease,endpoint_matches),
        |observed: u64, expected: &u64| -> (matches: bool) ensures matches == (observed == *expected),
        { observed == *expected },
        (id,lease),
        |subject: (u128,u64)| -> (selected: Option<(u128,u64)>)
            ensures selected == if callback_matches && connection_matches
                && callbacks.parts() == (true,0usize) && connections.parts() == (true,0usize) {
                    Some(subject)
                } else { None },
        {
            crate::hosted_runtime_work::refuse_mismatched_mount_drain(
                callbacks,connections,callback_matches,connection_matches,subject,
            )
        },
        || -> (error: u8) ensures error == refused, { refused },
        retire,
    )
}

/// Normal listener exit can authorize the carried retirement only after both
/// selected work gates have drained and the endpoint observation matches.
fn retire_after_joined_channel_exit<T,R,Select,Wait,Retire>(
    next: Option<T>, transport: &mut Option<(u64,u64)>, lease: &u64,
    select: Select, wait: Wait, id: u128, endpoint_matches: bool,
    callbacks: &crate::runtime_work_state::State, connections: &crate::runtime_work_state::State,
    callback_matches: bool, connection_matches: bool, refused: u8, retire: Retire,
) -> (out: Result<R,u8>)
    where Select: FnOnce(&u64) -> u64, Wait: FnOnce(u64) -> Result<(),()>,
        Retire: FnOnce((u128,u64)) -> Result<R,u8>,
    requires select.requires((lease,)),
        forall|channel: u64| #[trigger] select.ensures((lease,),channel)
            ==> wait.requires((channel,)),
        forall|channel: u64, observation: Result<(),()>|
            #[trigger] wait.ensures((channel,),observation) && observation.is_err()
            ==> (*old(transport) matches Some((_,sender)) && channel == sender),
        retire.requires(((id,*lease),)),
    ensures *final(transport) == if next.is_none() {None} else {*old(transport)},
        out.is_ok() ==> next.is_none() && endpoint_matches && callback_matches && connection_matches
            && callbacks.parts() == (true,0usize) && connections.parts() == (true,0usize)
            && retire.ensures(((id,*lease),),out)
            && (*old(transport) matches Some((_,sender))
                && select.ensures((lease,),sender)
                && exists|observation: Result<(),()>| #[trigger] wait.ensures((sender,),observation)
                    && observation.is_err()),
        (next.is_some() || old(transport).is_none() || !endpoint_matches
            || !callback_matches || !connection_matches || callbacks.parts() != (true,0usize)
            || connections.parts() != (true,0usize)) ==> out == Err(refused),
{
    let listener = joined_listener_exit_uses_selected_channel(next,transport,lease,select,wait);
    retire_selected_mount_after_exit(
        listener,*lease,id,endpoint_matches,callbacks,connections,
        callback_matches,connection_matches,refused,retire,
    )
}

/// Confirm that cleanup removed only the allocation whose joined exit was observed.
fn confirm_registry_after_joined_exit<T,Select,Wait>(
    next: Option<T>, transport: &mut Option<(u64,u64)>, lease: &u64,
    select: Select, wait: Wait, id: u128, endpoint_matches: bool,
    callbacks: &crate::runtime_work_state::State, connections: &crate::runtime_work_state::State,
    callback_matches: bool, connection_matches: bool, refused: u8, replaced: u8,
    entries: std::collections::BTreeMap<u128,u64>, registry: u64, guard: u64,
) -> (out: Result<(std::collections::BTreeMap<u128,u64>,u128),u8>)
    where Select: FnOnce(&u64) -> u64, Wait: FnOnce(u64) -> Result<(),()>,
    requires vstd::std_specs::btree::btree_map_inv(&entries),
        vstd::laws_cmp::obeys_cmp::<u128>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u128>(),
        select.requires((lease,)),
        forall|channel: u64| #[trigger] select.ensures((lease,),channel)
            ==> wait.requires((channel,)),
        forall|channel: u64, observation: Result<(),()>|
            #[trigger] wait.ensures((channel,),observation) && observation.is_err()
            ==> (*old(transport) matches Some((_,sender)) && channel == sender),
    ensures *final(transport) == if next.is_none() {None} else {*old(transport)},
        out matches Ok((table,removed)) ==> removed == id && registry == guard
            && entries@.get(id) == Some(*lease) && table@ == entries@.remove(id)
            && !table@.contains_key(id) && vstd::std_specs::btree::btree_map_inv(&table)
            && next.is_none() && endpoint_matches && callback_matches && connection_matches
            && callbacks.parts() == (true,0usize) && connections.parts() == (true,0usize),
        (next.is_some() || old(transport).is_none() || !endpoint_matches
            || !callback_matches || !connection_matches || callbacks.parts() != (true,0usize)
            || connections.parts() != (true,0usize)) ==> out == Err(refused),
{
    retire_after_joined_channel_exit(
        next,transport,lease,select,wait,id,endpoint_matches,callbacks,connections,
        callback_matches,connection_matches,refused,
        |subject: (u128,u64)| -> (result: Result<(std::collections::BTreeMap<u128,u64>,u128),u8>)
            requires subject == (id,*lease),
            ensures result matches Ok((table,removed)) ==> removed == id && registry == guard
                && entries@.get(id) == Some(*lease) && table@ == entries@.remove(id)
                && !table@.contains_key(id) && vstd::std_specs::btree::btree_map_inv(&table),
        {
            let (table,removed) = crate::hosted_mount_registry::remove_and_confirm_registry_map(
                entries,&registry,&guard,&subject.0,&subject.1,
            );
            if removed { Ok((table,subject.0)) } else { Err(replaced) }
        },
    )
}

/// Normal listener exit can authorize retirement after the selected work drains.
fn refuse_confirmed_mount_after_joined_restart<T,H,Select,Wait,Capture,Root,Read>(
    next: Option<T>, transport: &mut Option<(u64,u64)>, lease: &u64,
    select: Select, wait: Wait, id: u128, endpoint_matches: bool,
    callbacks: &crate::runtime_work_state::State, connections: &crate::runtime_work_state::State,
    callback_matches: bool, connection_matches: bool, refused: u8, replaced: u8,
    entries: std::collections::BTreeMap<u128,u64>, registry: u64, guard: u64,
    recovery: Result<&crate::hosted_recovered_roots::Loaded<u64>,u8>, system: u64,
    custody: u64, home: u64, inspection: Result<(),u8>, listener: Result<u64,u8>,
    capture: Capture, root: Root, read: Read, missing: u8,
    claimed: bool, configured: Result<(),u8>, no_listener: u8,
) -> (out: Result<(Option<(crate::RootState,(u64,u64))>,
    (Result<u64,u8>,Result<(u64,()),u8>,Result<crate::mount_retirement::SealedLease<u64>,u8>)),u8>)
    where Select: FnOnce(&u64) -> u64, Wait: FnOnce(u64) -> Result<(),()>,
        Capture: FnOnce(u64) -> Result<H,u8>, Root: FnOnce(&H) -> Option<crate::RootState>,
        Read: FnOnce(&H,&[u8]) -> Result<Option<Vec<u8>>,u8>,
    requires vstd::std_specs::btree::btree_map_inv(&entries),
        vstd::laws_cmp::obeys_cmp::<u128>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u128>(),
        select.requires((lease,)),
        forall|channel: u64| #[trigger] select.ensures((lease,),channel)
            ==> wait.requires((channel,)),
        forall|channel: u64, observation: Result<(),()>|
            #[trigger] wait.ensures((channel,),observation) && observation.is_err()
            ==> (*old(transport) matches Some((_,sender)) && channel == sender),
        vstd::laws_cmp::obeys_cmp::<u64>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        recovery matches Ok(store) ==> vstd::std_specs::btree::btree_map_inv(&store.roots),
        recovery matches Ok(store) ==> (forall|owner:u64| #[trigger] store.roots@.contains_key(owner)
            ==> store.history@.contains_key(owner) && store.roots@[owner] == store.history@[owner].0),
        capture.requires((system,)),
        forall|h:&H| #[trigger] capture.ensures((system,),Ok(*h)) ==> root.requires((h,)),
        forall|h:&H,k:&[u8]| k@ == crate::hosted_mount_generation::mount_watermark_address()
            ==> #[trigger] read.requires((h,k)),
    ensures *final(transport) == if next.is_none() {None} else {*old(transport)},
        out matches Ok((watermark,result)) ==> result == (Err(missing),Err(missing),Err(missing))
            && entries@.get(id) == Some(*lease) && registry == guard
            && inspection.is_ok() && listener.is_ok() && claimed && configured.is_ok()
            && (recovery matches Ok(store) && store.roots@.contains_key(system)
                && (watermark matches Some((selected,floor)) ==> store.history@.contains_key(system)
                    && selected == store.history@[system].0
                    && exists|h:&H,k:&[u8],bytes:Vec<u8>|
                        #[trigger] capture.ensures((system,),Ok(*h))
                        && root.ensures((h,),Some(selected))
                        && k@ == crate::hosted_mount_generation::mount_watermark_address()
                        && #[trigger] read.ensures((h,k),Ok(Some(bytes)))
                        && crate::mount_watermark_codec::decoded_mount_watermark(bytes@) == Some(floor)))
            && next.is_none() && endpoint_matches && callback_matches && connection_matches
            && callbacks.parts() == (true,0usize) && connections.parts() == (true,0usize),
        (next.is_some() || old(transport).is_none() || !endpoint_matches
            || !callback_matches || !connection_matches || callbacks.parts() != (true,0usize)
            || connections.parts() != (true,0usize)) ==> out == Err(refused),
{
    let (retired_table,retired) = confirm_registry_after_joined_exit(
        next,transport,lease,select,wait,id,endpoint_matches,callbacks,connections,
        callback_matches,connection_matches,refused,replaced,entries,registry,guard,
    )?;
    assert(retired == id && !retired_table@.contains_key(retired));
    let (watermark,lookup) = crate::hosted_mount_registry::first_lookup_after_captured_restart(
        system,recovery,custody,home,inspection,listener,claimed,configured,no_listener,capture,root,read,&retired,
    )?;
    Ok((watermark,crate::hosted_mount_registry::refuse_absent_boot_management(Ok(lookup),missing)))
}

/// Normal listener exit can authorize retirement after the selected work drains.
fn joined_listener_and_work_authorize_retirement<T,Wait>(
    next:Option<T>,transport:&mut Option<(u64,u64)>,lease:&u64,wait:Wait,
    gates:(&crate::runtime_work_state::State,&crate::runtime_work_state::State),
    endpoint_matches:bool,id:u128,
) -> (out:Option<(u128,u64)>)
    where Wait:FnOnce(u64)->Result<(),()>,
    requires next.is_none() && old(transport).is_some() ==> wait.requires((*lease,)),
        forall|value:Result<(),()>| #[trigger] wait.ensures((*lease,),value) ==> value == Err(()),
    ensures out == if next.is_none() && old(transport).is_some() && endpoint_matches
        && gates.0.parts() == (true,0usize) && gates.1.parts() == (true,0usize)
        {Some((id,*lease))} else {None},
        *final(transport) == if next.is_none() {None} else {*old(transport)},
{
    let observed = joined_listener_exit_binds_retirement_subject(next,transport,lease,wait);
    let (callbacks,connections) = crate::mount_retirement::select_drain_gates(
        &gates,
        |selected:&(&crate::runtime_work_state::State,&crate::runtime_work_state::State)|
            -> (out:&crate::runtime_work_state::State)
            requires *selected == gates, ensures out == gates.0, {selected.0},
        |selected:&(&crate::runtime_work_state::State,&crate::runtime_work_state::State)|
            -> (out:&crate::runtime_work_state::State)
            requires *selected == gates, ensures out == gates.1, {selected.1},
    );
    crate::mount_retirement::acknowledge_observed_listener(
        observed,lease,
        |actual:u64,expected:&u64| -> (out:bool) ensures out == (actual == *expected),
        {actual == *expected},
        endpoint_matches,(id,*lease),
        |subject:(u128,u64)| -> (out:Option<(u128,u64)>)
            requires subject == (id,*lease),
            ensures out == if gates.0.parts() == (true,0usize) && gates.1.parts() == (true,0usize)
                {Some(subject)} else {None},
        {
            crate::hosted_runtime_work::refuse_mismatched_mount_drain(
                callbacks,connections,true,true,subject,
            )
        },
    )
}

/// Follow joined listener authorization through locked registry retirement.
fn retire_joined_mount<T,Wait>(
    next:Option<T>,transport:&mut Option<(u64,u64)>,lease:&u64,wait:Wait,
    gates:(&crate::runtime_work_state::State,&crate::runtime_work_state::State),
    endpoint_matches:bool,id:u128,current:Option<u64>,drain_error:String,replaced:String,
    cleanup:Result<(),String>,removed:bool,absent:bool,removal_error:String,registry_guard:(u64,u64,String),
) -> (out:Result<u128,String>)
    where Wait:FnOnce(u64)->Result<(),()>,
    requires next.is_none() && old(transport).is_some() ==> wait.requires((*lease,)),
        forall|value:Result<(),()>| #[trigger] wait.ensures((*lease,),value) ==> value == Err(()),
    ensures out == if next.is_none() && old(transport).is_some() && endpoint_matches
        && gates.0.parts() == (true,0usize) && gates.1.parts() == (true,0usize) {
        if registry_guard.0 != registry_guard.1 {Err(registry_guard.2)} else { match current {
            None => Ok(id),
            Some(other) if other != *lease => Err(replaced),
            Some(_) => match cleanup {
                Err(error) => Err(error),
                Ok(()) => if removed && absent {Ok(id)} else {Err(removal_error)},
            },
        }
        }
    } else {Err(drain_error)},
{
    let subject = joined_listener_and_work_authorize_retirement(
        next,transport,lease,wait,gates,endpoint_matches,id,
    );
    let ghost refusal = drain_error;
    crate::mount_retirement::retire_after_drain(subject,
        || -> (error:String) ensures error == refusal, {drain_error},
        |selected:(u128,u64)| -> (result:Result<u128,String>)
            requires selected == (id,*lease),
            ensures result == if registry_guard.0 != registry_guard.1 {Err(registry_guard.2)} else { match current {
                None => Ok(id),
                Some(other) if other != *lease => Err(replaced),
                Some(_) => match cleanup {
                    Err(error) => Err(error),
                    Ok(()) => if removed && absent {Ok(id)} else {Err(removal_error)},
                },
            } },
        {crate::hosted_runtime_work::acknowledged_mount_registry_cleanup(
            selected,current,replaced,cleanup,removed,absent,removal_error,registry_guard,
        )},
    )
}

// A client can renew before its backend operation runs. The callback
// or read-only refusal still needs a fresh permit from the same gate.
fn callback_renewal_requires_admission(
    gate: &mut crate::runtime_work_state::State, live: bool, lease: u64,
) -> (out: Option<u64>)
    ensures
        old(gate).parts().0 ==> out.is_none(),
        out.is_some() ==> live && out == Some(lease),
        final(gate).parts().0 == old(gate).parts().0,
        final(gate).parts().1 as int == old(gate).parts().1 as int
            + if out.is_some() { 1int } else { 0int },
{
    // Establish the state transition first, then keep the acquired permit
    // through the same synchronous handoff used by both native producers.
    let permit = gate.admit_permit(
        || -> (out: bool) ensures out == live { live },
        || -> (out: u64) ensures out == lease { lease },
    );
    crate::storage_lease_requester::renew_admitted(
        &lease,
        |selected: &u64| -> (admitted: Option<u64>)
            requires *selected == lease,
            ensures admitted == permit, admitted.is_some() ==> admitted == Some(*selected),
        { permit },
        |selected: &u64, held: &u64| requires *selected == *held {},
    )
}

fn renewal_overflow_closes_the_existing_deadline() -> (state: storage_callback::IdleDeadline<u64>)
    ensures state.monotonic.is_none(), state.epoch_secs == u64::MAX,
{
    let mut state = storage_callback::IdleDeadline { monotonic: Some(1u64), epoch_secs: u64::MAX };
    let renewed = state.sample_then_renew(
        |held: Option<u64>| -> (reading: (bool, Option<u64>, Option<(u64, u64)>))
            requires held == Some(1u64),
            ensures reading.0, reading.1 == Some(u64::MAX), reading.2.is_none()
        {
            let next = storage_callback::idle_cutoffs(Some(u64::MAX), 1, || Some(2u64));
            (held.is_some(), Some(u64::MAX), next)
        },
    );
    assert(!renewed);
    state
}

fn renewal_keeps_exact_checked_cutoffs(end: u64, elapsed: u64)
    -> (state: storage_callback::IdleDeadline<u64>)
    requires elapsed < u64::MAX,
    ensures state.monotonic == Some(end), state.epoch_secs as int == elapsed as int + 1,
{
    let mut state = storage_callback::IdleDeadline { monotonic: Some(0u64), epoch_secs: elapsed };
    let renewed = state.sample_then_renew(
        |held: Option<u64>| -> (reading: (bool, Option<u64>, Option<(u64, u64)>))
            requires held == Some(0u64),
            ensures reading.0, reading.1 == Some(elapsed),
                reading.2 matches Some((m, e)) && m == end && e as int == elapsed as int + 1
        {
            let next = storage_callback::idle_cutoffs(Some(elapsed), 1,
                || -> (cutoff: Option<u64>) ensures cutoff == Some(end) { Some(end) });
            (held.is_some(), Some(elapsed), next)
        },
    );
    assert(renewed);
    state
}

fn observed_expiry_survives_later_clock_renewals(
    expires: u64, samples: &[(bool, Option<u64>, Option<(u64, u64)>)],
) -> (state: storage_callback::IdleDeadline<u64>)
    ensures state.monotonic.is_none(), state.epoch_secs == expires,
{
    let mut state = storage_callback::IdleDeadline { monotonic: Some(0u64), epoch_secs: expires };
    let live = state.observe(false, Some(0));
    assert(!live);
    let mut i = 0;
    while i < samples.len()
        invariant i <= samples.len(), state.monotonic.is_none(), state.epoch_secs == expires,
        decreases samples.len() - i,
    {
        let (within_idle, wall, replacement) = samples[i];
        state.sample_then_renew(
            |_: Option<u64>| -> (reading: (bool, Option<u64>, Option<(u64, u64)>))
                ensures reading == (within_idle, wall, replacement)
            { (within_idle, wall, replacement) },
        );
        let live = state.observe(within_idle, wall);
        assert(!live);
        i += 1;
    }
    state
}

// The native lease samples its idle deadline while holding the callback
// gate's critical section, and counts a permit only when that sample is
// live. This model orders the sample before the gate. The lock production
// holds removes the interleavings admitted here, and each of them only
// removes permits, so a refusal proved here holds for the locked section.
fn callback_admission_samples_the_idle_deadline(
    gate: &mut crate::runtime_work_state::State,
    deadline: &mut storage_callback::IdleDeadline<u64>,
    lease: u64,
    within_idle: bool,
    now: Option<u64>,
) -> (observed: (bool, Option<u64>))
    ensures
        observed.0 == (old(deadline).monotonic.is_some()
            && (storage_callback::ClockObservation {
                within_idle, now, expires: old(deadline).epoch_secs,
            }).valid()),
        old(deadline).monotonic.is_none() ==> !observed.0 && observed.1.is_none(),
        observed.1.is_some() ==> !old(gate).parts().0
            && old(gate).parts().1 < usize::MAX
            && observed.0,
        observed.1 matches Some(value) ==> value == lease,
        final(gate).parts().0 == old(gate).parts().0,
        final(gate).parts().1 as int == old(gate).parts().1 as int
            + if observed.1.is_some() { 1int } else { 0int },
        final(deadline).epoch_secs == old(deadline).epoch_secs,
        final(deadline).monotonic == if observed.0 { old(deadline).monotonic } else { None },
        !old(gate).parts().0 && old(gate).parts().1 < usize::MAX
            ==> observed.0 == observed.1.is_some(),
{
    let live = deadline.observe(within_idle, now);
    let permit = gate.admit_permit(
        || -> (sampled: bool) ensures sampled == live { live },
        || -> (minted: u64) ensures minted == lease { lease },
    );
    (live, permit)
}

// Once the idle deadline has closed, no later clock sample can obtain a
// callback or effect permit from this lease. The gate counts nothing new.
fn expired_lease_refuses_every_later_admission(
    gate: &mut crate::runtime_work_state::State,
    deadline: &mut storage_callback::IdleDeadline<u64>,
    lease: u64,
    samples: &[(bool, Option<u64>)],
) -> (admitted: usize)
    requires old(deadline).monotonic.is_none(),
    ensures
        admitted == 0,
        final(deadline).monotonic.is_none(),
        final(deadline).epoch_secs == old(deadline).epoch_secs,
        final(gate).parts() == old(gate).parts(),
{
    let ghost initial_gate = gate.parts();
    let ghost initial_epoch = deadline.epoch_secs;
    let mut admitted = 0;
    let mut i = 0;
    while i < samples.len()
        invariant
            i <= samples.len(),
            admitted == 0,
            deadline.monotonic.is_none(),
            deadline.epoch_secs == initial_epoch,
            gate.parts() == initial_gate,
        decreases samples.len() - i,
    {
        let (within_idle, now) = samples[i];
        let (live, permit) = callback_admission_samples_the_idle_deadline(
            gate, deadline, lease, within_idle, now,
        );
        assert(!live);
        assert(permit.is_none());
        i += 1;
    }
    admitted
}

// The listener's expiry tick probes the same deadline through its gate.
// After the deadline closes, every later probe ends the listener, so the
// accept loop exits and releases its pending transport before sealing.
fn expired_lease_ends_the_listener_on_every_later_probe(
    gate: &crate::runtime_work_state::State,
    deadline: &mut storage_callback::IdleDeadline<u64>,
    lease: u64,
    samples: &[(bool, Option<u64>)],
) -> (exits: usize)
    requires old(deadline).monotonic.is_none(),
    ensures
        exits == samples.len(),
        final(deadline).monotonic.is_none(),
        final(deadline).epoch_secs == old(deadline).epoch_secs,
{
    let ghost initial_epoch = deadline.epoch_secs;
    let mut exits = 0;
    let mut i = 0;
    while i < samples.len()
        invariant
            i <= samples.len(),
            exits == i,
            deadline.monotonic.is_none(),
            deadline.epoch_secs == initial_epoch,
        decreases samples.len() - i,
    {
        let (within_idle, now) = samples[i];
        // The sample precedes the gate here; a sealed gate reports dead.
        let live = deadline.observe(within_idle, now);
        let probed = gate.while_open(|| -> (out: bool) ensures out == live { live });
        let is_live = probed == Some(true);
        assert(!is_live);
        if crate::mount_retirement::expiry_ends_listener(
            &lease,
            |selected: &u64| -> (out: bool) ensures out == is_live { is_live },
        ) {
            exits += 1;
        }
        i += 1;
    }
    exits
}

// A connection accepted before expiry loses its authority at the next
// request. Dispatch probes liveness before admission, so once the deadline
// has closed every request is stale, whatever its operation, and the
// credential matcher is never consulted.
fn expired_lease_refuses_every_dispatched_request<Match: FnOnce() -> bool>(
    gate: &crate::runtime_work_state::State,
    deadline: &mut storage_callback::IdleDeadline<u64>,
    request: (u64, u64, bool, crate::storage_filesystem::StorageFilesystemOperationV1),
    credential_matches: Match,
    within_idle: bool,
    now: Option<u64>,
) -> (admission: crate::storage_callback::Admission<
    u64,
    crate::storage_filesystem::StorageFilesystemOperationV1,
>)
    requires old(deadline).monotonic.is_none(),
    ensures
        admission is Stale,
        !(admission is Accepted),
        final(deadline).monotonic.is_none(),
        final(deadline).epoch_secs == old(deadline).epoch_secs,
{
    let cutoff = deadline.monotonic;
    let expires = deadline.epoch_secs;
    let probed = gate.while_open(
        || -> (out: (bool, storage_callback::IdleDeadline<u64>))
            requires cutoff.is_none(),
            ensures !out.0, out.1.monotonic.is_none(), out.1.epoch_secs == expires,
        {
            let mut sampled = storage_callback::IdleDeadline { monotonic: cutoff, epoch_secs: expires };
            let live = sampled.observe(within_idle, now);
            (live, sampled)
        },
    );
    let is_live = match probed {
        Some((live, sampled)) => {
            *deadline = sampled;
            live
        },
        None => false,
    };
    assert(!is_live);
    let authenticated = crate::storage_callback::authenticates_live_lease(
        is_live, credential_matches,
    );
    assert(!authenticated);
    crate::storage_callback::admit_request(
        request.0, request.1, is_live, authenticated, request.2, request.3,
    ).1
}

// A live lease with an open gate receives exactly one permit for its
// identity, and the successful sample leaves its deadline open.
fn live_lease_admits_exactly_one_callback_permit(
    gate: &mut crate::runtime_work_state::State,
    deadline: &mut storage_callback::IdleDeadline<u64>,
    lease: u64,
    cutoff: u64,
    expires: u64,
    now: u64,
) -> (permit: Option<u64>)
    requires
        old(gate).parts() == (false, 0usize),
        old(deadline).monotonic == Some(cutoff),
        old(deadline).epoch_secs == expires,
        now <= expires,
    ensures
        permit == Some(lease),
        final(gate).parts() == (false, 1usize),
        final(deadline).monotonic == Some(cutoff),
        final(deadline).epoch_secs == expires,
{
    let (live, permit) = callback_admission_samples_the_idle_deadline(
        gate, deadline, lease, true, Some(now),
    );
    permit
}

fn expired_listener_releases_its_pending_accept_before_sealing(
    lease: u64, pending: u64, live: bool,
) -> (outcome: Option<u64>)
    ensures outcome == if live { None } else { Some(lease) },
{
    use crate::mount_retirement::{close_before_release, expiry_ends_listener};
    if !expiry_ends_listener(&lease, |selected: &u64| -> (observed: bool)
        requires *selected == lease
        ensures observed == live
    { live }) {
        return None;
    }
    close_before_release(
        pending, lease,
        |accept: u64| -> (released: u64)
            requires accept == pending
            ensures released == pending
        { accept },
        |selected: u64, released: u64|
            requires selected == lease, released == pending, !live
        {},
    );
    Some(lease)
}

fn listener_accept_error_never_hands_off_a_stream(error: u64, transient: bool)
    -> (outcome: crate::mount_retirement::ListenerPoll<u64>)
    ensures (outcome is Retry) == transient, (outcome is Retire) == !transient,
{
    crate::mount_retirement::accept_outcome(Err(error),
        |_: &u64| -> (retry: bool) ensures retry == transient { transient },
    )
}

fn accepted_connection_keeps_kernel_stream_and_permit(
    kernel: u64, stream: u64, permit: Option<u64>,
) -> (result: Result<(u64, u64, u64), u64>)
    ensures result == match permit {
        Some(value) => Ok((kernel, stream, value)),
        None => Err(stream),
    },
{
    crate::mount_retirement::admit_connection(
        Some(kernel), stream, || -> (out: Option<u64>) ensures out == permit { permit },
    )
}

fn connection_without_issuing_kernel_is_closed(stream: u64, permit: u64)
    -> (result: Option<(u64, u64, u64)>)
    ensures result.is_none(),
{
    crate::mount_retirement::handoff_connection(
        None, stream, || -> (out: Option<u64>) ensures out == Some(permit) { Some(permit) },
        |unused: u64| requires unused == stream {},
    )
}

fn connection_task_requires_exact_lease<T, Start>(
    kernel: u64, stream: u64, lease: u64, permit: u64, start: Start,
) -> (task: Option<T>)
    where Start: FnOnce(u64, u64, u64, u64) -> T,
    requires start.requires((kernel, lease, stream, permit)),
    ensures task.is_some() == (permit == lease),
        task matches Some(value) ==> start.ensures((kernel, lease, stream, permit), value),
{
    crate::mount_retirement::start_connection(
        (kernel, stream, permit), lease,
        |held: &u64, selected: &u64| -> (matches: bool)
            ensures matches == (*held == *selected)
        { *held == *selected },
        start,
        |_, _| (),
    )
}

// Bind the accepted stream at the same handoff that checks its permit.
pub(super) struct AcceptedMountStream {
    stream: u64,
    lease: u64,
}

impl AcceptedMountStream {
    pub(super) closed spec fn binding(self) -> (u64, u64) {
        (self.stream, self.lease)
    }

    pub(super) fn into_parts(self) -> (bound: (u64, u64))
        ensures bound == self.binding(),
    {
        (self.stream, self.lease)
    }
}

pub(super) fn bind_accepted_mount_stream(
    kernel: Option<u64>, stream: u64, lease: u64, permit: Option<u64>,
) -> (bound: Option<AcceptedMountStream>)
    ensures
        bound.is_some() == (kernel.is_some() && permit == Some(lease)),
        bound matches Some(selected) ==> selected.binding() == (stream, lease),
{
    let admitted = crate::mount_retirement::handoff_connection(
        kernel, stream, || -> (out: Option<u64>) ensures out == permit { permit },
        |unused: u64| requires unused == stream {},
    )?;
    assert(permit == Some(admitted.2));
    crate::mount_retirement::start_connection(
        admitted, lease,
        |held: &u64, selected: &u64| -> (matched: bool) ensures matched == (*held == *selected) {
            *held == *selected
        },
        |_kernel: u64, lease: u64, stream: u64, _permit: u64| -> (selected: AcceptedMountStream)
            ensures selected.binding() == (stream, lease),
        { AcceptedMountStream { stream, lease } },
        |_, _| (),
    )
}

/// A refused connection destroys its exact socket before the counted permit.
fn refused_connection_closes_selected_transport<Close,Release>(
    kernel:u64,stream:u64,permit:u64,lease:u64,close:Close,release:Release,
) -> (out:Option<()>)
    where Close:FnOnce(u64)->u64,Release:FnOnce(u64,u64),
    requires permit != lease,close.requires((stream,)),
        forall|closed:u64| #[trigger] close.ensures((stream,),closed) ==> release.requires((permit,closed)),
    ensures out.is_none(),exists|closed:u64| #[trigger] close.ensures((stream,),closed)
        && release.ensures((permit,closed),()),
{
    crate::mount_retirement::start_connection(
        (kernel,stream,permit),lease,
        |held:&u64,selected:&u64| -> (matched:bool) ensures matched == (*held == *selected),
        {*held == *selected}, |_,_,_,_| (),
        |socket:u64,held:u64|
            requires socket == stream,held == permit,
            ensures exists|closed:u64| #[trigger] close.ensures((socket,),closed)
                && release.ensures((held,closed),()),
        { crate::mount_retirement::close_before_release(socket,held,close,release) },
    )
}

// Both normal return and task destruction consume the pair from the
// accepted actor. An explicit close followed by Drop cannot release again.
fn admitted_connection_closes_its_stream_before_releasing_its_permit(
    kernel: u64, stream: u64, permit: u64,
) -> (result: (Option<(u64, u64)>, Option<(u64, u64)>))
    ensures result == (Some((stream, permit)), None),
{
    let admitted = crate::mount_retirement::handoff_connection(
        Some(kernel), stream,
        || -> (out: Option<u64>) ensures out == Some(permit) { Some(permit) },
        |_unused: u64| {},
    ).unwrap();
    let actor = crate::mount_retirement::start_connection(
        admitted, permit,
        |held: &u64, lease: &u64| -> (matches: bool) ensures matches == (*held == *lease)
        { *held == *lease },
        |_owner: u64, _lease: u64, socket: u64, permit: u64| -> (task: (u64, u64))
            ensures task == (socket, permit)
        { (socket, permit) },
        |_, _| (),
    );
    let mut transport = actor;
    let close = |socket: u64| -> (closed: u64) ensures closed == socket { socket };
    let release = |held: u64, closed: u64| -> (pair: (u64, u64))
        ensures pair == (closed, held)
    { (closed, held) };
    let first = crate::mount_retirement::close_transport_once(&mut transport, close, release);
    let second = crate::mount_retirement::close_transport_once(
        &mut transport,
        |socket: u64| -> (closed: u64) ensures closed == socket { socket },
        |held: u64, closed: u64| -> (pair: (u64, u64)) ensures pair == (closed, held)
        { (closed, held) },
    );
    (first, second)
}

// A sealed callback gate denies further polls while the connection remains
// counted. Closing this stream releases one permit, never the other actors'.
pub(super) fn close_sealed_mount_reply_connection<Close>(
    callbacks: &crate::runtime_work_state::State,
    connections: &mut crate::runtime_work_state::State,
    stream: u64,
    close: Close,
) -> (receipt: Option<u64>)
    where Close: FnOnce(u64) -> u64,
    requires
        callbacks.parts().0,
        old(connections).parts().0,
        old(connections).parts().1 > 0,
        close.requires((stream,)),
        forall|closed: u64| #[trigger] close.ensures((stream,), closed) ==> closed == stream,
    ensures
        final(connections).parts().0,
        final(connections).parts().1 as int == old(connections).parts().1 as int - 1,
        close.ensures((stream,), stream),
        receipt.is_some() == (callbacks.parts().1 == 0 && old(connections).parts().1 == 1),
        receipt matches Some(closed) ==> closed == stream && close.ensures((stream,), closed),
{
    let denied = callbacks.while_open(|| Some(()));
    let observed = crate::storage_callback::finish_reply_poll(denied);
    assert(observed.is_none());
    let premature = connections.observe_drain();
    assert(premature.is_none());
    let ghost prior_count = connections.parts().1;
    let mut transport = Some((stream, connections));
    crate::mount_retirement::close_transport_once(
        &mut transport, close,
        |connections: &mut crate::runtime_work_state::State, closed: u64| -> (out: Option<u64>)
            requires
                old(connections).parts() == (true, prior_count),
                prior_count > 0, closed == stream, close.ensures((stream,), closed),
            ensures
                final(connections).parts() == (true, (prior_count - 1) as usize),
                out == if callbacks.parts().1 == 0 && prior_count == 1 { Some(closed) } else { None },
        {
            let released = connections.release_and_notify(|| ());
            assert(released.is_some());
            crate::hosted_runtime_work::refuse_mismatched_mount_drain(
                callbacks, connections, true, true, closed,
            )
        },
    ).unwrap()
}


// Closing the selected stream is only one part of public revocation.
// The retirement receipt also requires listener exit and exact registry cleanup.
fn retire_after_closing_selected_mount_reply<Close>(
    callbacks: &crate::runtime_work_state::State,
    connections: &mut crate::runtime_work_state::State,
    accepted: AcceptedMountStream, close: Close, id: u128,
    callback_lease: u64, connection_lease: u64,
    listener: u64, listener_exit: &Result<(), ()>,
    current: Option<u64>, cleanup: Result<(), String>, removed: bool, absent: bool,
    drain_error: String, replaced: String, removal_error: String,
) -> (receipt: Result<u128, String>)
    where Close: FnOnce(u64) -> u64,
    requires
        callbacks.parts().0,
        old(connections).parts().0,
        old(connections).parts().1 > 0,
        callback_lease == accepted.binding().1,
        connection_lease == accepted.binding().1,
        close.requires((accepted.binding().0,)),
        forall|closed: u64| #[trigger] close.ensures((accepted.binding().0,), closed)
            ==> closed == accepted.binding().0,
    ensures
        final(connections).parts().0,
        final(connections).parts().1 as int == old(connections).parts().1 as int - 1,
        receipt == if callbacks.parts().1 != 0 || old(connections).parts().1 != 1
            || listener != accepted.binding().1 || listener_exit.is_ok() {
            Err(drain_error)
        } else {
            match current {
                None => Ok(id),
                Some(other) if other != accepted.binding().1 => Err(replaced),
                Some(_) => match cleanup {
                    Err(error) => Err(error),
                    Ok(()) => if removed && absent { Ok(id) } else { Err(removal_error) },
                },
            }
        },
        receipt.is_ok() ==> close.ensures((accepted.binding().0,), accepted.binding().0)
            && listener == callback_lease && listener == connection_lease,
{
    let (stream, lease) = accepted.into_parts();
    let closed = close_sealed_mount_reply_connection(callbacks, connections, stream, close);
    let receipt = crate::hosted_runtime_work::native_mount_revocation_receipt(
        callbacks, connections, true, true, true,
        id, lease, listener, listener_exit, current,
        drain_error, replaced, cleanup, removed, absent, removal_error,
    );
    if receipt.is_ok() {
        assert(closed.is_some());
    }
    receipt
}


// Volume queries have no serialization guard. Both permits must belong
// to this lease before the worker can read from its selected backing.
fn mount_volume_checks_both_permits(
    lease: u64, backing: u64, callback: u64, fresh: Option<u64>,
) -> (result: Option<(u64, u64)>)
    ensures result == if callback == lease && fresh == Some(lease) {
        Some((lease, backing))
    } else { None },
{
    let selected = (lease, backing);
    let worker = crate::worker::Worker::new((), selected).retain_matching(
        callback,
        |permit: &u64, selected: &(u64, u64)| -> (matches: bool)
            ensures matches == (*permit == selected.0)
        { *permit == selected.0 },
    )?;
    let (_, result) = worker.acquire_and_run(
        |selected: &(u64, u64)| -> (admission: Option<u64>)
            requires *selected == (lease, backing)
            ensures admission == fresh
        { fresh },
        |permit: &u64, selected: &(u64, u64)| -> (matches: bool)
            ensures matches == (*permit == selected.0)
        { *permit == selected.0 },
        |_: &u64, held: &((), u64), selected: (u64, u64)| -> (read: (u64, u64))
            requires held.1 == callback, selected == (lease, backing)
            ensures read == selected
        { selected },
    );
    result
}

// The native adapter supplies the bound lease's gate and its sampled
// deadline. A success keeps the reply identity through one transport poll.
pub(super) fn poll_bound_mount_success<L, Q, R, Poll>(
    state: &crate::runtime_work_state::State, lease: L, request: Q,
    outcome: crate::mount_wire_reply::StorageFilesystemSuccessV2, live: bool,
    stale_message: &str, poll: Poll,
) -> (result: Option<R>)
    where Poll: FnOnce(L, Q, crate::mount_wire_reply::StorageFilesystemOutcomeV2) -> R,
    requires !state.parts().0 && live ==> poll.requires(
        (lease, request, crate::mount_wire_reply::StorageFilesystemOutcomeV2::Success(outcome)),
    ),
    ensures
        result.is_some() == (!state.parts().0 && live),
        result matches Some(value) ==> poll.ensures(
            (lease, request, crate::mount_wire_reply::StorageFilesystemOutcomeV2::Success(outcome)), value,
        ),
{
    use crate::mount_wire_reply::StorageFilesystemOutcomeV2 as Outcome;
    use crate::storage_callback::{BoundReply, finish_reply_poll};
    let (selected, (correlation, payload)) =
        BoundReply::new(lease, (request, Outcome::Success(outcome))).into_parts();
    let requires_live = payload.requires_live_lease(stale_message);
    assert(requires_live);
    let observed = state.while_open(|| -> (out: Option<R>)
        requires !state.parts().0
        ensures out.is_some() == live,
            out matches Some(value) ==> poll.ensures(
                (selected, correlation, Outcome::Success(outcome)), value,
            ),
    {
        poll_success_on_live_observation(live,
            || -> (value: R) requires live
                ensures poll.ensures((selected, correlation, Outcome::Success(outcome)), value)
            { poll(selected, correlation, payload) },
        )
    });
    finish_reply_poll(observed)
}

fn poll_success_on_live_observation<R, Send: FnOnce() -> R>(
    live: bool, send: Send,
) -> (result: Option<R>)
    requires live ==> send.requires(()),
    ensures result.is_some() == live,
        result matches Some(value) ==> send.ensures((), value),
{
    crate::storage_callback::poll_reply(true, send,
        |selected: Send| -> (result: Option<R>)
            requires live ==> selected.requires(())
            ensures result.is_some() == live,
                result matches Some(value) ==> selected.ensures((), value),
        { if live { Some(selected()) } else { None } },
    )
}

// The native transport adapter completes a refused poll with a terminal
// error. It forwards a permitted transport result, including Pending.
fn bound_mount_success_transport_result<L, Q, R, Poll, Deny>(
    state: &crate::runtime_work_state::State, lease: L, request: Q,
    outcome: crate::mount_wire_reply::StorageFilesystemSuccessV2, live: bool,
    stale_message: &str, poll: Poll, deny: Deny,
) -> (result: R)
    where Poll: FnOnce(L, Q, crate::mount_wire_reply::StorageFilesystemOutcomeV2) -> R,
        Deny: FnOnce() -> R,
    requires
        !state.parts().0 && live ==> poll.requires(
            (lease, request, crate::mount_wire_reply::StorageFilesystemOutcomeV2::Success(outcome)),
        ),
        state.parts().0 || !live ==> deny.requires(()),
    ensures
        !state.parts().0 && live ==> poll.ensures(
            (lease, request, crate::mount_wire_reply::StorageFilesystemOutcomeV2::Success(outcome)),
            result,
        ),
        state.parts().0 || !live ==> deny.ensures((), result),
{
    let observed = poll_bound_mount_success(state, lease, request, outcome, live, stale_message, poll);
    crate::storage_callback::transport_poll_result(observed, deny)
}

// A supplied clock sample is checked against the same idle deadline used
// by the native reply adapter. A sealed gate leaves the deadline untouched.
fn mount_success_samples_deadline<Q, R, Poll, Deny>(
    state: &crate::runtime_work_state::State,
    deadline: &mut storage_callback::IdleDeadline<u64>, within_idle: bool, now: Option<u64>,
    lease: u64, request: Q, outcome: crate::mount_wire_reply::StorageFilesystemSuccessV2,
    stale_message: &str, poll: Poll, deny: Deny,
) -> (result: R)
    where Poll: FnOnce(u64, Q, crate::mount_wire_reply::StorageFilesystemOutcomeV2) -> R,
        Deny: FnOnce() -> R,
    requires
        poll.requires((lease, request, crate::mount_wire_reply::StorageFilesystemOutcomeV2::Success(outcome))),
        deny.requires(()),
    ensures
        final(deadline).epoch_secs == old(deadline).epoch_secs,
        state.parts().0 ==> final(deadline).monotonic == old(deadline).monotonic,
        !state.parts().0 ==> {
            let live = old(deadline).monotonic.is_some() && (storage_callback::ClockObservation {
                within_idle, now, expires: old(deadline).epoch_secs,
            }).valid();
            &&& final(deadline).monotonic == if live { old(deadline).monotonic } else { None }
            &&& if live {
                poll.ensures((lease, request, crate::mount_wire_reply::StorageFilesystemOutcomeV2::Success(outcome)), result)
            } else { deny.ensures((), result) }
        },
        state.parts().0 ==> deny.ensures((), result),
{
    use crate::mount_wire_reply::StorageFilesystemOutcomeV2 as Outcome;
    use crate::storage_callback::{BoundReply, transport_poll_result};
    let (selected, (correlation, payload)) =
        BoundReply::new(lease, (request, Outcome::Success(outcome))).into_parts();
    let requires_live = payload.requires_live_lease(stale_message);
    assert(requires_live);

    let open = state.while_open(|| ()).is_some();
    let observed = if open {
        deadline.observe_then_poll(within_idle, now,
            || -> (value: R)
                ensures poll.ensures((selected, correlation, Outcome::Success(outcome)), value)
            { poll(selected, correlation, payload) },
        )
    } else { None };
    transport_poll_result(observed, deny)
}

// An old-credential failure uses the live transport path on both wire
// versions. A withheld poll becomes the adapter's terminal refusal.
pub(super) fn bound_credential_refusal_samples_deadline<R, Poll, Deny>(
    state: &crate::runtime_work_state::State,
    deadline: &mut storage_callback::IdleDeadline<u64>, within_idle: bool, now: Option<u64>,
    lease: u64, reply: crate::mount_wire_reply::StorageFilesystemReply,
    version: crate::mount_wire_reply::StorageFilesystemReplyVersion,
    request: String, stale_message: &str, poll: Poll, deny: Deny,
) -> (result: R)
    where Poll: FnOnce(u64, crate::mount_wire_reply::StorageFilesystemReply) -> R,
        Deny: FnOnce() -> R,
    requires crate::lease_model::exact_credential_refusal(reply, version, request),
        poll.requires((lease,reply)), deny.requires(()),
    ensures final(deadline).epoch_secs == old(deadline).epoch_secs,
        state.parts().0 ==> final(deadline).monotonic == old(deadline).monotonic
            && deny.ensures((),result),
        !state.parts().0 ==> {
            let live = old(deadline).monotonic.is_some() && (storage_callback::ClockObservation {
                within_idle, now, expires: old(deadline).epoch_secs,
            }).valid();
            &&& final(deadline).monotonic == if live { old(deadline).monotonic } else { None }
            &&& if live { poll.ensures((lease,reply),result) } else { deny.ensures((),result) }
        },
{
    use crate::storage_callback::{BoundReply, transport_poll_result};
    let (selected, envelope) = BoundReply::new(lease,reply).into_parts();
    let requires_live = envelope.requires_live_lease(stale_message);
    assert(requires_live);
    let open = state.while_open(|| ()).is_some();
    let observed = if open {
        deadline.observe_then_poll(within_idle,now,
            || -> (value: R) ensures poll.ensures((selected,envelope),value)
            { poll(selected,envelope) },
        )
    } else { None };
    transport_poll_result(observed,deny)
}


}
