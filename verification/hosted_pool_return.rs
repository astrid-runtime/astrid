//! Compose the production checkout decision with its cleanup handoff.
use crate::pool_return::{finish, policy, Returned};
use std::collections::{HashMap,VecDeque};
use vstd::prelude::*;

verus! {
fn checkout(healthy: bool, free: bool, empty: bool, responses: &HashMap<u64, u64>, store: u64) -> (result: Returned<(u64, bool)>)
    requires vstd::std_specs::hash::hash_map_inv(responses),
    ensures match result {
        Returned::Warm((id, reset)) => id == store && healthy && (!free || (empty && responses@.len() == 0)) && reset == free,
        Returned::Retired((id, reset)) => id == store && reset && (!healthy || (free && (!empty || responses@.len() != 0))),
    },
{
    let decision = policy(healthy, free, responses, || -> (r: bool) ensures r == empty, { empty });
    finish(decision, (store, false), |value: (u64, bool), reset: bool| -> (r: (u64, bool))
        ensures r == (value.0, reset), { (value.0, reset) })
}

/// The next warm checkout receives the exact cleaned return, or the previous
/// warm tail when the just-completed lease was discarded.
fn next_warm(healthy:bool,free:bool,empty:bool,responses:&HashMap<u64,u64>,
    store:u64,queue:&mut VecDeque<(u64,bool)>) -> (out:Option<(u64,bool)>)
    requires vstd::std_specs::hash::hash_map_inv(responses),
    ensures ({
        let reusable=healthy && (!free || (empty && responses@.len()==0));
        &&& out == if reusable {Some((store,free))}
            else if old(queue)@.len()>0 {Some(old(queue)@.last())} else {None}
        &&& final(queue)@ == if reusable || old(queue)@.len()==0 {old(queue)@}
            else {old(queue)@.drop_last()}
    }),
{
    let returned=checkout(healthy,free,empty,responses,store);
    crate::pool_return::enqueue(queue,returned);
    crate::pool_return::checkout_warm(queue)
}

/// A cancelled or failed guest call cannot return either checkout kind to the pool.
fn return_after_guest_entry(
    returned: bool, healthy: bool, free: bool, empty: bool, responses: &HashMap<u64, u64>, store: u64,
) -> (out: Returned<(u64, bool)>)
    requires vstd::std_specs::hash::hash_map_inv(responses),
    ensures match out {
        Returned::Warm((id, reset)) => returned && healthy && id == store && reset == free
            && (!free || (empty && responses@.len() == 0)),
        Returned::Retired((id, reset)) => id == store && reset
            && (!returned || !healthy || (free && (!empty || responses@.len() != 0))),
    },
{
    let mut state = crate::pool_return::CheckoutState::Idle;
    state.begin_call();
    if returned { state.complete_call(); }
    checkout(state.reusable() && healthy, free, empty, responses, store)
}

#[derive(Clone,Copy)]
struct Identity { owner:u128, principal:u128 }

struct Bindings { slots: HashMap<u32,Identity> }

impl Bindings {
    #[verifier::type_invariant]
    spec fn valid(&self) -> bool { vstd::std_specs::hash::hash_map_inv(&self.slots) }

    fn lookup(&self,slot:u32) -> (r:Option<Identity>)
        ensures r == if self.slots@.contains_key(slot) {Some(self.slots@[slot])} else {None},
    {
        proof { use_type_invariant(self); }
        match self.slots.get(&slot) {Some(value)=>Some(*value),None=>None}
    }
}

impl crate::pool_return::ConnectionBindings for Bindings {
    closed spec fn empty(&self) -> bool { self.slots@ == Map::empty() }
    fn clear_bindings(&mut self) { self.slots = HashMap::new(); }
}

struct Store {
    id: u64,
    bindings: Bindings,
    table: u64,
    responses: HashMap<u64, u64>,
}

/// Compose occupancy, policy and the actual table/map reset on one leased value.
fn return_store(store: Store, healthy: bool, free: bool, occupied: bool, replacement: u64)
    -> (returned: Returned<Store>)
    requires vstd::std_specs::hash::hash_map_inv(&store.responses),
    ensures match returned {
        Returned::Warm(after) => {
            &&& after.id == store.id
            &&& healthy && (!free || (!occupied && store.responses@.len() == 0))
            &&& after.bindings.slots@ == (if free { Map::empty() } else { store.bindings.slots@ })
            &&& after.table == (if free { replacement } else { store.table })
            &&& after.responses@ == (if free { Map::empty() } else { store.responses@ })
        },
        Returned::Retired(after) => {
            &&& !healthy || (free && (occupied || store.responses@.len() != 0))
            &&& after.bindings.slots@ == Map::empty()
            &&& after.id == store.id && after.table == replacement && after.responses@ == Map::empty()
        },
    },
{
    let decision = policy(healthy, free, &store.responses,
        || -> (r: bool) ensures r == !occupied, { !occupied });
    finish(decision, store, |input: Store, reset: bool| -> (after: Store)
        requires vstd::std_specs::hash::hash_map_inv(&input.responses),
        ensures after.id == input.id,
            after.bindings.slots@ == (if reset { Map::empty() } else { input.bindings.slots@ }),
            after.table == (if reset { replacement } else { input.table }),
            after.responses@ == (if reset { Map::empty() } else { input.responses@ }),
    {
        let mut value = input;
        crate::pool_return::reset_resources(&mut value.table, &mut value.responses, &mut value.bindings, reset,
            || -> (r: u64) ensures r == replacement, { replacement });
        value
    })
}

/// Query a typed unsigned stream in the next checkout. Its numeric slot may
/// equal one from the returned table. Discarded instances cannot serve a query.
fn next_connection(store:Store, healthy:bool, free:bool, occupied:bool,
    replacement:u64, slot:u32, typed:bool, owner:bool) -> (out:Option<Result<Option<u128>,()>>)
    requires vstd::std_specs::hash::hash_map_inv(&store.responses),
    ensures ({
        let reusable=healthy && (!free || (!occupied && store.responses@.len()==0));
        let old=store.bindings.slots@;
        out == if !reusable {None} else if !typed {Some(Err(()))}
            else if free || !old.contains_key(slot) {Some(Ok(None))}
            else {Some(Ok(Some(if owner {old[slot].owner} else {old[slot].principal})))}
    }),
{
    let after=match return_store(store,healthy,free,occupied,replacement) {
        Returned::Warm(after)=>after,
        Returned::Retired(_)=>return None,
    };
    Some(crate::request_identity::resolve(slot,
        |s:u32| -> (r:Result<crate::request_identity::Source<u128>,()>)
            ensures r == if typed && s==slot {Ok(crate::request_identity::Source::Registered)} else {Err(())},
        {if typed && s==slot {Ok(crate::request_identity::Source::Registered)} else {Err(())}},
        |s:u32| -> (value:Option<u128>)
            ensures value == if after.bindings.slots@.contains_key(s) {
                let id=after.bindings.slots@[s];
                Some(if owner {id.owner} else {id.principal})
            } else {None},
        {
            match after.bindings.lookup(s) {
                Some(id)=>Some(if owner {id.owner} else {id.principal}),
                None=>None,
            }
        }))
}

}
