//! Disclosure for a borrowed slot in a fixed store and socket-liveness observation.
use crate::request_identity::{resolve, observe, Source};
use vstd::prelude::*;

verus! {

/// The two guest operations select distinct projections of the same identity.
/// The registry observation is independent of the socket and may contain a
/// conflicting entry for the same slot, including after a socket is retired.
fn read_field(borrowed:u32, typed_slot:u32, signed:bool, acquired:bool, retired:bool, socket:(u128,u128),
    registered_slot:u32, registered:Option<(u128,u128)>, owner:bool)
    -> (out:Result<Option<u128>,()>)
    ensures out == if borrowed != typed_slot { Err(()) } else {
        let identity = if signed { if acquired && !retired {Some(socket)} else {None} }
            else if borrowed == registered_slot {registered} else {None};
        Ok(match identity {Some(pair)=>Some(if owner {pair.0} else {pair.1}),None=>None})
    },
{
    let identity=resolve(borrowed,
        |slot:u32| -> (r:Result<Source<(u128,u128)>,()>)
            ensures r == if slot != typed_slot {Err(())}
                else if signed {Ok(Source::Signed(if acquired && !retired {Some(socket)} else {None}))}
                else {Ok(Source::Registered)},
        {
            if slot != typed_slot {Err(())}
            else if signed {
                let held=if acquired {Some((retired,socket))} else {None};
                let value=observe(held,
                    |s:&(bool,(u128,u128))| -> (v:bool) ensures v==s.0 {s.0},
                    |s:&(bool,(u128,u128))| -> (v:(u128,u128)) ensures v==s.1 {s.1});
                Ok(Source::Signed(value))
            }
            else {Ok(Source::Registered)}
        },
        |slot:u32| -> (r:Option<(u128,u128)>) ensures r == if slot==registered_slot {registered} else {None}, { if slot==registered_slot {registered} else {None} },
    )?;
    Ok(match identity {Some(pair)=>Some(if owner {pair.0} else {pair.1}),None=>None})
}

}
