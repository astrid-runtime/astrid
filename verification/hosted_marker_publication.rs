//! Persistent token revocation and retry after cancellation of a marker write.
use crate::{marker_key,token_authority};
use std::collections::HashMap;
use vstd::{prelude::*, string::StringSliceAdditionalSpecFns, laws_eq::obeys_concrete_eq,
    std_specs::hash::{hash_map_inv,obeys_key_model}};

verus! {
type Id = [u8;16];

spec fn revocation_address(id:Id,text:[u8;36],key:&[u8]) -> bool {
    marker_key::spells(id@,text@) && key@=="caps:revoked".spec_bytes()+seq![0u8]+text@
}

spec fn publication_result<E>(attempt:Result<Option<()>,E>) -> Result<bool,E> {
    match attempt {Err(e)=>Err(e),Ok(done)=>Ok(done.is_some())}
}

/// A persistent revocation reaches one point-write attempt on the header supplied by
/// the blocking tree store. A root conflict requests a retry; it cannot acknowledge the caller.
fn revocation_write_attempt<H,E,R,W>(live:&mut HashMap<Id,token_authority::TokenStatus>,id:Id,header:&H,read:R,publish:W)
    -> (out:Result<Option<()>,E>)
    where R:FnOnce(&H,&[u8])->Result<Option<Vec<u8>>,E>,W:FnOnce(Vec<crate::kv_replacement::Replacement>)->Result<bool,E>,
    requires hash_map_inv(old(live)),obeys_key_model::<Id>(),obeys_concrete_eq::<Id>(),vstd::pervasive::obeys_clone_eq::<Id>(),
        forall|key:&[u8]| #[trigger] read.requires((header,key)),
        forall|rows:Vec<crate::kv_replacement::Replacement>| #[trigger] publish.requires((rows,)),
    ensures final(live)@.contains_key(id) && final(live)@[id].revoked(),
        exists|text:[u8;36],key:&[u8]| #[trigger] revocation_address(id,text,key) && (
                (out matches Err(e) && read.ensures((header,key),Err(e))) ||
                exists|old:Option<Vec<u8>>| #[trigger] read.ensures((header,key),Ok(old)) && (
                    if crate::kv_replacement::bytes(old)==Some(seq![1u8]) {out==Ok(Some(()))}
                    else {exists|rows:Vec<crate::kv_replacement::Replacement>| rows.len()==1 &&
                        rows@[0].fields()==(key@,Some(seq![1u8]),Some((match old {Some(v)=>Some(v.len()),None=>None},false))) &&
                        #[trigger] publish.ensures((rows,),publication_result(out))}
                )
            ),
{
    use crate::kv_replacement::Replacement;
    let uuid=|k:&Id| -> (v:Id) ensures v==*k, {*k};
    let submit=|ns:&'static str,key:[u8;36],value:[u8;1]| -> (r:(&'static str,[u8;36],[u8;1])) ensures r==(ns,key,value), {(ns,key,value)};
    let (ns,text,value)=token_authority::submit_revocation(live,&id,uuid,submit);
    assert(marker_key::spells(id@,text@));
    let address=crate::encoding::composite(ns.as_bytes(),&text);
    let key=address.as_slice();
    assert(revocation_address(id,text,key));
    let r=Replacement::set_at(header,key,&value,read);
    match r {
        Err(e)=>Err(e),
        Ok(((),rows,changed))=>{
            let ghost prior=choose|v:Option<Vec<u8>>| #[trigger] read.ensures((header,key),Ok(v)) &&
                Replacement::assignment(rows@,changed,key@,crate::kv_replacement::bytes(v),value@);
            let result=crate::mutation_ack::finish((),rows,changed,publish);
            result
        }
    }
}

/// If a canceled CAS installed its marker, the next attempt reads that entry
/// at the same physical address even when live completion never ran.
fn retry_after_unobserved_marker(live:&mut HashMap<Id,token_authority::TokenStatus>,target:Id,
    overlay:Option<&std::sync::Arc<crate::traversal::Node>>) -> (admitted:bool)
    requires hash_map_inv(old(live)),obeys_key_model::<Id>(),obeys_concrete_eq::<Id>(),
        vstd::pervasive::obeys_clone_eq::<Id>(),
        forall|text:Seq<u8>| #[trigger] marker_key::spells(target@,text) ==>
            crate::traversal::lookup_spec(crate::traversal::deref_option(overlay),"caps:used".spec_bytes() + seq![0u8] + text)
                matches Some(Some(_)),
    ensures !admitted, final(live)@.contains_key(target) && final(live)@[target].used(),
        final(live)@ == old(live)@.insert(target,final(live)@[target]),
{
    use crate::kv_replacement::Replacement;
    let attempt = token_authority::Consumption::new(&target);
    let (ns,id) = attempt.address();
    assert(ns@ == "caps:used"@);
    let text = marker_key::encode(id);
    let address = crate::encoding::composite(ns.as_bytes(),&text);
    let read = |_:&(),key:&[u8]| -> (r:Result<Option<Vec<u8>>,()>)
        requires key@ == address@,
        ensures r matches Ok(Some(_)),
    {
        match crate::traversal::lookup(overlay,key) {
            Some(Some(bytes)) => Ok(Some(bytes.clone())),
            _ => { assert(false); Err(()) }
        }
    };
    let Ok((won,rows,changed)) = Replacement::compare_at(&(),&address,None,&[1],read) else {assert(false);return true;};
    assert(!won && rows.len() == 0 && !changed);
    let publish = |_:Vec<Replacement>| -> (out:Result<bool,()>) requires false, {Err(())};
    let Ok(Some(result)) = crate::mutation_ack::finish(won,rows,changed,publish) else {assert(false);return true;};
    attempt.finish(live,result)
}
}
