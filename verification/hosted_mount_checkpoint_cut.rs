//! Preserve the mount floor across the accepted root-journal boundary.
use crate::{RootState,frame_scan::{self,Call},root_wire};
use vstd::prelude::*;

verus! {

/// The durable cut is measured in accepted physical frames. A torn or
/// rejected replacement frame is outside this accepted prefix.
#[verifier::spinoff_prover]
proof fn selected_checkpoint_watermark_at_cut<P,D,C,H>(
    owner:P,prior:RootState,replacement:RootState,
    stable:Seq<u8>,accepted_end:u64,limit:u64,scheme:root_wire::Scheme,decode:D,recode:C,hash:H,
    calls:Seq<Call>,states:Seq<Map<P,(RootState,u64)>>,table:Map<P,(RootState,u64)>,
    transition:int,values:Map<RootState,Seq<u8>>,folded:Seq<u8>,namespace:u64,minimum:u64,
)
    where D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32],
    requires
        crate::hosted_journal_scan::reconstructs(calls,states,table,stable,accepted_end,limit,scheme,decode,recode,hash),
        0<=transition<=calls.len()<=transition+1,
        states[transition].contains_key(owner),states[transition][owner].0==prior,
        transition<calls.len() ==> states[transition+1]
            ==states[transition].insert(owner,(replacement,calls[transition].0)),
        values.get(prior)==Some(folded),values.get(replacement)==Some(folded),
        crate::mount_watermark_codec::decoded_mount_watermark(folded) matches Some((ns,sequence))
            && ns==namespace && minimum<=sequence,
    ensures
        table.contains_key(owner),
        table[owner].0==if transition==calls.len() {prior} else {replacement},
        values.get(table[owner].0)==Some(folded),
        crate::mount_watermark_codec::decoded_mount_watermark(values[table[owner].0]) matches Some((ns,sequence))
            && ns==namespace && minimum<=sequence,
        transition<calls.len() ==> table[owner].1==calls[transition].0
            && calls[transition].0 as int+52+calls[transition].1.len()==accepted_end,
{
    assert(table==states[calls.len() as int]);
    if transition<calls.len() {
        assert(transition+1==calls.len());
        assert(calls[transition].0==frame_scan::boundary(calls,transition as nat,0));
        assert(frame_scan::boundary(calls,calls.len(),0)==accepted_end);
        assert(frame_scan::boundary(calls,(transition+1) as nat,0)
            ==calls[transition].0 as int+52+calls[transition].1.len());
    }
}

/// Decode only the row belonging to the root selected from accepted frames.
/// A stale read cannot return the right bytes under the wrong root identity.
fn boot_watermark_after_checkpoint_cut<P,E,D,C,H>(
    owner:P,prior:RootState,replacement:RootState,selected:RootState,
    point:Result<(Option<RootState>,Option<Vec<u8>>),E>,mismatch:E,malformed:E,
    Ghost(stable):Ghost<Seq<u8>>,accepted_end:u64,limit:u64,scheme:root_wire::Scheme,
    decode:D,recode:C,hash:H,
    Ghost(calls):Ghost<Seq<Call>>,Ghost(states):Ghost<Seq<Map<P,(RootState,u64)>>>,
    Ghost(table):Ghost<Map<P,(RootState,u64)>>,Ghost(transition):Ghost<int>,
    Ghost(values):Ghost<Map<RootState,Seq<u8>>>,Ghost(folded):Ghost<Seq<u8>>,
    Ghost(publication):Ghost<crate::hosted_cold_journal::Row<P>>,
    namespace:u64,minimum:u64,
) -> (out:Result<(RootState,(u64,u64)),E>)
    where E:Copy,D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32],
    requires
        crate::hosted_journal_scan::reconstructs(calls,states,table,stable,accepted_end,limit,scheme,decode,recode,hash),
        0<=transition<=calls.len()<=transition+1,
        transition==calls.len() ==> states[transition].contains_key(owner) && states[transition][owner].0==prior,
        transition<calls.len() ==>
            publication.binding()==(owner,Some(prior),replacement)
            && publication.frames(stable,scheme,limit,hash)
            && frame_scan::boundary(calls,transition as nat,0)==publication.publication_address().1
            && (forall|b:&[u8],p:Option<P>| b@==publication.publication_address().0
                && #[trigger] decode.ensures((b,),p) ==> p==Some(owner)),
        values.get(prior)==Some(folded),values.get(replacement)==Some(folded),
        selected==table[owner].0,
        point matches Ok((Some(root),Some(bytes))) ==>
            ((root==prior || root==replacement) ==> bytes@==values[root]),
        crate::mount_watermark_codec::decoded_mount_watermark(folded) matches Some((ns,sequence))
            && ns==namespace && minimum<=sequence,
    ensures
        out matches Ok((root,(ns,sequence))) ==> root==selected && ns==namespace && minimum<=sequence
            && root==(if transition==calls.len() {prior} else {replacement})
            && crate::mount_watermark_codec::decoded_mount_watermark(folded)==Some((ns,sequence)),
        point matches Ok((observed,_)) ==> (observed!=Some(selected) ==> out==Err(mismatch)),
{
    proof {
        if transition<calls.len() {
            crate::hosted_cold_journal::native_checkpoint::accepted_checkpoint_publication(
                calls,states,table,stable,accepted_end,scheme,limit,decode,recode,hash,
                publication,transition,owner,prior,replacement,
            );
        }
        selected_checkpoint_watermark_at_cut(
            owner,prior,replacement,stable,accepted_end,limit,scheme,decode,recode,hash,
            calls,states,table,transition,values,folded,namespace,minimum,
        );
    }
    let (root,row)=crate::mount_watermark_codec::require_recovered_root(Some(selected),point?,mismatch)?;
    assert(root==Some(selected));
    assert(point==Ok((Some(selected),row)));
    let bytes=row.ok_or(malformed)?;
    assert(bytes@==values[selected] && values[selected]==folded);
    let observed=crate::mount_watermark_codec::decode_mount_watermark_observation(Ok(Some(bytes)),malformed)?
        .ok_or(malformed)?;
    Ok((selected,observed))
}

}
