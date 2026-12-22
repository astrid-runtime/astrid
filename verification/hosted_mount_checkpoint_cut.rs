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
fn boot_watermark_after_checkpoint_cut<P:Ord,E,D,C,H>(
    owner:&P,prior:RootState,replacement:RootState,
    recovered:&std::collections::BTreeMap<P,(RootState,u64)>,
    point:Result<(Option<RootState>,Option<Vec<u8>>),E>,mismatch:E,malformed:E,
    Ghost(stable):Ghost<Seq<u8>>,accepted_end:u64,limit:u64,scheme:root_wire::Scheme,
    decode:D,recode:C,hash:H,
    Ghost(values):Ghost<Map<RootState,Seq<u8>>>,Ghost(folded):Ghost<Seq<u8>>,
    Ghost(publication):Ghost<crate::hosted_cold_journal::Row<P>>,
    Ghost(prefix):Ghost<Seq<Call>>,
    namespace:u64,minimum:u64,
) -> (out:Result<(RootState,(u64,u64)),E>)
    where E:Copy,D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32],
    requires
        vstd::std_specs::btree::btree_map_inv(recovered),
        vstd::laws_cmp::obeys_cmp::<P>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<P>(),
        recovered@.contains_key(*owner),
        crate::hosted_journal_scan::recovered(recovered@,stable,accepted_end,limit,scheme,decode,recode,hash),
        accepted_end==publication.publication_address().1 || accepted_end==publication.publication_end(),
        accepted_end==publication.publication_address().1 ==>
            recovered@.contains_key(*owner) && recovered@[*owner].0==prior,
        accepted_end==publication.publication_end() ==>
            publication.binding()==(*owner,Some(prior),replacement)
            && publication.frames(stable,scheme,limit,hash)
            && (forall|b:&[u8],p:Option<P>| b@==publication.publication_address().0
                && #[trigger] decode.ensures((b,),p) ==> p==Some(*owner)),
        frame_scan::traversed(prefix,0,publication.publication_address().1 as int,stable,
            crate::arena_frame::ROOT_MAGIC,crate::arena_frame::FRAME_VERSION,limit,hash),
        values.get(prior)==Some(folded),values.get(replacement)==Some(folded),
        point matches Ok((Some(root),Some(bytes))) ==>
            ((root==prior || root==replacement) ==> bytes@==values[root]),
        crate::mount_watermark_codec::decoded_mount_watermark(folded) matches Some((ns,sequence))
            && ns==namespace && minimum<=sequence,
    ensures
        out matches Ok((root,(ns,sequence))) ==> root==recovered@[*owner].0 && ns==namespace && minimum<=sequence
            && root==(if accepted_end==publication.publication_address().1 {prior} else {replacement})
            && crate::mount_watermark_codec::decoded_mount_watermark(folded)==Some((ns,sequence)),
        point matches Ok((observed,_)) ==> (observed!=Some(recovered@[*owner].0) ==> out==Err(mismatch)),
{
    proof {
        let (calls,states)=crate::hosted_journal_scan::successful_trace(
            recovered@,stable,accepted_end,limit,scheme,decode,recode,hash,
        );
        publication.publication_end_follows_start();
        crate::hosted_cold_journal::native_checkpoint::scan_preserves_checkpoint_prefix(
            calls,prefix,stable,accepted_end,publication.publication_address().1,limit,hash,
        );
        let transition=if accepted_end==publication.publication_address().1 {
            calls.len() as int
        } else {
            crate::hosted_cold_journal::native_checkpoint::final_checkpoint_publication(
                calls,stable,accepted_end,scheme,limit,hash,publication,
            );
            (calls.len()-1) as int
        };
        if transition<calls.len() {
            crate::hosted_cold_journal::native_checkpoint::accepted_checkpoint_publication(
                calls,states,recovered@,stable,accepted_end,scheme,limit,decode,recode,hash,
                publication,transition,*owner,prior,replacement,
            );
        }
        selected_checkpoint_watermark_at_cut(
            *owner,prior,replacement,stable,accepted_end,limit,scheme,decode,recode,hash,
            calls,states,recovered@,transition,values,folded,namespace,minimum,
        );
    }
    let selected=recovered.get(owner).ok_or(mismatch)?.0;
    let (root,row)=crate::mount_watermark_codec::require_recovered_root(Some(selected),point?,mismatch)?;
    assert(root==Some(selected));
    assert(point==Ok((Some(selected),row)));
    let bytes=row.ok_or(malformed)?;
    assert(bytes@==values[selected] && values[selected]==folded);
    let observed=crate::mount_watermark_codec::decode_mount_watermark_observation(Ok(Some(bytes)),malformed)?
        .ok_or(malformed)?;
    Ok((selected,observed))
}

/// Open the accepted prefix using the shared scanner and repair policy.
/// Only a clean scan or a successful tail repair supplies roots to startup.
#[verifier::spinoff_prover]
fn recover_checkpoint_publication_prefix<R,M,P:Ord,D,C,H>(
    reader:&mut R,media:&mut M,end:u64,protected:u64,limit:u64,
    scheme:root_wire::Scheme,decode:D,recode:C,hash:H,
    Ghost(written):Ghost<Seq<u8>>,Ghost(row):Ghost<crate::hosted_cold_journal::Row<P>>,
    Ghost(prefix):Ghost<Seq<Call>>,
) -> (out:Result<(std::collections::BTreeMap<P,(RootState,u64)>,u64),()>)
    where R:crate::frame_repair::FrameReader,M:crate::frame_repair::Medium,
        D:Fn(&[u8])->Option<P>+Copy,C:Fn(&P)->Vec<u8>+Copy,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
    requires old(reader).target()==old(media).target(),old(reader).image()==old(media).bytes(),
        old(reader).position()==0,protected<=end==old(reader).image().len(),
        protected==row.publication_address().1,
        row.frames(written,scheme,limit,hash),
        end<=written.len(),end<=row.publication_end(),
        old(reader).image()==written.take(end as int),
        frame_scan::traversed(prefix,0,protected as int,old(reader).image().take(protected as int),
            crate::arena_frame::ROOT_MAGIC,crate::arena_frame::FRAME_VERSION,limit,hash),
        vstd::laws_cmp::obeys_cmp::<P>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<P>(),
        forall|b:&[u8]| #[trigger] decode.requires((b,)),
        forall|p:&P| #[trigger] recode.requires((p,)),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((crate::arena_frame::ROOT_MAGIC,n,b)),
    ensures
        out matches Ok((table,accepted_end)) ==> protected<=accepted_end<=end
            && final(media).bytes()==old(reader).image().take(accepted_end as int)
            && crate::hosted_journal_scan::recovered(
                table@,final(media).bytes(),accepted_end,limit,scheme,decode,recode,hash)
            && (accepted_end<end && final(media).syncs_file() ==> final(media).durable()==final(media).bytes()),
        out matches Ok((_,accepted_end)) ==> accepted_end==protected || accepted_end==row.publication_end(),
        final(media).target()==old(reader).target(),
{
    let ghost opened=reader.image();
    let recovered=match crate::hosted_journal_scan::recover_live(reader,media,end,protected,limit,scheme,decode,recode,hash) {
        crate::hosted_journal_scan::Live::Complete(table) => {
            assert(media.bytes().take(end as int) =~= media.bytes());
            (table,end)
        },
        crate::hosted_journal_scan::Live::Repaired(at,_,table) => (table,at),
        _ => return Err(()),
    };
    proof {
        let (table,accepted_end)=recovered;
        retain_protected_scan(prefix,opened,accepted_end,protected,limit,hash);
        checkpoint_recovery_end_from_retained_bytes(
            table@,media.bytes(),opened,written,accepted_end,limit,scheme,decode,recode,hash,row,prefix,
        );
    }
    Ok(recovered)
}

/// Extending a certified byte prefix preserves its authenticated frames.
#[verifier::spinoff_prover]
proof fn retain_protected_scan<H>(
    calls:Seq<Call>,opened:Seq<u8>,accepted:u64,protected:u64,limit:u64,hash:H,
)
    where H:Fn([u8;8],u64,&[u8])->[u8;32],
    requires protected<=accepted<=opened.len(),
        frame_scan::traversed(calls,0,protected as int,opened.take(protected as int),
            crate::arena_frame::ROOT_MAGIC,crate::arena_frame::FRAME_VERSION,limit,hash),
    ensures frame_scan::traversed(calls,0,protected as int,opened.take(accepted as int),
        crate::arena_frame::ROOT_MAGIC,crate::arena_frame::FRAME_VERSION,limit,hash),
{
    let prefix=opened.take(protected as int);
    let retained=opened.take(accepted as int);
    let magic=crate::arena_frame::ROOT_MAGIC;
    let version=crate::arena_frame::FRAME_VERSION;
    assert forall|i:int| 0<=i<calls.len() implies
        frame_scan::authentic(retained,(#[trigger] calls[i]).0,calls[i].1,magic,version,limit,hash) by {
        let (at,body)=calls[i];
        let end=at as int+52+body.len();
        assert(frame_scan::authentic(prefix,at,body,magic,version,limit,hash));
        assert(end<=protected);
        assert(retained.subrange(at as int,end) =~= prefix.subrange(at as int,end));
    }
}

/// For an arbitrary byte prefix of the prepared final frame, successful
/// repair ends at the prior checkpoint boundary or at the complete frame.
#[verifier::spinoff_prover]
proof fn checkpoint_recovery_end_from_retained_bytes<P,D,C,H>(
    table:Map<P,(RootState,u64)>,stable:Seq<u8>,opened:Seq<u8>,written:Seq<u8>,
    end:u64,limit:u64,scheme:root_wire::Scheme,decode:D,recode:C,hash:H,
    row:crate::hosted_cold_journal::Row<P>,prefix:Seq<Call>,
)
    where D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32],
    requires
        row.frames(written,scheme,limit,hash),
        opened.len()<=written.len(),opened==written.take(opened.len() as int),
        opened.len()<=row.publication_end(),
        row.publication_address().1<=end<=opened.len(),stable==opened.take(end as int),
        crate::hosted_journal_scan::recovered(table,stable,end,limit,scheme,decode,recode,hash),
        frame_scan::traversed(prefix,0,row.publication_address().1 as int,stable,
            crate::arena_frame::ROOT_MAGIC,crate::arena_frame::FRAME_VERSION,limit,hash),
    ensures end==row.publication_address().1 || end==row.publication_end(),
{
    if end<row.publication_end() {
        assert(stable.len()==end);
        assert(stable =~= written.take(end as int)) by {
            assert forall|i:int| 0<=i<end implies stable[i]==written.take(end as int)[i] by {
                assert(stable[i]==opened[i]);
                assert(opened[i]==written[i]);
            }
        }
        let (calls,_)=crate::hosted_journal_scan::successful_trace(table,stable,end,limit,scheme,decode,recode,hash);
        crate::hosted_cold_journal::native_checkpoint::checkpoint_partial_frame_cannot_advance(
            calls,prefix,stable,written,end,limit,scheme,hash,row,
        );
    }
}

}
