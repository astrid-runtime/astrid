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
#[verifier::spinoff_prover]
fn boot_watermark_after_checkpoint_cut<P:Ord,E,D,C,H>(
    owner:&P,prior:RootState,replacement:RootState,
    recovered:&std::collections::BTreeMap<P,(RootState,u64)>,
    point:Result<(Option<RootState>,Option<Vec<u8>>),E>,mismatch:E,malformed:E,
    Ghost(stable):Ghost<Seq<u8>>,accepted_end:u64,publication_offset:u64,limit:u64,scheme:root_wire::Scheme,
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
        crate::hosted_journal_scan::recovered(recovered@,stable,accepted_end,limit,scheme,decode,recode,hash),
        publication_offset==publication.publication_address().1,
        accepted_end==publication_offset || accepted_end==publication.publication_end(),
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
        out matches Ok((root,(ns,sequence))) ==> recovered@.contains_key(*owner)
            && root==recovered@[*owner].0 && ns==namespace && minimum<=sequence
            && root==(if accepted_end==publication.publication_address().1 {prior} else {replacement})
            && crate::mount_watermark_codec::decoded_mount_watermark(folded)==Some((ns,sequence)),
        out matches Ok((root,_)) ==> (point matches Ok((Some(at),Some(bytes)))
            && at==root && bytes@==folded),
        !recovered@.contains_key(*owner) ==> out==Err(mismatch),
        accepted_end==publication.publication_address().1 && recovered@.contains_key(*owner)
            && recovered@[*owner].0!=prior ==> out==Err(mismatch),
        point matches Ok((observed,_)) ==> (recovered@.contains_key(*owner)
            && observed!=Some(recovered@[*owner].0) ==> out==Err(mismatch)),
{
    let selected=recovered.get(owner).ok_or(mismatch)?.0;
    let expected=if accepted_end==publication_offset {prior} else {replacement};
    if !selected.same(expected) {
        return Err(mismatch);
    }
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
    // Preserve the checkpoint adapter's mismatch diagnostic even when
    // the row at the other root is malformed.
    let point_at_root=crate::mount_watermark_codec::require_recovered_root(Some(selected),point?,mismatch)?;
    assert(point==Ok(point_at_root));
    let (root,observed)=crate::mount_watermark_codec::admit_startup_watermark(
        Some(selected),Ok(point_at_root),mismatch,mismatch,
        |row:Option<Vec<u8>>| -> (out:Result<Option<(u64,u64)>,E>)
            ensures out == match row {
                None=>Ok(None),
                Some(bytes)=>match crate::mount_watermark_codec::decoded_mount_watermark(bytes@) {
                    Some(value)=>Ok(Some(value)),
                    None=>Err(malformed),
                },
            },
        {crate::mount_watermark_codec::decode_mount_watermark_observation(Ok(row),malformed)},
    )?;
    let observed=observed.ok_or(malformed)?;
    assert(root==Some(selected));
    assert(point is Ok);
    let ghost (_,row)=point->Ok_0;
    assert(row is Some);
    assert(row->Some_0@==values[selected] && values[selected]==folded);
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
        out matches Ok((table,accepted_end)) ==> vstd::std_specs::btree::btree_map_inv(&table)
            && final(media).syncs_file()==old(media).syncs_file()
            && (accepted_end==end ==> *final(media)==*old(media))
            && protected<=accepted_end<=end
            && final(media).bytes()==old(reader).image().take(accepted_end as int)
            && crate::hosted_journal_scan::recovered(
                table@,final(media).bytes(),accepted_end,limit,scheme,decode,recode,hash)
            && (accepted_end<end && final(media).syncs_file() ==> final(media).durable()==final(media).bytes()),
        out matches Ok((_,accepted_end)) ==> {
            &&& accepted_end==protected || accepted_end==row.publication_end()
            &&& frame_scan::traversed(prefix,0,protected as int,final(media).bytes(),
                crate::arena_frame::ROOT_MAGIC,crate::arena_frame::FRAME_VERSION,limit,hash)
            &&& accepted_end==row.publication_end() ==> row.frames(final(media).bytes(),scheme,limit,hash)
        },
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
        certify_recovered_checkpoint_cut(
            table@,media.bytes(),opened,written,accepted_end,protected,limit,scheme,
            decode,recode,hash,row,prefix,
        );
    }
    Ok(recovered)
}

/// Return roots for a volume only after confirming that any repaired region
/// was synced through its owning container.
#[verifier::spinoff_prover]
fn recover_volume_checkpoint_publication_prefix<R,M,P:Ord,D,C,H,V,Capture>(
    reader:&mut R,media:&mut M,end:u64,protected:u64,limit:u64,
    scheme:root_wire::Scheme,decode:D,recode:C,hash:H,capture:Capture,
    Ghost(written):Ghost<Seq<u8>>,Ghost(row):Ghost<crate::hosted_cold_journal::Row<P>>,
    Ghost(prefix):Ghost<Seq<Call>>,
) -> (out:Result<(std::collections::BTreeMap<P,(RootState,u64)>,u64,Option<V>),()>)
    where R:crate::frame_repair::FrameReader,M:crate::frame_repair::Medium,
        D:Fn(&[u8])->Option<P>+Copy,C:Fn(&P)->Vec<u8>+Copy,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        V:crate::frontier::JournalContainer,Capture:FnOnce(&M)->V,
    requires !old(media).syncs_file(),old(media).bytes()==old(media).durable(),
        forall|m:&M| m.target()==old(media).target() && !m.syncs_file()
            ==> #[trigger] capture.requires((m,)),
        forall|m:&M,v:V| #[trigger] capture.ensures((m,),v)
            ==> (v.container_id(),v.region_id())==m.target() && v.journal_image()==m.bytes(),
        old(reader).target()==old(media).target(),old(reader).image()==old(media).bytes(),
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
        out matches Ok((table,accepted_end,receipt)) ==> vstd::std_specs::btree::btree_map_inv(&table)
            && protected<=accepted_end<=end
            && final(media).bytes()==old(reader).image().take(accepted_end as int)
            && crate::hosted_journal_scan::recovered(
                table@,final(media).bytes(),accepted_end,limit,scheme,decode,recode,hash)
            && match receipt {
                None=>accepted_end==end && final(media).bytes()==final(media).durable(),
                Some(stable)=>accepted_end<end && stable.durable_image()==final(media).bytes()
                    && (stable.container_id(),stable.region_id())==final(media).target(),
            },
        out matches Ok((_,accepted_end,_)) ==> {
            &&& accepted_end==protected || accepted_end==row.publication_end()
            &&& frame_scan::traversed(prefix,0,protected as int,final(media).bytes(),
                crate::arena_frame::ROOT_MAGIC,crate::arena_frame::FRAME_VERSION,limit,hash)
            &&& accepted_end==row.publication_end() ==> row.frames(final(media).bytes(),scheme,limit,hash)
        },
        final(media).target()==old(reader).target(),
{
    let ghost opened=reader.image();
    use crate::hosted_journal_scan::{self,VolumeRecovery};
    let recovered=match hosted_journal_scan::recover_volume(
        reader,media,end,protected,limit,scheme,decode,recode,hash,capture,
    ) {
        VolumeRecovery::Unmodified(table)=>{
            assert(media.bytes().take(end as int) =~= media.bytes());
            (table,end,None)
        },
        VolumeRecovery::Persisted(at,table,receipt)=>(table,at,Some(receipt)),
        _=>return Err(()),
    };
    proof {
        let (table,accepted_end,_)=recovered;
        certify_recovered_checkpoint_cut(
            table@,media.bytes(),opened,written,accepted_end,protected,limit,scheme,
            decode,recode,hash,row,prefix,
        );
    }
    Ok(recovered)
}

/// Transfer the protected scan and prepared frame to the accepted image.
#[verifier::spinoff_prover]
proof fn certify_recovered_checkpoint_cut<P,D,C,H>(
    table:Map<P,(RootState,u64)>,stable:Seq<u8>,opened:Seq<u8>,written:Seq<u8>,
    accepted_end:u64,protected:u64,limit:u64,scheme:root_wire::Scheme,decode:D,recode:C,hash:H,
    row:crate::hosted_cold_journal::Row<P>,prefix:Seq<Call>,
)
    where D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32],
    requires
        protected==row.publication_address().1,
        protected<=accepted_end<=opened.len()<=written.len(),
        opened.len()<=row.publication_end(),
        opened==written.take(opened.len() as int),stable==opened.take(accepted_end as int),
        row.frames(written,scheme,limit,hash),
        frame_scan::traversed(prefix,0,protected as int,opened.take(protected as int),
            crate::arena_frame::ROOT_MAGIC,crate::arena_frame::FRAME_VERSION,limit,hash),
        crate::hosted_journal_scan::recovered(table,stable,accepted_end,limit,scheme,decode,recode,hash),
    ensures
        accepted_end==protected || accepted_end==row.publication_end(),
        frame_scan::traversed(prefix,0,protected as int,stable,
            crate::arena_frame::ROOT_MAGIC,crate::arena_frame::FRAME_VERSION,limit,hash),
        accepted_end==row.publication_end() ==> row.frames(stable,scheme,limit,hash),
{
    assert(stable.take(protected as int) =~= opened.take(protected as int));
    crate::hosted_cold_journal::native_checkpoint::certify_retained_scan_prefix(
        prefix,opened.take(protected as int),stable,protected,limit,hash,
    );
    assert(stable =~= written.take(accepted_end as int));
    checkpoint_recovery_end_from_retained_bytes(
        table,stable,written,accepted_end,limit,scheme,decode,recode,hash,row,prefix,
    );
    if accepted_end==row.publication_end() {
        row.frame_in_retained_prefix(written,accepted_end,scheme,limit,hash);
    }
}

/// Read the exact owner selected by a recovered checkpoint journal.
#[verifier::spinoff_prover]
fn read_recovered_checkpoint_watermark<P:Ord,E,D,C,H,Read>(
    table:&std::collections::BTreeMap<P,(RootState,u64)>,
    accepted_end:u64,protected:u64,limit:u64,scheme:root_wire::Scheme,decode:D,recode:C,hash:H,
    owner:&P,prior:RootState,replacement:RootState,read:Read,mismatch:E,malformed:E,
    Ghost(stable):Ghost<Seq<u8>>,Ghost(row):Ghost<crate::hosted_cold_journal::Row<P>>,
    Ghost(prefix):Ghost<Seq<Call>>,Ghost(values):Ghost<Map<RootState,Seq<u8>>>,
    Ghost(folded):Ghost<Seq<u8>>,namespace:u64,minimum:u64,
) -> (out:Result<(RootState,(u64,u64),Ghost<Vec<u8>>),E>)
    where E:Copy,D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32],
        Read:FnOnce(RootState)->Result<(Option<RootState>,Option<Vec<u8>>),E>,
    requires
        vstd::std_specs::btree::btree_map_inv(table),
        vstd::laws_cmp::obeys_cmp::<P>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<P>(),
        stable.len()==accepted_end,
        protected==row.publication_address().1,
        accepted_end==protected || accepted_end==row.publication_end(),
        row.binding()==(*owner,Some(prior),replacement),
        accepted_end==row.publication_end() ==> row.frames(stable,scheme,limit,hash),
        crate::hosted_journal_scan::recovered(table@,stable,accepted_end,limit,scheme,decode,recode,hash),
        frame_scan::traversed(prefix,0,protected as int,stable,
            crate::arena_frame::ROOT_MAGIC,crate::arena_frame::FRAME_VERSION,limit,hash),
        forall|b:&[u8],p:Option<P>| b@==row.publication_address().0
            && #[trigger] decode.ensures((b,),p) ==> p==Some(*owner),
        forall|root:RootState| #[trigger] read.requires((root,)),
        forall|root:RootState,witness:RootState,bytes:Vec<u8>|
            #[trigger] read.ensures((root,),Ok((Some(witness),Some(bytes))))
            && (witness==prior || witness==replacement) ==> values.get(witness)==Some(bytes@),
        values.get(prior)==Some(folded),values.get(replacement)==Some(folded),
        crate::mount_watermark_codec::decoded_mount_watermark(folded) matches Some((ns,sequence))
            && ns==namespace && minimum<=sequence,
    ensures out matches Ok((root,(ns,sequence),witness)) ==> {
        &&& ns==namespace && minimum<=sequence
        &&& crate::mount_watermark_codec::decoded_mount_watermark(folded)==Some((ns,sequence))
        &&& (stable.len()==protected && root==prior
            || stable.len()==row.publication_end() && root==replacement)
        &&& read.ensures((root,),Ok((Some(root),Some(witness@))))
        &&& witness@@==folded
    },
{
    let selected=table.get(owner).ok_or(mismatch)?.0;
    let point=read(selected);
    let floor=boot_watermark_after_checkpoint_cut(
        owner,prior,replacement,table,point,mismatch,malformed,
        Ghost(stable),accepted_end,protected,limit,scheme,decode,recode,hash,
        Ghost(values),Ghost(folded),Ghost(row),Ghost(prefix),namespace,minimum,
    )?;
    let ghost (root,_)=floor;
    assert(root==selected);
    assert(point is Ok);
    let ghost (at,bytes)=point->Ok_0;
    assert(at==Some(root));
    assert(bytes is Some);
    let ghost witness=bytes->Some_0;
    Ok((floor.0,floor.1,Ghost(witness)))
}

/// Recover the file-backed journal before reading a watermark. A failed
/// recovery cannot call the reader, and only the recovered owner is sampled.
#[verifier::spinoff_prover]
fn recover_file_and_read_checkpoint_watermark<R,M,P:Ord,E,D,C,H,Read>(
    reader:&mut R,media:&mut M,end:u64,protected:u64,limit:u64,
    scheme:root_wire::Scheme,decode:D,recode:C,hash:H,
    owner:&P,prior:RootState,replacement:RootState,read:Read,
    unavailable:E,mismatch:E,malformed:E,
    Ghost(written):Ghost<Seq<u8>>,Ghost(row):Ghost<crate::hosted_cold_journal::Row<P>>,
    Ghost(prefix):Ghost<Seq<Call>>,Ghost(values):Ghost<Map<RootState,Seq<u8>>>,
    Ghost(folded):Ghost<Seq<u8>>,namespace:u64,minimum:u64,
) -> (out:Result<(RootState,(u64,u64)),E>)
    where R:crate::frame_repair::FrameReader,M:crate::frame_repair::Medium,E:Copy,
        D:Fn(&[u8])->Option<P>+Copy,C:Fn(&P)->Vec<u8>+Copy,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        Read:FnOnce(RootState)->Result<(Option<RootState>,Option<Vec<u8>>),E>,
    requires old(reader).target()==old(media).target(),old(reader).image()==old(media).bytes(),
        old(reader).position()==0,protected<=end==old(reader).image().len(),
        old(media).syncs_file(),old(media).bytes()==old(media).durable(),
        protected==row.publication_address().1,
        row.frames(written,scheme,limit,hash),row.binding()==(*owner,Some(prior),replacement),
        end<=written.len(),end<=row.publication_end(),
        old(reader).image()==written.take(end as int),
        frame_scan::traversed(prefix,0,protected as int,old(reader).image().take(protected as int),
            crate::arena_frame::ROOT_MAGIC,crate::arena_frame::FRAME_VERSION,limit,hash),
        vstd::laws_cmp::obeys_cmp::<P>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<P>(),
        forall|b:&[u8]| #[trigger] decode.requires((b,)),
        forall|p:&P| #[trigger] recode.requires((p,)),
        forall|b:&[u8],p:Option<P>| b@==row.publication_address().0
            && #[trigger] decode.ensures((b,),p) ==> p==Some(*owner),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((crate::arena_frame::ROOT_MAGIC,n,b)),
        forall|root:RootState| #[trigger] read.requires((root,)),
        forall|root:RootState,witness:RootState,bytes:Vec<u8>|
            #[trigger] read.ensures((root,),Ok((Some(witness),Some(bytes))))
            && (witness==prior || witness==replacement) ==> values.get(witness)==Some(bytes@),
        values.get(prior)==Some(folded),values.get(replacement)==Some(folded),
        crate::mount_watermark_codec::decoded_mount_watermark(folded) matches Some((ns,sequence))
            && ns==namespace && minimum<=sequence,
    ensures out matches Ok((root,(ns,sequence))) ==> {
        let stable=final(media).bytes();
        &&& stable==final(media).durable()
        &&& final(media).target()==old(media).target()
        &&& ns==namespace && minimum<=sequence
        &&& crate::mount_watermark_codec::decoded_mount_watermark(folded)==Some((ns,sequence))
        &&& (stable.len()==protected && root==prior
            || stable.len()==row.publication_end() && root==replacement)
        &&& exists|bytes:Vec<u8>| #[trigger] read.ensures((root,),Ok((Some(root),Some(bytes))))
            && bytes@==folded
    },
{
    let recovered=recover_checkpoint_publication_prefix(
        reader,media,end,protected,limit,scheme,decode,recode,hash,
        Ghost(written),Ghost(row),Ghost(prefix),
    );
    let (table,accepted_end)=match recovered {
        Ok(result)=>result,
        Err(())=>return Err(unavailable),
    };
    let (root,floor,Ghost(witness))=read_recovered_checkpoint_watermark(
        &table,accepted_end,protected,limit,scheme,decode,recode,hash,
        owner,prior,replacement,read,mismatch,malformed,
        Ghost(media.bytes()),Ghost(row),Ghost(prefix),Ghost(values),Ghost(folded),namespace,minimum,
    )?;
    assert(read.ensures((root,),Ok((Some(root),Some(witness)))));
    Ok((root,floor))
}

/// Read a volume-backed watermark after a clean scan or a container-backed
/// repair. Keep the sync receipt paired with the admitted watermark.
#[verifier::spinoff_prover]
fn recover_volume_and_read_checkpoint_watermark<R,M,P:Ord,E,D,C,H,V,Capture,Read>(
    reader:&mut R,media:&mut M,end:u64,protected:u64,limit:u64,
    scheme:root_wire::Scheme,decode:D,recode:C,hash:H,capture:Capture,
    owner:&P,prior:RootState,replacement:RootState,read:Read,
    unavailable:E,mismatch:E,malformed:E,
    Ghost(written):Ghost<Seq<u8>>,Ghost(row):Ghost<crate::hosted_cold_journal::Row<P>>,
    Ghost(prefix):Ghost<Seq<Call>>,Ghost(values):Ghost<Map<RootState,Seq<u8>>>,
    Ghost(folded):Ghost<Seq<u8>>,namespace:u64,minimum:u64,
) -> (out:Result<(RootState,(u64,u64),Option<V>,Ghost<Vec<u8>>),E>)
    where R:crate::frame_repair::FrameReader,M:crate::frame_repair::Medium,E:Copy,
        D:Fn(&[u8])->Option<P>+Copy,C:Fn(&P)->Vec<u8>+Copy,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        V:crate::frontier::JournalContainer,Capture:FnOnce(&M)->V,
        Read:FnOnce(RootState)->Result<(Option<RootState>,Option<Vec<u8>>),E>,
    requires old(reader).target()==old(media).target(),old(reader).image()==old(media).bytes(),
        old(reader).position()==0,protected<=end==old(reader).image().len(),
        !old(media).syncs_file(),old(media).bytes()==old(media).durable(),
        forall|m:&M| m.target()==old(media).target() && !m.syncs_file()
            ==> #[trigger] capture.requires((m,)),
        forall|m:&M,v:V| #[trigger] capture.ensures((m,),v)
            ==> (v.container_id(),v.region_id())==m.target() && v.journal_image()==m.bytes(),
        protected==row.publication_address().1,
        row.frames(written,scheme,limit,hash),row.binding()==(*owner,Some(prior),replacement),
        end<=written.len(),end<=row.publication_end(),
        old(reader).image()==written.take(end as int),
        frame_scan::traversed(prefix,0,protected as int,old(reader).image().take(protected as int),
            crate::arena_frame::ROOT_MAGIC,crate::arena_frame::FRAME_VERSION,limit,hash),
        vstd::laws_cmp::obeys_cmp::<P>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<P>(),
        forall|b:&[u8]| #[trigger] decode.requires((b,)),
        forall|p:&P| #[trigger] recode.requires((p,)),
        forall|b:&[u8],p:Option<P>| b@==row.publication_address().0
            && #[trigger] decode.ensures((b,),p) ==> p==Some(*owner),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((crate::arena_frame::ROOT_MAGIC,n,b)),
        forall|root:RootState| #[trigger] read.requires((root,)),
        forall|root:RootState,witness:RootState,bytes:Vec<u8>|
            #[trigger] read.ensures((root,),Ok((Some(witness),Some(bytes))))
            && (witness==prior || witness==replacement) ==> values.get(witness)==Some(bytes@),
        values.get(prior)==Some(folded),values.get(replacement)==Some(folded),
        crate::mount_watermark_codec::decoded_mount_watermark(folded) matches Some((ns,sequence))
            && ns==namespace && minimum<=sequence,
    ensures
        out matches Ok((_,_,receipt,_)) ==> (match receipt {
            None=>final(media).bytes()==final(media).durable() && final(media).bytes().len()==end,
            Some(synced)=>synced.durable_image()==final(media).bytes() && final(media).bytes().len()<end
                && (synced.container_id(),synced.region_id())==final(media).target(),
        }),
        out.is_ok() ==> final(media).target()==old(media).target(),
        out matches Ok((root,floor,_,_)) ==> floor.0==namespace && minimum<=floor.1
            && crate::mount_watermark_codec::decoded_mount_watermark(folded)==Some(floor)
            && (final(media).bytes().len()==protected && root==prior
                || final(media).bytes().len()==row.publication_end() && root==replacement),
        out matches Ok((root,_,_,witness)) ==>
            read.ensures((root,),Ok((Some(root),Some(witness@)))) && witness@@==folded,
{
    let recovered=recover_volume_checkpoint_publication_prefix(
        reader,media,end,protected,limit,scheme,decode,recode,hash,capture,
        Ghost(written),Ghost(row),Ghost(prefix),
    );
    let (table,accepted_end,receipt)=match recovered {
        Ok(result)=>result,
        Err(())=>return Err(unavailable),
    };
    let (root,floor,witness)=read_recovered_checkpoint_watermark(
        &table,accepted_end,protected,limit,scheme,decode,recode,hash,
        owner,prior,replacement,read,mismatch,malformed,
        Ghost(media.bytes()),Ghost(row),Ghost(prefix),Ghost(values),Ghost(folded),namespace,minimum,
    )?;
    assert(media.bytes().len()==accepted_end);
    assert(media.target()==old(media).target());
    assert(match receipt {
        None=>media.bytes()==media.durable() && media.bytes().len()==end,
        Some(synced)=>synced.durable_image()==media.bytes() && media.bytes().len()<end
            && (synced.container_id(),synced.region_id())==media.target(),
    });
    assert(floor.0==namespace && minimum<=floor.1);
    assert(crate::mount_watermark_codec::decoded_mount_watermark(folded)==Some(floor));
    assert(media.bytes().len()==protected && root==prior
        || media.bytes().len()==row.publication_end() && root==replacement);
    Ok((root,floor,receipt,witness))
}

/// For an arbitrary byte prefix of the prepared final frame, successful
/// repair ends at the prior checkpoint boundary or at the complete frame.
#[verifier::spinoff_prover]
proof fn checkpoint_recovery_end_from_retained_bytes<P,D,C,H>(
    table:Map<P,(RootState,u64)>,stable:Seq<u8>,written:Seq<u8>,
    end:u64,limit:u64,scheme:root_wire::Scheme,decode:D,recode:C,hash:H,
    row:crate::hosted_cold_journal::Row<P>,prefix:Seq<Call>,
)
    where D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32],
    requires
        row.frames(written,scheme,limit,hash),
        row.publication_address().1<=end<=row.publication_end(),
        end<=written.len(),stable==written.take(end as int),
        crate::hosted_journal_scan::recovered(table,stable,end,limit,scheme,decode,recode,hash),
        frame_scan::traversed(prefix,0,row.publication_address().1 as int,stable,
            crate::arena_frame::ROOT_MAGIC,crate::arena_frame::FRAME_VERSION,limit,hash),
    ensures end==row.publication_address().1 || end==row.publication_end(),
{
    if end<row.publication_end() {
        let (calls,_)=crate::hosted_journal_scan::successful_trace(table,stable,end,limit,scheme,decode,recode,hash);
        crate::hosted_cold_journal::native_checkpoint::checkpoint_partial_frame_cannot_advance(
            calls,prefix,stable,written,end,limit,scheme,hash,row,
        );
    }
}

}
