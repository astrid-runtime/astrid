//! Bind the production compaction decoder and restore fold to one root file.
use crate::{ArenaLocation,RootState,arena_frame as frame,frame_repair as scan,journal_history as history,
    journal_payload as payload,journal_snapshot as snapshot,root_wire};
use crate::hosted_cold_journal as transitions;
use std::collections::BTreeMap;
use vstd::{prelude::*,laws_cmp::{obeys_cmp,obeys_cmp_concrete_eq},std_specs::btree::btree_map_inv};
verus! {
type Row=(Vec<u8>,RootState);

/// An accepted snapshot can be re-encoded byte-for-byte from its decoded rows.
proof fn reencode(bytes:Seq<u8>,rows:Seq<Row>,ends:Seq<usize>,scheme:root_wire::Scheme,n:nat)
    requires n<=rows.len(),payload::snapshot_header(bytes,rows.len() as usize),rows.len()<=usize::MAX,
        ends[0]==17,snapshot::spans(bytes,rows,ends,scheme),
    ensures snapshot::prefix(rows,n,scheme)==bytes.take(ends[n as int] as int),
    decreases n,
{
    if n>0 {
        reencode(bytes,rows,ends,scheme,(n-1) as nat);
        let p=ends[n-1] as int;let q=ends[n as int] as int;
        let wire=snapshot::row_bytes(rows[n-1],scheme);
        assert(root_wire::at(bytes,p,wire));
        assert(bytes.take(q) =~= bytes.take(p)+bytes.subrange(p,q));
    }
}

pub(crate) struct Image<P> {
    pub(crate) bytes:Seq<u8>,
    pub(crate) wire:snapshot::WireRows,
    pub(crate) ends:Seq<usize>,
    pub(crate) keys:Seq<P>,
    pub(crate) loc:ArenaLocation,
}

impl<P> Image<P> {
    spec fn canonical(self,scheme:root_wire::Scheme) -> bool {
        &&& self.wire.len()<=usize::MAX && self.keys.len()==self.wire.len() && self.keys.no_duplicates()
        &&& payload::snapshot_header(self.bytes,self.wire.len() as usize)
        &&& snapshot::layout(self.bytes,17,self.wire.len() as usize,scheme,self.wire,self.ends)
        &&& self.ends.last()==self.bytes.len()
        &&& forall|i:int| 1<=i<self.wire.len() ==> #[trigger] crate::byte_order::below(self.wire[i-1].0,self.wire[i].0)
    }
    pub(crate) closed spec fn restored(self,table:Map<P,(RootState,u64)>) -> bool {
        &&& table.dom()==self.keys.to_set()
        &&& forall|i:int| 0<=i<self.keys.len() ==> (#[trigger] table[self.keys[i]]).1==0 &&
            history::represents(self.wire[i].1,table[self.keys[i]].0)
    }
}

/// The replacement snapshot was populated from the winning root table of
/// the previous journal, including the exact commit of every owner.
pub(crate) open spec fn captures_roots<P>(img:Image<P>,prior:Map<P,(RootState,u64)>) -> bool {
    &&& img.keys.to_set()==prior.dom()
    &&& img.keys.len()==img.wire.len()
    &&& forall|i:int| 0<=i<img.keys.len() ==>
        #[trigger] history::represents(img.wire[i].1,prior[img.keys[i]].0)
}

/// The compactor supplies its captured table and the order produced by
/// sorting the encoded principal names. Bind the written bytes to that
/// table independently of the old journal offsets.
fn append_captured_checkpoint<S:frame::BatchFile,P,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy>(
    file:&mut S, roots:&[Row], scheme:root_wire::Scheme, limit:u64, hash:H,
    Ghost(keys):Ghost<Seq<P>>, Ghost(names):Ghost<spec_fn(P)->Seq<u8>>,
    Ghost(prior):Ghost<Map<P,(RootState,u64)>>,
) -> (out:Result<Ghost<Image<P>>,payload::WriteError<S::Error>>)
    requires old(file).image().len()==0,keys.len()==roots.len(),keys.no_duplicates(),
        keys.to_set()==prior.dom(),
        forall|i:int| 0<=i<keys.len() ==> {
            let row=#[trigger] roots@[i];
            row.0@==names(keys[i]) && row.1==prior[keys[i]].0
        },
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((frame::ROOT_MAGIC,n,b)),
    ensures final(file).target()==old(file).target(),
        out matches Ok(img) ==> captures_roots(img@,prior)
            && certified(img@,final(file).image(),scheme,limit,hash,names),
{
    let img=append_checkpoint_snapshot::<S,P,H>(file,roots,scheme,limit,hash,Ghost(keys),Ghost(names))?;
    proof {
        assert forall|i:int| 0<=i<keys.len() implies
            #[trigger] history::represents(img@.wire[i].1,prior[keys[i]].0) by {
            assert(snapshot::row_matches(roots@[i],img@.wire[i]));
        }
        assert(captures_roots(img@,prior));
    }
    Ok(img)
}

/// Snapshot installation changes journal offsets to zero while preserving
/// both the generation and the immutable commit of every captured owner.
pub(crate) proof fn restored_capture<P>(
    img:Image<P>,prior:Map<P,(RootState,u64)>,base:Map<P,(RootState,u64)>,owner:P,
)
    requires captures_roots(img,prior),img.restored(base),prior.contains_key(owner),
    ensures base.contains_key(owner),base[owner]==(prior[owner].0,0u64),
{
    let i=choose|i:int| 0<=i<img.keys.len() && img.keys[i]==owner;
    assert(history::represents(img.wire[i].1,base[img.keys[i]].0));
    history::unique(img.wire[i].1,base[owner].0,prior[owner].0);
}

/// The two valid journal choices at the replacement boundary may give
/// different frame offsets. The selected System commit and watermark
/// agree when the new image captures the old winning table.
pub(crate) proof fn watermark_at_snapshot_choice<P>(
    img:Image<P>,prior:Map<P,(RootState,u64)>,base:Map<P,(RootState,u64)>,owner:P,
    choose_replacement:bool, namespace:u64, sequence:u64, rows:Map<RootState,Seq<u8>>,
) -> (selected:Map<P,(RootState,u64)>)
    requires captures_roots(img,prior),img.restored(base),prior.contains_key(owner),
        rows.contains_key(prior[owner].0),
        crate::mount_watermark_codec::decoded_mount_watermark(rows[prior[owner].0])==Some((namespace,sequence)),
    ensures selected==if choose_replacement {base} else {prior},
        selected.contains_key(owner),selected[owner].0==prior[owner].0,
        selected[owner].1==if choose_replacement {0} else {prior[owner].1},
        rows.contains_key(selected[owner].0),
        crate::mount_watermark_codec::decoded_mount_watermark(rows[selected[owner].0])==Some((namespace,sequence)),
{
    if choose_replacement {
        restored_capture(img,prior,base,owner);
        base
    } else {
        prior
    }
}

/// Placement equality identifies the certified journal within the admitted
/// candidate set, assuming the placement and digest collision contracts.
proof fn placement_certifies_journal<P>(
    pair:(u64,u64), intended:u64, original:Seq<u8>,
    journal_bytes:Map<u64,Seq<u8>>, placements:Map<(u64,u64),u64>,
    digests:Map<Seq<u8>,u64>, placement_digest:Map<u64,u64>,
    image:Image<P>, prior:Map<P,(RootState,u64)>,
)
    requires
        placements.contains_key(pair),placements[pair]==intended,
        journal_bytes.contains_key(pair.1),
        digests.contains_key(original),digests.contains_key(journal_bytes[pair.1]),
        placement_digest.contains_key(placements[pair]),
        placement_digest[intended]==digests[original],
        placement_digest[placements[pair]]==digests[journal_bytes[pair.1]],
        forall|a:Seq<u8>,b:Seq<u8>| digests.contains_key(a) && digests.contains_key(b)
            && #[trigger] digests[a]==#[trigger] digests[b] ==> a==b,
        captures_roots(image,prior),
    ensures journal_bytes[pair.1]==original, captures_roots(image,prior),
{
    assert(digests[journal_bytes[pair.1]]==digests[original]);
    assert(journal_bytes[pair.1]==original);
}

/// Recovery may observe names from different points in promotion. Only
/// the pair certified together under the durable intent can feed replay.
fn select_captured_compaction<P>(
    arenas:&[u64], journals:&[u64], intended:u64,
    Ghost(placements):Ghost<Map<(u64,u64),u64>>,
    Ghost(prior):Ghost<Map<P,(RootState,u64)>>,
    Ghost(snapshots):Ghost<Map<u64,Image<P>>>,
    Ghost(journal_bytes):Ghost<Map<u64,Seq<u8>>>,
    Ghost(digests):Ghost<Map<Seq<u8>,u64>>,
    Ghost(placement_digest):Ghost<Map<u64,u64>>,
    Ghost(original):Ghost<Seq<u8>>, Ghost(certified_image):Ghost<Image<P>>,
    Ghost(restored):Ghost<Map<(u64,u64),Map<P,(RootState,u64)>>>,
    owner:Ghost<P>, Ghost(values):Ghost<Map<RootState,Seq<u8>>>, namespace:u64, sequence:u64,
    observe:impl Fn(u64,u64)->Option<u64>,
    Ghost(witness):Ghost<(int,int)>,
) -> (out:Option<(u64,u64)>)
    requires
        prior.contains_key(owner@),values.contains_key(prior[owner@].0),
        crate::mount_watermark_codec::decoded_mount_watermark(values[prior[owner@].0])==Some((namespace,sequence)),
        forall|a:u64,j:u64| arenas@.contains(a) && journals@.contains(j) ==> #[trigger] observe.requires((a,j)),
        forall|a:u64,j:u64,p:u64| #[trigger] observe.ensures((a,j),Some(p))
            ==> placements.contains_key((a,j)) && placements[(a,j)]==p,
        0<=witness.0<arenas.len(),0<=witness.1<journals.len(),
        observe.ensures((arenas@[witness.0],journals@[witness.1]),Some(intended)),
        !observe.ensures((arenas@[witness.0],journals@[witness.1]),None),
        forall|p:u64| #[trigger] observe.ensures((arenas@[witness.0],journals@[witness.1]),Some(p))
            ==> p==intended,
        digests.contains_key(original),placement_digest.contains_key(intended),
        placement_digest[intended]==digests[original],captures_roots(certified_image,prior),
        forall|a:Seq<u8>,b:Seq<u8>| digests.contains_key(a) && digests.contains_key(b)
            && #[trigger] digests[a]==#[trigger] digests[b] ==> a==b,
        forall|j:u64| journal_bytes.contains_key(j) && journal_bytes[j]==original
            ==> #[trigger] snapshots[j]==certified_image,
        forall|a:u64,j:u64| placements.contains_key((a,j)) && (#[trigger] placements[(a,j)])==intended
            ==> journal_bytes.contains_key(j) && digests.contains_key(journal_bytes[j])
                && placement_digest[placements[(a,j)]]==digests[journal_bytes[j]]
                && restored.contains_key((a,j)) && snapshots[j].restored(restored[(a,j)]),
    ensures out.is_some(),out matches Some(pair) ==>
        placements.contains_key(pair) && placements[pair]==intended
        && journal_bytes.contains_key(pair.1) && journal_bytes[pair.1]==original
        && restored.contains_key(pair) && restored[pair].contains_key(owner@)
        && restored[pair][owner@]==(prior[owner@].0,0u64)
        && crate::mount_watermark_codec::decoded_mount_watermark(values[restored[pair][owner@].0])
            ==Some((namespace,sequence)),
{
    let ghost observed_placements=&placements;
    let ghost surviving=(arenas@[witness.0],journals@[witness.1]);
    let valid=|arena:u64,journal:u64| -> (yes:bool)
        requires arenas@.contains(arena),journals@.contains(journal),
        ensures yes ==> observed_placements.contains_key((arena,journal))
            && (*observed_placements)[(arena,journal)]==intended,
            (arena,journal)==surviving ==> yes,
    {
        match observe(arena,journal) { Some(id)=>id==intended, None=>false }
    };
    let selected=crate::compaction_pair_selection::find_pair(arenas,journals,valid);
    let pair=match selected {
        Some(pair)=>pair,
        None=>{
            proof {
                assert(valid.ensures(surviving,false));
                assert(false);
            }
            return None;
        },
    };
    proof {
        assert(valid.ensures(pair,true));
        assert(placements[pair]==intended);
        placement_certifies_journal(pair,intended,original,journal_bytes,placements,digests,
            placement_digest,certified_image,prior);
        assert(snapshots[pair.1]==certified_image);
        assert(captures_roots(snapshots[pair.1],prior));
        let chosen=watermark_at_snapshot_choice(snapshots[pair.1],prior,restored[pair],owner@,true,
            namespace,sequence,values);
        assert(chosen==restored[pair]);
    }
    Some(pair)
}

spec fn survival(cut:nat,retries:Seq<(bool,bool)>) -> (bool,bool) {
    use crate::compaction_pair_selection::{replacement_locations,retry_locations};
    retry_locations(replacement_locations(cut),retries)
}

/// Collection followed by matching cannot lose a known readable pair.
/// Metadata errors propagate and must be excluded by the crash-image contract.
fn collect_and_find<N:Copy,E>(
    arena_names:&[N],journal_names:&[N],
    arena_probe:impl Fn(N)->Result<bool,E>,
    journal_probe:impl Fn(N)->Result<bool,E>,
    matches:impl Fn(N,N)->bool,
    Ghost(cut):Ghost<nat>, Ghost(retries):Ghost<Seq<(bool,bool)>>,
) -> (out:Result<Option<(N,N)>,E>)
    requires
        forall|n:N| arena_names@.contains(n) ==> #[trigger] arena_probe.requires((n,)),
        forall|n:N| journal_names@.contains(n) ==> #[trigger] journal_probe.requires((n,)),
        forall|a:N,j:N| arena_names@.contains(a) && journal_names@.contains(j)
            ==> #[trigger] matches.requires((a,j)),
        arena_names.len()==3,journal_names.len()==3,cut<=4,
        !arena_probe.ensures((arena_names@[if survival(cut,retries).0 {1int} else {0int}],),Ok(false)),
        !journal_probe.ensures((journal_names@[if survival(cut,retries).1 {1int} else {0int}],),Ok(false)),
        !matches.ensures((
            arena_names@[if survival(cut,retries).0 {1int} else {0int}],
            journal_names@[if survival(cut,retries).1 {1int} else {0int}],
        ),false),
    ensures out matches Ok(pair) ==> pair.is_some(),
        out matches Ok(Some((arena,journal))) ==>
            arena_probe.ensures((arena,),Ok(true)) && journal_probe.ensures((journal,),Ok(true))
            && matches.ensures((arena,journal),true),
{
    use crate::compaction_pair_selection::{collect_candidates,find_pair,recovery_witness};
    let arenas=collect_candidates(arena_names,&arena_probe)?;
    let journals=collect_candidates(journal_names,&journal_probe)?;
    let selected=find_pair(&arenas,&journals,&matches);
    proof {
        let witness=recovery_witness(arena_names@,journal_names@,cut,retries);
        let a=arena_names@[witness.0];
        let j=journal_names@[witness.1];
        assert(arenas@.contains(a));
        assert(journals@.contains(j));
        if selected.is_none() {
            let i=choose|i:int| 0<=i<arenas.len() && arenas@[i]==a;
            let k=choose|k:int| 0<=k<journals.len() && journals@[k]==j;
            assert(matches.ensures((arenas@[i],journals@[k]),false));
        } else {
            let (a,j)=selected.unwrap();
            let i=choose|i:int| 0<=i<arenas.len() && arenas@[i]==a;
            let k=choose|k:int| 0<=k<journals.len() && journals@[k]==j;
            assert(arena_probe.ensures((arenas@[i],),Ok(true)));
            assert(journal_probe.ensures((journals@[k],),Ok(true)));
        }
    }
    Ok(selected)
}

/// The first physical frame and the canonical names restored from its payload.
pub(crate) closed spec fn certified<P,H:Fn([u8;8],u64,&[u8])->[u8;32]>(img:Image<P>,
    image:Seq<u8>,scheme:root_wire::Scheme,limit:u64,hash:H,names:spec_fn(P)->Seq<u8>) -> bool {
    &&& img.canonical(scheme) && img.loc.offset==0
    &&& img.loc.payload_len==img.bytes.len() && img.bytes.len()<=limit && 52+img.bytes.len()<=image.len()
    &&& image.take(52+img.bytes.len() as int)==frame::header_bytes(frame::ROOT_MAGIC,frame::FRAME_VERSION,img.loc.payload_len,img.loc.checksum)+img.bytes
    &&& frame::hashed(hash,frame::ROOT_MAGIC,img.bytes,img.loc.checksum)
    &&& forall|i:int| 0<=i<img.keys.len() ==> (#[trigger] img.wire[i]).0==names(img.keys[i])
}

/// The production visitor installs the owners and roots certified by the compaction writer.
pub(crate) proof fn native_step<P,D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,H:Fn([u8;8],u64,&[u8])->[u8;32]>(
    img:Image<P>,image:Seq<u8>,scheme:root_wire::Scheme,limit:u64,hash:H,names:spec_fn(P)->Seq<u8>,
    table:Map<P,(RootState,u64)>,decode:D,recode:C)
    requires certified(img,image,scheme,limit,hash,names),
        crate::journal_apply::step(img.bytes,0,scheme,Map::empty(),table,decode,recode),
        forall|p:P,b:&[u8],v:Option<P>| b@==#[trigger] names(p) && #[trigger] decode.ensures((b,),v) ==> v==Some(p),
    ensures img.restored(table),
{
    let record=choose|r:payload::Record| #[trigger] crate::journal_apply::accepted(r,img.bytes,0,scheme,Map::empty(),table,decode,recode)
        && crate::journal_apply::dispatched(r,img.bytes,scheme);
    match record {
        payload::Record::Transition(_)=>{
            vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
            assert(img.bytes.take(8) =~= vstd::bytes::spec_u64_to_le_bytes(snapshot::SENTINEL));
        },
        payload::Record::Snapshot(rows)=>{
            assert(snapshot::layout(img.bytes,17,img.wire.len() as usize,scheme,img.wire,img.ends));
            assert(snapshot::matches_rows(rows@,img.wire));
            let ids=choose|ids:Seq<P>| ids.len()==rows.len() && #[trigger] snapshot::image(rows@,ids,table) &&
                forall|i:int| 0<=i<ids.len() ==> #[trigger] crate::journal_apply::bound_name(rows@[i].0@,ids[i],decode,recode);
            assert(ids =~= img.keys) by {
                assert forall|i:int| 0<=i<ids.len() implies #[trigger] ids[i]==img.keys[i] by {
                    assert(snapshot::row_matches(rows@[i],img.wire[i]));
                    assert(crate::journal_apply::bound_name(rows@[i].0@,ids[i],decode,recode));
                    let b=choose|b:&[u8]| b@==rows@[i].0@ && #[trigger] crate::journal_transition::named(b,ids[i],decode,recode);
                    assert(b@==names(img.keys[i]));
                    assert(decode.ensures((b,),Some(ids[i])));
                }
            }
            assert forall|i:int| 0<=i<img.keys.len() implies (#[trigger] table[img.keys[i]]).1==0 &&
                history::represents(img.wire[i].1,table[img.keys[i]].0) by {
                assert(snapshot::row_matches(rows@[i],img.wire[i]));
                assert(table.get(ids[i])==Some((rows@[i].1,0u64)));
            }
        },
    }
}

pub(crate) proof fn first_body_tag(image:Seq<u8>,hdr:Seq<u8>,body:Seq<u8>)
    requires hdr.len()==52,body.len()>=8,image.take(52+body.len() as int)==hdr+body,52+body.len()<=image.len(),
    ensures image.subrange(52,60)==body.take(8),body.len()>8 ==> image[60]==body[8],
{
    let prefix=image.take(52+body.len() as int);
    assert forall|i:int| 0<=i<8 implies image.subrange(52,60)[i]==body.take(8)[i] by {
        assert(prefix[52+i]==image[52+i]);
        assert((hdr+body)[52+i]==body[i]);
    }
    assert(image.subrange(52,60) =~= body.take(8));
    if body.len()>8 {assert(prefix[60]==image[60]);assert((hdr+body)[60]==body[8]);}
}

pub(crate) proof fn snapshot_tag<P,H:Fn([u8;8],u64,&[u8])->[u8;32]>(img:Image<P>,image:Seq<u8>,
    scheme:root_wire::Scheme,limit:u64,hash:H,names:spec_fn(P)->Seq<u8>)
    requires certified(img,image,scheme,limit,hash,names),
    ensures image.len()>=69, image.subrange(52,60)==vstd::bytes::spec_u64_to_le_bytes(snapshot::SENTINEL),
        image[60]==snapshot::RECORD,
        img.loc.payload_len==img.bytes.len() && 52+img.bytes.len()<=image.len() &&
        image.take(52+img.bytes.len() as int)==frame::header_bytes(frame::ROOT_MAGIC,frame::FRAME_VERSION,img.loc.payload_len,img.loc.checksum)+img.bytes,
{
    vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
    let hdr=frame::header_bytes(frame::ROOT_MAGIC,frame::FRAME_VERSION,img.loc.payload_len,img.loc.checksum);
    assert(hdr.len()==52);
    assert(img.bytes.take(8) =~= vstd::bytes::spec_u64_to_le_bytes(snapshot::SENTINEL));
    let payload_header=img.bytes.take(17);
    let tag_and_kind=vstd::bytes::spec_u64_to_le_bytes(snapshot::SENTINEL)+seq![snapshot::RECORD];
    assert(payload_header==tag_and_kind+vstd::bytes::spec_u64_to_le_bytes(img.wire.len() as u64));
    assert(payload_header[8]==tag_and_kind[8]);
    assert(img.bytes[8]==payload_header[8] && tag_and_kind[8]==snapshot::RECORD);
    first_body_tag(image,hdr,img.bytes);
    assert(image[60]==img.bytes[8]);
}

pub(crate) proof fn preserve_prefix<P,H:Fn([u8;8],u64,&[u8])->[u8;32]>(img:Image<P>,before:Seq<u8>,
    after:Seq<u8>,scheme:root_wire::Scheme,limit:u64,hash:H,names:spec_fn(P)->Seq<u8>)
    requires certified(img,before,scheme,limit,hash,names),before.len()<=after.len(),after.take(before.len() as int)==before,
    ensures certified(img,after,scheme,limit,hash,names),
{
    assert(after.take(52+img.bytes.len() as int) =~= before.take(52+img.bytes.len() as int));
}

pub(crate) enum Failure<E> { Frame(scan::FrameError<E>), Capacity }

pub(crate) closed spec fn readable<P:Ord,H,D,C>(img:Image<P>,image:Seq<u8>,end:u64,scheme:root_wire::Scheme,limit:u64,hash:H,decode:D,recode:C) -> bool
    where H:Fn([u8;8],u64,&[u8])->[u8;32],D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,
{
        &&& img.canonical(scheme) && img.loc.offset==0
        &&& img.loc.payload_len==img.bytes.len() && img.bytes.len()<=limit && 52+img.bytes.len()<=end
        &&& image.take(52+img.bytes.len() as int)==frame::header_bytes(frame::ROOT_MAGIC,frame::FRAME_VERSION,img.loc.payload_len,img.loc.checksum)+img.bytes
        &&& frame::hashed(hash,frame::ROOT_MAGIC,img.bytes,img.loc.checksum)
        &&& forall|n:u64,b:&[u8]| #[trigger] hash.requires((frame::ROOT_MAGIC,n,b))
        &&& forall|a:&[u8],b:&[u8],d:[u8;32],e:[u8;32]| a@==b@ &&
            #[trigger] hash.ensures((frame::ROOT_MAGIC,img.loc.payload_len,a),d) &&
            #[trigger] hash.ensures((frame::ROOT_MAGIC,img.loc.payload_len,b),e) ==> d==e
        &&& obeys_cmp::<P>() && obeys_cmp_concrete_eq::<P>() && forall|b:&[u8]| #[trigger] decode.requires((b,))
        &&& forall|p:&P| #[trigger] recode.requires((p,))
        &&& forall|i:int,n:&[u8],p:Option<P>| 0<=i<img.keys.len() && n@==(#[trigger] img.wire[i]).0 &&
            #[trigger] decode.ensures((n,),p) ==> p==Some(img.keys[i])
        &&& forall|i:int,v:Vec<u8>| 0<=i<img.keys.len() && #[trigger] recode.ensures((&img.keys[i],),v) ==> v@==img.wire[i].0
}

pub(crate) proof fn certified_readable<P:Ord,H,D,C>(img:Image<P>,image:Seq<u8>,end:u64,
    scheme:root_wire::Scheme,limit:u64,hash:H,decode:D,recode:C,names:spec_fn(P)->Seq<u8>)
    where H:Fn([u8;8],u64,&[u8])->[u8;32],D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,
    requires certified(img,image,scheme,limit,hash,names),image.len()==end,
        obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((frame::ROOT_MAGIC,n,b)),
        forall|n:u64,a:&[u8],b:&[u8],d:[u8;32],e:[u8;32]| a@==b@ && #[trigger] hash.ensures((frame::ROOT_MAGIC,n,a),d) &&
            #[trigger] hash.ensures((frame::ROOT_MAGIC,n,b),e) ==> d==e,
        forall|n:&[u8]| #[trigger] decode.requires((n,)),
        forall|p:P,n:&[u8],v:Option<P>| n@==#[trigger] names(p) && #[trigger] decode.ensures((n,),v) ==> v==Some(p),
        forall|p:&P| #[trigger] recode.requires((p,)),
        forall|p:&P,v:Vec<u8>| #[trigger] recode.ensures((p,),v) ==> v@==names(*p),
    ensures readable(img,image,end,scheme,limit,hash,decode,recode),52+img.bytes.len()<=end,
{
    assert forall|i:int,n:&[u8],p:Option<P>| 0<=i<img.keys.len() && n@==(#[trigger] img.wire[i]).0 &&
        #[trigger] decode.ensures((n,),p) implies p==Some(img.keys[i]) by {assert(n@==names(img.keys[i]));}
}

/// Start with empty history. A snapshot is legal only as the first frame.
#[verifier::spinoff_prover]
fn recover<R:scan::FrameReader,P:Ord,H,D,C>(reader:&mut R,end:u64,scheme:root_wire::Scheme,limit:u64,
    hash:H,decode:D,recode:C,Ghost(img):Ghost<Image<P>>)
    -> (out:Result<(BTreeMap<P,(RootState,u64)>,u64),Failure<R::Error>>)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,D:Fn(&[u8])->Option<P>+Copy,C:Fn(&P)->Vec<u8>+Copy,
    requires old(reader).position()==0,end==old(reader).image().len(),readable(img,old(reader).image(),end,scheme,limit,hash,decode,recode),
    ensures final(reader).target()==old(reader).target(),final(reader).image()==old(reader).image(),
        match out {
            Ok((table,at))=>btree_map_inv(&table) && img.restored(table@) && final(reader).position()==at==52+img.bytes.len(),
            Err(Failure::Capacity)=>img.keys.len()>0 && final(reader).position()==52+img.bytes.len(),
            Err(Failure::Frame(scan::FrameError::Io(e)))=>old(reader).failed(0,52,e) || exists|r:R| r.target()==old(reader).target() &&
                r.image()==old(reader).image() && r.position()==52 && #[trigger] r.failed(52,img.loc.payload_len,e),
            _=>false,
        },
{
    let f=match crate::hosted_acknowledged_root::scan_written(reader,0,end,limit,frame::ROOT_MAGIC,hash,Ghost(img.loc),Ghost(img.bytes)) {
        Ok(f)=>f,Err(e)=>return Err(Failure::Frame(e)),
    };
    let mut cursor=0;
    let parsed=payload::decode(&f.body,&mut cursor,scheme);
    proof {
        let count=img.wire.len() as usize;
        assert(snapshot::layout(f.body@,17,count,scheme,img.wire,img.ends));
        if let Err(payload::Error::Snapshot(snapshot::CompleteError::End(e)))=&parsed {
            let v=choose|v:Seq<Row>| v.len()==count && #[trigger] snapshot::matches_rows(v,img.wire) &&
                match e {snapshot::EndError::Order=>!snapshot::ordered(v),snapshot::EndError::Trailing=>snapshot::ordered(v) && cursor!=f.body.len()};
            assert forall|i:int| 1<=i<v.len() implies #[trigger] crate::byte_order::below(v[i-1].0@,v[i].0@) by {
                assert(snapshot::row_matches(v[i-1],img.wire[i-1]));assert(snapshot::row_matches(v[i],img.wire[i]));
            }
        }
    }
    let rows=match parsed {
        Ok(payload::Record::Snapshot(rows))=>rows,
        Err(payload::Error::Snapshot(snapshot::CompleteError::Capacity))=>return Err(Failure::Capacity),
        _=>{assert(false);unreached()},
    };
    let ghost original=rows@;
    proof {
        let ends=choose|ends:Seq<usize>| ends[0]==17 && ends[rows.len() as int]==f.body.len() && #[trigger] snapshot::spans(f.body@,rows@,ends,scheme);
        reencode(f.body@,rows@,ends,scheme,rows.len() as nat);
        assert(f.body@.take(f.body.len() as int) =~= f.body@);
    }
    let encode=|entries:&Vec<Row>| -> (out:Result<Vec<u8>,()>)
        ensures match out {Ok(v)=>v@==snapshot::prefix(entries@,entries.len() as nat,scheme),Err(())=>!snapshot::ordered(entries@)},
    {snapshot::encode_ordered(entries,scheme).ok_or(())};
    let wire=Ghost(img.wire);let keys=Ghost(img.keys);
    let owner=|bytes:&Vec<u8>| -> (out:Result<P,()>)
        ensures forall|i:int| 0<=i<keys@.len() && bytes@==(#[trigger] wire@[i]).0 ==> out==Ok(keys@[i]),
    {
        let name=bytes.as_slice();
        let o=history::principal(name,decode,recode);
        proof {
            assert forall|i:int| 0<=i<keys@.len() && bytes@==(#[trigger] wire@[i]).0 implies o==Some(keys@[i]) by {
                if o.is_none() && !decode.ensures((name,),None) {
                    let (p,v)=choose|p:P,v:Vec<u8>| #[trigger] decode.ensures((name,),Some(p)) &&
                        #[trigger] recode.ensures((&p,),v) && v@!=name@;
                    assert(p==keys@[i]);
                }
            }
        }
        o.ok_or(())
    };
    let mut table=BTreeMap::new();
    let result=snapshot::restore(&mut table,0,&f.body,rows,encode,owner);
    proof {
        assert forall|i:int,p:Result<P,()>| 0<=i<original.len() && #[trigger] owner.ensures((&original[i].0,),p) implies p==Ok(img.keys[i]) by {
            assert(snapshot::row_matches(original[i],img.wire[i]));
        }
        assert(result.is_ok());
        let ids=choose|ids:Seq<P>| ids.len()==original.len() && snapshot::decoded(original,ids,owner) && #[trigger] snapshot::image(original,ids,table@);
        assert(ids =~= img.keys) by {
            assert forall|i:int| 0<=i<ids.len() implies #[trigger] ids[i]==img.keys[i] by {assert(owner.ensures((&original[i].0,),Ok(ids[i])));}
        }
        assert forall|i:int| 0<=i<img.keys.len() implies (#[trigger] table@[img.keys[i]]).1==0 &&
            history::represents(img.wire[i].1,table@[img.keys[i]].0) by {
            assert(snapshot::row_matches(original[i],img.wire[i]));
            assert(table@.get(ids[i])==Some((original[i].1,0u64)));
        }
    }
    Ok((table,f.end))
}

pub(crate) enum JournalFailure<E> { Snapshot(Failure<E>), Transition(u64,transitions::Failure<E>) }

pub(crate) closed spec fn matches_history<P>(img:Image<P>,rows:Seq<transitions::Row<P>>,table:Map<P,(RootState,u64)>) -> bool {
    exists|base:Map<P,(RootState,u64)>| img.restored(base) &&
        #[trigger] transitions::accepted(base,rows,rows.len()) && table==transitions::applied(base,rows,rows.len())
}

pub(crate) proof fn from_restored<P>(img:Image<P>,base:Map<P,(RootState,u64)>,rows:Seq<transitions::Row<P>>,table:Map<P,(RootState,u64)>)
    requires img.restored(base),transitions::accepted(base,rows,rows.len()),table==transitions::applied(base,rows,rows.len()),
    ensures matches_history(img,rows,table),
{}

pub(crate) proof fn applied_base<P>(img:Image<P>,rows:Seq<transitions::Row<P>>,table:Map<P,(RootState,u64)>) -> (base:Map<P,(RootState,u64)>)
    requires matches_history(img,rows,table),
    ensures img.restored(base) && table==transitions::applied(base,rows,rows.len())
        && transitions::accepted(base,rows,rows.len()),
{choose|b:Map<P,(RootState,u64)>| img.restored(b) && #[trigger] transitions::accepted(b,rows,rows.len()) && table==transitions::applied(b,rows,rows.len())}

/// Carry the lower bound associated with the old winning System commit
/// through a compacted snapshot and the accepted suffix in its new image.
pub(crate) proof fn watermark_after_snapshot_replacement<P>(
    img:Image<P>,prior:Map<P,(RootState,u64)>,suffix:Seq<transitions::Row<P>>,
    table:Map<P,(RootState,u64)>,owner:P,namespace:u64,minimum:u64,values:Map<RootState,Seq<u8>>,
)
    requires captures_roots(img,prior),matches_history(img,suffix,table),prior.contains_key(owner),
        values.contains_key(prior[owner].0),
        crate::mount_watermark_codec::decoded_mount_watermark(values[prior[owner].0])
            ==Some((namespace,minimum)),
        forall|i:int| 0<=i<suffix.len() && (#[trigger] suffix[i].binding()).0==owner && suffix[i].binding().1.is_some()
            ==> crate::hosted_journal_scan::watermark_preserved(values,suffix[i].binding().1.unwrap(),suffix[i].binding().2,namespace),
    ensures table.contains_key(owner),prior[owner].0.generation.value()<=table[owner].0.generation.value(),
        (!exists|i:int| 0<=i<suffix.len() && (#[trigger] suffix[i].binding()).0==owner)
            ==> table[owner].0 == prior[owner].0,
        values.contains_key(table[owner].0),exists|next:u64|
            #[trigger] crate::mount_watermark_codec::decoded_mount_watermark(values[table[owner].0])
                ==Some((namespace,next)) && minimum<=next,
{
    let base=applied_base(img,suffix,table);
    let initial=watermark_at_snapshot_choice(img,prior,base,owner,true,namespace,minimum,values);
    assert(initial==base);
    watermark_after_snapshot_suffix(base,suffix,suffix.len(),owner,namespace,minimum,values);
}

proof fn watermark_after_snapshot_suffix<P>(
    base:Map<P,(RootState,u64)>,suffix:Seq<transitions::Row<P>>,count:nat,
    owner:P,namespace:u64,minimum:u64,values:Map<RootState,Seq<u8>>,
)
    requires count<=suffix.len(),transitions::accepted(base,suffix,suffix.len()),base.contains_key(owner),
        values.contains_key(base[owner].0),
        crate::mount_watermark_codec::decoded_mount_watermark(values[base[owner].0])
            ==Some((namespace,minimum)),
        forall|i:int| 0<=i<suffix.len() && (#[trigger] suffix[i].binding()).0==owner && suffix[i].binding().1.is_some()
            ==> crate::hosted_journal_scan::watermark_preserved(values,suffix[i].binding().1.unwrap(),suffix[i].binding().2,namespace),
    ensures
        transitions::applied(base,suffix,count).contains_key(owner),
        base[owner].0.generation.value()<=transitions::applied(base,suffix,count)[owner].0.generation.value(),
        (!exists|i:int| 0<=i<count && (#[trigger] suffix[i].binding()).0==owner)
            ==> transitions::applied(base,suffix,count)[owner].0 == base[owner].0,
        values.contains_key(transitions::applied(base,suffix,count)[owner].0),
        exists|next:u64| #[trigger] crate::mount_watermark_codec::decoded_mount_watermark(
            values[transitions::applied(base,suffix,count)[owner].0])==Some((namespace,next)) && minimum<=next,
    decreases count,
{
    use crate::mount_watermark_codec::decoded_mount_watermark;
    if count>0 {
        let i=(count-1) as nat;
        watermark_after_snapshot_suffix(base,suffix,i,owner,namespace,minimum,values);
        transitions::applied_owner_step(base,suffix,i,owner);
        let before=transitions::applied(base,suffix,i)[owner].0;
        let after=transitions::applied(base,suffix,count)[owner].0;
        let n=choose|n:u64| #[trigger] decoded_mount_watermark(values[before])==Some((namespace,n))
            && minimum<=n;
        if suffix[i as int].binding().0==owner {
            assert(suffix[i as int].binding().1==Some(before) && suffix[i as int].binding().2==after);
            assert(crate::hosted_journal_scan::watermark_preserved(values,before,after,namespace));
        }
    } else {
        transitions::applied_zero(base,suffix);
    }
}

pub(crate) proof fn unique_history<P>(img:Image<P>,rows:Seq<transitions::Row<P>>,a:Map<P,(RootState,u64)>,b:Map<P,(RootState,u64)>)
    requires matches_history(img,rows,a),matches_history(img,rows,b),
    ensures a==b,
{
    let left=applied_base(img,rows,a);let right=applied_base(img,rows,b);
    assert(left =~= right) by {
        assert forall|k:P| left.contains_key(k) implies #[trigger] left[k]==right[k] by {
            assert(img.keys.contains(k));
            let i=choose|i:int| 0<=i<img.keys.len() && img.keys[i]==k;
            assert(left[img.keys[i]].1==0 && right[img.keys[i]].1==0);
            history::unique(img.wire[i].1,left[k].0,right[k].0);
        }
    }
}

pub(crate) open spec fn read_failure<R:scan::FrameReader,P>(img:Image<P>,image:Seq<u8>,target:(int,Seq<u8>),e:Failure<R::Error>) -> bool {
    match e {
        Failure::Capacity=>img.keys.len()>0,
        Failure::Frame(scan::FrameError::Io(error))=>
            (exists|r:R| r.target()==target && r.image()==image && r.position()==0 && #[trigger] r.failed(0,52,error)) ||
            (exists|r:R| r.target()==target && r.image()==image && r.position()==52 && #[trigger] r.failed(52,img.loc.payload_len,error)),
        _=>false,
    }
}

pub(crate) closed spec fn transition_failure<P,R:scan::FrameReader>(img:Image<P>,rows:Seq<transitions::Row<P>>,image:Seq<u8>,target:(int,Seq<u8>),at:u64,e:transitions::Failure<R::Error>) -> bool {
    exists|base:Map<P,(RootState,u64)>| img.restored(base) && #[trigger] transitions::failed_suffix::<R,P>(base,rows,image,target,at,e)
}

/// The remainder of a compacted journal starts at the exact physical cursor
/// returned for its snapshot and folds into those recovered owners.
#[verifier::spinoff_prover]
pub(crate) fn recover_compacted<R:scan::FrameReader,P:Ord,H,D,C>(reader:&mut R,end:u64,scheme:root_wire::Scheme,limit:u64,
    hash:H,decode:D,recode:C,Ghost(img):Ghost<Image<P>>,Ghost(rows):Ghost<Seq<transitions::Row<P>>>)
    -> (out:Result<BTreeMap<P,(RootState,u64)>,JournalFailure<R::Error>>)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,D:Fn(&[u8])->Option<P>+Copy,C:Fn(&P)->Vec<u8>+Copy,
    requires old(reader).position()==0,end==old(reader).image().len(),readable(img,old(reader).image(),end,scheme,limit,hash,decode,recode),
        transitions::readable_suffix((52+img.bytes.len()) as u64,rows,old(reader).image(),end,scheme,limit,hash,decode,recode),
    ensures final(reader).image()==old(reader).image(),final(reader).target()==old(reader).target(),
        match out {
            Ok(table)=>final(reader).position()==end && btree_map_inv(&table) && matches_history(img,rows,table@),
            Err(JournalFailure::Snapshot(Failure::Capacity))=>img.keys.len()>0 && final(reader).position()==52+img.bytes.len(),
            Err(JournalFailure::Snapshot(Failure::Frame(scan::FrameError::Io(e))))=>old(reader).failed(0,52,e) || exists|r:R| r.target()==old(reader).target() &&
                r.image()==old(reader).image() && r.position()==52 && #[trigger] r.failed(52,img.loc.payload_len,e),
            Err(JournalFailure::Transition(at,e))=>transition_failure::<P,R>(img,rows,old(reader).image(),old(reader).target(),at,e),
            _=>false,
        },
{
    let (base,start)=match recover(reader,end,scheme,limit,hash,decode,recode,Ghost(img)) {
        Ok(pair)=>pair,Err(e)=>return Err(JournalFailure::Snapshot(e)),
    };
    let ghost saved=base@;
    assert(img.restored(saved));
    let out=transitions::scan_suffix(reader,start,end,base,scheme,limit,hash,decode,recode,Ghost(rows));
    match out {
        Ok(table)=>{assert(transitions::accepted(saved,rows,rows.len()));assert(matches_history(img,rows,table@));Ok(table)},
        Err((at,e))=>{assert(transitions::failed_suffix::<R,P>(saved,rows,reader.image(),reader.target(),at,e));assert(transition_failure::<P,R>(img,rows,reader.image(),reader.target(),at,e));Err(JournalFailure::Transition(at,e))},
    }
}

/// Extract the initial journal certificate directly from the production snapshot writer.
fn append_checkpoint_snapshot<S:frame::BatchFile,P,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy>(
    file:&mut S,roots:&[Row],scheme:root_wire::Scheme,limit:u64,hash:H,
    Ghost(keys):Ghost<Seq<P>>,Ghost(names):Ghost<spec_fn(P)->Seq<u8>>)
    -> (out:Result<Ghost<Image<P>>,payload::WriteError<S::Error>>)
    requires old(file).image().len()==0,keys.len()==roots.len(),keys.no_duplicates(),
        forall|i:int| 0<=i<keys.len() ==> (#[trigger] roots@[i]).0@==names(keys[i]),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((frame::ROOT_MAGIC,n,b)),
    ensures final(file).target()==old(file).target(),({
        let raw=snapshot::prefix(roots@,roots.len() as nat,scheme);
        match out {
            Ok(img)=>certified(img@,final(file).image(),scheme,limit,hash,names) && img@.keys==keys && img@.bytes==raw &&
                52+raw.len()==final(file).image().len() && snapshot::matches_rows(roots@,img@.wire) &&
                (final(file).image().len()<=u64::MAX ==> transitions::certified(Some(img),Seq::empty(),final(file).image(),names,scheme,limit,hash)),
            Err(payload::WriteError::Order)=>!snapshot::ordered(roots@) && final(file).image()==old(file).image(),
            Err(payload::WriteError::Size(n))=>n==raw.len() && n>limit && final(file).image()==old(file).image(),
            Err(payload::WriteError::Frame(frame::SingleError::Length))=>raw.len()>u64::MAX,
            Err(payload::WriteError::Frame(frame::SingleError::Seek(e)))=>old(file).seek_failed(e),
            Err(payload::WriteError::Frame(frame::SingleError::Header(e)))|
                Err(payload::WriteError::Frame(frame::SingleError::Payload(e)))=>S::write_failed(old(file).target(),e),
        }
    }),
{
    let loc=payload::append_snapshot(file,roots,scheme,limit,hash)?;
    let ghost raw=snapshot::prefix(roots@,roots.len() as nat,scheme);
    let ghost (wire,ends)=choose|wire:snapshot::WireRows,ends:Seq<usize>| #[trigger] snapshot::layout(raw,17,roots.len(),scheme,wire,ends) &&
        snapshot::matches_rows(roots@,wire) && ends.last()==raw.len();
    let ghost img=Image {bytes:raw,wire,ends,keys,loc};
    proof {
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        assert(frame::header_bytes(frame::ROOT_MAGIC,frame::FRAME_VERSION,loc.payload_len,loc.checksum).len()==52);
        assert(file.image().take(52+raw.len() as int) =~= file.image());
        assert forall|i:int| 1<=i<wire.len() implies #[trigger] crate::byte_order::below(wire[i-1].0,wire[i].0) by {
            assert(snapshot::row_matches(roots@[i-1],wire[i-1]));assert(snapshot::row_matches(roots@[i],wire[i]));
        }
        assert forall|i:int| 0<=i<keys.len() implies (#[trigger] wire[i]).0==names(keys[i]) by {
            assert(snapshot::row_matches(roots@[i],wire[i]));
        }
        assert(certified(img,file.image(),scheme,limit,hash,names));
        if file.image().len()<=u64::MAX {transitions::compacted_checkpoint(img,file.image(),names,scheme,limit,hash);}
    }
    Ok(Ghost(img))
}

enum RoundTrip<P,WE,RE> {
    Write(payload::WriteError<WE>), Sync(WE), AwaitingContainer,
    Read(Failure<RE>), Loaded(BTreeMap<P,(RootState,u64)>),
}

/// Write the compactor's selected, encoded rows into an empty journal. Only a
/// stable file can be reopened as this independent source of root authority.
#[verifier::spinoff_prover]
fn round_trip<S:frame::ReplayArena,R:scan::FrameReader,P:Ord,H,D,C,O>(file:&mut S,roots:&[Row],scheme:root_wire::Scheme,
    limit:u64,hash:H,decode:D,recode:C,open:O,Ghost(keys):Ghost<Seq<P>>,Ghost(names):Ghost<spec_fn(P)->Seq<u8>>) -> (out:RoundTrip<P,S::Error,R::Error>)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,D:Fn(&[u8])->Option<P>+Copy,C:Fn(&P)->Vec<u8>+Copy,O:FnOnce(&S)->(R,u64),
    requires old(file).image()==Seq::<u8>::empty(),keys.len()==roots.len(),keys.no_duplicates(),
        forall|i:int| 0<=i<keys.len() ==> (#[trigger] roots@[i]).0@==names(keys[i]),
        obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),
        forall|f:&S| f.target()==old(file).target() && f.stable()==f.image() ==> #[trigger] open.requires((f,)),
        forall|f:&S,p:(R,u64)| #[trigger] open.ensures((f,),p) ==> p.0.image()==f.stable() && p.0.target()==f.target() &&
            p.0.position()==0 && p.1==p.0.image().len(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((frame::ROOT_MAGIC,n,b)),
        forall|n:u64,a:&[u8],b:&[u8],d:[u8;32],e:[u8;32]| a@==b@ &&
            #[trigger] hash.ensures((frame::ROOT_MAGIC,n,a),d) && #[trigger] hash.ensures((frame::ROOT_MAGIC,n,b),e) ==> d==e,
        forall|b:&[u8]| #[trigger] decode.requires((b,)),forall|p:&P| #[trigger] recode.requires((p,)),
        forall|i:int,b:&[u8],p:Option<P>| 0<=i<keys.len() && b@==(#[trigger] roots@[i]).0@ && #[trigger] decode.ensures((b,),p) ==> p==Some(keys[i]),
        forall|i:int,v:Vec<u8>| 0<=i<keys.len() && #[trigger] recode.ensures((&keys[i],),v) ==> v@==roots@[i].0@,
    ensures final(file).target()==old(file).target(),{
        let raw=snapshot::prefix(roots@,roots.len() as nat,scheme);
        match out {
            RoundTrip::Write(payload::WriteError::Order)=>!snapshot::ordered(roots@) && final(file).image()==old(file).image(),
            RoundTrip::Write(payload::WriteError::Size(n))=>n==raw.len() && n>limit && final(file).image()==old(file).image(),
            RoundTrip::Write(payload::WriteError::Frame(frame::SingleError::Length))=>raw.len()>u64::MAX,
            RoundTrip::Write(payload::WriteError::Frame(frame::SingleError::Seek(e)))=>old(file).seek_failed(e),
            RoundTrip::Write(payload::WriteError::Frame(frame::SingleError::Header(e)))|
                RoundTrip::Write(payload::WriteError::Frame(frame::SingleError::Payload(e)))=>S::write_failed(old(file).target(),e),
            RoundTrip::Sync(e)=>S::sync_failed(old(file).target(),e),
            RoundTrip::AwaitingContainer=>exists|img:Image<P>| #[trigger] certified(img,final(file).image(),scheme,limit,hash,names) &&
                img.keys==keys && snapshot::matches_rows(roots@,img.wire) && 52+img.bytes.len()==final(file).image().len() &&
                (final(file).image().len()<=u64::MAX ==> transitions::certified(Some(Ghost(img)),Seq::empty(),final(file).image(),names,scheme,limit,hash)),
            RoundTrip::Read(Failure::Capacity)=>keys.len()>0 && final(file).stable()==final(file).image(),
            RoundTrip::Read(Failure::Frame(scan::FrameError::Io(e)))=> final(file).stable()==final(file).image() && (
                (exists|r:R| r.target()==old(file).target() && r.image()==final(file).stable() && r.position()==0 && #[trigger] r.failed(0,52,e)) ||
                (exists|r:R| r.target()==old(file).target() && r.image()==final(file).stable() && r.position()==52 && #[trigger] r.failed(52,raw.len() as u64,e))),
            RoundTrip::Loaded(t)=>btree_map_inv(&t) && final(file).image()==final(file).stable() && t@.dom()==keys.to_set() &&
                (exists|img:Image<P>| #[trigger] certified(img,final(file).stable(),scheme,limit,hash,names) && img.keys==keys && img.restored(t@) && 52+img.bytes.len()==final(file).stable().len() &&
                    (final(file).stable().len()<=u64::MAX ==> transitions::certified(Some(Ghost(img)),Seq::empty(),final(file).stable(),names,scheme,limit,hash))) &&
                forall|i:int| 0<=i<keys.len() ==> (#[trigger] t@[keys[i]])==(roots@[i].1,0u64),
            _=>false,
        }
    },
{
    let Ghost(img)=match append_checkpoint_snapshot::<S,P,H>(file,roots,scheme,limit,hash,Ghost(keys),Ghost(names)) {
        Ok(img)=>img,Err(e)=>return RoundTrip::Write(e),
    };
    match file.sync_replayed() {
        Err(e)=>return RoundTrip::Sync(e),Ok(crate::frontier::JournalFlush::AwaitingContainer(_))=>return RoundTrip::AwaitingContainer,
        Ok(crate::frontier::JournalFlush::StableFile)=>{},
    }
    let (mut reader,end)=open(file);
    let ghost initial=reader;
    let ghost raw=snapshot::prefix(roots@,roots.len() as nat,scheme);
    let ghost wire=img.wire;
    proof {
        assert forall|i:int,b:&[u8],p:Option<P>| 0<=i<keys.len() && b@==(#[trigger] wire[i]).0 && #[trigger] decode.ensures((b,),p) implies p==Some(keys[i]) by {
            assert(snapshot::row_matches(roots@[i],wire[i]));
        }
        assert forall|i:int,v:Vec<u8>| 0<=i<keys.len() && #[trigger] recode.ensures((&keys[i],),v) implies v@==wire[i].0 by {
            assert(snapshot::row_matches(roots@[i],wire[i]));
        }
        assert(readable(img,reader.image(),end,scheme,limit,hash,decode,recode));
    }
    match recover(&mut reader,end,scheme,limit,hash,decode,recode,Ghost(img)) {
        Ok((table,_))=>{
            assert forall|i:int| 0<=i<keys.len() implies (#[trigger] table@[keys[i]])==(roots@[i].1,0u64) by {
                assert(snapshot::row_matches(roots@[i],wire[i]));
                history::unique(wire[i].1,table@[keys[i]].0,roots@[i].1);
            }
            assert forall|i:int| 0<=i<keys.len() implies (#[trigger] img.wire[i]).0==names(img.keys[i]) by {
                assert(snapshot::row_matches(roots@[i],wire[i]));
            }
            assert(certified(img,file.stable(),scheme,limit,hash,names));
            RoundTrip::Loaded(table)
        },
        Err(e)=>{proof {if let Failure::Frame(scan::FrameError::Io(io))=&e {
            if initial.failed(0,52,*io) {assert(initial.target()==file.target());}
        }} RoundTrip::Read(e)},
    }
}
}
