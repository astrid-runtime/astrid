//! Derive the selected receipt's owner table by scanning the journal from zero.
use super::*;
use crate::{frame_repair, positional_read, ArenaLocation, ObjectRecord};

verus! {

/// Intact physical journal rows and in-range reader success before startup.
#[verifier::opaque]
pub(crate) open spec fn intact_journal<R,H,D,C>(reader:&R,end:u64,limit:u64,scheme:root_wire::Scheme,
    hash:H,decode:D,recode:C) -> bool
    where R:frame_repair::FrameReader,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        D:Fn(&[u8])->Option<u64>+Copy,C:Fn(&u64)->Vec<u8>+Copy,
{
    &&& end==reader.image().len() && end<=usize::MAX
    &&& forall|r:R,pos:int,size:u64,e:R::Error| r.image()==reader.image()
        && 0<=pos<=pos+size<=end ==> !#[trigger] r.failed(pos,size,e)
    &&& exists|rows:Seq<crate::hosted_cold_journal::Row<u64>>|
        #[trigger] crate::hosted_cold_journal::readable(rows,reader.image(),end,scheme,limit,hash,decode,recode)
        && crate::hosted_cold_journal::consecutive(rows,rows.len())
}

/// Canonical physical journal rows end at this exact publisher receipt.
#[verifier::opaque]
pub(crate) open spec fn publication_rows<H,D,C>(rows:Seq<crate::hosted_cold_journal::Row<u64>>,
    image:Seq<u8>,end:u64,limit:u64,scheme:root_wire::Scheme,hash:H,decode:D,recode:C,
    published:&PublishedOwnerJournal,owner:u64) -> bool
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        D:Fn(&[u8])->Option<u64>+Copy,C:Fn(&u64)->Vec<u8>+Copy,
{
    &&& crate::hosted_cold_journal::readable(rows,image,end,scheme,limit,hash,decode,recode)
    &&& crate::hosted_cold_journal::consecutive(rows,rows.len())
    &&& rows.len()>0
    &&& rows.last().binding().0==owner
    &&& rows.last().binding().2==published.commit.outcome.binding().0
    &&& rows.last().publication_address().1==published.commit.offset
}

/// The publisher's exact appended bytes produce the last physical scan row.
/// The prior readable trace and codec contract concern inputs, not scan output.
#[verifier::spinoff_prover]
pub(crate) proof fn published_physical_rows<H,D,C>(
    prior:Seq<u8>,rows:Seq<crate::hosted_cold_journal::Row<u64>>,
    published:&PublishedOwnerJournal,owner:u64,predecessor:RootState,name:Seq<u8>,
    limit:u64,scheme:root_wire::Scheme,hash:H,decode:D,recode:C,
)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        D:Fn(&[u8])->Option<u64>+Copy,C:Fn(&u64)->Vec<u8>+Copy,
    requires
        prior.len()<=u64::MAX,published.durable@.len()<=u64::MAX,
        name.len()<u64::MAX,published.commit.payload@.len()<=limit,
        published.commit.offset==prior.len(),
        published.commit.payload@==journal::wire(name,scheme,Some(predecessor),published.commit.outcome.binding().0),
        published.commit.outcome.binding().0.generation.value()==predecessor.generation.value()+1,
        crate::hosted_cold_journal::readable(rows,prior,prior.len() as u64,scheme,limit,hash,decode,recode),
        crate::hosted_cold_journal::consecutive(rows,rows.len()),
        crate::hosted_cold_journal::prefix(rows,rows.len()).get(owner) matches Some((root,_)) && root==predecessor,
        exists|sum:[u8;32]| published.durable@==prior
            +arena_frame::header_bytes(arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,
                published.commit.payload@.len() as u64,sum)+published.commit.payload@
            && arena_frame::hashed(hash,arena_frame::ROOT_MAGIC,published.commit.payload@,sum),
        forall|n:&[u8],p:Option<u64>| n@==name && #[trigger] decode.ensures((n,),p) ==> p==Some(owner),
        forall|v:Vec<u8>| #[trigger] recode.ensures((&owner,),v) ==> v@==name,
    ensures exists|extended:Seq<crate::hosted_cold_journal::Row<u64>>|
        #[trigger] publication_rows(extended,published.durable@,published.durable@.len() as u64,
            limit,scheme,hash,decode,recode,published,owner)
        && crate::hosted_cold_journal::prefix(extended,extended.len())==crate::hosted_cold_journal::prefix(rows,rows.len()).insert(owner,
            (published.commit.outcome.binding().0,published.commit.offset)),
{
    use crate::hosted_cold_journal as cold;
    let sum=choose|sum:[u8;32]| published.durable@==prior
        +arena_frame::header_bytes(arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,
            published.commit.payload@.len() as u64,sum)+published.commit.payload@
        && arena_frame::hashed(hash,arena_frame::ROOT_MAGIC,published.commit.payload@,sum);
    cold::attest_append_bytes(prior,published.durable@,scheme,hash,owner,name,Some(predecessor),
        published.commit.outcome.binding().0,published.commit.payload@,sum);
    cold::extend_readable(rows,prior,published.durable@,scheme,limit,hash,decode,recode,
        owner,name,Some(predecessor),published.commit.outcome.binding().0);
    let extended=choose|extended:Seq<cold::Row<u64>>|
        #[trigger] cold::readable(extended,published.durable@,published.durable@.len() as u64,scheme,limit,hash,decode,recode)
        && cold::consecutive(extended,extended.len())
        && cold::prefix(extended,extended.len())==cold::prefix(rows,rows.len()).insert(owner,
            (published.commit.outcome.binding().0,prior.len() as u64))
        && extended.len()==rows.len()+1
        && extended.last().binding()==(owner,Some(predecessor),published.commit.outcome.binding().0)
        && extended.last().publication_address()==(name,prior.len() as u64);
    reveal(publication_rows);
    assert(publication_rows(extended,published.durable@,published.durable@.len() as u64,
        limit,scheme,hash,decode,recode,published,owner));
}

/// Supported startup inputs describe physical journal and staged arena records.
#[verifier::opaque]
pub(crate) open spec fn supported_recovery<R,A,H,D,C,I>(
    resources:crate::hosted_journal_history::stateful_batch::ColdResources,reader:&R,arena:&A,
    index:Map<ObjectId,ArenaLocation>,published:&PublishedOwnerJournal,owner:u64,end:u64,limit:u64,
    scheme:root_wire::Scheme,hash:H,decode:D,recode:C,identify:I) -> bool
    where R:frame_repair::FrameReader,A:positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        D:Fn(&[u8])->Option<u64>+Copy,C:Fn(&u64)->Vec<u8>+Copy,I:Fn(&ObjectRecord)->[u8;32]+Copy,
{
    let format=crate::indexed_frame::Format{magic:crate::arena_frame::ARENA_MAGIC,
        version:crate::arena_frame::FRAME_VERSION,scheme,limit};
    &&& intact_journal(reader,end,limit,scheme,hash,decode,recode)
    &&& crate::hosted_journal_history::stateful_batch::prepared_arena(resources,index,arena,format,hash,identify)
    &&& exists|rows:Seq<crate::hosted_cold_journal::Row<u64>>,staged:Map<ObjectId,ObjectRecord>,rank:Map<ObjectId,nat>|
        #[trigger] publication_rows(rows,reader.image(),end,limit,scheme,hash,decode,recode,published,owner)
        && #[trigger] crate::hosted_journal_history::stateful_batch::ranked_staged_graph(arena.image(),index,format,
            crate::hosted_cold_journal::prefix(rows,rows.len()),staged,rank)
}

/// Compose actual physical publication rows and staged construction order into
/// the startup contract. These inputs describe bytes and resources, not output.
#[verifier::spinoff_prover]
pub(crate) proof fn prepare_publication_recovery<R,A,H,D,C,I>(
    resources:crate::hosted_journal_history::stateful_batch::ColdResources,reader:&R,arena:&A,
    index:Map<ObjectId,ArenaLocation>,published:&PublishedOwnerJournal,owner:u64,end:u64,limit:u64,
    scheme:root_wire::Scheme,hash:H,decode:D,recode:C,identify:I,
    rows:Seq<crate::hosted_cold_journal::Row<u64>>,records:Map<ObjectId,ObjectRecord>,rank:Map<ObjectId,nat>,bound:nat)
    where R:frame_repair::FrameReader,A:positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        D:Fn(&[u8])->Option<u64>+Copy,C:Fn(&u64)->Vec<u8>+Copy,I:Fn(&ObjectRecord)->[u8;32]+Copy,
    requires publication_rows(rows,reader.image(),end,limit,scheme,hash,decode,recode,published,owner),
        end==reader.image().len(),end<=usize::MAX,
        forall|r:R,pos:int,size:u64,e:R::Error| r.image()==reader.image()
            && 0<=pos<=pos+size<=end ==> !#[trigger] r.failed(pos,size,e),
        crate::hosted_journal_history::stateful_batch::prepared_arena(resources,index,arena,
            crate::indexed_frame::Format{magic:crate::arena_frame::ARENA_MAGIC,version:crate::arena_frame::FRAME_VERSION,scheme,limit},hash,identify),
        records.dom()==index.dom(),
        crate::hosted_workspace_references::cold_file_content::staging::rank::ranked_records(records,rank,bound),
        crate::journal_preload::closed_on(records,records.dom()),
        forall|p:u64| crate::hosted_cold_journal::prefix(rows,rows.len()).contains_key(p) ==> {
            let root=(#[trigger] crate::hosted_cold_journal::prefix(rows,rows.len())[p]).0;
            records.contains_key(root.commit) && records[root.commit].contents().0 is Commit
        },
        forall|id:ObjectId| records.contains_key(id) ==> crate::hosted_workspace_references::cold_file_content::preload_success::framed_record(
            arena.image(),id,#[trigger] index[id],crate::arena_frame::ARENA_MAGIC,crate::arena_frame::FRAME_VERSION,scheme,records[id]),
    ensures supported_recovery(resources,reader,arena,index,published,owner,end,limit,scheme,hash,decode,recode,identify),
{
    let format=crate::indexed_frame::Format{magic:crate::arena_frame::ARENA_MAGIC,version:crate::arena_frame::FRAME_VERSION,scheme,limit};
    reveal(publication_rows);reveal(intact_journal);reveal(supported_recovery);
    reveal(crate::hosted_workspace_references::cold_file_content::staging::rank::ranked_records);
    crate::hosted_journal_history::staged_inputs::ranked_graph(arena.image(),index,records,
        crate::hosted_cold_journal::prefix(rows,rows.len()),rank,format);
    assert(exists|physical:Seq<crate::hosted_cold_journal::Row<u64>>|
        #[trigger] crate::hosted_cold_journal::readable(physical,reader.image(),end,scheme,limit,hash,decode,recode)
        && crate::hosted_cold_journal::consecutive(physical,physical.len())) by {
        assert(crate::hosted_cold_journal::readable(rows,reader.image(),end,scheme,limit,hash,decode,recode));
    }
    assert(intact_journal(reader,end,limit,scheme,hash,decode,recode));
    assert(exists|r:Seq<crate::hosted_cold_journal::Row<u64>>,staged:Map<ObjectId,ObjectRecord>,order:Map<ObjectId,nat>|
        #[trigger] publication_rows(r,reader.image(),end,limit,scheme,hash,decode,recode,published,owner)
        && #[trigger] crate::hosted_journal_history::stateful_batch::ranked_staged_graph(arena.image(),index,format,
            crate::hosted_cold_journal::prefix(r,r.len()),staged,order)) by {
        assert(publication_rows(rows,reader.image(),end,limit,scheme,hash,decode,recode,published,owner));
        assert(crate::hosted_journal_history::stateful_batch::ranked_staged_graph(arena.image(),index,format,
            crate::hosted_cold_journal::prefix(rows,rows.len()),records,rank));
    }
}

/// The loaded history is determined by physical rows of this intact journal.
/// Keep the quantified row equivalence opaque outside the recovery boundary.
#[verifier::opaque]
pub(crate) open spec fn physical_history<H,D,C>(history:Map<u64,(RootState,u64)>,image:Seq<u8>,end:u64,
    limit:u64,scheme:root_wire::Scheme,hash:H,decode:D,recode:C,published:&PublishedOwnerJournal,owner:u64) -> bool
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,D:Fn(&[u8])->Option<u64>+Copy,C:Fn(&u64)->Vec<u8>+Copy,
{
    forall|rows:Seq<crate::hosted_cold_journal::Row<u64>>|
        #[trigger] publication_rows(rows,image,end,limit,scheme,hash,decode,recode,published,owner)
        ==> history==crate::hosted_cold_journal::prefix(rows,rows.len())
}

/// Fold uniqueness binds a successful physical scan to every readable trace.
#[verifier::spinoff_prover]
proof fn certify_physical_history<H,D,C>(history:Map<u64,(RootState,u64)>,image:Seq<u8>,end:u64,
    limit:u64,scheme:root_wire::Scheme,hash:H,decode:D,recode:C,published:&PublishedOwnerJournal,owner:u64)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,D:Fn(&[u8])->Option<u64>+Copy,C:Fn(&u64)->Vec<u8>+Copy,
    requires crate::hosted_journal_scan::recovered(history,image,end,limit,scheme,decode,recode,hash),
    ensures physical_history(history,image,end,limit,scheme,hash,decode,recode,published,owner),
{
    reveal(physical_history);reveal(publication_rows);
    assert forall|rows:Seq<crate::hosted_cold_journal::Row<u64>>|
        #[trigger] publication_rows(rows,image,end,limit,scheme,hash,decode,recode,published,owner)
        implies history==crate::hosted_cold_journal::prefix(rows,rows.len()) by {
        crate::hosted_cold_journal::native_checkpoint::readable_history_matches(
            history,rows,image,end,scheme,limit,decode,recode,hash);
    }
}

/// The caller supplies physical media and arena views, never a recovered table.
#[verifier::spinoff_prover]
pub(crate) fn recover_published_owner<R,M,A,H,D,C,I,F>(
    resources:crate::hosted_journal_history::stateful_batch::ColdResources,
    reader: &mut R, media: &mut M, arena: &A,
    index: &BTreeMap<ObjectId,ArenaLocation>,
    published: &PublishedOwnerJournal, owner: u64,
    end: u64, protected: u64, batch: u64, limit: u64, scheme: root_wire::Scheme,
    hash: H, decode: D, recode: C, identify: I, project: F,
) -> (out: Option<(crate::hosted_journal_history::stateful_batch::ColdResources,crate::hosted_recovered_roots::Loaded<u64>)>)
    where R: frame_repair::FrameReader, M: frame_repair::Medium, A: positional_read::Media,
        H: Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        D: Fn(&[u8])->Option<u64>+Copy, C: Fn(&u64)->Vec<u8>+Copy,
        I: Fn(&ObjectRecord)->[u8;32]+Copy,
        F: FnOnce(&BTreeMap<u64,(RootState,u64)>)->BTreeMap<u64,RootState>,
    requires
        old(reader).position()==0,
        old(reader).target()==old(media).target(),
        old(reader).target()==published.commit.target@,
        arena.target()!=old(reader).target(),
        old(reader).image()==old(media).bytes(),
        old(media).syncs_file(), old(media).durable()==old(media).bytes(),
        protected<=end==old(reader).image().len(),
        published.durable@.len()<=old(reader).image().len(),
        old(reader).image().take(published.durable@.len() as int)==published.durable@,
        btree_map_inv(index),
        obeys_cmp::<u64>(),obeys_cmp_concrete_eq::<u64>(),
        obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        forall|b:&[u8]| #[trigger] decode.requires((b,)),
        forall|p:&u64| #[trigger] recode.requires((p,)),
        forall|m:[u8;8],n:u64,b:&[u8]| #[trigger] hash.requires((m,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
        forall|h:&BTreeMap<u64,(RootState,u64)>| btree_map_inv(h) ==> #[trigger] project.requires((h,)),
        forall|h:&BTreeMap<u64,(RootState,u64)>,t:BTreeMap<u64,RootState>|
            #[trigger] project.ensures((h,),t) ==> btree_map_inv(&t),
    ensures supported_recovery(resources,old(reader),arena,index@,published,owner,end,limit,scheme,hash,decode,recode,identify)
        && (forall|h:&BTreeMap<u64,(RootState,u64)>,candidate:BTreeMap<u64,RootState>|
            #[trigger] project.ensures((h,),candidate) ==> candidate@==h@.map_values(|entry:(RootState,u64)|entry.0))
        ==> out.is_some(),
        supported_recovery(resources,old(reader),arena,index@,published,owner,end,limit,scheme,hash,decode,recode,identify)
            ==> (out matches Some((_,loaded)) ==> physical_history(loaded.history@,old(reader).image(),end,limit,
                scheme,hash,decode,recode,published,owner)),
        out matches Some((remaining,loaded)) ==>
        remaining.reads.sizes().len()+loaded.records@.dom().len()>=resources.reads.sizes().len()
        && remaining.scratch.len()>=resources.scratch.len()
        && remaining.reads.sizes().len()<=resources.reads.sizes().len()
        && remaining.reads.sizes()==resources.reads.sizes().take(remaining.reads.sizes().len() as int),
        out matches Some((_,loaded)) ==> {
        &&& loaded.history@.get(owner)==Some((published.commit.outcome.binding().0,published.commit.offset))
        &&& loaded.roots@.get(owner)==Some(published.commit.outcome.binding().0)
        &&& loaded.journal@==Some((published.commit.target@,final(media).durable()))
        &&& crate::hosted_journal_scan::recovered(loaded.history@,final(media).durable(),
            loaded.end,limit,scheme,decode,recode,hash)
        &&& crate::hosted_recovered_roots::retained(&loaded,arena.image(),index@,scheme)
    },
{
    let ghost initial_resources=resources;
    let scanned=crate::hosted_journal_scan::recover_live(
        reader,media,end,protected,limit,scheme,decode,recode,hash,
    );
    proof {
        if supported_recovery(resources,old(reader),arena,index@,published,owner,end,limit,scheme,hash,decode,recode,identify) {
            reveal(supported_recovery);reveal(intact_journal);reveal(publication_rows);
            let format=crate::indexed_frame::Format{magic:crate::arena_frame::ARENA_MAGIC,
                version:crate::arena_frame::FRAME_VERSION,scheme,limit};
            let (rows,staged,rank)=choose|rows:Seq<crate::hosted_cold_journal::Row<u64>>,staged:Map<ObjectId,ObjectRecord>,rank:Map<ObjectId,nat>|
                #[trigger] publication_rows(rows,reader.image(),end,limit,scheme,hash,decode,recode,published,owner)
                && #[trigger] crate::hosted_journal_history::stateful_batch::ranked_staged_graph(arena.image(),index@,format,
                    crate::hosted_cold_journal::prefix(rows,rows.len()),staged,rank);
            crate::hosted_cold_journal::native_checkpoint::intact::intact_live_result(
                reader,media,end,limit,scheme,decode,recode,hash,rows,scanned);
            crate::hosted_cold_journal::prefix_last_publication(rows);
            assert(scanned matches crate::hosted_journal_scan::Live::Complete(table)
                && table@==crate::hosted_cold_journal::prefix(rows,rows.len())
                && table@.get(owner)==Some((published.commit.outcome.binding().0,published.commit.offset))
                && crate::hosted_journal_history::stateful_batch::ranked_staged_graph(arena.image(),index@,format,table@,staged,rank));
        }
    }
    let (retained_end, history) = match scanned {
        crate::hosted_journal_scan::Live::Complete(table) => (end,table),
        crate::hosted_journal_scan::Live::Repaired(at,_,table) => (at,table),
        _ => return None,
    };
    // This history is the output of the physical scan. Require the selected
    // publication to remain current for this one overwrite.
    let Some((root,offset)) = history.get(&owner).copied() else { return None; };
    if !root.same(published.commit.outcome.root()) || offset != published.commit.offset {
        return None;
    }
    let (resources,mut loaded) = crate::hosted_recovered_roots::pooled::load_history(
        resources,history,retained_end,arena,index,batch,limit,scheme,hash,identify,project,
    )?;
    proof {
        if supported_recovery(initial_resources,old(reader),arena,index@,published,owner,end,limit,scheme,hash,decode,recode,identify) {
            certify_physical_history(loaded.history@,old(reader).image(),end,limit,scheme,hash,decode,recode,published,owner);
        }
    }
    loaded.journal = Ghost(Some((media.target(),media.durable())));
    Some((resources,loaded))
}


/// Input certificates for the named read after actual closure preload. There
/// is no recovered identity or expected-content equality in these conditions.
#[verifier::opaque]
pub(crate) open spec fn file_restart_inputs<A,H,I,N>(
    resources:crate::hosted_journal_history::stateful_batch::ColdResources,
    arena:&A,index:Map<ObjectId,ArenaLocation>,staged:Map<ObjectId,ObjectRecord>,
    published:&PublishedOwnerJournal,name:&crate::ContentName,
    graph_version:crate::ObjectFormatVersion,version:crate::ObjectFormatVersion,
    format:crate::indexed_frame::Format,hash:H,identify:I,name_decode:N,
) -> bool
    where A:positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&ObjectRecord)->[u8;32]+Copy,N:Fn(&[u8])->Option<crate::ContentName>+Copy,
{
    let content=published.file;
    &&& staged.dom()==index.dom()
    &&& crate::hosted_journal_history::backed_by_arena(arena.image(),index,format.scheme,staged)
    &&& crate::hosted_workspace_references::cold_file_content::staging::single_leaf_owner(
        staged,published.commit.outcome.binding().0.commit,name,content)
    &&& crate::hosted_workspace_references::cold_file_content::staging::owner_layout(
        staged,published.commit.outcome.binding().0.commit,graph_version,true)
    &&& crate::hosted_workspace_references::cold_file_content::packing::overwrite::selected_file_inputs(staged,content,version)
    &&& resources.reads.sizes().len()>=index.dom().len()+5
    &&& crate::hosted_workspace_references::cold_file_content::prepared_preload::sized(resources.reads,format.limit as nat,2nat)
    &&& crate::hosted_workspace_references::cold_file_content::pooled::ready::readable_records(
        arena,index,staged,format,hash,identify,format.limit as nat,2nat)
    &&& forall|at:u64,e:A::Error| at<arena.image().len() ==> !#[trigger] arena.io_error(at,e)
    &&& forall|bytes:&[u8],value:Option<crate::ContentName>| bytes@==vstd::utf8::encode_utf8(name.spelling())
        && #[trigger] name_decode.ensures((bytes,),value) ==> (value matches Some(key) && key.spelling()==name.spelling())
}

/// Keep the success obligation opaque at callers until physical inputs are
/// assembled; its definition contains only media, graph, resource and codec facts.
#[verifier::opaque]
pub(crate) open spec fn supported_file_restart<R,A,H,D,C,I,F,N>(
    resources:crate::hosted_journal_history::stateful_batch::ColdResources,
    reader:&R,arena:&A,index:Map<ObjectId,ArenaLocation>,staged:Map<ObjectId,ObjectRecord>,
    published:&PublishedOwnerJournal,owner:u64,end:u64,limit:u64,scheme:root_wire::Scheme,
    hash:H,decode:D,recode:C,identify:I,project:F,name:&crate::ContentName,
    graph_version:crate::ObjectFormatVersion,version:crate::ObjectFormatVersion,format:crate::indexed_frame::Format,name_decode:N,
) -> bool
    where R:frame_repair::FrameReader,A:positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        D:Fn(&[u8])->Option<u64>+Copy,C:Fn(&u64)->Vec<u8>+Copy,I:Fn(&ObjectRecord)->[u8;32]+Copy,
        F:FnOnce(&BTreeMap<u64,(RootState,u64)>)->BTreeMap<u64,RootState>,N:Fn(&[u8])->Option<crate::ContentName>+Copy,
{
    &&& supported_recovery(resources,reader,arena,index,published,owner,end,limit,scheme,hash,decode,recode,identify)
    &&& file_restart_inputs(resources,arena,index,staged,published,name,graph_version,version,format,hash,identify,name_decode)
    &&& forall|h:&BTreeMap<u64,(RootState,u64)>,candidate:BTreeMap<u64,RootState>|
        #[trigger] project.ensures((h,),candidate) ==> candidate@==h@.map_values(|entry:(RootState,u64)|entry.0)
}

/// Preserve another owner's root from the actual physical journal prefix.
#[verifier::spinoff_prover]
pub(crate) proof fn retained_other_owner<H,D,C>(loaded:&crate::hosted_recovered_roots::Loaded<u64>,
    image:Seq<u8>,end:u64,limit:u64,scheme:root_wire::Scheme,hash:H,decode:D,recode:C,
    published:&PublishedOwnerJournal,owner:u64,other:u64,rows:Seq<crate::hosted_cold_journal::Row<u64>>)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,D:Fn(&[u8])->Option<u64>+Copy,C:Fn(&u64)->Vec<u8>+Copy,
    requires physical_history(loaded.history@,image,end,limit,scheme,hash,decode,recode,published,owner),
        publication_rows(rows,image,end,limit,scheme,hash,decode,recode,published,owner),
        loaded.roots@.dom()==loaded.history@.dom(),
        forall|p:u64| #[trigger] loaded.history@.contains_key(p) ==> loaded.roots@[p]==loaded.history@[p].0,
    ensures loaded.roots@.get(other)==crate::hosted_cold_journal::prefix(rows,rows.len()).map_values(|entry:(crate::RootState,u64)|entry.0).get(other),
{
    reveal(physical_history);
    assert(loaded.history@==crate::hosted_cold_journal::prefix(rows,rows.len()));
}

/// Derive the joined restart prerequisites from physical frames, construction
/// order and reserved buffers. This is checked before any recovery result exists.
#[verifier::spinoff_prover]
pub(crate) proof fn prepare_file_restart<R,A,H,D,C,I,F,N>(
    resources:crate::hosted_journal_history::stateful_batch::ColdResources,
    reader:&R,arena:&A,index:Map<ObjectId,ArenaLocation>,staged:Map<ObjectId,ObjectRecord>,
    published:&PublishedOwnerJournal,owner:u64,end:u64,limit:u64,scheme:root_wire::Scheme,
    hash:H,decode:D,recode:C,identify:I,project:F,name:&crate::ContentName,
    graph_version:crate::ObjectFormatVersion,version:crate::ObjectFormatVersion,format:crate::indexed_frame::Format,name_decode:N,
    rows:Seq<crate::hosted_cold_journal::Row<u64>>,rank:Map<ObjectId,nat>,bound:nat,
) where R:frame_repair::FrameReader,A:positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        D:Fn(&[u8])->Option<u64>+Copy,C:Fn(&u64)->Vec<u8>+Copy,I:Fn(&ObjectRecord)->[u8;32]+Copy,
        F:FnOnce(&BTreeMap<u64,(RootState,u64)>)->BTreeMap<u64,RootState>,N:Fn(&[u8])->Option<crate::ContentName>+Copy,
    requires format==(crate::indexed_frame::Format{magic:crate::arena_frame::ARENA_MAGIC,version:crate::arena_frame::FRAME_VERSION,scheme,limit}),
        publication_rows(rows,reader.image(),end,limit,scheme,hash,decode,recode,published,owner),
        end==reader.image().len(),end<=usize::MAX,
        forall|r:R,pos:int,size:u64,e:R::Error| r.image()==reader.image()
            && 0<=pos<=pos+size<=end ==> !#[trigger] r.failed(pos,size,e),
        arena.image().len()<=usize::MAX,arena.image().len()<=u64::MAX,
        resources.scratch.len()>=arena.image().len(),resources.reads.sizes().len()>=index.dom().len()+5,
        crate::hosted_workspace_references::cold_file_content::prepared_preload::sized(resources.reads,limit as nat,2nat),
        staged.dom()==index.dom(),
        crate::hosted_journal_history::backed_by_arena(arena.image(),index,scheme,staged),
        crate::hosted_workspace_references::cold_file_content::staging::rank::ranked_records(staged,rank,bound),
        crate::journal_preload::closed_on(staged,staged.dom()),
        forall|p:u64| crate::hosted_cold_journal::prefix(rows,rows.len()).contains_key(p) ==> {
            let root=(#[trigger] crate::hosted_cold_journal::prefix(rows,rows.len())[p]).0;
            staged.contains_key(root.commit) && staged[root.commit].contents().0 is Commit
        },
        crate::hosted_workspace_references::cold_file_content::staging::single_leaf_owner(
            staged,published.commit.outcome.binding().0.commit,name,published.file),
        crate::hosted_workspace_references::cold_file_content::staging::owner_layout(
            staged,published.commit.outcome.binding().0.commit,graph_version,true),
        crate::hosted_workspace_references::cold_file_content::packing::overwrite::selected_file_inputs(staged,published.file,version),
        forall|id:ObjectId| staged.contains_key(id) ==> {
            let row=#[trigger] staged[id];let loc=index[id];
            &&& row.contents().3.len()<=2 && row.contents().2.len()+181<=limit
            &&& forall|j:int| 0<=j<row.contents().3.len() ==> (#[trigger] row.contents().3[j]).fields().0.len()<=7
            &&& crate::hosted_journal_history::identified(identify,id,row)
            &&& crate::hosted_workspace_references::cold_file_content::preload_success::framed_record(
                arena.image(),id,loc,format.magic,format.version,scheme,row)
            &&& crate::arena_frame::hashed(hash,format.magic,crate::recovered_record::encoding(scheme,id,row),loc.checksum)
        },
        forall|at:u64,e:A::Error| at<arena.image().len() ==> !#[trigger] arena.io_error(at,e),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
        forall|a:&ObjectRecord,b:&ObjectRecord,x:[u8;32],y:[u8;32]| crate::hosted_record_roundtrip::same_fields(*a,*b)
            && #[trigger] identify.ensures((a,),x) && #[trigger] identify.ensures((b,),y) ==> x==y,
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|n:u64,a:&[u8],b:&[u8],x:[u8;32],y:[u8;32]| a@==b@
            && #[trigger] hash.ensures((format.magic,n,a),x) && #[trigger] hash.ensures((format.magic,n,b),y) ==> x==y,
        forall|bytes:&[u8],value:Option<crate::ContentName>| bytes@==vstd::utf8::encode_utf8(name.spelling())
            && #[trigger] name_decode.ensures((bytes,),value) ==> (value matches Some(key) && key.spelling()==name.spelling()),
        forall|h:&BTreeMap<u64,(RootState,u64)>,candidate:BTreeMap<u64,RootState>|
            #[trigger] project.ensures((h,),candidate) ==> candidate@==h@.map_values(|entry:(RootState,u64)|entry.0),
    ensures supported_file_restart(resources,reader,arena,index,staged,published,owner,end,limit,scheme,
        hash,decode,recode,identify,project,name,graph_version,version,format,name_decode),
{
    use crate::hosted_workspace_references::cold_file_content as content;
    assert forall|id:ObjectId| staged.contains_key(id) implies {
        let loc=#[trigger] index[id];
        &&& content::preload_success::pins_record(identify,id,staged[id])
        &&& loc.payload_len<=limit
    } by {
        crate::hosted_journal_history::staged_inputs::identity_pins(identify,id,staged[id]);
        content::persistence::small_record_encoding(scheme,id,staged[id]);
    }
    crate::hosted_journal_history::staged_inputs::prepared_arena(resources,arena,index,staged,format,hash,identify,2nat);
    prepare_publication_recovery(resources,reader,arena,index,published,owner,end,limit,scheme,hash,decode,recode,identify,
        rows,staged,rank,bound);
    crate::hosted_journal_history::staged_inputs::readable_frames(arena,index,staged,format,hash,identify,limit as nat,2nat);
    reveal(file_restart_inputs);reveal(supported_file_restart);
}

/// Scan the publisher's journal, preload its owning closure, and read the
/// selected file with the resources that actually remain after that preload.
#[verifier::spinoff_prover]
pub(crate) fn recover_published_file<R,M,A,H,D,C,I,F,N>(
    resources:crate::hosted_journal_history::stateful_batch::ColdResources,
    reader:&mut R,media:&mut M,arena:&crate::read_admission::Reader<A>,
    index:&BTreeMap<ObjectId,ArenaLocation>,published:&PublishedOwnerJournal,owner:u64,
    end:u64,protected:u64,batch:u64,limit:u64,scheme:root_wire::Scheme,
    hash:H,decode:D,recode:C,identify:I,project:F,
    name:&crate::ContentName,graph_version:crate::ObjectFormatVersion,version:crate::ObjectFormatVersion,
    format:crate::indexed_frame::Format,name_decode:N,Ghost(staged):Ghost<Map<ObjectId,ObjectRecord>>,
    Ghost(construction):Ghost<(Seq<u8>,nat)>,
) -> (out:Option<(crate::hosted_recovered_roots::Loaded<u64>,ObjectId,Vec<u8>)>)
    where R:frame_repair::FrameReader,M:frame_repair::Medium,A:positional_read::Media,
        H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,D:Fn(&[u8])->Option<u64>+Copy,
        C:Fn(&u64)->Vec<u8>+Copy,I:Fn(&ObjectRecord)->[u8;32]+Copy,
        F:FnOnce(&BTreeMap<u64,(RootState,u64)>)->BTreeMap<u64,RootState>,
        N:Fn(&[u8])->Option<crate::ContentName>+Copy,
    requires
        old(reader).position()==0,
        old(reader).target()==old(media).target(),
        old(reader).target()==published.commit.target@,
        arena.file.target()!=old(reader).target(),
        old(reader).image()==old(media).bytes(),
        old(media).syncs_file(), old(media).durable()==old(media).bytes(),
        protected<=end==old(reader).image().len(),
        published.durable@.len()<=old(reader).image().len(),
        old(reader).image().take(published.durable@.len() as int)==published.durable@,
        btree_map_inv(index),
        obeys_cmp::<u64>(),obeys_cmp_concrete_eq::<u64>(),
        obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        forall|b:&[u8]| #[trigger] decode.requires((b,)),
        forall|p:&u64| #[trigger] recode.requires((p,)),
        forall|m:[u8;8],n:u64,b:&[u8]| #[trigger] hash.requires((m,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
        forall|h:&BTreeMap<u64,(RootState,u64)>| btree_map_inv(h) ==> #[trigger] project.requires((h,)),
        forall|h:&BTreeMap<u64,(RootState,u64)>,t:BTreeMap<u64,RootState>|
            #[trigger] project.ensures((h,),t) ==> btree_map_inv(&t),
        forall|bytes:&[u8]| #[trigger] name_decode.requires((bytes,)),
        forall|bytes:&[u8],key:crate::ContentName| #[trigger] name_decode.ensures((bytes,),Some(key)) ==>
            vstd::utf8::encode_utf8(key.spelling())==bytes@,
        format.scheme==scheme,
    ensures supported_file_restart(resources,old(reader),&arena.file,index@,staged,published,owner,end,limit,scheme,
        hash,decode,recode,identify,project,name,graph_version,version,format,name_decode) ==> out.is_some(),
        supported_file_restart(resources,old(reader),&arena.file,index@,staged,published,owner,end,limit,scheme,
            hash,decode,recode,identify,project,name,graph_version,version,format,name_decode)
            ==> (out matches Some((loaded,_,_)) ==> physical_history(loaded.history@,old(reader).image(),end,limit,scheme,hash,decode,recode,published,owner)),
        crate::hosted_journal_history::backed_by_arena(arena.file.image(),index@,scheme,staged)
            && crate::hosted_workspace_references::cold_file_content::packing::constructed(
                staged,published.commit.outcome.binding().0.commit,published.file,name,construction.0,construction.1)
            ==> (out matches Some((_,file,bytes)) ==> file==published.file && bytes@==construction.0),
        out matches Some((loaded,file,bytes)) ==> {
            &&& loaded.history@.get(owner)==Some((published.commit.outcome.binding().0,published.commit.offset))
            &&& loaded.roots@.get(owner)==Some(published.commit.outcome.binding().0)
            &&& loaded.journal@==Some((published.commit.target@,final(media).durable()))
            &&& crate::hosted_journal_scan::recovered(loaded.history@,final(media).durable(),loaded.end,limit,scheme,decode,recode,hash)
            &&& crate::hosted_recovered_roots::retained(&loaded,arena.file.image(),index@,scheme)
            &&& crate::hosted_workspace_references::cold_file_content::file_bytes(loaded.records@,file,bytes@)
            &&& crate::hosted_workspace_references::cold_file_content::owner_file(loaded.records@,published.commit.outcome.binding().0,name,file)
        },

{
    proof {reveal(supported_file_restart);}
    let ghost before=resources;
    let (remaining,loaded)=recover_published_owner(resources,reader,media,&arena.file,index,published,owner,
        end,protected,batch,limit,scheme,hash,decode,recode,identify,project)?;
    proof {
        if file_restart_inputs(before,&arena.file,index@,staged,published,name,graph_version,version,format,hash,identify,name_decode) {
            reveal(file_restart_inputs);
            crate::hosted_workspace_references::cold_file_content::recovery::selected::after_preload(
                &arena.file,index@,staged,&loaded,owner,published.commit.outcome.binding().0,name,published.file,
                graph_version,version,format,hash,identify,name_decode,before.reads,remaining.reads,format.limit as nat,2nat);
        }
    }
    let (_,file,bytes)=crate::hosted_workspace_references::cold_file_content::pooled::recover_named_file(
        &loaded,arena,index,&owner,name,graph_version,version,format,hash,identify,name_decode,remaining.reads)?;
    proof {
        if crate::hosted_journal_history::backed_by_arena(arena.file.image(),index@,scheme,staged)
            && crate::hosted_workspace_references::cold_file_content::packing::constructed(
                staged,published.commit.outcome.binding().0.commit,published.file,name,construction.0,construction.1) {
            crate::hosted_workspace_references::cold_file_content::recovery::constructed_receipt_content(
                arena.file.image(),index@,scheme,staged,&loaded,published,owner,name,construction.1,construction.0,file,bytes@);
        }
    }
    Some((loaded,file,bytes))
}

}
