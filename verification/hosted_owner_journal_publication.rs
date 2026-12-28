//! Derive the overwrite's restart record from its selected durable batch receipt.
use super::*;
use crate::group_frontier::JournalSink;
#[path = "hosted_owner_journal_recovery.rs"]
pub(crate) mod recovery;

verus! {

#[derive(Clone, Copy)]
pub(crate) struct PublishedOwnerJournal {
    pub(crate) commit: JournalCommit,
    pub(crate) file: ObjectId,
    pub(crate) durable: Ghost<Seq<u8>>,
}

/// The staged catalog supplies the commit object and file identity. CAS
/// selection, journal encoding, persistence and queue delivery are checked here.
#[verifier::spinoff_prover]
pub(crate) fn publish_owner_journal<S,H,MapError,Advance,Encode,R,B>(
    sink: &mut S, hash: H, buffers: (Vec<u8>,Vec<arena_frame::ArenaLocation>),
    map_error: MapError, advance: Advance,
    pending: &BTreeMap<u64,RootState>, writer: BTreeMap<u64,RootState>,
    mut peers: Vec<AcceptedJournal<u64,R,B>>, receipt: R, observer: B,
    owner: u64, predecessor: RootState, staged_commit: ObjectId, file: ObjectId,
    name: &[u8], scheme: root_wire::Scheme, encode: Encode, limit: u64,
) -> (out: Option<(R,PublishedOwnerJournal)>)
    where S: JournalSink + arena_frame::BatchFile<Error=<S as JournalSink>::Error>,
        H: Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        MapError: FnOnce(arena_frame::BatchError<<S as JournalSink>::Error>)-><S as JournalSink>::Error,
        Advance: FnOnce()->Result<(),<S as JournalSink>::Error>,
        Encode: FnOnce(&u64)->Vec<u8>,
    requires
        buffers.0.len()==0,buffers.1.len()==0,
        old(sink).target()==old(sink).journal_target(),old(sink).image()==old(sink).pending(),
        old(sink).image().len()<=u64::MAX,
        forall|s:S| s.target()==old(sink).target() && s.image()==old(sink).image()
            && s.cursor()==old(sink).image().len() ==> s.journal_target()==old(sink).journal_target()
                && s.pending()==old(sink).pending() && s.position()==s.cursor()
                && s.journal_calls()==old(sink).journal_calls(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((arena_frame::ROOT_MAGIC,n,b)),
        forall|e:arena_frame::BatchError<<S as JournalSink>::Error>| #[trigger] map_error.requires((e,)),
        advance.requires(()),
        btree_map_inv(pending), btree_map_inv(&writer),
        obeys_cmp::<u64>(), obeys_cmp_concrete_eq::<u64>(), obeys_clone_eq::<u64>(),
        encode.requires((&owner,)),
        forall|bytes:Vec<u8>| #[trigger] encode.ensures((&owner,),bytes) ==> bytes@==name@,
    ensures out matches Some((submitter, published)) ==> {
        let commit = published.commit;
        &&& submitter == receipt
        &&& published.file == file
        &&& commit.target@ == old(sink).journal_target()
        &&& commit.outcome.binding().0.commit == staged_commit
        &&& commit.outcome.binding().0.generation.value() == predecessor.generation.value() + 1
        &&& commit.payload@ == journal::wire(name@,scheme,Some(predecessor),commit.outcome.binding().0)
        &&& crate::frame_scan::authentic(published.durable@,commit.offset,commit.payload@,
            arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,limit,hash)
    },
{
    let update = crate::root_declaration::Update {
        principal: owner, expected: Some(predecessor), commit: staged_commit, records: Vec::new(),
    };
    // Object admission and staging are handled before this root-only boundary.
    let (selected, _) = crate::root_transition::select_update(pending, &writer, update).ok()?;
    let prepared = selected.encode_journal(scheme, encode)?;
    proof {
        let bytes = choose|bytes:Vec<u8>| #[trigger] encode.ensures((&owner,),bytes)
            && prepared.binding().3@ == journal::wire(bytes@,scheme,Some(predecessor),prepared.binding().2);
        assert(bytes@ == name@);
    }
    let index = peers.len();
    peers.push(crate::group_receipt::Accepted {prepared,receipt,observer});
    let ((submitter, ack), witness) = publish_native_journal_acknowledgement(
        sink, hash, buffers, map_error, advance, peers, writer, index, limit,
    )?;
    let (outcome, offset) = crate::group_receipt::journal_offset(ack);
    let offset = offset?;
    let ghost (target,durable,frame,_) = witness@;
    assert(offset == frame.offset);
    let commit = JournalCommit {
        outcome, offset, target: Ghost(target),
        payload: Ghost(journal::wire(name@,scheme,Some(predecessor),outcome.binding().0)),
    };
    Some((submitter, PublishedOwnerJournal { commit, file, durable: Ghost(durable) }))
}

/// Reopen the exact record that passed the grouped journal frontier.
/// The recovery adapter must expose the same region with the durable prefix.
pub(crate) fn reread_published_owner_journal<R,H>(
    reader: &mut R, recovered: &crate::hosted_recovered_roots::Loaded<u64>,
    published: &PublishedOwnerJournal, name: &[u8], scheme: root_wire::Scheme,
    predecessor: RootState, limit: u64, hash: H,
) -> (out: Result<journal::Record,crate::frame_repair::FrameError<R::Error>>)
    where R: crate::frame_repair::FrameReader,
        H: Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
    requires
        old(reader).target() == published.commit.target@,
        recovered.journal@ == Some((old(reader).target(), old(reader).image())),
        recovered.end == old(reader).image().len(),
        old(reader).position() == published.commit.offset,
        published.durable@.len() <= old(reader).image().len(),
        old(reader).image().take(published.durable@.len() as int) == published.durable@,
        name.len() < u64::MAX,
        published.commit.payload@ == journal::wire(
            name@, scheme, Some(predecessor), published.commit.outcome.binding().0,
        ),
        crate::frame_scan::authentic(published.durable@,published.commit.offset,published.commit.payload@,
            arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,limit,hash),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((arena_frame::ROOT_MAGIC,n,b)),
        forall|a:&[u8],b:&[u8],d:[u8;32],e:[u8;32]| a@ == b@
            && #[trigger] hash.ensures((arena_frame::ROOT_MAGIC,published.commit.payload@.len() as u64,a),d)
            && #[trigger] hash.ensures((arena_frame::ROOT_MAGIC,published.commit.payload@.len() as u64,b),e)
            ==> d == e,
    ensures
        final(reader).target() == old(reader).target(),
        final(reader).image() == old(reader).image(),
        crate::frame_scan::authentic(old(reader).image(),published.commit.offset,published.commit.payload@,
            arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,limit,hash),
        out matches Ok(record) ==> record.principal@ == name@
            && record.expected == Some(predecessor)
            && record.replacement == published.commit.outcome.binding().0
            && final(reader).position() == published.commit.offset as int + 52 + published.commit.payload@.len(),
{
    let commit = &published.commit;
    proof {
        let end = commit.offset as int + 52 + commit.payload@.len();
        assert(old(reader).image().subrange(commit.offset as int,end)
            =~= published.durable@.subrange(commit.offset as int,end));
        assert(crate::frame_scan::authentic(
            old(reader).image(),commit.offset,commit.payload@,
            arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,limit,hash));
    }
    let frame = crate::hosted_mount_reply::reread_mount_journal_frame(
        reader, commit.offset, recovered.end, limit, hash, Ghost((commit.offset,commit.payload@)),
    )?;
    Ok(parse_written(frame.body.as_slice(),name,scheme,Some(predecessor),commit.outcome.root()))
}

}
