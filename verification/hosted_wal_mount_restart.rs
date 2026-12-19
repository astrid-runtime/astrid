use super::*;

verus! {

spec fn table_wal_object<D: Fn(&[u8], usize) -> Option<Vec<u8>>>(
    captured: Captured, records: Map<ObjectId, ObjectRecord>, scheme: root_wire::Scheme,
    limit: u64, decode: D,
) -> bool {
    exists|id: ObjectId| {
        let body = crate::recovered_record::encoding(scheme, id, records[id]);
        &&& #[trigger] records.contains_key(id)
        &&& body.len() <= limit
        &&& (captured.flags == 0 && body == captured.body@
            || captured.flags == 1 && captured.body.len() >= 8
                && captured.body@.take(8) == vstd::bytes::spec_u64_to_le_bytes(body.len() as u64)
                && exists|block: &[u8], expanded: Vec<u8>|
                    block@ == captured.body@.skip(8) && expanded@ == body
                    && #[trigger] decode.ensures((block, body.len() as usize), Some(expanded)))
    }
}
/// Confirm that an existing index entry names these exact canonical bytes
/// before replay skips appending the object.
#[verifier::spinoff_prover]
fn retained_arena_matches<M, H>(
    media: &M, loc: crate::ArenaLocation, canonical: &[u8], hash: H,
) -> (out: bool)
    where M: crate::positional_read::Media, H: Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
    requires hash.requires((crate::arena_frame::ARENA_MAGIC, canonical.len() as u64, canonical)),
    ensures out ==> arena_entry(loc, canonical@, media.image(), 0)
        && crate::arena_frame::hashed(hash, crate::arena_frame::ARENA_MAGIC, canonical@, loc.checksum),
{
    use crate::arena_frame as frame;
    if canonical.len() as u64 != loc.payload_len { return false; }
    let checksum = hash(frame::ARENA_MAGIC, loc.payload_len, canonical);
    if checksum.as_slice() != loc.checksum.as_slice() { return false; }
    let Some(size) = 52usize.checked_add(canonical.len()) else { return false; };
    let mut observed = Vec::new();
    if observed.try_reserve_exact(size).is_err() { return false; }
    observed.resize(size, 0u8);
    if crate::positional_read::exact(media, loc.offset, observed.as_mut_slice()).is_err() {
        return false;
    }
    let header = frame::header(frame::ARENA_MAGIC, frame::FRAME_VERSION, loc.payload_len, checksum);
    if &observed[..52] != header.as_slice() || &observed[52..] != canonical { return false; }
    proof {
        assert(checksum =~= loc.checksum);
        assert(observed@ == frame::header_bytes(
            frame::ARENA_MAGIC, frame::FRAME_VERSION, loc.payload_len, loc.checksum,
        ) + canonical@) by {
            assert(observed@.take(52) =~= header@);
            assert(observed@.skip(52) =~= canonical@);
            assert(observed@ =~= observed@.take(52) + observed@.skip(52));
        }
        assert(crate::arena_frame::hashed(hash, frame::ARENA_MAGIC, canonical@, loc.checksum));
    }
    true
}

#[verifier::spinoff_prover]
fn validate_scanned_mount_objects<D, I, M, H>(
    captures: &[Captured], records: &BTreeMap<ObjectId, ObjectRecord>,
    present: &BTreeMap<ObjectId, crate::ArenaLocation>, media: &M, arena_hash: H,
    scheme: root_wire::Scheme, limit: u64, decode: D, identify: I,
) -> (out: Option<(Vec<(ObjectId, Vec<u8>)>, Ghost<Set<ObjectId>>)>)
    where D: Fn(&[u8], usize) -> Option<Vec<u8>>, I: Fn(&ObjectRecord) -> ObjectId + Copy,
        M: crate::positional_read::Media, H: Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
    requires
        btree_map_inv(present),
        crate::closure_load::Preload(records).valid(),
        forall|bytes: &[u8]| #[trigger] arena_hash.requires((crate::arena_frame::ARENA_MAGIC, bytes.len() as u64, bytes)),
        forall|bytes: &[u8], size: usize| #[trigger] decode.requires((bytes, size)),
        forall|record: &ObjectRecord| #[trigger] identify.requires((record,)),
    ensures out matches Some((rows, reused)) ==> {
        &&& forall|id: ObjectId| #[trigger] reused@.contains(id) ==> records@.contains_key(id)
            && present@.contains_key(id) && arena_entry(present@[id],
                crate::recovered_record::encoding(scheme, id, records@[id]), media.image(), 0)
        &&& forall|i: int| 0 <= i < captures.len()
            ==> #[trigger] table_wal_object(captures@[i], records@, scheme, limit, decode)
        &&& forall|i: int, j: int| 0 <= i < j < rows.len()
            ==> (#[trigger] rows@[i].0) != (#[trigger] rows@[j].0)
        &&& forall|i: int| 0 <= i < rows.len() ==> {
            let row = #[trigger] rows@[i];
            records@.contains_key(row.0) && !present@.contains_key(row.0)
                && row.1@ == crate::recovered_record::encoding(scheme, row.0, records@[row.0])
        }
    },
{
    let mut seen = std::collections::BTreeSet::new();
    let ghost mut reused = Set::<ObjectId>::empty();
    let mut missing = Vec::<(ObjectId, Vec<u8>)>::new();
    let mut i = 0;
    while i < captures.len()
        invariant
            btree_map_inv(present), btree_set_inv(&seen),
            forall|id: ObjectId| #[trigger] reused.contains(id) ==> records@.contains_key(id)
                && present@.contains_key(id) && arena_entry(present@[id],
                    crate::recovered_record::encoding(scheme, id, records@[id]), media.image(), 0),
            forall|j: int, k: int| 0 <= j < k < missing.len()
                ==> (#[trigger] missing@[j].0) != (#[trigger] missing@[k].0),
            forall|j: int| 0 <= j < missing.len() ==> {
                let row = #[trigger] missing@[j];
                records@.contains_key(row.0) && seen@.contains(row.0) && !present@.contains_key(row.0)
                    && row.1@ == crate::recovered_record::encoding(scheme, row.0, records@[row.0])
            },
            i <= captures.len(), crate::closure_load::Preload(records).valid(),
            forall|bytes: &[u8]| #[trigger] arena_hash.requires((crate::arena_frame::ARENA_MAGIC, bytes.len() as u64, bytes)),
            forall|bytes: &[u8], size: usize| #[trigger] decode.requires((bytes, size)),
            forall|record: &ObjectRecord| #[trigger] identify.requires((record,)),
            forall|j: int| 0 <= j < i
                ==> #[trigger] table_wal_object(captures@[j], records@, scheme, limit, decode),
        decreases captures.len() - i,
    {
        let frame = &captures[i];
        let expanded;
        let bytes = match frame.flags {
            0 => frame.body.as_slice(),
            1 => {
                let (size, block) = storage::split(&frame.body)?;
                if size > limit { return None; }
                let size = usize::try_from(size).ok()?;
                expanded = decode(block, size)?;
                if expanded.len() != size { return None; }
                proof {
                    vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
                    assert(frame.body@.take(8) == vstd::bytes::spec_u64_to_le_bytes(size as u64));
                    assert(exists|b: &[u8], v: Vec<u8>|
                        b@ == frame.body@.skip(8) && v@ == expanded@
                        && #[trigger] decode.ensures((b, expanded.len()), Some(v)));
                }
                expanded.as_slice()
            },
            _ => return None,
        };
        if bytes.len() as u64 > limit { return None; }
        let (id, _) = crate::recovered_record::recover(bytes, scheme, identify).ok()?;
        let existing = records.get(&id)?;
        let canonical = crate::verified_record::encode(scheme, id, existing).ok()?;
        if canonical.as_slice() != bytes { return None; }
        assert(canonical@ =~= bytes@);
        assert(table_wal_object(captures@[i as int], records@, scheme, limit, decode));
        let ghost prior_seen = seen@;
        let ghost prior_missing = missing@;
        if seen.contains(&id) { return None; }
        assert(!prior_seen.contains(id));
        seen.insert(id);
        assert(seen@ == prior_seen.insert(id));
        if let Some(location) = present.get(&id) {
            if !retained_arena_matches(media, *location, canonical.as_slice(), arena_hash) {
                return None;
            }
            proof { reused = reused.insert(id); }
        } else {
            missing.push((id, canonical));
            proof {
                assert forall|j: int| 0 <= j < prior_missing.len()
                    implies (#[trigger] prior_missing[j]).0 != id by {
                    assert(prior_seen.contains(prior_missing[j].0));
                }
            }
        }
        i += 1;
    }
    Some((missing, Ghost(reused)))
}
/// The closure walk can expand a record only from the synchronized replay
/// batch or from an exact read of its retained arena location.
struct MountReplaySource<'a, M, H> {
    records: &'a BTreeMap<ObjectId, ObjectRecord>,
    fresh: &'a BTreeMap<ObjectId, crate::ArenaLocation>,
    present: &'a BTreeMap<ObjectId, crate::ArenaLocation>,
    retained: &'a M,
    scheme: root_wire::Scheme,
    hash: H,
    checked: Ghost<Set<ObjectId>>,
}

impl<M: crate::positional_read::Media, H: Fn([u8;8],u64,&[u8])->[u8;32]+Copy>
    Source<ObjectId> for MountReplaySource<'_, M, H>
{
    type Error = ObjectId;
    type View = (Map<ObjectId,ObjectRecord>,Map<ObjectId,crate::ArenaLocation>,
        Map<ObjectId,crate::ArenaLocation>, Seq<u8>, root_wire::Scheme);
    closed spec fn view_identity(&self) -> Self::View {
        (self.records@, self.fresh@, self.present@, self.retained.image(), self.scheme)
    }
    closed spec fn tracks_expansion(&self) -> bool { true }
    closed spec fn expanded(&self) -> Set<ObjectId> { self.checked@ }
    closed spec fn edges(&self) -> Map<ObjectId, Set<ObjectId>> {
        crate::closure_load::Preload(self.records).edges()
    }
    closed spec fn valid(&self) -> bool {
        &&& crate::closure_load::Preload(self.records).valid()
        &&& btree_map_inv(self.fresh)
        &&& btree_map_inv(self.present)
        &&& forall|bytes: &[u8]| #[trigger] self.hash.requires((
            crate::arena_frame::ARENA_MAGIC, bytes.len() as u64, bytes,
        ))
        &&& forall|id: ObjectId| #[trigger] self.checked@.contains(id)
            ==> self.records@.contains_key(id) && (self.fresh@.contains_key(id)
                || self.present@.contains_key(id) && arena_entry(self.present@[id],
                    crate::recovered_record::encoding(self.scheme, id, self.records@[id]),
                    self.retained.image(), 0))
    }
    closed spec fn failed(_graph: Map<ObjectId, Set<ObjectId>>, id: ObjectId, error: ObjectId) -> bool {
        error == id
    }
    closed spec fn commit(&self, _root: ObjectId) -> bool { true }
    closed spec fn root_failed(&self, _root: ObjectId, _error: ObjectId) -> bool { false }

    fn check_root(&mut self, _root: ObjectId) -> Result<(), ObjectId> { Ok(()) }

    fn expand(&mut self, id: ObjectId, stack: &mut Vec<crate::closure_walk::Work<ObjectId>>)
        -> (out: Result<(), ObjectId>)
    {
        let record = self.records.get(&id).ok_or(id)?;
        if !self.fresh.contains_key(&id) {
            let loc = self.present.get(&id).ok_or(id)?;
            let canonical = crate::verified_record::encode(self.scheme, id, record).map_err(|_| id)?;
            if !retained_arena_matches(self.retained, *loc, canonical.as_slice(), self.hash) {
                return Err(id);
            }
        }
        self.checked = Ghost(self.checked@.insert(id));
        crate::closure_walk::schedule(record.references(), stack);
        Ok(())
    }
}
/// Startup may sample the watermark only for the exact System root retained
/// by replay. This retains the row witness until the point read is checked.
struct ReplayedMountStartup {
    root: RootState,
    floor: crate::hosted_mount_generation::RecoveredMountFloor,
    row: Ghost<Seq<u8>>,
}

impl ReplayedMountStartup {
    spec fn valid(&self) -> bool {
        crate::mount_watermark_codec::decoded_mount_watermark(self.row@)
            == Some((self.floor.namespace,self.floor.sequence))
    }

    fn observe<H,E:Copy,Capture,Root,Read>(
        self, system: u64, capture: Capture, root: Root, read: Read, corrupt: E,
    ) -> (out: Result<crate::hosted_mount_generation::RecoveredMountFloor,E>)
        where Capture:FnOnce(u64)->Result<H,E>,
            Root:FnOnce(&H)->Option<RootState>,
            Read:FnOnce(&H,&[u8])->Result<Option<Vec<u8>>,E>,
        requires self.valid(), capture.requires((system,)),
            forall|header:&H| #[trigger] capture.ensures((system,),Ok(*header))
                ==> root.requires((header,)),
            forall|header:&H,key:&[u8]| key@==crate::hosted_mount_generation::mount_watermark_address()
                ==> #[trigger] read.requires((header,key)),
        ensures out matches Ok(floor) ==>
            floor.namespace==self.floor.namespace && floor.sequence==self.floor.sequence
            && exists|header:&H,key:&[u8],bytes:Vec<u8>|
                #[trigger] capture.ensures((system,),Ok(*header))
                && root.ensures((header,),Some(self.root))
                && key@==crate::hosted_mount_generation::mount_watermark_address()
                && #[trigger] read.ensures((header,key),Ok(Some(bytes))) && bytes@==self.row@,
    {
        crate::hosted_mount_generation::read_startup_mount_floor(
            system,self.root,self.floor,capture,root,read,corrupt,self.row,
        )
    }

    fn observe_installed<H,M,E:Copy,Pin,Decode,HeaderRoot,Read>(
        self, system:u64, acquired:Result<&BTreeMap<u64,(RootState,u64)>,E>,
        pin:Pin, decode:Decode, header_root:HeaderRoot, read:Read, corrupt:E,
    ) -> (out:Result<crate::hosted_mount_generation::RecoveredMountFloor,E>)
        where Pin:FnOnce(&u64)->M, Decode:FnOnce(u64,RootState,M)->Result<H,E>,
            HeaderRoot:FnOnce(&H)->Option<RootState>,
            Read:FnOnce(&H,&[u8])->Result<Option<Vec<u8>>,E>,
        requires self.valid(), obeys_cmp::<u64>(), obeys_cmp_concrete_eq::<u64>(),
            acquired matches Ok(installed) ==> btree_map_inv(installed)
                && installed@.get(system).is_some() && installed@[system].0==self.root,
            pin.requires((&system,)),
            forall|memo:M| #[trigger] pin.ensures((&system,),memo) ==> decode.requires((system,self.root,memo)),
            forall|memo:M,header:&H| #[trigger] decode.ensures((system,self.root,memo),Ok(*header))
                ==> header_root.requires((header,)),
            forall|header:&H,key:&[u8]| key@==crate::hosted_mount_generation::mount_watermark_address()
                ==> #[trigger] read.requires((header,key)),
        ensures acquired matches Err(e) ==> out==Err(e),
            out matches Ok(floor) ==> floor.namespace==self.floor.namespace && floor.sequence==self.floor.sequence
            && exists|memo:M,header:&H,key:&[u8],bytes:Vec<u8>|
                #[trigger] decode.ensures((system,self.root,memo),Ok(*header))
                && header_root.ensures((header,),Some(self.root))
                && key@==crate::hosted_mount_generation::mount_watermark_address()
                && #[trigger] read.ensures((header,key),Ok(Some(bytes))) && bytes@==self.row@,
    {
        let ghost expected=self.root;
        let selected=crate::root_transition::read_guarded(&system,acquired,
            |installed:&BTreeMap<u64,(RootState,u64)>,key:&u64| -> (root:Option<RootState>)
                requires btree_map_inv(installed), *key==system,
                    installed@.contains_key(system), installed@[system].0==expected,
                ensures root==Some(expected),
            {
                match crate::root_transition::published(installed,key) { Some(entry)=>Some(entry.0), None=>None }
            },
        )?;
        assert(selected==Some(self.root));
        let capture=|owner:u64| -> (result:Result<H,E>)
            requires owner==system,
            ensures result matches Ok(header) ==> exists|memo:M|
                #[trigger] decode.ensures((system,expected,memo),Ok(header)),
        {
            let sampled=|key:&u64| -> (selected_root:Result<Option<RootState>,E>)
                requires *key==system,
                ensures selected_root==Ok(Some(expected)),
            { Ok(selected) };
            assert(!sampled.ensures((&owner,),Ok(None)));
            assert forall|e:E| !#[trigger] sampled.ensures((&owner,),Err(e)) by {};
            let empty=|_:u64| -> (out:H) requires false { unreached() };
            let header=crate::root_capture::read(owner,pin,sampled,empty,decode);
            if let Ok(decoded)=&header {
                assert(exists|memo:M| #[trigger] decode.ensures((owner,expected,memo),Ok(*decoded))) by {
                    assert(crate::root_capture::captured(owner,pin,sampled,empty,decode,header));
                }
            }
            header
        };
        self.observe(system,capture,header_root,read,corrupt)
    }

}
/// Apply the single authenticated journal row if it is the exact prepared
/// mount transition. A conflicting recovered root leaves history untouched.
#[verifier::spinoff_prover]
fn fold_synced_mount_root<M:crate::positional_read::Media,H,F,D,I,A,Sum,Read,Open,K,Check,Journal>(
    stable: &SyncedWal<M>, prepared: &crate::root_transition::PreparedRoot<u64,RootState>,
    history: &mut BTreeMap<u64,(RootState,u64)>, records: &BTreeMap<ObjectId,ObjectRecord>,
    arena: &mut A, present: &BTreeMap<ObjectId, crate::ArenaLocation>, retained: &Read, arena_sum: Sum,
    journal: &mut Journal, caught: &mut std::collections::BTreeSet<u64>,
    journal_cursor: &mut u64, captured_end: u64,
    open_synced: Open, version: crate::ObjectFormatVersion, check: Check,
    namespace: u64, acknowledged: u64,
    system: u64, name: &[u8],
    prior: RootState, replacement: RootState, scheme: root_wire::Scheme,
    limit: u64, decode: D, identify: I,
    chunk_size: usize, hash: H, checksum: Ghost<spec_fn(Seq<u8>)->[u8;32]>,
    finish: F, digest: Ghost<spec_fn(Seq<u8>)->[u8;32]>,
) -> (out: Option<(bool, Ghost<(Seq<Captured>, Set<ObjectId>, Set<ObjectId>)>, BTreeMap<ObjectId,crate::ArenaLocation>, Option<A::Container>, (ObjectId,ObjectId,u64), Option<(RootState,ObjectId,ObjectId,u64)>, ReplayedMountStartup)>)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy, F:FnOnce(&[u8])->[u8;32],
        D: Fn(&[u8], usize) -> Option<Vec<u8>>, I: Fn(&ObjectRecord) -> ObjectId + Copy,
        A: crate::arena_frame::ReplayArena, Read: crate::positional_read::Media, Open: FnOnce(&A, &Option<A::Container>) -> Option<Read>,
        Sum: Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        Check: Fn(&[u8])->Option<K>+Copy,
        Journal: crate::folded_scan::Reader,
    requires
        *old(journal_cursor)<=captured_end, btree_set_inv(old(caught)),
        vstd::pervasive::obeys_clone_eq::<u64>(),
        forall|key: &[u8]| #[trigger] check.requires((key,)),
        forall|arena: &A, container: &Option<A::Container>|
            #[trigger] open_synced.requires((arena,container)),
        forall|arena: &A, container: &Option<A::Container>, media: Read|
            #[trigger] open_synced.ensures((arena,container),Some(media)) ==>
                media.target()==arena.target() && media.image()==arena.image(),
        obeys_cmp::<Vec<u8>>(), vstd::laws_cmp::obeys_cmp_deep_eq::<Vec<u8>>(),
        btree_map_inv(present),
        retained.target() == old(arena).target(), retained.image() == old(arena).stable(),
        old(arena).image().len() <= u64::MAX, old(arena).target() != stable.media.target(),
        forall|n: u64, b: &[u8]| #[trigger] arena_sum.requires((crate::arena_frame::ARENA_MAGIC,n,b)),
        forall|bytes: &[u8], size: usize| #[trigger] decode.requires((bytes, size)),
        forall|record: &ObjectRecord| #[trigger] identify.requires((record,)),
        btree_map_inv(old(history)), obeys_cmp::<u64>(), obeys_cmp_concrete_eq::<u64>(),
        crate::closure_load::Preload(records).valid(), name.len()<u64::MAX,
        prepared.binding().0==system, prepared.binding().1==Some(prior), prepared.binding().2==replacement,
        prepared.binding().3@==crate::journal_transition::wire(name@,scheme,Some(prior),replacement),
        forall|m:[u8;8],n:u64,p:&[u8]| #[trigger] hash.requires((m,n,p)),
        forall|p:&[u8],v:[u8;32]| #[trigger] hash.ensures((physical::MAGIC,p.len() as u64,p),v)
            ==> v==(checksum@)(p@),
        forall|p:&[u8]| #[trigger] finish.requires((p,)),
        forall|p:&[u8],v:[u8;32]| #[trigger] finish.ensures((p,),v) ==> v==(digest@)(p@),
    ensures
        btree_map_inv(final(history)), btree_set_inv(final(caught)),
        final(journal).frames()==old(journal).frames(),
        *old(journal_cursor)<=*final(journal_cursor)<=captured_end,
        out matches Some((_, _, successor_index, _, (_,_,historical_sequence), Some((successor,state,head,sequence)), startup)) ==> {
            let needle = prepared.binding().3@;
            let frames = old(journal).frames();
            &&& final(history)@ == old(history)@
            &&& old(history)@.get(system) matches Some(entry)
                && entry.0==successor && successor.generation.value()>replacement.generation.value()
            &&& sequence >= historical_sequence
            &&& startup.floor.namespace==namespace && startup.floor.sequence==sequence
            &&& startup.root==successor
            &&& replayed_header_record(successor.commit, records@, successor_index@, present@, scheme, final(arena).image())
            &&& crate::header_graph::state_edge(records@[successor.commit]) matches Some(edge)
                && edge.fields() == (b"state"@,state,crate::ReferenceKind::Owns)
            &&& crate::header_graph::kv_edge(records@[state]) matches Some(edge)
                && edge.fields() == (b"kv"@,head,crate::ReferenceKind::Owns)
            &&& exists|path: Seq<u64>, at: u64|
                #[trigger] crate::folded_scan::skipped(frames,path,*old(journal_cursor),at,needle)
                && frames.contains_key(at) && frames[at]==needle
                && *final(journal_cursor)==at as int+crate::arena_frame::WIDTH+needle.len()
        },
        final(arena).target() == old(arena).target(),
        out matches Some((_, _, index, container, (state, head, sequence), historical, startup)) ==> {
            &&& match container {
                None => final(arena).stable() == final(arena).image(),
                Some(handle) => (handle.container_id(), handle.region_id()) == final(arena).target()
                    && handle.durable_image() == final(arena).image(),
            }
            &&& acknowledged <= sequence
            &&& startup.floor.namespace==namespace && startup.floor.sequence>=acknowledged
            &&& startup.valid()
            &&& final(history)@.get(system) matches Some(entry) && entry.0==startup.root
            &&& historical.is_none() ==> startup.floor.sequence==sequence && startup.root==replacement
            &&& historical.is_none() ==> (final(history)@.get(system) matches Some(entry) && entry.0 == replacement)
            &&& crate::header_graph::state_edge(records@[replacement.commit]) matches Some(edge)
                && edge.fields() == (b"state"@,state,crate::ReferenceKind::Owns)
            &&& crate::header_graph::kv_edge(records@[state]) matches Some(edge)
                && edge.fields() == (b"kv"@,head,crate::ReferenceKind::Owns)
            &&& replayed_header_record(replacement.commit, records@, index@, present@, scheme, final(arena).image())
            &&& replayed_header_record(state, records@, index@, present@, scheme, final(arena).image())
            &&& replayed_header_record(head, records@, index@, present@, scheme, final(arena).image())
            &&& forall|id: ObjectId| #[trigger] index@.contains_key(id) ==> records@.contains_key(id)
                && !present@.contains_key(id) && arena_entry(index@[id],
                    crate::recovered_record::encoding(scheme, id, records@[id]),
                    final(arena).image(), old(arena).image().len())
        },
        final(history)@ == if (out matches Some((true, _, _, _, _, None, _))) {
            old(history)@.insert(system,(replacement,stable.descriptor.offset))
        } else { old(history)@ },
        (out matches Some((true, _, _, _, _, None, _))) ==> (old(history)@.get(system) matches Some(entry) && entry.0==prior),
        (out matches Some((false, _, _, _, _, None, _))) ==> (old(history)@.get(system) matches Some(entry) && entry.0==replacement),
        out matches Some((_, evidence, _, _, _, _, _)) ==> {
            &&& forall|i: int| 0 <= i < evidence@.0.len()
                ==> #[trigger] table_wal_object(evidence@.0[i], records@, scheme, limit, decode)
            &&& forall|id: ObjectId| #[trigger] evidence@.1.contains(id) ==> records@.contains_key(id)
                && present@.contains_key(id) && arena_entry(present@[id],
                    crate::recovered_record::encoding(scheme, id, records@[id]), old(arena).stable(), 0)
        },
        out matches Some((_, evidence, index, _, _, _, _)) ==> {
            &&& crate::closure_walk::closed(replacement.commit, Set::empty(),
                crate::closure_load::Preload(records).edges(), evidence@.2)
            &&& forall|id: ObjectId| #[trigger] evidence@.2.contains(id)
                ==> records@.contains_key(id) && (index@.contains_key(id)
                    || present@.contains_key(id) && arena_entry(present@[id],
                        crate::recovered_record::encoding(scheme, id, records@[id]), old(arena).stable(), 0))
        },
{
    let (_, body, objects) = scan_synced_wal(stable,chunk_size,hash,checksum,finish,digest)?;
    if body.as_slice() != prepared.journal().as_slice() { return None; }
    let (missing, reused) = validate_scanned_mount_objects(objects.as_slice(), records, present, retained, arena_sum, scheme, limit, decode, identify)?;
    let (index, flush) = append_fresh_arena(arena, missing.as_slice(), arena_sum).ok()?;
    let container = crate::arena_frame::finish_replayed(arena, flush).ok()?;
    assert(body@ =~= prepared.binding().3@);
    let record = crate::hosted_acknowledged_root::parse_written(
        body.as_slice(),name,scheme,Some(prior),replacement,
    );
    let descriptor = stable.descriptor;
    let bound = crate::wal_root_history::BoundJournal::bind(
        record.principal.as_slice(), record.expected, record.replacement, descriptor.offset,
        |encoded: &[u8]| -> (out: Option<u64>)
            ensures encoded@ == name@ ==> out==Some(system),
        { Some(system) },
        |_: &u64| -> (out: Vec<u8>) ensures out@==name@,
        {
            let mut canonical = Vec::new();
            canonical.extend_from_slice(name);
            assert(canonical@ =~= name@);
            canonical
        },
    )?;
    let mut source = MountReplaySource {
        records, fresh: &index, present, retained, scheme, hash: arena_sum, checked: Ghost(Set::empty()),
    };
    let ghost initial_view = source.view_identity();
    let known = std::collections::BTreeSet::new();
    let ghost original_cursor = *journal_cursor;
    let ghost original_frames = journal.frames();
    let historical = bound.historical(history,caught,journal,journal_cursor,captured_end,scheme).ok()?;
    proof {
        if historical {
            let needle = prepared.binding().3@;
            assert(exists|at: u64| #[trigger] original_frames.contains_key(at)
                && original_frames[at] == needle && original_cursor <= at
                && *journal_cursor == at as int + crate::arena_frame::WIDTH + needle.len());
        }
    }
    let Ok((seen, validated)) = bound.validate_replay(&mut source,&known,historical)
        else { return None; };
    proof {
        assert(known@ == Set::<ObjectId>::empty());
        assert(source.view_identity() == initial_view);
        assert(source.checked@ =~= seen@);
    }
    let reopened = open_synced(arena, &container)?;
    let mut candidate = BTreeMap::new();
    candidate.insert(system, (replacement, descriptor.offset));
    let selected = read_replayed_mount_head(
        &candidate, system, replacement, &index, present, records, &reopened, version, scheme, arena_sum,
    )?;
    let (sequence,row) = read_replayed_mount_watermark(
        selected.1, &index, present, records, &reopened, version, scheme, arena_sum,
        check, namespace, acknowledged,
    )?;
    let projection = (selected.0, selected.1, sequence);
    let Some(validated) = validated else {
        let successor = history.get(&system)?.0;
        let (state, head, effective, effective_row) = read_successor_mount_watermark(
            history, system, successor, &index, present, records, &reopened,
            version, scheme, arena_sum, check, namespace, sequence,
        )?;
        return Some((false, Ghost((objects@, reused@, seen@)), index, container,
            projection, Some((successor,state,head,effective)),
            ReplayedMountStartup { root:successor, floor:crate::hosted_mount_generation::RecoveredMountFloor { namespace, sequence:effective }, row:effective_row }));

    };
    let startup = ReplayedMountStartup { root:replacement, floor:crate::hosted_mount_generation::RecoveredMountFloor { namespace,sequence }, row };
    match validated.fold(history,scheme)? {
        crate::wal_root_history::Decision::Applied(_) => Some((true, Ghost((objects@, reused@, seen@)), index, container, projection, None, startup)),
        crate::wal_root_history::Decision::AlreadyPublished => Some((false, Ghost((objects@, reused@, seen@)), index, container, projection, None, startup)),
        crate::wal_root_history::Decision::Conflict(_) => None,
    }
}
/// Select the recovered System root from the folded history and reload its
/// header graph from the synchronized arena used by replay.
#[verifier::spinoff_prover]
fn read_replayed_mount_head<M, H>(
    history: &BTreeMap<u64,(RootState,u64)>, system: u64, expected: RootState,
    fresh: &BTreeMap<ObjectId,crate::ArenaLocation>,
    retained: &BTreeMap<ObjectId,crate::ArenaLocation>,
    records: &BTreeMap<ObjectId,ObjectRecord>, media: &M,
    version: crate::ObjectFormatVersion, scheme: root_wire::Scheme, hash: H,
) -> (out: Option<(ObjectId,ObjectId)>)
    where M: crate::positional_read::Media, H: Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
    requires btree_map_inv(history), btree_map_inv(fresh), btree_map_inv(retained),
        crate::closure_load::Preload(records).valid(),
        obeys_cmp::<u64>(), obeys_cmp_concrete_eq::<u64>(),
        forall|n: u64, bytes: &[u8]| #[trigger] hash.requires((crate::arena_frame::ARENA_MAGIC,n,bytes)),
    ensures out matches Some((state, head)) ==> {
        &&& history@.get(system) matches Some(entry) && entry.0 == expected
        &&& crate::header_graph::state_edge(records@[expected.commit])
            matches Some(edge) && edge.fields() == (b"state"@,state,crate::ReferenceKind::Owns)
        &&& crate::header_graph::kv_edge(records@[state])
            matches Some(edge) && edge.fields() == (b"kv"@,head,crate::ReferenceKind::Owns)
        &&& replayed_header_record(expected.commit, records@, fresh@, retained@, scheme, media.image())
        &&& replayed_header_record(state, records@, fresh@, retained@, scheme, media.image())
        &&& replayed_header_record(head, records@, fresh@, retained@, scheme, media.image())
    },
{
    let selected = history.get(&system)?.0;
    if !selected.same(expected) { return None; }
    let load = |_: &u64, id: ObjectId| -> (out: Result<std::sync::Arc<ObjectRecord>, ()>)
        ensures out matches Ok(record) ==> record.same_contents(&records@[id])
            && replayed_header_record(id, records@, fresh@, retained@, scheme, media.image()),
    {
        let record = records.get(&id).ok_or(())?;
        let location = match fresh.get(&id) {
            Some(location) => location,
            None => retained.get(&id).ok_or(())?,
        };
        let canonical = crate::verified_record::encode(scheme, id, record)?;
        if !retained_arena_matches(media, *location, canonical.as_slice(), hash) { return Err(()); }
        Ok(std::sync::Arc::new(record.owned_record()))
    };
    let (graph, head) = crate::header_graph::read_kv(&system, selected, version, load).ok()?;
    let head = head?;
    let _component = load(&system, head).ok()?;
    proof {
        use crate::header_graph::{self, KV, STATE};
        use crate::hosted_kv_root_publication::same_selected_reference;
        assert(load.ensures((&system,expected.commit),Ok(graph.commit)));
        assert(load.ensures((&system,graph.state_id),Ok(graph.state)));
        same_selected_reference(graph.commit.contents().3, records@[expected.commit].contents().3,
            STATE@, 0, graph.commit.contents().3.len() as int);
        same_selected_reference(graph.state.contents().3, records@[graph.state_id].contents().3,
            KV@, 0, graph.state.contents().3.len() as int);
        assert(header_graph::state_edge(records@[expected.commit]) matches Some(edge)
            && edge.fields() == (STATE@, graph.state_id, crate::ReferenceKind::Owns));
        assert(header_graph::kv_edge(records@[graph.state_id]) matches Some(edge)
            && edge.fields() == (KV@, head, crate::ReferenceKind::Owns));
    }
    Some((graph.state_id, head))
}

spec fn replayed_header_record(
    id: ObjectId, records: Map<ObjectId,ObjectRecord>,
    fresh: Map<ObjectId,crate::ArenaLocation>, retained: Map<ObjectId,crate::ArenaLocation>,
    scheme: root_wire::Scheme, image: Seq<u8>,
) -> bool {
    let raw = crate::recovered_record::encoding(scheme, id, records[id]);
    &&& records.contains_key(id)
    &&& if fresh.contains_key(id) {
        arena_entry(fresh[id], raw, image, 0)
    } else {
        retained.contains_key(id) && arena_entry(retained[id], raw, image, 0)
    }
}
/// Read the watermark written by the exact replayed update. A reservation
/// writes one inline delta row at the System mount-watermark address.
#[verifier::spinoff_prover]
fn read_replayed_mount_watermark<M,H,K,Check>(
    head: ObjectId, fresh: &BTreeMap<ObjectId,crate::ArenaLocation>,
    retained: &BTreeMap<ObjectId,crate::ArenaLocation>,
    records: &BTreeMap<ObjectId,ObjectRecord>, media: &M,
    version: crate::ObjectFormatVersion, scheme: root_wire::Scheme, hash: H, check: Check,
    namespace: u64, acknowledged: u64,
) -> (out: Option<(u64,Ghost<Seq<u8>>)>)
    where M: crate::positional_read::Media, H: Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        Check: Fn(&[u8])->Option<K>+Copy,
    requires btree_map_inv(fresh), btree_map_inv(retained),
        crate::closure_load::Preload(records).valid(),
        forall|key: &[u8]| #[trigger] check.requires((key,)),
        forall|n: u64, bytes: &[u8]| #[trigger] hash.requires((crate::arena_frame::ARENA_MAGIC,n,bytes)),
    ensures out matches Some((sequence,row)) ==> {
        &&& acknowledged <= sequence
        &&& replayed_header_record(head, records@, fresh@, retained@, scheme, media.image())
        &&& exists|record: ObjectRecord, decoded: crate::delta_chain::Head|
            #[trigger] crate::projection_record::valid(
                &record, version, crate::projection_record::ROOT_LABEL, check, Ok(decoded),
            ) && record.same_contents(&records@[head])
            && match decoded {
                crate::delta_chain::Head::Delta { mutations, .. } =>
                    mutations.len()==1
                    && mutations@[0].key@==crate::hosted_mount_generation::mount_watermark_address()
                    && (mutations@[0].value matches Some(crate::checkpoint_value::ValueSlot::Inline(bytes))
                        && bytes@ == row@
                        && crate::mount_watermark_codec::decoded_mount_watermark(row@)==Some((namespace,sequence))),
                _ => false,
            }
    },
{
    let load = |_: &(), id: ObjectId| -> (out: Result<ObjectRecord, ()>)
        ensures out matches Ok(record) ==> record.same_contents(&records@[id])
            && replayed_header_record(id, records@, fresh@, retained@, scheme, media.image()),
    {
        let record = records.get(&id).ok_or(())?;
        let location = match fresh.get(&id) {
            Some(location) => location,
            None => retained.get(&id).ok_or(())?,
        };
        let canonical = crate::verified_record::encode(scheme, id, record)?;
        if !retained_arena_matches(media, *location, canonical.as_slice(), hash) { return Err(()); }
        Ok(record.owned_record())
    };
    let decoded = crate::projection_record::read_owned_at(
        &(), head, version, crate::projection_record::ROOT_LABEL, load, check,
    ).ok()?;
    let ghost selected = decoded;
    let crate::delta_chain::Head::Delta { mutations, .. } = decoded else { return None; };
    if mutations.len() != 1 { return None; }
    let address = crate::encoding::composite(b"system:control:mount-watermark", b"sequence-v1");
    let row = &mutations[0];
    if row.key.as_slice() != address.as_slice() { return None; }
    let Some(crate::checkpoint_value::ValueSlot::Inline(bytes)) = &row.value else { return None; };
    let (recovered_namespace, sequence) = crate::mount_watermark_codec::read_mount_watermark_bytes(bytes.as_slice())?;
    if recovered_namespace != namespace || sequence < acknowledged { return None; }
    assert(address@ == crate::hosted_mount_generation::mount_watermark_address());
    assert(row.key@ =~= address@);
    proof {
        let record = choose|record: ObjectRecord| #[trigger] load.ensures((&(),head),Ok(record))
            && crate::projection_record::valid(
                &record, version, crate::projection_record::ROOT_LABEL, check, Ok(selected),
            );
        assert(load.ensures((&(),head),Ok(record)));
        assert(crate::projection_record::valid(
            &record, version, crate::projection_record::ROOT_LABEL, check, Ok(selected),
        ));
    }
    Some((sequence,Ghost(bytes@)))
}

/// Resolve the latest watermark using newest-first delta precedence and
/// the checkpoint reached by that same component's predecessor chain.
#[verifier::spinoff_prover]
fn read_effective_replay_watermark<Read, Page>(
    system: u64, head: ObjectId, read: Read, page: Page, namespace: u64, floor: u64,
) -> (out: Option<(u64,Ghost<(Option<ObjectId>,Seq<crate::delta_chain::Step>,Option<ObjectId>,Seq<u8>)>)>)
    where Read: Fn(&u64,ObjectId)->Result<crate::delta_chain::Head,()>+Copy,
        Page: Fn((),ObjectId)->Result<((),crate::checkpoint_descent::Loaded),()>,
    requires obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
        obeys_cmp::<Vec<u8>>(), vstd::laws_cmp::obeys_cmp_deep_eq::<Vec<u8>>(),
        forall|owner: &u64,id: ObjectId| #[trigger] read.requires((owner,id)),
        forall|state: (),id: ObjectId| #[trigger] page.requires((state,id)),
    ensures out matches Some((sequence,witness)) ==> {
        let (tree,steps,end,bytes) = witness@;
        let key = crate::hosted_mount_generation::mount_watermark_address();
        let updates = crate::checkpoint_fold::chain_slots(steps);
        &&& floor <= sequence
        &&& crate::mount_watermark_codec::decoded_mount_watermark(bytes)==Some((namespace,sequence))
        &&& exists|owner: &u64| *owner==system
            && #[trigger] crate::checkpoint_fold::follows(owner,Some(head),steps,end,read)
            && crate::checkpoint_fold::ends_at(owner,steps,end,tree,read)
        &&& if updates.contains_key(key) {
            updates[key]==Some(Ok(bytes))
        } else {
            tree matches Some(root) && exists|value:Vec<u8>| value@==bytes
                && #[trigger] crate::checkpoint_descent::finished((),root,key,page,
                    Ok(Some(crate::checkpoint_value::ValueSlot::Inline(value))))
        }
    },
{
    use crate::checkpoint_value::ValueSlot;
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    let chain = crate::delta_chain::walk(&system,head,read).ok()?;
    let depth = u64::try_from(chain.newest_first.len()).ok()?;
    let updates = crate::checkpoint_fold::collect(&system,Some(head),chain.tree,depth,read).ok()?;
    let address = crate::encoding::composite(b"system:control:mount-watermark",b"sequence-v1");
    assert(address@==crate::hosted_mount_generation::mount_watermark_address());
    let slot;
    let overlay = updates.get(&address);
    let selected = match overlay {
        Some(row) => row.as_ref(),
        None => {
            slot = crate::checkpoint_descent::lookup((),chain.tree,address.as_slice(),page).ok()?;
            slot.as_ref()
        },
    };
    let Some(ValueSlot::Inline(bytes)) = selected else { return None; };
    let (observed, sequence) = crate::mount_watermark_codec::read_mount_watermark_bytes(bytes.as_slice())?;
    if observed != namespace || sequence < floor { return None; }
    let ghost (steps,end) = choose|steps:Seq<crate::delta_chain::Step>,end:Option<ObjectId>|
        #[trigger] crate::checkpoint_fold::follows(&system,Some(head),steps,end,read)
        && crate::checkpoint_fold::ends_at(&system,steps,end,chain.tree,read)
        && steps.len()==depth && updates.deep_view()==crate::checkpoint_fold::chain_slots(steps);
    proof {
        vstd::std_specs::btree::lemma_btree_map_deepview_dom(updates);
        assert(address.deep_view() =~= address@);
        let key = address@;
        let folded = crate::checkpoint_fold::chain_slots(steps);
        assert(updates.deep_view() == folded);
        if let Some(row) = overlay {
            assert(row matches Some(ValueSlot::Inline(data)) && data@ == bytes@);
            if let Some(value) = row {
                value.view_matches_slot();
            }
            assert(updates.deep_view()[key]==Some(Ok(bytes@)));
        } else {
            assert(!folded.contains_key(key));
            assert(chain.tree.is_some());
            assert(slot matches Some(ValueSlot::Inline(data)) && data@==bytes@);
        }
    }
    Some((sequence,Ghost((chain.tree,steps,end,bytes@))))
}

/// Read the selected successor rather than returning the historical
/// reservation as the live mount allocator floor.
#[verifier::spinoff_prover]
fn read_successor_mount_watermark<M,H,K,Check>(
    history: &BTreeMap<u64,(RootState,u64)>, system: u64, successor: RootState,
    fresh: &BTreeMap<ObjectId,crate::ArenaLocation>,
    retained: &BTreeMap<ObjectId,crate::ArenaLocation>,
    records: &BTreeMap<ObjectId,ObjectRecord>, media: &M,
    version: crate::ObjectFormatVersion, scheme: root_wire::Scheme, hash: H, check: Check,
    namespace: u64, floor: u64,
) -> (out: Option<(ObjectId,ObjectId,u64,Ghost<Seq<u8>>)>)
    where M: crate::positional_read::Media, H: Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        Check: Fn(&[u8])->Option<K>+Copy,
    requires btree_map_inv(history), btree_map_inv(fresh), btree_map_inv(retained),
        crate::closure_load::Preload(records).valid(),
        obeys_cmp::<u64>(), obeys_cmp_concrete_eq::<u64>(),
        obeys_cmp::<Vec<u8>>(), vstd::laws_cmp::obeys_cmp_deep_eq::<Vec<u8>>(),
        forall|key: &[u8]| #[trigger] check.requires((key,)),
        forall|n: u64, bytes: &[u8]| #[trigger] hash.requires((crate::arena_frame::ARENA_MAGIC,n,bytes)),
    ensures out matches Some((state,head,sequence,row)) ==> {
        &&& sequence>=floor
        &&& crate::mount_watermark_codec::decoded_mount_watermark(row@)==Some((namespace,sequence))
        &&& history@.get(system) matches Some(entry) && entry.0==successor
        &&& replayed_header_record(successor.commit,records@,fresh@,retained@,scheme,media.image())
        &&& crate::header_graph::state_edge(records@[successor.commit])
            matches Some(edge) && edge.fields()==(b"state"@,state,crate::ReferenceKind::Owns)
        &&& crate::header_graph::kv_edge(records@[state])
            matches Some(edge) && edge.fields()==(b"kv"@,head,crate::ReferenceKind::Owns)
    },
{
    let (state,head) = read_replayed_mount_head(
        history,system,successor,fresh,retained,records,media,version,scheme,hash,
    )?;
    let load = |_: &u64,id:ObjectId| -> (out: Result<ObjectRecord,()>)
        ensures out matches Ok(record) ==> record.same_contents(&records@[id])
            && replayed_header_record(id,records@,fresh@,retained@,scheme,media.image()),
    {
        let record=records.get(&id).ok_or(())?;
        let location=match fresh.get(&id) {
            Some(location)=>location,
            None=>retained.get(&id).ok_or(())?,
        };
        let canonical=crate::verified_record::encode(scheme,id,record)?;
        if !retained_arena_matches(media,*location,canonical.as_slice(),hash) {return Err(());}
        Ok(record.owned_record())
    };
    let read=|owner:&u64,id:ObjectId| -> Result<crate::delta_chain::Head,()> {
        crate::projection_record::read_owned_at(
            owner,id,version,crate::projection_record::ROOT_LABEL,load,check,
        ).map_err(|_| ())
    };
    let validate=|key:&[u8]| -> Result<(),()> { check(key).map(|_| ()).ok_or(()) };
    let page=|_:(),id:ObjectId| -> Result<((),crate::checkpoint_descent::Loaded),()> {
        let record=load(&system,id)?;
        let handle=crate::checkpoint_record::read(id,&record,version,validate).map_err(|_| ())?;
        Ok(((),handle))
    };
    let (sequence,witness) = read_effective_replay_watermark(system,head,read,page,namespace,floor)?;
    Some((state,head,sequence,Ghost(witness@.3)))
}

enum RecoveryError<E,A,C> { Arena(ArenaError<A>), Compression(usize,E), References(usize), Closure(crate::frontier::JournalFlush<C>,crate::closure_walk::Failure<ObjectId,ObjectId>) }

spec fn codec_failure<E,D:Fn(&[u8],usize)->Result<Vec<u8>,E>>(block:Seq<u8>,size:usize,decode:D,error:E) -> bool {
    exists|b:&[u8]| b@==block && #[trigger] decode.ensures((b,size),Err(error))
}

proof fn same_children(a:Seq<crate::ObjectReference>,b:Seq<crate::ObjectReference>)
    requires a.len()==b.len(),forall|i:int| 0<=i<a.len() ==> #[trigger] a[i].fields()==b[i].fields(),
    ensures crate::closure_walk::children(a)==crate::closure_walk::children(b),
    decreases a.len(),
{
    if a.len()>0 {
        assert(a[0].fields()==b[0].fields());
        assert forall|i:int| 0<=i<a.skip(1).len() implies #[trigger] a.skip(1)[i].fields()==b.skip(1)[i].fields() by {
            assert(a.skip(1)[i]==a[i+1] && b.skip(1)[i]==b[i+1]);
        }
        same_children(a.skip(1),b.skip(1));
    }
}

/// Reconstruct the freshly declared part of the object table from the bodies
/// captured during stable WAL readback. Name each entry from its decoded fields.
#[verifier::spinoff_prover]
#[verifier::rlimit(35)]
#[verifier::loop_isolation(false)]
fn recover_closure<M:crate::positional_read::Media,E,D,H,A:crate::arena_frame::ReplayArena,F:Fn([u8;8],u64,&[u8])->[u8;32]+Copy>(
    p:&Publication<M>,Ghost(graph):Ghost<&crate::hosted_kv_root_publication::Graph<Vec<u8>>>,
    version:crate::ObjectFormatVersion,scheme:root_wire::Scheme,limit:u64,compression:Ghost<spec_fn(Seq<u8>)->Seq<u8>>,
    decode:D,hash:H,arena:&mut A,checksum:F)
    -> (out:Result<(BTreeMap<ObjectId,ObjectRecord>,ArenaReceipt<A::Container>),RecoveryError<E,A::Error,A::Container>>)
    where D:Fn(&[u8],usize)->Result<Vec<u8>,E>,H:Fn(&ObjectRecord)->[u8;32]+Copy,
    requires old(arena).image().len()<=u64::MAX,old(arena).target()!=p.wal_target@,
        ordered(p.rows@,p.rows@.len()),
        forall|n:u64,b:&[u8]| #[trigger] checksum.requires((crate::arena_frame::ARENA_MAGIC,n,b)),
        p.journal.replacement==graph.selected.binding().2,
        graph.links(graph.selected.binding().0,graph.selected.binding().1,graph.records@[graph.component],version),
        crate::hosted_kv_root_publication::canonical_rows(graph,p.rows@,scheme),
        p.group.objects.len()==p.rows@.len(),
        obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        scheme.algorithm@!=seq![0u8,0u8],scheme.construction@!=seq![0u8,0u8],
        forall|i:int| 0<=i<p.rows@.len() ==> #[trigger] bound(p.group.objects@[i],p.rows@[i].0,p.rows@[i].1@,scheme,limit,compression@,p.group.media.image()),
        forall|id:ObjectId| #[trigger] graph.records@.contains_key(id) ==> ObjectRecord::labels_ordered(graph.records@[id].contents().3),
        forall|r:&ObjectRecord| #[trigger] hash.requires((r,)),
        forall|k:ObjectId,r:&ObjectRecord,d:[u8;32]| #[trigger] graph.records@.contains_key(k) &&
            crate::hosted_record_roundtrip::same_fields(*r,graph.records@[k]) && #[trigger] hash.ensures((r,),d) ==> d@==k.digest(),
        forall|b:&[u8],n:usize| #[trigger] decode.requires((b,n)),
        forall|i:int,b:&[u8],v:Vec<u8>| 0<=i<p.rows@.len() && b@==(compression@)(p.rows@[i].1@) &&
            #[trigger] decode.ensures((b,p.rows@[i].1.len()),Ok(v)) ==> v@==p.rows@[i].1@,
    ensures final(arena).target()==old(arena).target(),
        out matches Err(RecoveryError::Arena(ArenaError::Sync(e))) ==> A::sync_failed(old(arena).target(),e),
        ((out matches Ok((_,r)) && r.flush is StableFile) || (out matches Err(RecoveryError::Closure(crate::frontier::JournalFlush::StableFile,_)))) ==> final(arena).stable()==final(arena).image(),
        out matches Ok((t,receipt)) ==> receipt.covers(graph.records@,scheme,limit,checksum) &&
        receipt.target@==final(arena).target() && receipt.image@==final(arena).image() && receipt.start@==old(arena).image().len() &&
        final(arena).image().take(old(arena).image().len() as int)==old(arena).image() &&
        crate::closure_walk::closed(p.journal.replacement.commit,Set::empty(),
            crate::hosted_kv_root_publication::owning_edges(t@),t@.dom()) &&
        (exists|rank:Map<ObjectId,nat>| rank.dom()==t@.dom() && #[trigger] crate::closure_walk::ranked(
            crate::hosted_kv_root_publication::owning_edges(t@),Set::empty(),rank)) &&
        t@.dom()==graph.records@.dom() &&
        forall|k:ObjectId| #[trigger] t@.contains_key(k) ==> crate::hosted_record_roundtrip::same_fields(t@[k],graph.records@[k]),
        ((out matches Err(RecoveryError::References(_))) || (out matches Err(RecoveryError::Compression(_,_)))) ==> final(arena).image()==old(arena).image(),
        out matches Err(RecoveryError::Closure(_,_)) ==> final(arena).image().take(old(arena).image().len() as int)==old(arena).image() &&
            forall|i:int| 0<=i<p.rows@.len() ==> #[trigger] arena_contains(p.rows@[i].1@,final(arena).image(),old(arena).image().len()),
        out matches Err(RecoveryError::Arena(ArenaError::Append(crate::arena_frame::BatchError::Write(e)))) ==> A::write_failed(old(arena).target(),e),
        out matches Err(RecoveryError::Arena(ArenaError::Append(crate::arena_frame::BatchError::Seek(e)))) ==> old(arena).seek_failed(e) && final(arena).image()==old(arena).image(),
        out matches Err(RecoveryError::Arena(ArenaError::Append(crate::arena_frame::BatchError::Overflow))) ==> final(arena).image()==old(arena).image() &&
            (raw_extent(p.rows@,p.rows@.len())>isize::MAX || old(arena).image().len()+raw_extent(p.rows@,p.rows@.len())>u64::MAX),
        out matches Err(RecoveryError::Closure(_,crate::closure_walk::Failure::Source(k,e))) ==> k==e && !graph.records@.contains_key(k),
        out matches Err(RecoveryError::Closure(_,crate::closure_walk::Failure::Cycle(k))) ==> crate::closure_walk::reaches(
            graph.records@.map_values(|r:ObjectRecord| crate::closure_walk::children(r.contents().3)),Set::empty(),k,k),
        !(out matches Err(RecoveryError::Closure(_,crate::closure_walk::Failure::Root(_)))),
        out matches Err(RecoveryError::References(i)) ==> i<p.rows@.len() && graph.records@[p.rows@[i as int].0].contents().3.len()>0,
        out matches Err(RecoveryError::Compression(i,e)) ==> i<p.rows@.len() && p.group.objects@[i as int].flags==1 &&
            codec_failure((compression@)(p.rows@[i as int].1@),p.rows@[i as int].1.len(),decode,e),
{
    let mut table=BTreeMap::new();
    let mut payloads:Vec<(ObjectId,Vec<u8>)>=Vec::new();
    let mut i=0;
    while i<p.group.objects.len()
        invariant i<=p.rows@.len(),btree_map_inv(&table),payloads.len()==i,
            forall|j:int| 0<=j<i ==> (#[trigger] payloads@[j]).0==p.rows@[j].0 && payloads@[j].1@==p.rows@[j].1@,
            forall|k:ObjectId| #[trigger] table@.contains_key(k) ==> graph.records@.contains_key(k) &&
                crate::hosted_record_roundtrip::same_fields(table@[k],graph.records@[k]),
            forall|j:int| 0<=j<i ==> table@.contains_key(#[trigger] p.rows@[j].0),
        decreases p.rows@.len()-i,
    {
        let ghost id=p.rows@[i as int].0;
        let ghost witness=p.rows@[i as int].1;
        let ghost source=&graph.records@[id];
        let capture=&p.group.objects[i];
        assert(bound(*capture,id,witness@,scheme,limit,compression@,p.group.media.image()));
        let expanded;
        let bytes=if capture.flags==0 {capture.body.as_slice()} else {
            proof {
                vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
                assert(capture.flags==1);
                assert(capture.body@==vstd::bytes::spec_u64_to_le_bytes(witness.len() as u64)+(compression@)(witness@));
                assert(capture.body.len()>=8);
            }
            let (size,block)=storage::split(&capture.body).unwrap();
            proof {
                vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
                assert(capture.body@.take(8) =~= vstd::bytes::spec_u64_to_le_bytes(witness.len() as u64));
                assert(capture.body@.skip(8) =~= (compression@)(witness@));
            }
            expanded=match decode(block,size as usize) {
                Ok(v)=>v, Err(e)=>{
                    assert(decode.ensures((block,witness.len()),Err(e)));
                    assert(exists|b:&[u8]| b@==(compression@)(witness@) && #[trigger] decode.ensures((b,witness.len()),Err(e)));
                    assert(p.group.objects@[i as int].flags==1);
                    assert(exists|b:&[u8]| b@==(compression@)(p.rows@[i as int].1@) && #[trigger] decode.ensures((b,p.rows@[i as int].1.len()),Err(e)));
                    assert(codec_failure((compression@)(witness@),witness.len(),decode,e));
                    return Err(RecoveryError::Compression(i,e))
                },
            };
            expanded.as_slice()
        };
        proof {crate::hosted_record_roundtrip::canonical_shape(bytes@,*source,scheme,id);}
        let (key,record)=match crate::hosted_record_roundtrip::scan_written(bytes,Ghost(source),scheme,Ghost(id),hash) {
            Ok(row)=>row,Err(_)=>return Err(RecoveryError::References(i)),
        };
        table.insert(key,record);
        let mut payload=Vec::new();
        payload.extend_from_slice(bytes);
        payloads.push((key,payload));
        i+=1;
    }
    assert(table@.dom() =~= graph.records@.dom());
    proof {
        assert forall|j:int,k:int| 0<=j<k<payloads.len() implies (#[trigger] payloads@[j].0)!=(#[trigger] payloads@[k].0) by {
            assert(ObjectId::digest_before(p.rows@[j].0.digest(),p.rows@[k].0.digest()));
        }
    }
    proof {same_extent(payloads@,p.rows@,p.rows@.len());}
    let (index,flush)=match append_fresh_arena(arena,&payloads,checksum) {Ok(index)=>index,Err(e)=>return Err(RecoveryError::Arena(e))};
    proof {
        assert forall|k:ObjectId| #[trigger] index@.contains_key(k) == table@.contains_key(k) by {
            if index@.contains_key(k) {
                let j=choose|i:int| 0<=i<payloads.len() && #[trigger] payloads@[i].0==k;
                assert(p.rows@[j].0==k);
            }
            if table@.contains_key(k) {
                assert(graph.records@.contains_key(k));
                let j=choose|i:int| 0<=i<p.rows@.len() && #[trigger] p.rows@[i].0==k;
                assert(payloads@[j].0==k);
            }
        }
        assert(index@.dom() =~= table@.dom());
        assert forall|i:int| 0<=i<p.rows@.len() implies #[trigger] arena_contains(p.rows@[i].1@,arena.image(),old(arena).image().len()) by {
            let row=payloads@[i];
            assert(arena_entry(index@[row.0],row.1@,arena.image(),old(arena).image().len()));
        }
    }
    let receipt=ArenaReceipt{index,flush,target:Ghost(arena.target()),image:Ghost(arena.image()),
        start:Ghost(old(arena).image().len() as u64),order:Ghost(recovered_arena::keys(payloads@))};
    proof {
        assert forall|k:ObjectId| #[trigger] receipt.index@.contains_key(k) implies {
            let loc=receipt.index@[k];let src=graph.records@[k];let raw=crate::recovered_record::encoding(scheme,k,src);
            &&& ObjectRecord::labels_ordered(src.contents().3) && loc.payload_len<=limit
            &&& arena_entry(loc,raw,receipt.image@,0)
            &&& crate::arena_frame::hashed(checksum,crate::arena_frame::ARENA_MAGIC,raw,loc.checksum)
        } by {
            assert(graph.records@.contains_key(k));
            let i=choose|i:int| 0<=i<p.rows@.len() && #[trigger] p.rows@[i].0==k;
            let row=payloads@[i];
            assert(row.0==k && row.1@==p.rows@[i].1@);
            assert(bound(p.group.objects@[i],k,row.1@,scheme,limit,compression@,p.group.media.image()));
            assert(arena_entry(receipt.index@[k],row.1@,arena.image(),old(arena).image().len()));
            assert(crate::arena_frame::hashed(checksum,crate::arena_frame::ARENA_MAGIC,row.1@,receipt.index@[k].checksum));
        }
        assert(receipt.covers(graph.records@,scheme,limit,checksum));
    }
    let root=p.journal.replacement.commit;
    let ghost edges=table@.map_values(|r:ObjectRecord| crate::closure_walk::children(r.contents().3));
    proof {
        assert forall|k:ObjectId| #[trigger] table@.contains_key(k) implies
            crate::closure_walk::children(table@[k].contents().3)==crate::closure_walk::children(graph.records@[k].contents().3) by {
            same_children(table@[k].contents().3,graph.records@[k].contents().3);
        }
        assert(edges =~= graph.records@.map_values(|r:ObjectRecord| crate::closure_walk::children(r.contents().3)));
    }
    let rows=match crate::hosted_kv_root_publication::materialize::<Vec<u8>>(Ghost(graph),&table,root,version) {
        Ok(rows)=>rows,Err(e)=>return Err(RecoveryError::Closure(receipt.flush,e)),
    };
    proof {
        let ids=crate::closure_load::row_ids(rows@).to_set();
        let owning = crate::hosted_kv_root_publication::owning_edges(table@);
        assert(crate::closure_walk::closed(root, Set::empty(), owning, ids));
        let rank = choose|rank: Map<ObjectId, nat>| rank.dom() == ids
            && #[trigger] crate::closure_walk::ranked(owning, Set::empty(), rank);
        assert(ids =~= table@.dom());
        assert(crate::closure_walk::closed(root, Set::empty(), owning, table@.dom()));
        assert(rank.dom() == table@.dom());
        assert(crate::closure_walk::ranked(owning, Set::empty(), rank));
        assert(forall|key: ObjectId| #[trigger] table@.contains_key(key) ==>
            crate::hosted_record_roundtrip::same_fields(table@[key], graph.records@[key]));
    }
    Ok((table,receipt))
}
}
