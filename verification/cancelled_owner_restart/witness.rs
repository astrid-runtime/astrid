//! Construct supported inputs for an actual complete cancelled restart call.
use super::*;
type Sink=content::journal::StableJournal<content::journal::ByteContainer>;
verus! {
/// The supported witness assigns distinct identities to its selected kinds.
/// This inhabits the declared identity boundary; it makes no claim about the
/// production digest implementation or identity of arbitrary object graphs.
pub(super) open spec fn witness_tag(row:crate::ObjectRecord) -> u8 {
    match row.contents().0 {
        crate::ObjectKind::Chunk=>1u8,crate::ObjectKind::File=>2u8,crate::ObjectKind::Directory=>3u8,
        crate::ObjectKind::KvLeaf=>6u8,crate::ObjectKind::NamespaceMap=>7u8,
        crate::ObjectKind::PrincipalState=>if row.contents().3.len()==1 && row.contents().3[0].fields().0==b"content"@ {4u8}else{8u8},
        crate::ObjectKind::Commit=>if row.contents().3.len()==2 {5u8}else{9u8},_=>0u8,
    }
}
pub(super) fn witness_identity(row:&crate::ObjectRecord) -> (digest:[u8;32])
    ensures digest@==Seq::new(32,|_:int|witness_tag(*row)),
{
    let tag=match row.kind() {
        crate::ObjectKind::Chunk=>1u8,crate::ObjectKind::File=>2u8,crate::ObjectKind::Directory=>3u8,
        crate::ObjectKind::KvLeaf=>6u8,crate::ObjectKind::NamespaceMap=>7u8,
        crate::ObjectKind::PrincipalState=>{
            let refs=row.references();
            if refs.len()==1 {
                let label=refs[0].label_bytes();
                let equal=label==b"content";
                if equal {assert(label@ =~= b"content"@);4u8}
                else {assert(label@!=b"content"@);8u8}
            }else{8u8}
        },
        crate::ObjectKind::Commit=>if row.references().len()==2 {5u8}else{9u8},_=>0u8,
    };
    assert(tag==witness_tag(*row));
    let mut digest=[0u8;32];
    let mut i=0usize;
    while i<32
        invariant i<=32,digest.len()==32,tag==witness_tag(*row),
            forall|j:int| 0<=j<i ==> (#[trigger] digest@[j])==tag,
        decreases 32-i,
    {digest[i]=tag;i+=1;}
    assert(digest@ =~= Seq::new(32,|_:int|witness_tag(*row)));
    digest
}

/// Construct and identify the initial System records used by the whole-call
/// witness, with a real finite owning rank and no selected overwrite IDs present.
#[verifier::spinoff_prover]
pub(super) fn witness_initial_graph(version:crate::ObjectFormatVersion,namespace:u64,sequence:u64)
    -> (out:(BTreeMap<crate::ObjectId,crate::ObjectRecord>,crate::ObjectId,Vec<u8>))
    requires namespace<(1u64<<58),vstd::laws_cmp::obeys_cmp::<crate::ObjectReference>(),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
    ensures btree_map_inv(&out.0),out.0@.len()==4,out.0@.contains_key(out.1),out.0@[out.1].contents().0 is Commit,
        crate::mount_watermark_codec::decoded_mount_watermark(out.2@)==Some((namespace,sequence)),
        crate::journal_preload::closed_on(out.0@,out.0@.dom()),
        exists|rank:Map<crate::ObjectId,nat>| #[trigger] content::staging::rank::ranked_records(out.0@,rank,4nat),
        exists|ids:[crate::ObjectId;5]| #[trigger] fresh_digest_ids(out.0@,version,witness_identity,ids),
        forall|id:crate::ObjectId| out.0@.contains_key(id) ==> {
            let row=#[trigger] out.0@[id];
            &&& row.contents().2.len()<=121 && row.contents().3.len()<=1 && crate::ObjectRecord::labels_ordered(row.contents().3)
            &&& forall|j:int| 0<=j<row.contents().3.len() ==> (#[trigger] row.contents().3[j]).fields().0.len()<=7
            &&& crate::hosted_journal_history::identified(witness_identity,id,row)
        },
{
    let ids=[crate::ObjectId::new([6u8;32]),crate::ObjectId::new([7u8;32]),crate::ObjectId::new([8u8;32]),crate::ObjectId::new([9u8;32])];
    let selected=[crate::ObjectId::new([1u8;32]),crate::ObjectId::new([2u8;32]),crate::ObjectId::new([3u8;32]),crate::ObjectId::new([4u8;32]),crate::ObjectId::new([5u8;32])];
    let (rows,watermark)=content::system_graph::construct(version,namespace,sequence,ids);
    let ghost built=rows@;
    proof {
        assert forall|i:int,j:int| 0<=i<j<4 implies (#[trigger] ids@[i])!=(#[trigger] ids@[j]) by {
            assert(ids@[i].digest()[0]==i+6 && ids@[j].digest()[0]==j+6);
        }
        assert(built.map(|_,row:(crate::ObjectId,crate::ObjectRecord)|row.0).no_duplicates());
        assert(built.map(|_,row:(crate::ObjectId,crate::ObjectRecord)|row.0)==ids@);
        assert forall|j:int,k:crate::ObjectId| 0<=j<4 && #[trigger] crate::closure_walk::children(built[j].1.contents().3).contains(k)
            implies exists|i:int| 0<=i<j && built[i].0==k by {
            let refs=built[j].1.contents().3;
            reveal_with_fuel(crate::closure_walk::children,2);
            if j==0 {assert(refs.len()==0);}else{assert(refs.len()==1 && refs[0].fields().1==ids@[j-1]);}
        }
    }
    let mut at=0usize;
    while at<4
        invariant at<=4,rows@==built,built.len()==4,
            built[0].1.contents().0 is KvLeaf,built[1].1.contents().0 is NamespaceMap,
            built[2].1.contents().0 is PrincipalState,built[2].1.contents().3.len()==1,
            built[2].1.contents().3[0].fields().0==b"kv"@,
            built[3].1.contents().0 is Commit,built[3].1.contents().3.len()==1,
            forall|j:int| 0<=j<4 ==> (#[trigger] built[j]).0==ids@[j]
                && ids@[j].digest()==Seq::new(32,|_:int|(j+6) as u8),
            forall|j:int| 0<=j<at ==> #[trigger] crate::hosted_journal_history::identified(witness_identity,built[j].0,built[j].1),
        decreases 4-at,
    {
        let digest=witness_identity(&rows[at].1);
        proof {
            let row=built[at as int].1;
            if at==0 {}else if at==1 {}else if at==2 {
                assert(row.contents().3.len()==1 && row.contents().3[0].fields().0==b"kv"@);
                assert(row.contents().3[0].fields().0.len()==2);
                assert(b"content"@.len()==7);
                assert(row.contents().3[0].fields().0!=b"content"@);
            }else{assert(at==3);}
            assert(witness_tag(row)==(at+6) as u8);
            assert(digest@ =~= ids@[at as int].digest());
            assert(crate::hosted_journal_history::identified(witness_identity,built[at as int].0,row));
        }
        at+=1;
    }
    let bytes=crate::mount_watermark_codec::encode_mount_watermark_bytes(namespace,sequence);
    let table=content::encoded_media::into_table(rows);
    proof {
        ids@.to_set_ensures();
        assert(ids@.to_set().len()==4) by {ids@.unique_seq_to_set();}
        assert(table@.dom()==ids@.to_set());
        content::system_encoding::constructed_closed(table@,built);
        let rank=content::system_encoding::ordered_rank(table@,built);
        reveal(content::staging::rank::ranked_records);
        assert(content::staging::rank::ranked_records(table@,rank,4nat));
        assert forall|id:crate::ObjectId| table@.contains_key(id) implies {
            let row=#[trigger] table@[id];
            &&& row.contents().2.len()<=121 && row.contents().3.len()<=1 && crate::ObjectRecord::labels_ordered(row.contents().3)
            &&& forall|j:int| 0<=j<row.contents().3.len() ==> (#[trigger] row.contents().3[j]).fields().0.len()<=7
            &&& crate::hosted_journal_history::identified(witness_identity,id,row)
        } by {
            let row=table@[id];
            let keys=built.map(|_,row:(crate::ObjectId,crate::ObjectRecord)|row.0);keys.to_set_ensures();
            let j=choose|j:int| 0<=j<4 && keys[j]==id;
            assert(row==built[j].1);
            assert(crate::hosted_journal_history::identified(witness_identity,id,row));
        }
        reveal(fresh_digest_ids);
        assert forall|i:int,j:int| 0<=i<j<5 implies (#[trigger] selected@[i])!=(#[trigger] selected@[j]) by {
            assert(selected@[i].digest()[0]==i+1 && selected@[j].digest()[0]==j+1);
        }
        assert forall|i:int| 0<=i<5 implies !table@.contains_key(#[trigger] selected@[i]) by {
            if table@.contains_key(selected@[i]) {
                let keys=built.map(|_,row:(crate::ObjectId,crate::ObjectRecord)|row.0);keys.to_set_ensures();
                let j=choose|j:int| 0<=j<4 && keys[j]==selected@[i];
                assert(ids@[j].digest()[0]==j+6 && selected@[i].digest()[0]==i+1);
            }
        }
        assert forall|row:&crate::ObjectRecord,digest:[u8;32]| #[trigger] witness_identity.ensures((row,),digest) implies {
            &&& (row.contents().0 is Chunk ==> digest@==selected@[0].digest())
            &&& (row.contents().0 is File ==> digest@==selected@[1].digest())
            &&& (row.contents().0 is Directory ==> digest@==selected@[2].digest())
            &&& (content::staging::owner::selected_metadata(*row,version) ==>
                (row.contents().0 is PrincipalState ==> digest@==selected@[3].digest())
                && (row.contents().0 is Commit ==> digest@==selected@[4].digest()))
        } by {}
        assert(fresh_digest_ids(table@,version,witness_identity,selected));
    }
    (table,ids[3],bytes)
}



/// Encode both initial roots on empty durable media. The resulting physical
/// trace is evidence for startup, rather than a supplied recovered owner table.
#[verifier::spinoff_prover]
pub(super) fn initial_journal<H,D,C>(names:(&[u8],&[u8]),owners:(u64,u64),
    roots:(crate::RootState,crate::RootState),identity:u64,scheme:crate::root_wire::Scheme,limit:u64,hash:H,decode:D,recode:C)
    -> (out:(content::journal::StableJournal<content::journal::ByteContainer>,Ghost<Seq<crate::hosted_cold_journal::Row<u64>>>))
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,D:Fn(&[u8])->Option<u64>+Copy,C:Fn(&u64)->Vec<u8>+Copy,
    requires owners.0!=owners.1,roots.0.generation.value()==0,roots.1.generation.value()==0,
        names.0.len()<u64::MAX,names.1.len()<u64::MAX,
        crate::journal_transition::wire(names.0@,scheme,None,roots.0).len()<=limit,
        crate::journal_transition::wire(names.1@,scheme,None,roots.1).len()<=limit,
        2*(52+limit as int)<=isize::MAX,
        vstd::laws_cmp::obeys_cmp::<u64>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((arena_frame::ROOT_MAGIC,n,b)),
        forall|n:u64,a:&[u8],b:&[u8],x:[u8;32],y:[u8;32]| a@==b@
            && #[trigger] hash.ensures((arena_frame::ROOT_MAGIC,n,a),x)
            && #[trigger] hash.ensures((arena_frame::ROOT_MAGIC,n,b),y) ==> x==y,
        forall|b:&[u8]| #[trigger] decode.requires((b,)),
        forall|p:&u64| #[trigger] recode.requires((p,)),
        forall|b:&[u8],p:Option<u64>| b@==names.0@ && #[trigger] decode.ensures((b,),p) ==> p==Some(owners.0),
        forall|b:&[u8],p:Option<u64>| b@==names.1@ && #[trigger] decode.ensures((b,),p) ==> p==Some(owners.1),
        forall|v:Vec<u8>| #[trigger] recode.ensures((&owners.0,),v) ==> v@==names.0@,
        forall|v:Vec<u8>| #[trigger] recode.ensures((&owners.1,),v) ==> v@==names.1@,
    ensures crate::hosted_cold_journal::readable(out.1@,out.0.stable@,out.0.stable.len() as u64,scheme,limit,hash,decode,recode),
        crate::hosted_cold_journal::consecutive(out.1@,out.1@.len()),
        crate::hosted_cold_journal::prefix(out.1@,out.1@.len())==Map::<u64,(crate::RootState,u64)>::empty().insert(owners.0,(roots.0,0u64))
            .insert(owners.1,(roots.1,(52+crate::journal_transition::wire(names.0@,scheme,None,roots.0).len()) as u64)),
        out.0.stable@==out.0.bytes@,out.0.identity==identity,out.0.stable.len()<=2*(52+limit as int),
{
    use crate::hosted_cold_journal as cold;
    let mut sink=content::journal::StableJournal::<content::journal::ByteContainer>::open(&[],identity);
    let first=content::journal::append_transition(&mut sink,names.0,scheme,None,roots.0,hash);
    let ghost first_image=sink.durable();
    let first_body=match crate::journal_transition::encode(names.0,scheme,None,roots.0) {
        Some(body)=>body,None=>{assert(false);unreached()},
    };
    cold::attest_append(Ghost(Seq::empty()),Ghost(first_image),scheme,hash,owners.0,
        names.0,None,roots.0,first_body.as_slice(),Ghost(first.checksum));
    proof {
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        assert(arena_frame::header_bytes(arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,
            first.payload_len,first.checksum).len()==52);
        assert(first_image.len()==52+first_body.len());
        cold::empty_readable::<u64,H,D,C>(scheme,limit,hash,decode,recode);
        cold::extend_readable(Seq::empty(),Seq::empty(),first_image,scheme,limit,hash,
            decode,recode,owners.0,names.0@,None,roots.0);
    }
    let ghost first_rows=choose|rows:Seq<cold::Row<u64>>| #[trigger] cold::readable(rows,first_image,
        first_image.len() as u64,scheme,limit,hash,decode,recode)
        && cold::consecutive(rows,rows.len())
        && cold::prefix(rows,rows.len())==Map::<u64,(crate::RootState,u64)>::empty().insert(owners.0,(roots.0,0u64));
    let second=content::journal::append_transition(&mut sink,names.1,scheme,None,roots.1,hash);
    let second_body=match crate::journal_transition::encode(names.1,scheme,None,roots.1) {
        Some(body)=>body,None=>{assert(false);unreached()},
    };
    cold::attest_append(Ghost(first_image),Ghost(sink.durable()),scheme,hash,owners.1,
        names.1,None,roots.1,second_body.as_slice(),Ghost(second.checksum));
    proof {
        assert(arena_frame::header_bytes(arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,
            second.payload_len,second.checksum).len()==52);
        assert(sink.durable().len()==first_image.len()+52+second_body.len());
        cold::extend_readable(first_rows,first_image,sink.durable(),scheme,limit,hash,
            decode,recode,owners.1,names.1@,None,roots.1);
    }
    let ghost expected=Map::<u64,(crate::RootState,u64)>::empty().insert(owners.0,(roots.0,0u64))
        .insert(owners.1,(roots.1,first_image.len() as u64));
    let ghost rows=choose|rows:Seq<cold::Row<u64>>| #[trigger] cold::readable(rows,sink.durable(),
        sink.durable().len() as u64,scheme,limit,hash,decode,recode)
        && cold::consecutive(rows,rows.len()) && cold::prefix(rows,rows.len())==expected;
    (sink,Ghost(rows))
}

/// Expose the ordinary ASCII spelling through the standard UTF-8 lemma.
proof fn file_spelling()
    ensures vstd::utf8::encode_utf8("file"@)==seq![b'f',b'i',b'l',b'e'],
        "file"@.len()==4,
{
    reveal_strlit("file");
    assert(vstd::utf8::is_ascii_chars("file"@));
    vstd::utf8::is_ascii_chars_encode_utf8("file"@);
    assert(vstd::utf8::encode_utf8("file"@) =~= seq![b'f',b'i',b'l',b'e']);
}

/// Actual codecs for the two one-byte owner names used by this witness.
fn decode_owner(bytes:&[u8]) -> (out:Option<u64>)
    ensures out==if bytes@==seq![0u8] {Some(0u64)}else if bytes@==seq![1u8] {Some(1u64)}else{None},
        bytes@==seq![0u8] ==> out==Some(0u64),bytes@==seq![1u8] ==> out==Some(1u64),
{
    if bytes.len()!=1 {return None;}
    if bytes[0]==0 {assert(bytes@ =~= seq![0u8]);Some(0)}
    else if bytes[0]==1 {assert(bytes@ =~= seq![1u8]);Some(1)}else{None}
}
fn encode_owner(owner:&u64) -> (out:Vec<u8>)
    ensures out@==if *owner==0 {seq![0u8]}else if *owner==1 {seq![1u8]}else{Seq::<u8>::empty()},
        *owner==0 ==> out@==seq![0u8],*owner==1 ==> out@==seq![1u8],
{if *owner==0 {vec![0u8]}else if *owner==1 {vec![1u8]}else{Vec::new()}}

fn decode_name(bytes:&[u8]) -> (out:Option<crate::ContentName>)
    ensures out matches Some(name) ==> vstd::utf8::encode_utf8(name.spelling())==bytes@,
        bytes@==seq![b'f',b'i',b'l',b'e'] ==> (out matches Some(name) && name.spelling()=="file"@),
{
    proof {file_spelling();}
    let text="file";let encoded=text.as_bytes();
    assert(encoded@ =~= seq![b'f',b'i',b'l',b'e']);
    if bytes!=&[b'f',b'i',b'l',b'e'] {assert(bytes@!=seq![b'f',b'i',b'l',b'e']);return None;}
    assert(bytes@ =~= seq![b'f',b'i',b'l',b'e']);
    let name=crate::ContentName::from_path(text).ok();
    proof {assert(vstd::utf8::encode_utf8("file"@)==seq![b'f',b'i',b'l',b'e']);}
    name
}

/// Exercise the complete cancellation entry with native constructed graph,
/// physical initial journal and concrete byte-backed persistence/reopening.
/// The hash callback and comparison laws remain the declared integration
/// boundaries; no callback supplies recovery success, identity or file bytes.
#[verifier::spinoff_prover]
fn complete_restart<HS,H>(hash:H)
    -> (out:((CommitOutcome,crate::ObjectId,u64),u128,(RestartAdmission,RestartAdmission),CancelledReplyObservations))
    where HS:crate::frame_probe::HashState,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
    requires vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectReference>(),vstd::laws_eq::obeys_concrete_eq::<crate::ObjectRecord>(),
        vstd::laws_cmp::obeys_cmp::<u64>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),vstd::pervasive::obeys_clone_eq::<u64>(),
        forall|magic:[u8;8],n:u64,b:&[u8]| #[trigger] hash.requires((magic,n,b)),
        forall|magic:[u8;8],n:u64,a:&[u8],b:&[u8],x:[u8;32],y:[u8;32]| a@==b@
            && #[trigger] hash.ensures((magic,n,a),x) && #[trigger] hash.ensures((magic,n,b),y) ==> x==y,
    ensures out.1==1u128,out.3.cold_file==Some(out.0.1),out.3.cold_bytes.len()==128,
        out.3.cold_bytes@[1]==b'X' && out.3.cold_bytes@[2]==b'Y' && out.3.cold_bytes@[3]==b'Z',
        out.3.cancelled.is_none(),out.3.after_drain.is_none(),
{
    use crate::positional_read::Media;
    use crate::frame_repair::FrameReader;
    let version=crate::ObjectFormatVersion::new(4).unwrap();
    let content_version=crate::ObjectFormatVersion::new(1).unwrap();
    let catalog_version=crate::ObjectFormatVersion::new(2).unwrap();
    assert((1u64<<58)>0) by(bit_vector);
    let (records,commit,watermark)=witness_initial_graph(version,0,1);
    let root=crate::RootState{generation:crate::RootGeneration::new(0),commit};
    let scheme=crate::root_wire::Scheme{algorithm:[1u8,0u8],construction:[1u8,0u8]};
    proof {
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        assert(seq![0u8][0]==0u8);assert(seq![1u8][0]==1u8);
        assert(seq![0u8]!=seq![1u8]);
    }
    proof {
        assert forall|b:&[u8],p:Option<u64>| b@==seq![0u8] && #[trigger] decode_owner.ensures((b,),p) implies p==Some(0u64) by {}
        assert forall|b:&[u8],p:Option<u64>| b@==seq![1u8] && #[trigger] decode_owner.ensures((b,),p) implies p==Some(1u64) by {}
    }
    let system_name=[0u8];let principal_name=[1u8];
    assert(system_name@ =~= seq![0u8]);assert(principal_name@ =~= seq![1u8]);
    let (sink,trace)=initial_journal((system_name.as_slice(),principal_name.as_slice()),(0,1),(root,root),10,scheme,512,hash,decode_owner,encode_owner);
    let pending=BTreeMap::new();let mut writer=BTreeMap::new();writer.insert(1u64,root);
    proof {file_spelling();}
    let text="file";let encoded=text.as_bytes();
    assert(encoded@ =~= seq![b'f',b'i',b'l',b'e']);
    let name=crate::ContentName::from_path(text).unwrap();
    let original=vec![b'A';128];let patch=vec![b'X',b'Y',b'Z'];
    let operation=StorageFilesystemOperationV1::Write{path:"file".to_owned(),offset:1,data:patch};
    proof {crate::storage_filesystem::relative_path::ordinary_name(seq![b'f',b'i',b'l',b'e']);}
    let canonical=operation.has_canonical_paths();
    assert(canonical);
    proof {reveal_strlit("capsules");reveal_strlit("capsule-publications");
        vstd::utf8::is_ascii_chars_encode_utf8("capsules"@);
        vstd::utf8::is_ascii_chars_encode_utf8("capsule-publications"@);
    }
    assert(!operation.publication_mutation());
    let allocation=crate::storage_callback::Issued {scope:(Target::OwnerRoot(Owner::Principal(1u64)),[0u8;32]),backing:7u64};
    let issued=allocation.bind(1u64).copied();
    let mut callbacks=crate::runtime_work_state::State::new();
    let _=callbacks.admit();let _=callbacks.admit();
    let mut connections=crate::runtime_work_state::State::new();
    let direct:[&[u8];1]=[b"self:storage:mount:write"];
    let policy=crate::hosted_mount_restart_policy::RestartMountPolicy{
        revoked:&[],direct:&direct,inherited:&[],scoped:false,allow:&[],deny:&[]};
    let restart=OwnerRestart{retired:1,retired_sequence:1,system:0,watermark_point:Ok((Some(root),Some(watermark))),
        allocator_observed:(0,1),allocator_committed:Some((0,2)),next_sequence:2,replacement:2,replacement_allocation:2,
        retired_digest:[0u8;32],replacement_digest:[1u8;32],replacement_operation:StorageFilesystemOperationV1::Sync,
        replacement_policy:policy,replacement_requester:[0u8;32],replacement_caller:Some([0u8;32]),
        callback_gate_lease:1,connection_gate_lease:1,listener_lease:1,listener_exit:Err(()),registry_allocation:None,
        cleanup:Ok(()),removed:true,absent:true};
    assert((1u128 & 0x3fff_ffff_ffff_ffff) | (((1u128>>64)&3)<<62)==1u128) by(bit_vector);
    assert((2u128 & 0x3fff_ffff_ffff_ffff) | (((2u128>>64)&3)<<62)==2u128) by(bit_vector);
    assert((((1u128>>80)<<10)|((1u128>>66)&0x3ff))==0u128) by(bit_vector);
    assert((((2u128>>80)<<10)|((2u128>>66)&0x3ff))==0u128) by(bit_vector);
    assert(restart.retired_digest@[0]==0u8 && restart.replacement_digest@[0]==1u8);
    assert(restart.retired_digest@!=restart.replacement_digest@);
    proof {
        crate::matcher::matches_itself(direct@[0]@,0);
        assert(crate::hosted_mount_restart_policy::matches_recovered_list(policy.direct,b"self:storage:mount:write"@));
        assert(policy.permits(b"self:storage:mount:write"@));
        assert(restart.replacement_permitted());
        assert(restart.listener_and_registry_retired(1u64));
    }
    let dummy=content::constructed_rows::lineage_commit(version,commit,commit);
    let reads=content::prepared_read::prepare_point_reads(&dummy,512,14);
    let scratch=vec![0u8;3825];
    let resources=crate::hosted_journal_history::stateful_batch::ColdResources{scratch,reads};
    let persist=|bytes:&[u8]| -> (out:Result<content::media::StableBytes,u8>)
        ensures out matches Ok(media) && media.image()==bytes@ && media.target()==(11int,Seq::<u8>::empty()),
    {Ok(content::media::StableBytes::persist(bytes,11))};
    let open=|native:&Sink,_durable:Ghost<Seq<u8>>| -> (out:Option<(content::media::SequentialBytes,content::media::RepairBytes<HS>,u64)>)
        ensures out matches Some((reader,media,end)) && reader.position()==0
            && reader.image()==native.durable() && reader.target()==native.journal_target()
            && crate::frame_probe::Media::target(&media)==native.journal_target()
            && crate::frame_probe::Media::bytes(&media)==native.durable()
            && crate::frame_probe::Media::durable(&media)==native.durable() && crate::frame_probe::Media::syncs_file(&media)
            && end==native.durable().len(),
    {Some(content::journal::open_stable_restart::<HS>(native))};
    proof {
        assert forall|native:&Sink,durable:Ghost<Seq<u8>>,r:content::media::SequentialBytes,m:content::media::RepairBytes<HS>,end:u64|
            #[trigger] open.ensures((native,durable,),Some((r,m,end)))
            && native.journal_target()==sink.journal_target() && durable@==native.durable() implies
                r.position()==0 && r.target()==sink.journal_target() && crate::frame_probe::Media::target(&m)==r.target()
                && crate::frame_probe::Media::bytes(&m)==r.image() && crate::frame_probe::Media::durable(&m)==crate::frame_probe::Media::bytes(&m)
                && crate::frame_probe::Media::syncs_file(&m) && 0<=end==r.image().len()
                && durable@.len()<=r.image().len() && r.image().take(durable@.len() as int)==durable@ by {
            assert(r.image()==durable@);
            assert(r.image().take(durable@.len() as int) =~= durable@);
        }
    }
    let project=|history:&BTreeMap<u64,(crate::RootState,u64)>| -> (out:BTreeMap<u64,crate::RootState>)
        requires btree_map_inv(history),
        ensures btree_map_inv(&out),out@==history@.map_values(|entry:(crate::RootState,u64)|entry.0),
    {content::prepared_preload::project_history(history)};
    let map_error=|_:arena_frame::BatchError<()>| -> (error:()) ensures error==() {()};
    let advance=|| -> (out:Result<(),()>) ensures out==Ok(()) {Ok(())};
    let held=crate::ObjectId::new([10u8;32]);
    assert(original.len()==128);
    assert(resources.scratch.len()==3825);
    assert(vstd::utf8::encode_utf8(name.spelling()).len()==4);
    assert(records@.len()==4);
    assert forall|id:crate::ObjectId| records@.contains_key(id) implies {
        let row=#[trigger] records@[id];
        &&& row.contents().2.len()<=57+128+3+4
        &&& row.contents().3.len()<=2 && crate::ObjectRecord::labels_ordered(row.contents().3)
        &&& forall|j:int| 0<=j<row.contents().3.len() ==> (#[trigger] row.contents().3[j]).fields().0.len()<=7
    } by {}
    proof {
        assert(sink.journal_target()==(10int,Seq::<u8>::empty()));
        assert forall|bytes:&[u8],stable:content::media::StableBytes| #[trigger] persist.ensures((bytes,),Ok(stable)) implies
            bytes.len()<=stable.image().len() && stable.image().take(bytes.len() as int)==bytes@
            && stable.target()!=sink.journal_target() by {
            assert(stable.image()==bytes@);
            assert(stable.image().take(bytes.len() as int) =~= bytes@);
        }
    }
    proof {
        assert(operation matches StorageFilesystemOperationV1::Write{offset,data,..} && offset==1 && data.len()==3);
        assert(0<3<=3 && 1<original.len() && original.len()<=i64::MAX);
        assert(1+3<=i64::MAX && 1+3<=usize::MAX);
        assert(original.len()<=262144 && 1+3<=262144);
        assert((records@.len()+5)*(290+original.len()+3+vstd::utf8::encode_utf8(name.spelling()).len())==3825) by(nonlinear_arith)
            requires records@.len()==4,original.len()==128,vstd::utf8::encode_utf8(name.spelling()).len()==4;
        assert(3825<=isize::MAX);
        assert(238+original.len()+3+vstd::utf8::encode_utf8(name.spelling()).len()<=512);
        assert(resources.scratch.len()>=(records@.len()+5)*(290+original.len()+3+vstd::utf8::encode_utf8(name.spelling()).len()));
    }
    proof {
        assert forall|a:&crate::ObjectRecord,b:&crate::ObjectRecord,x:[u8;32],y:[u8;32]|
            crate::hosted_record_roundtrip::same_fields(*a,*b)
            && #[trigger] witness_identity.ensures((a,),x) && #[trigger] witness_identity.ensures((b,),y) implies x==y by {
            assert(witness_tag(*a)==witness_tag(*b));
            assert(x@ =~= y@);
        }
        assert forall|bytes:&[u8],value:Option<crate::ContentName>| bytes@==vstd::utf8::encode_utf8(name.spelling())
            && #[trigger] decode_name.ensures((bytes,),value) implies (value matches Some(key) && key.spelling()==name.spelling()) by {}
    }
    let result=restart_after_cancelled_owner_overwrite(resources,Ghost(true),1,1,1,issued,operation,
        true,true,Some(7),true,Some(1),Some(1),held,original.as_slice(),3,
        records,Vec::new(),BTreeMap::new(),&[128usize],(16384,65536,262144,crate::file_wire::V1_SEED),&[],Vec::new(),Vec::new(),persist,
        sink,(Vec::new(),Vec::new()),map_error,advance,&pending,writer,Vec::new(),open,
        &mut callbacks,&mut connections,0,0,0,1,witness_identity,project,root,Some(held),&name,
        content_version,catalog_version,version,crate::indexed_frame::Format{magic:arena_frame::ARENA_MAGIC,version:arena_frame::FRAME_VERSION,scheme,limit:512},
        decode_name,principal_name.as_slice(),scheme,512,hash,decode_owner,encode_owner,[0u8;32],restart);
    result.unwrap()
}

}
