//! Refine the guarded System lookup from the recovered journal history.
use super::*;
use vstd::string::StringSliceAdditionalSpecFns;

verus! {

/// Scan the selected stable journal through its full extent before handing
/// its exact history to startup. A stale or absent System root refuses.
fn observe_reopened_journal<R,P,H,E,D,C,Hash,Observe>(
    journal:&mut R,end:u64,limit:u64,scheme:root_wire::Scheme,
    decode:D,recode:C,hash:Hash,system:P,expected:RootState,corrupt:E,observe:Observe,
    Ghost(stable):Ghost<Seq<u8>>,
) -> (out:Result<(H,Ghost<BTreeMap<P,(RootState,u64)>>),E>)
    where R:crate::frame_repair::FrameReader,P:Ord,
        D:Fn(&[u8])->Option<P>+Copy,C:Fn(&P)->Vec<u8>+Copy,
        Hash:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        Observe:FnOnce(BTreeMap<P,(RootState,u64)>)->Result<H,E>,
    requires
        old(journal).position()==0, old(journal).image()==stable, end==stable.len(),
        obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),
        forall|b:&[u8]| #[trigger] decode.requires((b,)),
        forall|p:&P| #[trigger] recode.requires((p,)),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((crate::arena_frame::ROOT_MAGIC,n,b)),
        forall|history:BTreeMap<P,(RootState,u64)>|
            btree_map_inv(&history) && history@.get(system).is_some() && history@[system].0==expected
                ==> #[trigger] observe.requires((history,)),
    ensures
        final(journal).target()==old(journal).target() && final(journal).image()==stable,
        out matches Ok((floor,scanned)) ==> final(journal).position()==end
            && observe.ensures((scanned@,),Ok(floor))
            && (scanned@)@.get(system).is_some() && (scanned@)@[system].0==expected
            && crate::hosted_journal_scan::recovered((scanned@)@,stable,end,limit,scheme,decode,recode,hash),
{
    let Ok(history)=crate::hosted_journal_scan::recover(journal,end,limit,scheme,decode,recode,hash)
        else { return Err(corrupt); };
    let Some(entry)=crate::root_transition::published(&history,&system) else { return Err(corrupt); };
    if !entry.0.same(expected) { return Err(corrupt); }
    assert(history@.get(system).is_some() && history@[system].0==expected);
    let ghost scanned=history;
    let observed=observe(history)?;
    Ok((observed,Ghost(scanned)))
}

/// Open the journal on the selected volume and use the length from that
/// same open. The observer receives history only from the opened region.
fn observe_journal_on_volume<V,R,P,H,E:Copy,D,C,Hash,Open,Observe>(
    volume:&V,open:Open,limit:u64,scheme:root_wire::Scheme,
    decode:D,recode:C,hash:Hash,system:P,expected:RootState,corrupt:E,observe:Observe,
    Ghost(container):Ghost<int>,Ghost(region):Ghost<Seq<u8>>,Ghost(stable):Ghost<Seq<u8>>,
) -> (out:Result<(H,Ghost<(R,u64,BTreeMap<P,(RootState,u64)>)>),E>)
    where R:crate::frame_repair::FrameReader+crate::frame_repair::LiveScanMedia<Error=E>,P:Ord,
        D:Fn(&[u8])->Option<P>+Copy,C:Fn(&P)->Vec<u8>+Copy,
        Hash:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        Open:FnOnce(&V)->Result<R,E>,
        Observe:FnOnce(BTreeMap<P,(RootState,u64)>)->Result<H,E>,
    requires
        open.requires((volume,)),obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),
        forall|reader:R| #[trigger] open.ensures((volume,),Ok(reader)) ==>
            reader.target()==(container,region) && reader.image()==stable,
        forall|r:R| #[trigger] r.scan_position()==r.position()
            && r.scan_target()==r.target() && r.scan_image()==r.image() && r.size()==r.image().len(),
        forall|b:&[u8]| #[trigger] decode.requires((b,)),
        forall|p:&P| #[trigger] recode.requires((p,)),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((crate::arena_frame::ROOT_MAGIC,n,b)),
        forall|history:BTreeMap<P,(RootState,u64)>|
            btree_map_inv(&history) && history@.get(system).is_some() && history@[system].0==expected
                ==> #[trigger] observe.requires((history,)),
    ensures
        out matches Ok((floor,witness)) ==> {
            let (reader,end,history)=witness@;
            &&& open.ensures((volume,),Ok(reader))
            &&& reader.target()==(container,region) && reader.image()==stable && end==stable.len()
            &&& observe.ensures((history,),Ok(floor))
            &&& history@.get(system).is_some() && history@[system].0==expected
            &&& crate::hosted_journal_scan::recovered(history@,stable,end,limit,scheme,decode,recode,hash)
        },
{
    let mut reader=open(volume)?;
    let ghost original=reader;
    let window=crate::frame_repair::prepare_live_scan(&mut reader,0,
        |_:u64| -> (error:E) ensures error==corrupt { corrupt },corrupt,
    )?;
    let end=window.end;
    assert(original.scan_position()==original.position());
    assert(reader.scan_position()==reader.position());
    let (floor,Ghost(scanned))=observe_reopened_journal(
        &mut reader,end,limit,scheme,decode,recode,hash,system,expected,corrupt,observe,Ghost(stable),
    )?;
    Ok((floor,Ghost((original,end,scanned))))
}

/// Immutable selections from a single admitted profile and device scope.
struct RestartMountPolicy<'a> {
    revoked:&'a [&'a [u8]],
    direct:&'a [&'a [u8]],
    inherited:&'a [&'a [u8]],
    scoped:bool,
    allow:&'a [&'a [u8]],
    deny:&'a [&'a [u8]],
}

impl RestartMountPolicy<'_> {
    spec fn permits(&self,cap:Seq<u8>) -> bool {
        &&& !matches_recovered_list(self.revoked,cap)
        &&& (matches_recovered_list(self.direct,cap) || matches_recovered_list(self.inherited,cap))
        &&& (!self.scoped || (matches_recovered_list(self.allow,cap) && !matches_recovered_list(self.deny,cap)))
    }

    fn allows(&self,cap:&[u8]) -> (allowed:bool)
        ensures allowed==self.permits(cap@),
    {
        crate::management_attenuation::intersect(
            cap,
            |key:&[u8]| -> (held:bool)
                requires key==cap,
                ensures held==(!matches_recovered_list(self.revoked,key@)
                    && (matches_recovered_list(self.direct,key@) || matches_recovered_list(self.inherited,key@))),
            {
                crate::management_attenuation::principal_allows(
                    key,
                    |name:&[u8]| -> (out:bool) requires name==key
                        ensures out==matches_recovered_list(self.revoked,name@),
                    {match_recovered_capability(self.revoked,name)},
                    |name:&[u8]| -> (out:bool) requires name==key
                        ensures out==matches_recovered_list(self.direct,name@),
                    {match_recovered_capability(self.direct,name)},
                    |name:&[u8]| -> (out:bool) requires name==key
                        ensures out==matches_recovered_list(self.inherited,name@),
                    {match_recovered_capability(self.inherited,name)},
                )
            },
            |key:&[u8]| -> (held:bool)
                requires key==cap,
                ensures held==(!self.scoped || (matches_recovered_list(self.allow,key@)
                    && !matches_recovered_list(self.deny,key@))),
            {
                crate::management_attenuation::device_allows(
                    key,self.scoped,
                    |name:&[u8]| -> (out:bool) requires name==key
                        ensures out==matches_recovered_list(self.allow,name@),
                    {match_recovered_capability(self.allow,name)},
                    |name:&[u8]| -> (out:bool) requires name==key
                        ensures out==matches_recovered_list(self.deny,name@),
                    {match_recovered_capability(self.deny,name)},
                )
            },
        )
    }
}

spec fn matches_recovered_list(patterns:&[&[u8]],cap:Seq<u8>) -> bool {
    exists|i:int| 0<=i<patterns.len() && #[trigger] crate::matcher::matches_from(patterns@[i]@,cap,0,0)
}

/// Tie an observed list decision to the production byte matcher.
fn match_recovered_capability(patterns:&[&[u8]],cap:&[u8]) -> (out:bool)
    ensures out==matches_recovered_list(patterns,cap@),
{
    let matches=|pattern:&&[u8],name:&[u8]| -> (matched:bool)
        ensures matched==crate::matcher::matches_from((*pattern)@,name@,0,0),
    {
        crate::matcher::matches(pattern,name)
    };
    let out=crate::management_attenuation::any_match(patterns,cap,matches);
    if out {
        let ghost i=choose|i:int| 0<=i<patterns.len()
            && #[trigger] matches.ensures((&patterns@[i],cap),true);
        assert(crate::matcher::matches_from(patterns@[i]@,cap@,0,0));
    } else {
        assert forall|i:int| 0<=i<patterns.len() implies
            !#[trigger] crate::matcher::matches_from(patterns@[i]@,cap@,0,0) by {
                assert(matches.ensures((&patterns@[i],cap),false));
            }
    }
    out
}

impl ReplayedMountStartup {
    fn observe_installed<H,M,E:Copy,Pin,Decode,HeaderRoot,Read,Acquire>(
        self, system:u64, history:&BTreeMap<u64,(RootState,u64)>, candidate:BTreeMap<u64,RootState>,
        acquire:Acquire,
        pin:Pin, decode:Decode, header_root:HeaderRoot, read:Read, corrupt:E,
    ) -> (out:Result<crate::hosted_mount_generation::RecoveredMountFloor,E>)
        where Pin:FnOnce(&u64)->M, Decode:FnOnce(u64,RootState,M)->Result<H,E>,
            Acquire:FnOnce(&BTreeMap<u64,RootState>)->Result<(),E>,
            HeaderRoot:FnOnce(&H)->Option<RootState>,
            Read:FnOnce(&H,&[u8])->Result<Option<Vec<u8>>,E>,
        requires self.valid(), obeys_cmp::<u64>(), obeys_cmp_concrete_eq::<u64>(),
            btree_map_inv(history), btree_map_inv(&candidate),
            history@.get(system).is_some() && history@[system].0==self.root,
            forall|roots:&BTreeMap<u64,RootState>| #[trigger] acquire.requires((roots,)),
            pin.requires((&system,)),
            forall|memo:M| #[trigger] pin.ensures((&system,),memo) ==> decode.requires((system,self.root,memo)),
            forall|memo:M,header:&H| #[trigger] decode.ensures((system,self.root,memo),Ok(*header))
                ==> header_root.requires((header,)),
            forall|header:&H,key:&[u8]| key@==crate::hosted_mount_generation::mount_watermark_address()
                ==> #[trigger] read.requires((header,key)),
        ensures
            out matches Ok(floor) ==> floor.namespace==self.floor.namespace && floor.sequence==self.floor.sequence
            && exists|map:&BTreeMap<u64,RootState>| #[trigger] acquire.ensures((map,),Ok(()))
                && map@==history@.map_values(|entry:(RootState,u64)|entry.0)
            && exists|memo:M,header:&H,key:&[u8],bytes:Vec<u8>|
                #[trigger] decode.ensures((system,self.root,memo),Ok(*header))
                && header_root.ensures((header,),Some(self.root))
                && key@==crate::hosted_mount_generation::mount_watermark_address()
                && #[trigger] read.ensures((header,key),Ok(Some(bytes))) && bytes@==self.row@,
    {
        let roots=crate::journal_closure::project(history,candidate).ok_or(corrupt)?;
        assert(roots@.get(system)==Some(self.root));
        acquire(&roots)?;
        assert(acquire.ensures((&roots,),Ok(())));
        let acquired=Ok(&roots);
        let ghost expected=self.root;
        let selected=crate::root_transition::read_guarded(&system,acquired,
            |installed:&BTreeMap<u64,RootState>,key:&u64| -> (root:Option<RootState>)
                requires btree_map_inv(installed), *key==system,
                    installed@.contains_key(system), installed@[system]==expected,
                ensures root==Some(expected),
            { crate::root_transition::published(installed,key) },
        )?;
        assert(selected==Some(self.root));
        assert(acquire.ensures((&roots,),Ok(())));
        assert(exists|map:&BTreeMap<u64,RootState>| acquire.ensures((map,),Ok(()))
            && map@==history@.map_values(|entry:(RootState,u64)|entry.0));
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

    /// Observe the arena-derived startup witness using the roots obtained
    /// by opening and scanning the same selected volume journal.
    fn observe_from_volume<V,R,H,M,E:Copy,D,C,Hash,Open,Pin,Decode,HeaderRoot,Read,Acquire>(
        self, volume:&V,open:Open,limit:u64,scheme:root_wire::Scheme,
        decode_owner:D,recode:C,hash:Hash,system:u64,
        candidate:BTreeMap<u64,RootState>,acquire:Acquire,pin:Pin,
        decode:Decode,header_root:HeaderRoot,read:Read,corrupt:E,
        Ghost(container):Ghost<int>,Ghost(region):Ghost<Seq<u8>>,Ghost(stable):Ghost<Seq<u8>>,
    ) -> (out:Result<(crate::hosted_mount_generation::RecoveredMountFloor,Ghost<(R,u64,BTreeMap<u64,(RootState,u64)>)>),E>)
        where R:crate::frame_repair::FrameReader+crate::frame_repair::LiveScanMedia<Error=E>,D:Fn(&[u8])->Option<u64>+Copy,
            C:Fn(&u64)->Vec<u8>+Copy,Hash:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
            Open:FnOnce(&V)->Result<R,E>,
            Pin:FnOnce(&u64)->M,Decode:FnOnce(u64,RootState,M)->Result<H,E>,
            Acquire:FnOnce(&BTreeMap<u64,RootState>)->Result<(),E>,
            HeaderRoot:FnOnce(&H)->Option<RootState>,Read:FnOnce(&H,&[u8])->Result<Option<Vec<u8>>,E>,
        requires
            self.valid(), open.requires((volume,)),
            forall|reader:R| #[trigger] open.ensures((volume,),Ok(reader)) ==>
                reader.target()==(container,region) && reader.image()==stable,
            forall|r:R| #[trigger] r.scan_position()==r.position()
                && r.scan_target()==r.target() && r.scan_image()==r.image() && r.size()==r.image().len(),
            obeys_cmp::<u64>(),obeys_cmp_concrete_eq::<u64>(),btree_map_inv(&candidate),
            forall|b:&[u8]| #[trigger] decode_owner.requires((b,)),
            forall|p:&u64| #[trigger] recode.requires((p,)),
            forall|n:u64,b:&[u8]| #[trigger] hash.requires((crate::arena_frame::ROOT_MAGIC,n,b)),
            forall|roots:&BTreeMap<u64,RootState>| #[trigger] acquire.requires((roots,)),
            pin.requires((&system,)),
            forall|memo:M| #[trigger] pin.ensures((&system,),memo) ==> decode.requires((system,self.root,memo)),
            forall|memo:M,header:&H| #[trigger] decode.ensures((system,self.root,memo),Ok(*header))
                ==> header_root.requires((header,)),
            forall|header:&H,key:&[u8]| key@==crate::hosted_mount_generation::mount_watermark_address()
                ==> #[trigger] read.requires((header,key)),
        ensures
            out matches Ok((floor,witness)) ==> {
                let (reader,end,scanned)=witness@;
                &&& open.ensures((volume,),Ok(reader))
                &&& reader.target()==(container,region) && reader.image()==stable && end==stable.len()
                &&& floor.namespace==self.floor.namespace && floor.sequence==self.floor.sequence
                &&& exists|map:&BTreeMap<u64,RootState>|
                    #[trigger] acquire.ensures((map,),Ok(()))
                    && map@==scanned@.map_values(|entry:(RootState,u64)|entry.0)
                    && scanned@.get(system).is_some() && scanned@[system].0==self.root
                    && crate::hosted_journal_scan::recovered(scanned@,stable,end,limit,scheme,decode_owner,recode,hash)
            },
    {
        let ghost startup=self;
        let expected=self.root;
        let observe=|history:BTreeMap<u64,(RootState,u64)>|
            -> (out:Result<crate::hosted_mount_generation::RecoveredMountFloor,E>)
            requires btree_map_inv(&history), history@.get(system).is_some(), history@[system].0==expected,
            ensures out matches Ok(floor) ==> floor.namespace==startup.floor.namespace
                && floor.sequence==startup.floor.sequence
                && exists|map:&BTreeMap<u64,RootState>| #[trigger] acquire.ensures((map,),Ok(()))
                    && map@==history@.map_values(|entry:(RootState,u64)|entry.0),
        {
            self.observe_installed(system,&history,candidate,acquire,pin,decode,header_root,read,corrupt)
        };
        let (floor,witness)=observe_journal_on_volume(
            volume,open,limit,scheme,decode_owner,recode,hash,system,expected,corrupt,observe,
            Ghost(container),Ghost(region),Ghost(stable),
        )?;
        let ghost scanned=witness@.2;
        assert(observe.ensures((scanned,),Ok(floor)));
        Ok((floor,witness))
    }

    fn observe_from_paged_journal<X,H,M,D,C,Hash,Pin,Decode,HeaderRoot,Read,Acquire>(
        self, regions:&BTreeMap<crate::hosted_volume_region_key::VolumeRegion,crate::hosted_reclaim_crash::PagedJournal<'_,X>>,
        key:&crate::hosted_volume_region_key::VolumeRegion,limit:u64,scheme:root_wire::Scheme,
        decode_owner:D,recode:C,hash:Hash,system:u64,
        candidate:BTreeMap<u64,RootState>,acquire:Acquire,pin:Pin,
        decode:Decode,header_root:HeaderRoot,read:Read,
        Ghost(container):Ghost<int>,Ghost(region):Ghost<Seq<u8>>,
    ) -> (out:Result<(crate::hosted_mount_generation::RecoveredMountFloor,Ghost<BTreeMap<u64,(RootState,u64)>>),()>)
        where X:crate::hosted_volume_reclaim_region::ExtentInput,D:Fn(&[u8])->Option<u64>+Copy,
            C:Fn(&u64)->Vec<u8>+Copy,Hash:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
            Pin:FnOnce(&u64)->M,Decode:FnOnce(u64,RootState,M)->Result<H,()>,
            Acquire:FnOnce(&BTreeMap<u64,RootState>)->Result<(),()>,
            HeaderRoot:FnOnce(&H)->Option<RootState>,Read:FnOnce(&H,&[u8])->Result<Option<Vec<u8>>,()>,
        requires
            self.valid(), btree_map_inv(regions),
            obeys_cmp::<crate::hosted_volume_region_key::VolumeRegion>(),
            obeys_cmp_concrete_eq::<crate::hosted_volume_region_key::VolumeRegion>(),
            obeys_cmp::<u64>(),obeys_cmp_concrete_eq::<u64>(),btree_map_inv(&candidate),
            forall|b:&[u8]| #[trigger] decode_owner.requires((b,)),
            forall|p:&u64| #[trigger] recode.requires((p,)),
            forall|n:u64,b:&[u8]| #[trigger] hash.requires((crate::arena_frame::ROOT_MAGIC,n,b)),
            forall|roots:&BTreeMap<u64,RootState>| #[trigger] acquire.requires((roots,)),
            pin.requires((&system,)),
            forall|memo:M| #[trigger] pin.ensures((&system,),memo) ==> decode.requires((system,self.root,memo)),
            forall|memo:M,header:&H| #[trigger] decode.ensures((system,self.root,memo),Ok(*header))
                ==> header_root.requires((header,)),
            forall|header:&H,key:&[u8]| key@==crate::hosted_mount_generation::mount_watermark_address()
                ==> #[trigger] read.requires((header,key)),
        ensures
            out matches Ok((floor,witness)) ==> regions@.contains_key(*key) && {
                let scanned=witness@;
                let selected=regions@[*key];
                &&& floor.namespace==self.floor.namespace && floor.sequence==self.floor.sequence
                &&& crate::hosted_journal_scan::recovered(scanned@,selected.logical(),selected.extent_len(),
                    limit,scheme,decode_owner,recode,hash)
                &&& exists|map:&BTreeMap<u64,RootState>|
                    #[trigger] acquire.ensures((map,),Ok(()))
                    && map@==scanned@.map_values(|entry:(RootState,u64)|entry.0)
                    && scanned@.get(system).is_some() && scanned@[system].0==self.root
            },
    {
        let ghost startup=self;
        let expected=self.root;
        let observe=|history:BTreeMap<u64,(RootState,u64)>|
            -> (out:Result<crate::hosted_mount_generation::RecoveredMountFloor,()>)
            requires btree_map_inv(&history), history@.get(system).is_some(), history@[system].0==expected,
            ensures out matches Ok(floor) ==> floor.namespace==startup.floor.namespace
                && floor.sequence==startup.floor.sequence
                && exists|map:&BTreeMap<u64,RootState>| #[trigger] acquire.ensures((map,),Ok(()))
                    && map@==history@.map_values(|entry:(RootState,u64)|entry.0),
        {
            self.observe_installed(system,&history,candidate,acquire,pin,decode,header_root,read,())
        };
        let (floor,witness)=crate::hosted_reclaim_crash::observe_named_paged_journal(
            regions,key,limit,scheme,decode_owner,recode,hash,system,expected,observe,
            Ghost(container),Ghost(region),
        )?;
        assert(observe.ensures((witness@,),Ok(floor)));
        Ok((floor,witness))
    }

    /// Reserve against the floor recovered by the named journal scan.
    fn reserve_after_paged_journal<X,H,M,D,C,Hash,Pin,Decode,HeaderRoot,Read,Acquire,Commit>(
        self, regions:&BTreeMap<crate::hosted_volume_region_key::VolumeRegion,crate::hosted_reclaim_crash::PagedJournal<'_,X>>,
        key:&crate::hosted_volume_region_key::VolumeRegion,limit:u64,scheme:root_wire::Scheme,
        decode_owner:D,recode:C,hash:Hash,system:u64,
        candidate:BTreeMap<u64,RootState>,acquire:Acquire,pin:Pin,
        decode:Decode,header_root:HeaderRoot,read:Read,observed:(u64,u64),commit:Commit,
        Ghost(container):Ghost<int>,Ghost(region):Ghost<Seq<u8>>,
    ) -> (out:Result<(Option<u128>,Ghost<BTreeMap<u64,(RootState,u64)>>),()>)
        where X:crate::hosted_volume_reclaim_region::ExtentInput,D:Fn(&[u8])->Option<u64>+Copy,
            C:Fn(&u64)->Vec<u8>+Copy,Hash:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
            Pin:FnOnce(&u64)->M,Decode:FnOnce(u64,RootState,M)->Result<H,()>,
            Acquire:FnOnce(&BTreeMap<u64,RootState>)->Result<(),()>,
            HeaderRoot:FnOnce(&H)->Option<RootState>,Read:FnOnce(&H,&[u8])->Result<Option<Vec<u8>>,()>,
            Commit:FnOnce(Vec<u8>,Vec<u8>)->Result<bool,()>,
        requires
            self.valid(), btree_map_inv(regions),
            obeys_cmp::<crate::hosted_volume_region_key::VolumeRegion>(),
            obeys_cmp_concrete_eq::<crate::hosted_volume_region_key::VolumeRegion>(),
            obeys_cmp::<u64>(),obeys_cmp_concrete_eq::<u64>(),btree_map_inv(&candidate),
            forall|b:&[u8]| #[trigger] decode_owner.requires((b,)),
            forall|p:&u64| #[trigger] recode.requires((p,)),
            forall|n:u64,b:&[u8]| #[trigger] hash.requires((crate::arena_frame::ROOT_MAGIC,n,b)),
            forall|roots:&BTreeMap<u64,RootState>| #[trigger] acquire.requires((roots,)),
            pin.requires((&system,)),
            forall|memo:M| #[trigger] pin.ensures((&system,),memo) ==> decode.requires((system,self.root,memo)),
            forall|memo:M,header:&H| #[trigger] decode.ensures((system,self.root,memo),Ok(*header))
                ==> header_root.requires((header,)),
            forall|header:&H,key:&[u8]| key@==crate::hosted_mount_generation::mount_watermark_address()
                ==> #[trigger] read.requires((header,key)),
            forall|expected:Vec<u8>,replacement:Vec<u8>|
                crate::mount_watermark_codec::decoded_mount_watermark(expected@)==Some(observed)
                && crate::mount_watermark_codec::decoded_mount_watermark(replacement@)
                    ==Some((observed.0,(observed.1+1) as u64))
                ==> #[trigger] commit.requires((expected,replacement)),
        ensures
            out matches Ok((reserved,witness)) ==> regions@.contains_key(*key) && {
                let scanned=witness@;
                let selected=regions@[*key];
                &&& crate::hosted_journal_scan::recovered(scanned@,selected.logical(),selected.extent_len(),
                    limit,scheme,decode_owner,recode,hash)
                &&& (reserved matches Some(id) ==> {
                    &&& ((id & 0x3fff_ffff_ffff_ffff) | (((id >> 64) & 3) << 62)) > self.floor.sequence as u128
                    &&& (((id >> 80) << 10) | ((id >> 66) & 0x3ff)) == self.floor.namespace as u128
                    &&& ((id >> 76) & 0xf) == 8
                    &&& exists|before:Vec<u8>,after:Vec<u8>|
                        #[trigger] commit.ensures((before,after),Ok(true))
                        && crate::mount_watermark_codec::decoded_mount_watermark(before@)==Some(observed)
                        && crate::mount_watermark_codec::decoded_mount_watermark(after@)
                            ==Some((observed.0,(observed.1+1) as u64))
                })
            },
    {
        let (floor,witness)=self.observe_from_paged_journal(
            regions,key,limit,scheme,decode_owner,recode,hash,system,candidate,acquire,pin,
            decode,header_root,read,Ghost(container),Ghost(region),
        )?;
        let reserved=floor.reserve(observed,(),(),commit)?;
        Ok((reserved,witness))
    }

    /// Refuse mount management after publication and a prefix of later registry changes.
    fn reject_retired_after_paged_journal<'a,X,H,M,D,C,Hash,Pin,Decode,HeaderRoot,Read,Acquire,Commit,L,Table,Guard,Publish,Advance,Get,CopyLease,Authorize,Principal,Session,Stamp,BeforePolicy,Policy,AfterPolicy,Directory>(
        self, regions:&BTreeMap<crate::hosted_volume_region_key::VolumeRegion,crate::hosted_reclaim_crash::PagedJournal<'_,X>>,
        key:&crate::hosted_volume_region_key::VolumeRegion,limit:u64,scheme:root_wire::Scheme,
        decode_owner:D,recode:C,hash:Hash,system:u64,
        candidate:BTreeMap<u64,RootState>,acquire:Acquire,pin:Pin,
        decode:Decode,header_root:HeaderRoot,read:Read,observed:(u64,u64),commit:Commit,
        retired:u128,retired_sequence:u64,lease:L,caller:&Principal,session:&Session,stamp:Stamp,
        submitted:u128,actual_topic:&str,expected_topic:&str,
        policy:Policy,retiring:bool,before_policy:BeforePolicy,after_policy:AfterPolicy,directory:Directory,
        publish:Publish,advance:Advance,get:Get,copy_lease:CopyLease,authorize:Authorize,
        Ghost(later):Ghost<Seq<crate::hosted_mount_admission::hosted_mount_registry_history::MountRegistryChange<L>>>,
        Ghost(observed_after):Ghost<int>,
        Ghost(shard):Ghost<Map<u128,L>>, Ghost(value):Ghost<spec_fn(Guard)->L>,
        Ghost(container):Ghost<int>,Ghost(region):Ghost<Seq<u8>>,
    ) -> (out:Result<((Result<(),bool>,Result<(),bool>,Result<(),bool>),Ghost<(BTreeMap<u64,(RootState,u64)>,Option<Option<[u8;32]>>,Option<[u8;32]>,crate::mount_management_authority::MountGrants,Option<[u8;32]>)>),()>)
        where X:crate::hosted_volume_reclaim_region::ExtentInput,D:Fn(&[u8])->Option<u64>+Copy,
            C:Fn(&u64)->Vec<u8>+Copy,Hash:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
            Pin:FnOnce(&u64)->M,Decode:FnOnce(u64,RootState,M)->Result<H,()>,
            Acquire:FnOnce(&BTreeMap<u64,RootState>)->Result<(),()>,
            HeaderRoot:FnOnce(&H)->Option<RootState>,Read:FnOnce(&H,&[u8])->Result<Option<Vec<u8>>,()>,
            Commit:FnOnce(Vec<u8>,Vec<u8>)->Result<bool,()>,
            Publish:FnOnce(u128,L)->Result<Table,()>,
            Advance:FnOnce(&Table)->Result<Table,()>,
            Get:FnOnce(&Table,&u128)->Option<Guard>,CopyLease:FnOnce(&Guard)->L,
            Authorize:FnOnce(L)->Result<L,()>,
            Stamp:FnOnce(&Session)->Option<[u8;32]>,
            BeforePolicy:FnOnce(&Principal,[u8;32])->bool,
            Policy:FnOnce(&Principal,u128,Option<[u8;32]>)->Result<RestartMountPolicy<'a>,()>,
            AfterPolicy:FnOnce(&Principal,[u8;32])->bool,
            Directory:FnOnce(&Principal)->Option<[u8;32]>,
        requires
            self.valid(), btree_map_inv(regions),
            stamp.requires((session,)),
            stamp.ensures((session,),None) ==> directory.requires((caller,)),
            forall|uid:Option<[u8;32]>| #[trigger] stamp.ensures((session,),uid)
                ==> policy.requires((caller,retired,uid)),
            forall|uid:Option<[u8;32]>| stamp.ensures((session,),None)
                && #[trigger] directory.ensures((caller,),uid) ==> policy.requires((caller,retired,uid)),
            forall|uid:Option<[u8;32]>,snapshot:RestartMountPolicy<'a>|
                #[trigger] policy.ensures((caller,retired,uid),Ok(snapshot))
                    ==> !policy.ensures((caller,retired,uid),Err(())),
            forall|uid:[u8;32]| #[trigger] stamp.ensures((session,),Some(uid))
                ==> before_policy.requires((caller,uid)),
            forall|uid:[u8;32]| stamp.ensures((session,),None)
                && #[trigger] directory.ensures((caller,),Some(uid)) ==> before_policy.requires((caller,uid)),
            forall|uid:[u8;32]| #[trigger] before_policy.ensures((caller,uid),true) && !retiring
                ==> after_policy.requires((caller,uid)),
            forall|uid:[u8;32]| !(#[trigger] before_policy.ensures((caller,uid),true)
                && before_policy.ensures((caller,uid),false)),
            forall|uid:[u8;32]| !(#[trigger] after_policy.ensures((caller,uid),true)
                && after_policy.ensures((caller,uid),false)),
            forall|uid:Option<[u8;32]>,other:Option<[u8;32]>|
                #![trigger stamp.ensures((session,),uid), stamp.ensures((session,),other)]
                stamp.ensures((session,),uid) && stamp.ensures((session,),other) ==> uid==other,
            obeys_cmp::<crate::hosted_volume_region_key::VolumeRegion>(),
            obeys_cmp_concrete_eq::<crate::hosted_volume_region_key::VolumeRegion>(),
            obeys_cmp::<u64>(),obeys_cmp_concrete_eq::<u64>(),btree_map_inv(&candidate),
            forall|b:&[u8]| #[trigger] decode_owner.requires((b,)),
            forall|p:&u64| #[trigger] recode.requires((p,)),
            forall|n:u64,b:&[u8]| #[trigger] hash.requires((crate::arena_frame::ROOT_MAGIC,n,b)),
            forall|roots:&BTreeMap<u64,RootState>| #[trigger] acquire.requires((roots,)),
            pin.requires((&system,)),
            forall|memo:M| #[trigger] pin.ensures((&system,),memo) ==> decode.requires((system,self.root,memo)),
            forall|memo:M,header:&H| #[trigger] decode.ensures((system,self.root,memo),Ok(*header))
                ==> header_root.requires((header,)),
            forall|header:&H,key:&[u8]| key@==crate::hosted_mount_generation::mount_watermark_address()
                ==> #[trigger] read.requires((header,key)),
            forall|expected:Vec<u8>,replacement:Vec<u8>|
                crate::mount_watermark_codec::decoded_mount_watermark(expected@)==Some(observed)
                && crate::mount_watermark_codec::decoded_mount_watermark(replacement@)
                    ==Some((observed.0,(observed.1+1) as u64))
                ==> #[trigger] commit.requires((expected,replacement)),
            retired_sequence<=self.floor.sequence,
            (((retired >> 80) << 10) | ((retired >> 66) & 0x3ff))==self.floor.namespace as u128,
            ((retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62))==retired_sequence as u128,
            forall|i:int| 0<=i<later.len() ==> match #[trigger] later[i] {
                crate::hosted_mount_admission::hosted_mount_registry_history::MountRegistryChange::Publish(id,_) =>
                    (id >> 76) & 0xf == 8
                    && ((((id >> 80) << 10) | ((id >> 66) & 0x3ff)) != self.floor.namespace as u128
                        || ((id & 0x3fff_ffff_ffff_ffff) | (((id >> 64) & 3) << 62)) > self.floor.sequence as u128),
                crate::hosted_mount_admission::hosted_mount_registry_history::MountRegistryChange::RemoveObserved(..) => true,
            },
            0<=observed_after<=later.len(),
            forall|id:u128| #[trigger] publish.requires((id,lease)),
            forall|id:u128,first:&Table| #[trigger] publish.ensures((id,lease),Ok(*first))
                ==> advance.requires((first,)),
            forall|id:u128,first:&Table,table:&Table|
                #![trigger publish.ensures((id,lease),Ok(*first)), advance.ensures((first,),Ok(*table))]
                publish.ensures((id,lease),Ok(*first)) && advance.ensures((first,),Ok(*table)) ==> {
                &&& get.requires((table,&retired))
                &&& shard.get(retired)==crate::hosted_mount_admission::hosted_mount_registry_history::mount_registry_after(
                    Map::<u128,L>::empty().insert(id,lease),later.take(observed_after)).get(retired)
            },
            forall|table:&Table| #[trigger] get.ensures((table,&retired),None)
                ==> !shard.contains_key(retired),
            forall|table:&Table,guard:&Guard| #[trigger] get.ensures((table,&retired),Some(*guard))
                ==> shard.get(retired)==Some(value(*guard)) && copy_lease.requires((guard,)),
            forall|guard:&Guard,row:L| #[trigger] copy_lease.ensures((guard,),row)
                ==> row==value(*guard),
        ensures
            retiring ==> out==Err(()),
            (submitted!=retired || actual_topic@!=expected_topic@) ==> out==Err(()),
            out matches Ok((result,witness)) ==> regions@.contains_key(*key) && {
                let selected=regions@[*key];
                let captured=witness@.1;
                let transport_uid=witness@.2;
                let admission_uid=witness@.4;
                &&& !retiring
                &&& submitted==retired && actual_topic@==expected_topic@
                &&& stamp.ensures((session,),transport_uid)
                &&& admission_uid==match captured { Some(Some(uid))=>Some(uid), _=>transport_uid }
                &&& (match admission_uid {
                    Some(uid) => before_policy.ensures((caller,uid),true)
                        && after_policy.ensures((caller,uid),true),
                    None => true,
                })
                &&& exists|snapshot:RestartMountPolicy<'a>| {
                    let grants=witness@.3;
                    &&& #[trigger] policy.ensures((caller,retired,admission_uid),Ok(snapshot))
                    &&& grants.full==snapshot.permits("storage:mount".spec_bytes())
                    &&& grants.read==(snapshot.permits("storage:mount:read".spec_bytes())
                        || snapshot.permits("storage:mount:system:read".spec_bytes()))
                    &&& grants.write==(snapshot.permits("storage:mount:write".spec_bytes())
                        || snapshot.permits("storage:mount:system:write".spec_bytes()))
                }
                &&& result==(Err(false),Err(false),Err(false))
                &&& (transport_uid.is_some() ==> captured==Some(transport_uid))
                &&& (transport_uid.is_none() ==> (captured matches Some(uid)
                    && directory.ensures((caller,),uid)))
                &&& exists|id:u128,first:&Table,table:&Table|
                    #![trigger publish.ensures((id,lease),Ok(*first)), advance.ensures((first,),Ok(*table))]
                    publish.ensures((id,lease),Ok(*first)) && advance.ensures((first,),Ok(*table))
                    && get.ensures((table,&retired),None)
                    && ((id & 0x3fff_ffff_ffff_ffff) | (((id >> 64) & 3) << 62)) > self.floor.sequence as u128
                &&& crate::hosted_journal_scan::recovered((witness@.0)@,selected.logical(),selected.extent_len(),
                    limit,scheme,decode_owner,recode,hash)
            },
    {
        use crate::hosted_mount_admission::hosted_mount_registry_history::{
            mount_registry_after,observe_mount_shard,retired_lookup_after_mount_registry_history,
        };
        let (submitted,transport_uid)=crate::native_transport_identity::bind_ingress(submitted,session,stamp);
        let Ok((requested,transport_uid))=crate::admin_request_route::select(
            actual_topic,expected_topic,(submitted,transport_uid),
        ) else { return Err(()); };
        if requested!=retired { return Err(()); }
        let captured=crate::management_caller_uid::capture_mount(true,caller,transport_uid,directory);
        let admission_uid=crate::management_caller_uid::mount_admission_uid(captured,transport_uid);
        proof {
            if transport_uid.is_none() {
                assert(captured==Some(admission_uid));
                assert(directory.ensures((caller,),admission_uid));
            } else {
                assert(admission_uid==transport_uid);
            }
            assert(policy.requires((caller,requested,admission_uid)));
            if let Some(uid)=admission_uid {
                assert(before_policy.requires((caller,uid)));
            }
        }
        if !crate::management_caller_uid::check(caller,admission_uid,before_policy) {
            return Err(());
        }
        let snapshot=policy(caller,requested,admission_uid)?;
        crate::management_caller_uid::finish_management(caller,admission_uid,retiring,after_policy)
            .map_err(|_| ())?;
        let namespace=self.floor.namespace;
        let sequence=self.floor.sequence;
        let (reserved,witness)=self.reserve_after_paged_journal(
            regions,key,limit,scheme,decode_owner,recode,hash,system,candidate,acquire,pin,
            decode,header_root,read,observed,commit,Ghost(container),Ghost(region),
        )?;
        let Some(id)=reserved else {return Err(());};
        let first=publish(id,lease)?;
        let table=advance(&first)?;
        let ghost initial=Map::<u128,L>::empty().insert(id,lease);
        assert(id!=retired);
        assert(publish.ensures((id,lease),Ok(first)));
        assert(advance.ensures((&first,),Ok(table)));
        assert(shard.get(retired)==mount_registry_after(initial,later.take(observed_after)).get(retired));
        let lookup = |installed: &Table, key: &u128| -> (entry: Option<L>)
            requires *installed == table, *key == retired,
            ensures entry == shard.get(retired), entry.is_none() ==> get.ensures((installed,key),None),
        {
            observe_mount_shard(installed,key,get,copy_lease,Ghost(shard),Ghost(value))
        };
        let selected=retired_lookup_after_mount_registry_history(
            retired,namespace,retired_sequence,sequence,&table,
            Ghost(initial),Ghost(later),Ghost(observed_after),Ghost(shard),lookup,authorize,
        );
        assert(get.ensures((&table,&retired),None));
        assert(exists|published:u128,first:&Table,live:&Table|
            #![trigger publish.ensures((published,lease),Ok(*first)), advance.ensures((first,),Ok(*live))]
            publish.ensures((published,lease),Ok(*first)) && advance.ensures((first,),Ok(*live))
            && get.ensures((live,&retired),None)
            && ((published & 0x3fff_ffff_ffff_ffff) | (((published >> 64) & 3) << 62)) > sequence as u128);
        let Ok(None)=selected else { return Err(()); };
        let status=crate::storage_lease_requester::require_live_entry(
            Ok(None),|| (),(),|_:&L| -> (live:bool) requires false { false },
        );
        let status=crate::mount_retirement::render_management_result(
            status,|_:L| -> (reply:Result<(),bool>) requires false { Ok(()) },
            |_:()| -> (reply:Result<(),bool>) ensures reply==Err(false) { Err(false) },
        );
        let carried=(snapshot,captured);
        let (grants,captured)=crate::mount_management_authority::dispatch_authority(
            Some(&carried),
            |approved:&(RestartMountPolicy<'a>,Option<Option<[u8;32]>>)| -> (out:(crate::mount_management_authority::MountGrants,Option<Option<[u8;32]>>))
                ensures out.1==approved.1,
                    out.0.full==approved.0.permits("storage:mount".spec_bytes()),
                    out.0.read==(approved.0.permits("storage:mount:read".spec_bytes())
                        || approved.0.permits("storage:mount:system:read".spec_bytes())),
                    out.0.write==(approved.0.permits("storage:mount:write".spec_bytes())
                        || approved.0.permits("storage:mount:system:write".spec_bytes())),
            {
                let snapshot=&approved.0;
                let effective=|view:&RestartMountPolicy<'a>,name:&str| -> (allowed:bool)
                    ensures allowed==view.permits(name.spec_bytes()),
                { view.allows(name.as_bytes()) };
                let grants=crate::mount_management_authority::grants_for(Some(snapshot),effective);
                assert(effective.ensures((snapshot,"storage:mount",),grants.full));
                let ghost (read_cap,system_read)=choose|read:bool,system:bool|
                    effective.ensures((snapshot,"storage:mount:read",),read)
                        && effective.ensures((snapshot,"storage:mount:system:read",),system) && grants.read==(read || system);
                assert(grants.read==(snapshot.permits("storage:mount:read".spec_bytes())
                    || snapshot.permits("storage:mount:system:read".spec_bytes())));
                let ghost (write_cap,system_write)=choose|write:bool,system:bool|
                    effective.ensures((snapshot,"storage:mount:write",),write)
                        && effective.ensures((snapshot,"storage:mount:system:write",),system) && grants.write==(write || system);
                assert(grants.write==(snapshot.permits("storage:mount:write".spec_bytes())
                    || snapshot.permits("storage:mount:system:write".spec_bytes())));
                (grants,approved.1)
            },
        );
        let (sync,revoke)=match crate::mount_management_authority::mutation_inputs(captured,requested,&grants) {
            None => (Err(true),Err(true)),
            Some((requester,requested,cross_owner)) => {
                assert(captured==Some(requester) && requested==retired && cross_owner==(grants.full || grants.write));
                let sync=crate::storage_lease_requester::begin_sync(
                    Ok(None),|| (),(),|_:&L| -> (live:bool) requires false { false },
                    |_:&L| -> (permit:Option<()>) requires false { None },|| (),
                );
                let revoke=crate::mount_retirement::retirement_target(Ok(None),|| ());
                (
                    crate::mount_retirement::render_management_result(
                        sync,|_:(L,())| -> (reply:Result<(),bool>) requires false { Ok(()) },
                        |_:()| -> (reply:Result<(),bool>) ensures reply==Err(false) { Err(false) },
                    ),
                    crate::mount_retirement::render_management_result(
                        revoke,|_:L| -> (reply:Result<(),bool>) requires false { Ok(()) },
                        |_:()| -> (reply:Result<(),bool>) ensures reply==Err(false) { Err(false) },
                    ),
                )
            },
        };
        Ok(((status,sync,revoke),Ghost((witness@,captured,transport_uid,grants,admission_uid))))
    }

}

}
