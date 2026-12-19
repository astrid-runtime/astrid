//! Refine the guarded System lookup from the recovered journal history.
use super::*;

verus! {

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

}

}
