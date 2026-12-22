//! Relate startup watermark observations to the recovered System root.
use vstd::prelude::*;

verus! {

/// Relate presence or absence to a point read at the installed System root.
pub(crate) open spec fn recovered_watermark_at<H,Capture,Root,Read>(
    system:u64,recovered:&crate::hosted_recovered_roots::Loaded<u64>,
    watermark:Option<(crate::RootState,(u64,u64))>,capture:Capture,root:Root,read:Read,
) -> bool
    where Capture:FnOnce(u64)->Result<H,u8>,Root:FnOnce(&H)->Option<crate::RootState>,
        Read:FnOnce(&H,&[u8])->Result<Option<Vec<u8>>,u8>,
{
    match watermark {
        None => exists|h:&H,k:&[u8]|
            #[trigger] capture.ensures((system,),Ok(*h))
            && root.ensures((h,),recovered.roots@.get(system))
            && k@ == crate::hosted_mount_generation::mount_watermark_address()
            && #[trigger] read.ensures((h,k),Ok(None)),
        Some((selected,floor)) => recovered.roots@.get(system) == Some(selected)
            && recovered.history@.contains_key(system) && selected == recovered.history@[system].0
            && exists|h:&H,k:&[u8],bytes:Vec<u8>|
                #[trigger] capture.ensures((system,),Ok(*h))
                && root.ensures((h,),Some(selected))
                && k@ == crate::hosted_mount_generation::mount_watermark_address()
                && #[trigger] read.ensures((h,k),Ok(Some(bytes)))
                && crate::mount_watermark_codec::decoded_mount_watermark(bytes@) == Some(floor),
    }
}

/// Every successful capture sampled a different root from the opening read.
pub(super) open spec fn changed_since_open<H,Capture,Root>(
    system:u64, installed:Option<crate::RootState>, capture:Capture, root:Root,
) -> bool
    where Capture:FnOnce(u64)->Result<H,u8>, Root:FnOnce(&H)->Option<crate::RootState>,
{
    forall|h:&H| #[trigger] capture.ensures((system,),Ok(*h)) ==> !root.ensures((h,),installed)
}

/// Check the fresh-start adapter case with an absent committed root and row.
fn accept_empty_startup_point() -> (out: Result<(Option<crate::RootState>,Option<(u64,u64)>),u8>)
    ensures out == Ok((None,None)),
{
    let observed = crate::mount_watermark_codec::decode_rooted_observation(
        Ok((None::<crate::RootState>,None)),254u8,
        |row: Option<Vec<u8>>| -> (out: Result<Option<(u64,u64)>,u8>)
            requires row.is_none(),
            ensures out == Ok(None),
        { crate::mount_watermark_codec::decode_mount_watermark_observation(Ok(row),253u8) },
    )?;
    crate::mount_watermark_codec::require_recovered_root(None,observed,254u8)
}

/// Decode the startup watermark from the same System header that supplied the row.
pub(super) fn boot_watermark_from_captured_owner_point<H,Capture,Root,Read>(
    system:u64,recovered:&crate::hosted_recovered_roots::Loaded<u64>,
    capture:Capture,root:Root,read:Read,
) -> (out:Result<Option<(crate::RootState,(u64,u64))>,u8>)
    where Capture:FnOnce(u64)->Result<H,u8>,Root:FnOnce(&H)->Option<crate::RootState>,
        Read:FnOnce(&H,&[u8])->Result<Option<Vec<u8>>,u8>,
    requires vstd::std_specs::btree::btree_map_inv(&recovered.roots),
        vstd::laws_cmp::obeys_cmp::<u64>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        forall|owner:u64| #[trigger] recovered.roots@.contains_key(owner) ==>
            recovered.history@.contains_key(owner)
            && recovered.roots@[owner] == recovered.history@[owner].0,
        capture.requires((system,)),
        forall|h:&H| #[trigger] capture.ensures((system,),Ok(*h)) ==> root.requires((h,)),
        forall|h:&H,k:&[u8]| k@ == crate::hosted_mount_generation::mount_watermark_address()
            ==> #[trigger] read.requires((h,k)),
    ensures !recovered.roots@.contains_key(system) && out.is_ok() ==> out == Ok(None),
        changed_since_open(system,recovered.roots@.get(system),capture,root) ==> out.is_err(),
        out matches Ok(watermark) ==> recovered_watermark_at(system,recovered,watermark,capture,root,read),
{
    let installed = crate::hosted_recovered_roots::open_and_sample_cold_root(
        recovered,&system,
        |_:&&std::collections::BTreeMap<u64,crate::RootState>| -> (out:Result<(),u8>)
            ensures out == Ok(()),
        {Ok(())},
    )?;
    assert(installed == recovered.roots@.get(system));
    let (namespace,key) = crate::mount_watermark_codec::mount_watermark_location();
    let address = crate::encoding::composite(namespace,key);
    let key = address.as_slice();
    assert(key@ == crate::hosted_mount_generation::mount_watermark_address());
    assert forall|h:&H| #[trigger] capture.ensures((system,),Ok(*h))
        implies root.requires((h,)) && read.requires((h,key)) by {};
    let point = crate::hot_lookup::read_captured_point(system,key,capture,root,read);
    let ghost observed = point;
    let (selected,floor) = crate::mount_watermark_codec::decode_rooted_observation(
        point,254u8,
        |row:Option<Vec<u8>>| -> (out:Result<Option<(u64,u64)>,u8>)
            ensures out == match row {
                None => Ok(None),
                Some(bytes) => match crate::mount_watermark_codec::decoded_mount_watermark(bytes@) {
                    Some(value) => Ok(Some(value)),
                    None => Err(253),
                },
            },
        {crate::mount_watermark_codec::decode_mount_watermark_observation(Ok(row),253u8)},
    )?;
    let (_,floor) = crate::mount_watermark_codec::require_recovered_root(installed,(selected,floor),254u8)?;
    proof {
        assert(observed is Ok);
        let (at_root,row) = observed->Ok_0;
        assert(at_root == installed);
        let h = choose|h:&H| #[trigger] capture.ensures((system,),Ok(*h))
            && root.ensures((h,),at_root) && read.ensures((h,key),Ok(row));
        assert(!changed_since_open(system,installed,capture,root));
    }
    let Some(floor) = floor else {
        proof {
            assert(observed == Ok((installed,None)));
            let h = choose|h:&H| #[trigger] capture.ensures((system,),Ok(*h))
                && root.ensures((h,),installed) && read.ensures((h,key),Ok(None));
            assert(exists|header:&H,k:&[u8]|
                #[trigger] capture.ensures((system,),Ok(*header))
                && root.ensures((header,),installed)
                && k@ == crate::hosted_mount_generation::mount_watermark_address()
                && #[trigger] read.ensures((header,k),Ok(None))) by {
                assert(capture.ensures((system,),Ok(*h)));
                assert(read.ensures((h,key),Ok(None)));
            }
        }
        return Ok(None);
    };
    let Some(installed) = installed else { return Err(254); };
    proof {
        assert(recovered.roots@.get(system) == Some(installed));
        assert(recovered.history@.contains_key(system) && recovered.history@[system].0 == installed);
        assert(observed is Ok);
        let (r,row) = observed->Ok_0;
        assert(r == Some(installed));
        let bytes = row->Some_0;
        let h = choose|h:&H| #[trigger] capture.ensures((system,),Ok(*h))
            && root.ensures((h,),r) && read.ensures((h,key),Ok(row));
        assert(read.ensures((h,key),Ok(Some(bytes))));
        assert(crate::mount_watermark_codec::decoded_mount_watermark(bytes@) == Some(floor));
        assert(exists|h:&H,k:&[u8],bytes:Vec<u8>|
            #[trigger] capture.ensures((system,),Ok(*h))
            && root.ensures((h,),Some(installed))
            && k@ == crate::hosted_mount_generation::mount_watermark_address()
            && #[trigger] read.ensures((h,k),Ok(Some(bytes)))
            && crate::mount_watermark_codec::decoded_mount_watermark(bytes@) == Some(floor));
    }
    Ok(Some((installed,floor)))
}

}
