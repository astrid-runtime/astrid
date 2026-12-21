//! Bind cold mount header capture to the retained projection record.
use super::hosted_mount_id_history::{projected_restart_row, restart_row_bytes};
use vstd::prelude::*;

verus! {
pub(super) struct ColdMountHeader<'a> {
    pub(super) root: crate::RootState,
    pub(super) component: crate::ObjectId,
    pub(super) overlay: &'a crate::overlay::OverlayMap,
}

pub(super) open spec fn retained_projection_read<Check>(
    recovered: &crate::hosted_recovered_roots::Loaded<u64>, version: crate::ObjectFormatVersion, check: Check,
    address: crate::ObjectId, head: crate::delta_chain::Head,
) -> bool
    where Check: Fn(&[u8]) -> Option<()> + Copy,
{
    recovered.records@.contains_key(address)
        && crate::projection_record::valid(&recovered.records@[address], version,
            crate::projection_record::ROOT_LABEL, check, Ok(head))
}

pub(super) open spec fn retained_projection_chain<Check>(
    recovered: &crate::hosted_recovered_roots::Loaded<u64>, version: crate::ObjectFormatVersion, check: Check,
    chain: crate::delta_chain::Chain, end: Option<crate::ObjectId>,
) -> bool
    where Check: Fn(&[u8]) -> Option<()> + Copy,
{
    &&& (forall|i: int| 0 <= i < chain.newest_first@.len() ==> {
        let row = #[trigger] chain.newest_first@[i];
        let previous = if i + 1 < chain.newest_first@.len() {
            Some(chain.newest_first@[i + 1].object)
        } else { end };
        retained_projection_read(recovered, version, check, row.object,
            crate::delta_chain::Head::Delta {
                previous, depth: row.depth, delta_bytes: row.delta_bytes,
                mutations: row.mutations, totals: row.totals,
            })
    })
    &&& match end {
        Some(address) => retained_projection_read(recovered, version, check,
            address, crate::delta_chain::Head::Checkpoint { tree: chain.tree, totals: chain.totals }),
        None => chain.tree.is_none() && crate::delta_chain::zero(chain.totals),
    }
}

fn decode_cold_projection_head<Check>(
    record: &crate::ObjectRecord, version: crate::ObjectFormatVersion, check: Check,
) -> (out: Result<crate::delta_chain::Head, String>)
    where Check: Fn(&[u8]) -> Option<()> + Copy,
    requires forall|key: &[u8]| #[trigger] check.requires((key,)),
    ensures out matches Ok(head) ==> crate::projection_record::valid(
        record, version, crate::projection_record::ROOT_LABEL, check, Ok(head)),
{
    crate::projection_record::decode(record, version, crate::projection_record::ROOT_LABEL, check)
        .map_err(|_| String::new())
}

fn decode_retained_projection_at<Check>(
    recovered: &crate::hosted_recovered_roots::Loaded<u64>, address: crate::ObjectId,
    version: crate::ObjectFormatVersion, check: Check,
) -> (out: Result<crate::delta_chain::Head, String>)
    where Check: Fn(&[u8]) -> Option<()> + Copy,
    requires vstd::std_specs::btree::btree_map_inv(&recovered.records),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|key: &[u8]| #[trigger] check.requires((key,)),
    ensures out matches Ok(head) ==> recovered.records@.contains_key(address)
        && crate::projection_record::valid(&recovered.records@[address], version,
            crate::projection_record::ROOT_LABEL, check, Ok(head)),
{
    let record = recovered.records.get(&address).ok_or_else(String::new)?;
    assert(*record == recovered.records@[address]);
    decode_cold_projection_head(record, version, check)
}

pub(super) fn capture_cold_mount_header<'a, Capture, Check>(
    root: crate::RootState, component: crate::ObjectId, record: &crate::ObjectRecord,
    owner: &u64, version: crate::ObjectFormatVersion, malformed_header: String,
    capture: Capture, check: Check, recovered: &crate::hosted_recovered_roots::Loaded<u64>,
    Ghost(capture_error): Ghost<String>, Ghost(overlay): Ghost<&'a crate::overlay::OverlayMap>,
) -> (out: Result<ColdMountHeader<'a>, String>)
    where Capture: FnOnce(crate::RootState, crate::ObjectId, &crate::ObjectRecord, crate::delta_chain::Chain) -> Result<ColdMountHeader<'a>, String>,
        Check: Fn(&[u8]) -> Option<()> + Copy,
    requires
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        vstd::std_specs::btree::btree_map_inv(&recovered.records),
        forall|key: &[u8]| #[trigger] check.requires((key,)),
        recovered.records@.contains_key(component),
        *record == recovered.records@[component],
        forall|chain: crate::delta_chain::Chain| capture.requires((root, component, record, chain)),
        forall|chain: crate::delta_chain::Chain, value: ColdMountHeader<'a>|
            #[trigger] capture.ensures((root, component, record, chain), Ok(value))
                ==> value.root == root && value.component == component && value.overlay == overlay,
        forall|chain: crate::delta_chain::Chain, error: String|
            #[trigger] capture.ensures((root, component, record, chain), Err(error))
                ==> error == capture_error,
    ensures
        out matches Ok(header) ==> header.root == root && header.component == component
            && header.overlay == overlay
            && exists|chain: crate::delta_chain::Chain, end: Option<crate::ObjectId>|
                #[trigger] capture.ensures((root, component, record, chain), Ok(header))
                && #[trigger] retained_projection_chain(recovered, version, check, chain, end)
                && (chain.newest_first@.len() > 0 ==> chain.newest_first@[0].object == component),
        out matches Err(error) ==> error == malformed_header
            || error == capture_error && exists|chain: crate::delta_chain::Chain|
                #[trigger] capture.ensures((root, component, record, chain), Err(error)),
{
    let load = |_: &u64, address: crate::ObjectId| -> (out: Result<crate::delta_chain::Head, String>)
        requires vstd::std_specs::btree::btree_map_inv(&recovered.records),
            vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
            forall|key: &[u8]| #[trigger] check.requires((key,)),
        ensures out matches Ok(head) ==> retained_projection_read(
            recovered, version, check, address, head),
    {
        decode_retained_projection_at(recovered, address, version, check)
    };
    let chain = match crate::delta_chain::walk(owner, component, load) {
        Ok(chain) => chain,
        Err(_) => return Err(malformed_header),
    };
    proof {
        let end = choose|end: Option<crate::ObjectId>|
            #[trigger] crate::delta_chain::complete(owner, component, chain, end, load);
        assert forall|i: int| 0 <= i < chain.newest_first@.len() implies {
            let row = #[trigger] chain.newest_first@[i];
            let previous = if i + 1 < chain.newest_first@.len() {
                Some(chain.newest_first@[i + 1].object)
            } else { end };
            retained_projection_read(recovered, version, check, row.object,
                crate::delta_chain::Head::Delta {
                    previous, depth: row.depth, delta_bytes: row.delta_bytes,
                    mutations: row.mutations, totals: row.totals,
                })
        } by {
            crate::delta_chain::at(owner, component, chain.newest_first@, end, load, i);
        }
        if chain.newest_first@.len() > 0 {
            crate::delta_chain::at(owner, component, chain.newest_first@, end, load, 0);
        }
        assert(retained_projection_chain(recovered, version, check, chain, end));
    }
    capture(root, component, record, chain)
}

pub(super) fn read_cold_projected_watermark<'a, Read>(
    header: &'a ColdMountHeader<'a>,
    key: &[u8], read: Read, Ghost(checkpoint_row): Ghost<Result<Option<Vec<u8>>, String>>,
) -> (out: Result<Option<Vec<u8>>, String>)
    where Read: FnOnce(crate::RootState, crate::ObjectId, &[u8]) -> Result<Option<Vec<u8>>, String>,
    requires
        key@ == crate::hosted_mount_generation::mount_watermark_address(),
        forall|address: &[u8]| address@ == key@ ==> #[trigger] read.requires((header.root, header.component, address)),
        forall|address: &[u8], observed: Result<Option<Vec<u8>>, String>|
            address@ == key@ && #[trigger] read.ensures((header.root, header.component, address), observed)
                ==> observed == checkpoint_row,
    ensures
        restart_row_bytes(out) == projected_restart_row(header.overlay, checkpoint_row),
        header.overlay.value_at(key@).is_none() ==> exists|address: &[u8]| address@ == key@
            && #[trigger] read.ensures((header.root, header.component, address), out),
{
    let select_overlay = |captured: &'a ColdMountHeader<'a>| -> (rows: &'a crate::overlay::OverlayMap)
        requires captured == header,
        ensures rows == header.overlay,
    { captured.overlay };
    let checkpoint = |captured: &'a ColdMountHeader<'a>, address: &[u8]|
        -> (out: Result<Option<Vec<u8>>, String>)
        requires captured == header,
            address@ == crate::hosted_mount_generation::mount_watermark_address(),
        ensures read.ensures((header.root, header.component, address), out),
    { read(captured.root, captured.component, address) };
    let observed = crate::related_selection::read_captured_projection(
        header, key, select_overlay, checkpoint,
    );
    proof {
        let rows = choose|rows: &'a crate::overlay::OverlayMap|
            #[trigger] select_overlay.ensures((header,), rows)
            && match rows.value_at(key@) {
                None => checkpoint.ensures((header, key), observed),
                Some(None) => observed == Ok(None),
                Some(Some(value)) => observed matches Ok(Some(bytes)) && bytes@ == value@,
            };
        assert(rows == header.overlay);
        if rows.value_at(key@).is_none() {
            assert(read.ensures((header.root, header.component, key), observed));
            assert(observed == checkpoint_row);
        }
        assert(restart_row_bytes(observed) == projected_restart_row(header.overlay, checkpoint_row));
    }
    observed
}

}
