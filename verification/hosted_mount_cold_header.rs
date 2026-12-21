//! Bind cold mount header capture to the retained projection record.
use super::hosted_mount_id_history::{projected_restart_row, restart_row_bytes};
use vstd::prelude::*;

verus! {
pub(super) struct ColdMountHeader<'a> {
    pub(super) root: crate::RootState,
    pub(super) component: crate::ObjectId,
    pub(super) overlay: &'a crate::overlay::OverlayMap,
}

pub(super) fn capture_cold_mount_header<'a, Capture, Check>(
    root: crate::RootState, component: crate::ObjectId, record: &crate::ObjectRecord,
    version: crate::ObjectFormatVersion, malformed_header: String, capture: Capture, check: Check,
    Ghost(capture_error): Ghost<String>, Ghost(overlay): Ghost<&'a crate::overlay::OverlayMap>,
) -> (out: Result<ColdMountHeader<'a>, String>)
    where Capture: FnOnce(crate::RootState, crate::ObjectId, &crate::ObjectRecord, crate::delta_chain::Head) -> Result<ColdMountHeader<'a>, String>,
        Check: Fn(&[u8]) -> Option<()> + Copy,
    requires
        forall|key: &[u8]| #[trigger] check.requires((key,)),
        forall|head: crate::delta_chain::Head| capture.requires((root, component, record, head)),
        forall|head: crate::delta_chain::Head, value: ColdMountHeader<'a>|
            #[trigger] capture.ensures((root, component, record, head), Ok(value))
                ==> value.root == root && value.component == component && value.overlay == overlay,
        forall|head: crate::delta_chain::Head, error: String|
            #[trigger] capture.ensures((root, component, record, head), Err(error))
                ==> error == capture_error,
    ensures
        out matches Ok(header) ==> header.root == root && header.component == component
            && header.overlay == overlay
            && exists|head: crate::delta_chain::Head|
                #[trigger] capture.ensures((root, component, record, head), Ok(header))
                && crate::projection_record::valid(record, version, crate::projection_record::ROOT_LABEL,
                    check, Ok(head)),
        out matches Err(error) ==> error == malformed_header
            || error == capture_error && exists|head: crate::delta_chain::Head|
                #[trigger] capture.ensures((root, component, record, head), Err(error)),
{
    let head = match crate::projection_record::decode(
        record, version, crate::projection_record::ROOT_LABEL, check,
    ) {
        Ok(head) => head,
        Err(_) => return Err(malformed_header),
    };
    capture(root, component, record, head)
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
