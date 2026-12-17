//! Installation of checksum-verified streamed records during recovery.
use super::{
    BTreeMap, RecordHeader, RegionState, VolumeRegion, footer, invalid_transition, io,
    overlay_extent, region_create, tail_write_span_error,
};

pub(super) fn apply_write_record(
    regions: &mut BTreeMap<VolumeRegion, RegionState>,
    header: &RecordHeader,
    payload: Option<&[u8]>,
    selected: footer::AuthenticatedWrite,
) -> io::Result<()> {
    footer::install_authenticated_write(
        header.payload,
        selected,
        payload.is_some(),
        |span| {
            let state = region_create::select_recovered_region(regions, &header.name)
                .ok_or_else(|| invalid_transition("write before create"))?;
            region_create::apply_recovered_write(
                state.length,
                header.logical_offset,
                span,
                || invalid_transition("write range overflow"),
                |start, end, physical, length| {
                    if !region_create::install_first_recovered_extent(state, start, end, physical) {
                        overlay_extent(&mut state.extents, start, end, physical);
                        state.length = length;
                    }
                    Ok(())
                },
            )
        },
        |error| match error {
            footer::TailWriteSpanError::Unexpected => {
                invalid_transition("write retained an unexpected payload")
            },
            error => tail_write_span_error(&error),
        },
    )
}
