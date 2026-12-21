//! Match the recovered mount watermark to the installed System root.
use vstd::prelude::*;

verus! {

pub(super) fn cold_lookup_from_projected_row(
    point: Result<(Option<crate::RootState>,Option<Vec<u8>>), String>,
    installed: crate::RootState, wrong_root: String,
    retired: u128, retired_sequence: u64, namespace: u64, recovered: u64,
    admissions: &[(u64, u128, u64, bool)],
    missing_row: String, malformed_row: String, inconsistent_row: String,
    missing: String, revoke_missing: String, stale: String,
) -> (out: Result<(Result<u64, String>, Result<u64, String>), String>)
    requires
        retired_sequence <= recovered,
        (retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62) == retired_sequence as u128,
        forall|i: int| 0 <= i < admissions.len() ==>
            recovered < admissions@[i].0
            && ((admissions@[i].1 & 0x3fff_ffff_ffff_ffff)
                | (((admissions@[i].1 >> 64) & 3) << 62)) == admissions@[i].0 as u128,
    ensures out == match point {
        Err(error) => Err(error),
        Ok((root, row)) => if root.is_none() && row.is_some() { Err(wrong_root) }
            else {
                match row {
                    Some(bytes) if crate::mount_watermark_codec::decoded_mount_watermark(bytes@).is_none() =>
                        Err(malformed_row),
                    _ => if root != Some(installed) { Err(wrong_root) } else {
                        crate::hosted_mount_id_history::restart_lookup_outcome(
                            crate::hosted_mount_id_history::restart_row_bytes(Ok(row)), namespace, recovered,
                            missing_row, malformed_row, inconsistent_row, missing, revoke_missing)
                    },
                }
            },
    },
{
    let decode = |row: Option<Vec<u8>>| -> (out: Result<Option<(u64,u64)>, String>)
        ensures out == match row {
            None => Ok(None),
            Some(bytes) => match crate::mount_watermark_codec::decoded_mount_watermark(bytes@) {
                Some(value) => Ok(Some(value)),
                None => Err(malformed_row),
            },
        },
    {
        crate::mount_watermark_codec::decode_mount_watermark_observation(Ok(row), malformed_row)
    };
    let (root, value) =
        crate::mount_watermark_codec::decode_rooted_observation(point, wrong_root.clone(), decode)?;
    if !crate::hot_lookup::same_root(root, Some(installed)) {
        return Err(wrong_root);
    }
    let (observed_namespace, observed_sequence) = value.ok_or(missing_row)?;
    if observed_namespace != namespace || observed_sequence != recovered {
        return Err(inconsistent_row);
    }
    Ok(crate::hosted_mount_id_history::cold_mount_publications_refuse_retired_management(
        retired, retired_sequence, observed_sequence, admissions, missing, revoke_missing, stale,
    ))
}

}
