// Production volume recovery modules used by the hosted proofs.

#[path = "../crates/astrid-storage/src/volume/hosted/footer.rs"]
mod hosted_volume_footer;
#[path = "../crates/astrid-storage/src/volume/hosted/reclaim_region.rs"]
mod hosted_volume_reclaim_region;
#[path = "../crates/astrid-storage/src/volume/hosted/extent_index/checkpoint_wire.rs"]
mod hosted_paged_checkpoint_wire;
#[path = "../crates/astrid-storage/src/volume/hosted/recover/paged_catalogue.rs"]
mod hosted_paged_catalogue;
#[path = "../crates/astrid-storage/src/volume/hosted/recover/region_create.rs"]
mod hosted_volume_region_create;
#[path = "../crates/astrid-storage/src/volume/hosted/reclaim_cleanup.rs"]
mod hosted_volume_reclaim_cleanup;
mod hosted_reclaim_crash;

#[path = "../crates/astrid-storage/src/volume/hosted/operation.rs"]
mod hosted_volume_operation;

#[path = "../crates/astrid-storage/src/volume/hosted/record/mod.rs"]
mod hosted_volume_record;

mod hosted_volume_append_crash;

#[path = "../crates/astrid-storage/src/volume/hosted/region_move.rs"]
mod hosted_volume_region_move;

#[path = "../crates/astrid-storage/src/volume/hosted/metadata_wire.rs"]
mod hosted_volume_metadata_wire;

#[path = "../crates/astrid-storage/src/volume/hosted/metadata_replay.rs"]
mod hosted_volume_metadata_replay;
mod hosted_volume_compaction_replay;

#[path = "../crates/astrid-storage/src/volume/metadata_mutation.rs"]
mod hosted_volume_metadata_mutation;

#[path = "../crates/astrid-storage/src/volume/region_key.rs"]
mod hosted_volume_region_key;

#[path = "../crates/astrid-storage/src/volume/read_cursor.rs"]
mod hosted_volume_read_cursor;
