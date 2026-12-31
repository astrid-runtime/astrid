// Checkpoint proof modules included at the verification crate root.

mod hosted_checkpoint_compaction;
mod hosted_checkpoint_leaf_roundtrip;
mod hosted_checkpoint_cold_slot;
mod hosted_checkpoint_point;
mod hosted_checkpoint_descent;
mod hosted_checkpoint_leaf_record;
mod hosted_checkpoint_record;
mod hosted_checkpoint_entries;
mod hosted_checkpoint_value;
mod hosted_checkpoint_summary;
mod hosted_checkpoint_branch;
mod hosted_checkpoint_child;
mod hosted_checkpoint_key_field;
mod hosted_checkpoint_reference;
mod hosted_checkpoint_page;
mod hosted_checkpoint_leaf;
mod hosted_checkpoint_walk;
mod hosted_checkpoint_membership;
mod hosted_mount_checkpoint_path;

#[path = "../crates/astrid-storage/src/kv/tree/checkpoint_window.rs"]
mod checkpoint_window;

#[path = "../crates/astrid-storage/src/kv/tree/checkpoint_coalesce.rs"]
mod checkpoint_coalesce;

#[path = "../crates/astrid-storage/src/kv/tree/checkpoint_partition.rs"]
mod checkpoint_partition;

#[path = "../crates/astrid-storage/src/kv/tree/checkpoint_leaf_rebuild.rs"]
mod checkpoint_leaf_rebuild;

#[path = "../crates/astrid-storage/src/kv/tree/checkpoint_stage.rs"]
mod checkpoint_stage;

#[path = "../crates/astrid-storage/src/kv/tree/checkpoint_branch_writer.rs"]
mod checkpoint_branch_writer;
