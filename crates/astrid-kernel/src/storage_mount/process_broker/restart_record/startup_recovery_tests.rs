//! Startup must reclaim one exited projection and leave a complete projection
//! whose parent is alive in place. The test records both through the
//! production helpers and does not relocate.

use std::path::{Path, PathBuf};

use super::super::{
    STORAGE_FILESYSTEM_SERVICE_LAUNCH_SCHEMA_V1, StateOwner, StorageMountId, StorageMountLeaseV1,
    StorageProviderAccessV1, StorageProviderParentLifetimeV1, StorageProviderServiceLaunchV1,
    StorageProviderViewV1, prepare_process_mount_layout,
};

struct RecordedProcess {
    pid: u32,
    start: String,
}

struct ExitedProjection {
    root: PathBuf,
    name: String,
    parent: RecordedProcess,
    providers: [RecordedProcess; 2],
}

struct RetainedProjection {
    root: PathBuf,
    name: String,
    parent: RecordedProcess,
    /// Recorded and reaped, so only the live parent keeps this projection.
    providers: [RecordedProcess; 2],
}

#[cfg(unix)]
#[tokio::test]
async fn startup_reclaims_an_exited_projection_and_keeps_a_live_parent() {
    let temporary = tempfile::tempdir().expect("temporary run directory");
    let run = temporary.path();
    let storage = run.join("process-storage");
    astrid_core::platform_fs::ensure_private_directory(&storage).expect("process storage");

    let exited = record_exited_projection(&storage).await;
    let retained = record_live_projection(&storage).await;
    assert_recorded_outcomes(&exited, &retained);

    let retained_record =
        std::fs::read(retained.root.join(super::RECORD_NAME)).expect("live launch record");
    let retained_receipts = retained_receipt_bytes(&retained);
    let retained_listing = entry_names(&retained.root);
    assert_eq!(entry_names(&exited.root), receipt_listing());
    let mut storage_before = vec![exited.name.clone(), retained.name.clone()];
    storage_before.sort();
    assert_eq!(entry_names(&storage), storage_before);

    super::inspect_previous_launches(run).unwrap();

    assert!(
        !exited.root.exists(),
        "exited projection root was not removed"
    );
    assert_eq!(entry_names(&storage), vec![retained.name.clone()]);
    assert!(retained.root.is_dir(), "live projection root was removed");
    assert_eq!(
        std::fs::read(retained.root.join(super::RECORD_NAME)).expect("retained launch record"),
        retained_record
    );
    assert_eq!(entry_names(&retained.root), retained_listing);
    assert_eq!(retained_receipt_bytes(&retained), retained_receipts);
}

fn assert_recorded_outcomes(exited: &ExitedProjection, retained: &RetainedProjection) {
    assert!(
        super::observe_process(exited.parent.pid, &exited.parent.start).original_instance_is_gone(),
        "exited parent is still the recorded instance"
    );
    for provider in &exited.providers {
        assert!(
            super::observe_process(provider.pid, &provider.start).original_instance_is_gone(),
            "exited provider is still the recorded instance"
        );
    }
    assert_eq!(
        super::observe_process(retained.parent.pid, &retained.parent.start),
        super::ProcessObservation::SameInstance
    );
    for provider in &retained.providers {
        assert!(
            super::observe_process(provider.pid, &provider.start).original_instance_is_gone(),
            "retained provider is still the recorded instance"
        );
    }
}

async fn record_exited_projection(storage: &Path) -> ExitedProjection {
    let projection = uuid::Uuid::new_v4();
    let root = private_root(storage, projection);
    let layout = prepare_process_mount_layout(&root, StateOwner::System).expect("exited layout");
    let mut parent = spawn_sleeper();
    let parent_pid = live_pid(&parent);
    let parent_start = live_start(parent_pid);
    super::record_launch(&root, projection, parent_pid, &parent_start, &layout)
        .expect("record exited launch");
    let mut workspace = record_provider_process(&layout.workspace, parent_pid, &parent_start);
    let mut owner = record_provider_process(&layout.home, parent_pid, &parent_start);
    let recorded = ExitedProjection {
        root,
        name: projection.simple().to_string(),
        parent: RecordedProcess {
            pid: parent_pid,
            start: parent_start,
        },
        providers: [
            RecordedProcess {
                pid: workspace.pid,
                start: workspace.start,
            },
            RecordedProcess {
                pid: owner.pid,
                start: owner.start,
            },
        ],
    };
    reap(&mut parent).await;
    reap(&mut workspace.child).await;
    reap(&mut owner.child).await;
    recorded
}

async fn record_live_projection(storage: &Path) -> RetainedProjection {
    let projection = uuid::Uuid::new_v4();
    let root = private_root(storage, projection);
    let layout = prepare_process_mount_layout(&root, StateOwner::System).expect("live layout");
    let pid = std::process::id();
    let start = live_start(pid);
    super::record_launch(&root, projection, pid, &start, &layout).expect("record live launch");
    // A complete projection whose providers have exited: only the live parent
    // separates it from the exited one.
    let (mut workspace, mut owner) = (
        record_provider_process(&layout.workspace, pid, &start),
        record_provider_process(&layout.home, pid, &start),
    );
    let providers = [
        RecordedProcess {
            pid: workspace.pid,
            start: workspace.start,
        },
        RecordedProcess {
            pid: owner.pid,
            start: owner.start,
        },
    ];
    reap(&mut workspace.child).await;
    reap(&mut owner.child).await;
    RetainedProjection {
        root,
        name: projection.simple().to_string(),
        parent: RecordedProcess { pid, start },
        providers,
    }
}

fn retained_receipt_bytes(retained: &RetainedProjection) -> Vec<Vec<u8>> {
    [
        super::ProviderRole::Workspace.receipt_name(),
        super::ProviderRole::Owner.receipt_name(),
    ]
    .map(|leaf| std::fs::read(retained.root.join(leaf)).expect("live provider receipt"))
    .to_vec()
}

struct ProviderChild {
    child: tokio::process::Child,
    pid: u32,
    start: String,
}

fn record_provider_process(
    mountpoint: &Path,
    parent_pid: u32,
    parent_start: &str,
) -> ProviderChild {
    let child = spawn_sleeper();
    let pid = live_pid(&child);
    let start = live_start(pid);
    let launch = provider_launch(mountpoint, parent_pid, parent_start);
    super::record_provider(&child, &launch).expect("record provider");
    ProviderChild { child, pid, start }
}

fn provider_launch(
    mountpoint: &Path,
    parent_pid: u32,
    parent_start: &str,
) -> StorageProviderServiceLaunchV1 {
    let resource = mountpoint.to_path_buf();
    StorageProviderServiceLaunchV1 {
        schema: STORAGE_FILESYSTEM_SERVICE_LAUNCH_SCHEMA_V1,
        lease: StorageMountLeaseV1 {
            mount_id: StorageMountId::new(),
            view: StorageProviderViewV1::Admin,
            access: StorageProviderAccessV1::ReadOnly,
            resource_path: resource.clone(),
            callback_path: resource.join("callback.sock"),
            lease_token: "unused".to_owned(),
            expires_at_epoch_secs: 0,
        },
        mountpoint: mountpoint.to_path_buf(),
        control_path: resource.join("control.sock"),
        parent: StorageProviderParentLifetimeV1 {
            pid: parent_pid,
            start_identity: Some(parent_start.to_owned()),
            token: "unused".to_owned(),
        },
    }
}

fn private_root(storage: &Path, projection: uuid::Uuid) -> PathBuf {
    let root = storage.join(projection.simple().to_string());
    astrid_core::platform_fs::ensure_private_directory(&root).expect("projection root");
    root
}

fn spawn_sleeper() -> tokio::process::Child {
    tokio::process::Command::new("/bin/sleep")
        .arg("60")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn recorded process")
}

fn live_pid(child: &tokio::process::Child) -> u32 {
    child.id().expect("recorded process has a pid")
}

fn live_start(pid: u32) -> String {
    super::parent_start_identity(pid).expect("recorded process start identity")
}

async fn reap(child: &mut tokio::process::Child) {
    child.start_kill().expect("stop recorded process");
    child.wait().await.expect("reap recorded process");
}

fn entry_names(directory: &Path) -> Vec<String> {
    let mut names = std::fs::read_dir(directory)
        .expect("read directory")
        .map(|entry| {
            entry
                .expect("directory entry")
                .file_name()
                .into_string()
                .expect("utf-8 directory entry")
        })
        .collect::<Vec<_>>();
    names.sort();
    names
}

fn receipt_listing() -> Vec<String> {
    sorted_names([
        super::RECORD_NAME,
        super::WORKSPACE_MOUNTPOINT,
        super::OWNER_MOUNTPOINT,
        super::ProviderRole::Workspace.receipt_name(),
        super::ProviderRole::Owner.receipt_name(),
    ])
}

fn sorted_names<const N: usize>(names: [&str; N]) -> Vec<String> {
    let mut names = names.map(str::to_owned).to_vec();
    names.sort();
    names
}
