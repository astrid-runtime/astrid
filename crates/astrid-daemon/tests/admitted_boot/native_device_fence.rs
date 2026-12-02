use super::{AstridHome, failed_boot, launch, stop};
use std::sync::Arc;

#[test]
fn malformed_native_device_marker_blocks_fresh_daemon_readiness() {
    let root = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(root.path().join("home"));
    let workspace = root.path().join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    let mut daemon = launch(&home, &workspace, &root.path().join("seed.log"), false);
    stop(&home, &mut daemon);

    let owner = astrid_core::PrincipalUid::from_bytes([1; 32]);
    let key = format!("{owner}/aaaaaaaaaaaaaaaa/legacy");
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let change_marker = |bytes: Vec<u8>| {
        runtime.block_on(async {
            let store = astrid_storage::open_runtime_principal_store(
                &home,
                Arc::new(|_: &astrid_storage::StateOwner| Ok(None)),
            )
            .await
            .unwrap();
            store
                .kv()
                .set("system:native:retired-devices", &key, bytes)
                .await
                .unwrap();
        });
    };
    change_marker(vec![0]);
    failed_boot(
        &home,
        &workspace,
        &root.path().join("invalid.log"),
        false,
        "invalid native device retirement row",
    );
    change_marker(vec![1]);
    let mut recovered = launch(&home, &workspace, &root.path().join("recovered.log"), false);
    stop(&home, &mut recovered);
}
