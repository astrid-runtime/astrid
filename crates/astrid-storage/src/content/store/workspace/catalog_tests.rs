use super::*;

#[test]
fn workspace_file_rename_resolves_pending_catalog_nodes() {
    let content = content();
    let branches = WorkspaceBranchStore::new(Arc::clone(&content));
    let owner = owner();
    let id = WorkspaceUid::from_bytes([91; 16]);
    branches.begin_with_uid(&owner, id).unwrap();
    let fs = branches.filesystem(owner, id);
    for name in ["alpha", "beta", "gamma"] {
        fs.write(&FilesystemPath::new(name).unwrap(), name.as_bytes())
            .unwrap();
    }
    fs.rename(
        &FilesystemPath::new("alpha").unwrap(),
        &FilesystemPath::new("delta").unwrap(),
    )
    .unwrap();
    assert_eq!(
        fs.read(
            &FilesystemPath::new("delta").unwrap(),
            0,
            u64::try_from(b"alpha".len()).unwrap(),
        )
        .unwrap(),
        b"alpha"
    );
    assert!(fs.stat(&FilesystemPath::new("alpha").unwrap()).is_err());
    for name in ["beta", "gamma"] {
        assert_eq!(
            fs.read(
                &FilesystemPath::new(name).unwrap(),
                0,
                u64::try_from(name.len()).unwrap(),
            )
            .unwrap(),
            name.as_bytes()
        );
    }
    assert_eq!(content.list_prefix(&owner, "").unwrap().len(), 0);
    fs.promote().unwrap();
    assert_eq!(
        content
            .read(&owner, &ContentName::new("delta").unwrap())
            .unwrap(),
        Some(b"alpha".to_vec())
    );
}

#[test]
fn workspace_rename_preserves_authenticated_principal_binding() {
    let content = content();
    let branches = WorkspaceBranchStore::new(Arc::clone(&content));
    let owner = owner();
    let binding_uid = PrincipalUid::from_bytes([0x93; 32]);
    let prefix = ContentName::new("workspace").unwrap();
    let id = WorkspaceUid::from_bytes([0x94; 16]);
    branches
        .begin_for_uid_at(&owner, binding_uid, id, prefix.clone())
        .unwrap();
    let fs = branches.filesystem(owner, id);
    fs.write(&FilesystemPath::new("before").unwrap(), b"bound")
        .unwrap();
    fs.rename(
        &FilesystemPath::new("before").unwrap(),
        &FilesystemPath::new("after").unwrap(),
    )
    .unwrap();

    assert_eq!(
        branches.describe(&owner, id).unwrap().binding_uid(),
        Some(binding_uid)
    );
    assert!(
        branches
            .binding_for_uid(&owner, binding_uid, &prefix)
            .unwrap()
            .is_some()
    );
    fs.write(&FilesystemPath::new("next").unwrap(), b"still bound")
        .unwrap();
    assert_eq!(
        fs.read(&FilesystemPath::new("after").unwrap(), 0, 5)
            .unwrap(),
        b"bound"
    );
}

#[test]
fn workspace_subtree_replacement_resolves_all_pending_catalog_mutations() {
    let content = content();
    let branches = WorkspaceBranchStore::new(Arc::clone(&content));
    let owner = owner();
    let id = WorkspaceUid::from_bytes([92; 16]);
    branches.begin_with_uid(&owner, id).unwrap();
    let fs = branches.filesystem(owner, id);
    for name in ["old", "new"] {
        fs.create_dir(&FilesystemPath::new(name).unwrap()).unwrap();
    }
    for name in ["old/alpha", "old/beta", "untouched"] {
        fs.write(&FilesystemPath::new(name).unwrap(), name.as_bytes())
            .unwrap();
    }
    fs.rename_replacing(
        &FilesystemPath::new("old").unwrap(),
        &FilesystemPath::new("new").unwrap(),
    )
    .unwrap();
    for (name, bytes) in [
        ("new/alpha", "old/alpha"),
        ("new/beta", "old/beta"),
        ("untouched", "untouched"),
    ] {
        assert_eq!(
            fs.read(
                &FilesystemPath::new(name).unwrap(),
                0,
                u64::try_from(bytes.len()).unwrap(),
            )
            .unwrap(),
            bytes.as_bytes()
        );
    }
    assert!(fs.stat(&FilesystemPath::new("old").unwrap()).is_err());
    fs.promote().unwrap();
    assert_eq!(
        content
            .read(&owner, &ContentName::new("new/alpha").unwrap())
            .unwrap(),
        Some(b"old/alpha".to_vec())
    );
}

#[test]
fn reference_rewrite_preserves_legacy_labels_and_unrelated_objects() {
    let id = WorkspaceUid::from_bytes([0xab; 16]);
    let peer = WorkspaceUid::from_bytes([0xba; 16]);
    let canonical = format!("workspace-promoted/{id}");
    assert_eq!(
        reference_transition::encode_receipt(id.as_bytes()),
        canonical.as_bytes()
    );

    let bare = "aB".repeat(16);
    for spelling in [bare.clone(), format!("workspace/{bare}")] {
        assert_eq!(parse_workspace_uid(spelling.as_bytes()), Some(id));
        let receipt = format!("workspace-promoted/{spelling}");
        assert_eq!(parse_workspace_receipt_uid(receipt.as_bytes()), Some(id));
        assert_eq!(parse_workspace_uid(receipt.as_bytes()), None);
    }
    let object = ObjectId::new([7; 32]);
    let reference = |bytes: Vec<u8>| ObjectReference::owns(ReferenceLabel::new(bytes), object);
    let keep = [
        reference(peer.to_string().into_bytes()),
        reference(vec![0xff; 32]),
        reference(format!("workspace-promoted/{peer}").into_bytes()),
        reference(format!("Workspace/{bare}").into_bytes()),
    ];
    let mut records = vec![
        reference(bare.into_bytes()),
        keep[0].clone(),
        keep[1].clone(),
        reference(id.to_string().into_bytes()),
        keep[2].clone(),
        reference(canonical.as_bytes().to_vec()),
        keep[3].clone(),
    ];
    let target = ObjectId::new([8; 32]);
    reference_transition::rewrite(&mut records, id.as_bytes(), Some(target));
    assert_eq!(&records[..keep.len()], &keep);
    let receipt = records.last().unwrap();
    assert_eq!(
        receipt,
        &ObjectReference::owns(ReferenceLabel::new(canonical.into_bytes()), target)
    );
    reference_transition::rewrite(&mut records, id.as_bytes(), None);
    reference_transition::rewrite(&mut records, id.as_bytes(), None);
    assert_eq!(records, keep);
}
