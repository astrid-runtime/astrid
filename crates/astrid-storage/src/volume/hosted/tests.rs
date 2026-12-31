use super::reclaim::set_test_swap_hook;
use super::*;
use crate::volume::VolumeFile;

fn append_valid_uncommitted_write(path: &std::path::Path, sequence: u64, payload: &[u8]) {
    append_valid_record(path, sequence, Operation::Write, b"objects", 0, payload);
}

fn append_valid_record(
    path: &std::path::Path,
    sequence: u64,
    operation: Operation,
    name: &[u8],
    logical_offset: u64,
    payload: &[u8],
) {
    let name_len = u16::try_from(name.len()).unwrap();
    let payload_len = u64::try_from(payload.len()).unwrap();
    let total = u64::try_from(RECORD_FIXED_BYTES)
        .unwrap()
        .checked_add(u64::from(name_len))
        .and_then(|value| value.checked_add(payload_len))
        .unwrap();
    let mut hasher = blake3::Hasher::new_derive_key("astrid volume record v1");
    hasher.update(&sequence.to_le_bytes());
    hasher.update(&[operation as u8]);
    hasher.update(&name_len.to_le_bytes());
    hasher.update(&logical_offset.to_le_bytes());
    hasher.update(&payload_len.to_le_bytes());
    hasher.update(name);
    hasher.update(payload);
    let checksum = *hasher.finalize().as_bytes();
    let mut record = Vec::new();
    record.extend_from_slice(&RECORD_MAGIC);
    record.extend_from_slice(&total.to_le_bytes());
    record.extend_from_slice(&sequence.to_le_bytes());
    record.extend_from_slice(&[operation as u8]);
    record.extend_from_slice(&name_len.to_le_bytes());
    record.extend_from_slice(&logical_offset.to_le_bytes());
    record.extend_from_slice(&payload_len.to_le_bytes());
    record.extend_from_slice(&checksum);
    record.extend_from_slice(name);
    record.extend_from_slice(payload);
    let mut file = OpenOptions::new().append(true).open(path).unwrap();
    file.write_all(&record).unwrap();
    file.sync_all().unwrap();
}

#[test]
fn hosted_volume_rejects_astvol2_header() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("astrid.volume");
    std::fs::write(&path, b"ASTVOL2\0").unwrap();
    let error = HostedFileVolume::open(&path).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert!(
        error.to_string().contains("invalid Astrid volume header"),
        "{error}"
    );
}

#[test]
fn hosted_volume_recovers_regions_without_host_directory_projection() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("astrid.volume");
    let region = VolumeRegion::new("store/objects").unwrap();
    {
        let volume = HostedFileVolume::open(&path).unwrap();
        volume.create_region(&region, true).unwrap();
        volume.write_region_at(&region, 0, b"abcdef").unwrap();
        volume.write_region_at(&region, 2, b"XY").unwrap();
        volume.set_region_len(&region, 8).unwrap();
        volume.sync().unwrap();
    }
    let volume = HostedFileVolume::open(&path).unwrap();
    let mut bytes = [0xff; 8];
    assert_eq!(volume.read_region_at(&region, 0, &mut bytes).unwrap(), 8);
    assert_eq!(&bytes, b"abXYef\0\0");
    assert_eq!(std::fs::read_dir(temporary.path()).unwrap().count(), 1);
}

#[test]
fn legacy_empty_commit_rejects_invalid_write_checksum() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("astrid.volume");
    std::fs::write(&path, VOLUME_MAGIC).unwrap();
    append_valid_record(&path, 1, Operation::Create, b"objects", 0, &[]);
    append_valid_record(&path, 2, Operation::Write, b"objects", 0, b"legacy");
    append_valid_record(
        &path,
        3,
        Operation::Commit,
        COMMIT_REGION.as_bytes(),
        0,
        &[],
    );
    let mut bytes = std::fs::read(&path).unwrap();
    let create_length = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
    let write_offset = VOLUME_MAGIC.len() as u64 + create_length;
    bytes[usize::try_from(write_offset).unwrap() + 43] ^= 0x80;
    std::fs::write(&path, &bytes).unwrap();

    let error = HostedFileVolume::open(&path).expect_err("legacy write must authenticate");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("checksum"), "{error}");
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
}

#[test]
fn hosted_volume_reclaim_shrinks_and_recovers_swap_artifacts() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("astrid.volume");
    let region = VolumeRegion::new("objects").unwrap();
    {
        let volume = HostedFileVolume::open(&path).unwrap();
        volume.create_region(&region, true).unwrap();
        volume
            .write_region_at(&region, 0, &vec![0xAA; 256 * 1024])
            .unwrap();
        volume.write_region_at(&region, 0, b"small").unwrap();
        volume.set_region_len(&region, 5).unwrap();
        volume.sync().unwrap();
        let before = std::fs::metadata(&path).unwrap().len();
        volume.reclaim().unwrap();
        let after = std::fs::metadata(&path).unwrap().len();
        assert!(
            after < before,
            "reclaim did not shrink volume: {before} -> {after}"
        );
    }

    let previous = reclaim::previous_path(&path);
    let temporary_path = reclaim::temp_path(&path);
    std::fs::copy(&path, &previous).unwrap();
    std::fs::remove_file(&path).unwrap();
    let volume = HostedFileVolume::open(&path).unwrap();
    let mut bytes = [0; 5];
    volume.read_region_at(&region, 0, &mut bytes).unwrap();
    assert_eq!(&bytes, b"small");
    assert!(!previous.exists());
    drop(volume);

    std::fs::write(&temporary_path, b"uncommitted replacement").unwrap();
    let volume = HostedFileVolume::open(&path).unwrap();
    assert!(!temporary_path.exists());
    drop(volume);
}

#[test]
fn reclaim_blocks_concurrent_open_during_atomic_swap_and_preserves_active_path() {
    use std::sync::mpsc;
    use std::time::Duration;

    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("astrid.volume");
    let region = VolumeRegion::new("objects").unwrap();
    let volume = HostedFileVolume::open(&path).unwrap();
    volume.create_region(&region, true).unwrap();
    volume
        .write_region_at(&region, 0, &vec![0xCD; 256 * 1024])
        .unwrap();
    volume.sync().unwrap();

    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    set_test_swap_hook(
        path.clone(),
        Box::new(move || {
            entered_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        }),
    );

    let reclaiming = Arc::clone(&volume);
    let reclaim_thread = std::thread::spawn(move || reclaiming.reclaim());
    entered_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("reclaim reached the atomic publication boundary");

    // Opening during the atomic publication window must not acquire the retired
    // inode or clean up the in-flight compacting artifact. A correct opener
    // may fail fast or wait for the swap; either way, it must not report a
    // successful open before the reclaiming writer is released.
    let (open_tx, open_rx) = mpsc::channel();
    let open_path = path.clone();
    let open_thread = std::thread::spawn(move || {
        let opened = HostedFileVolume::open(&open_path).is_ok();
        open_tx.send(opened).unwrap();
    });
    let opened_during_window = open_rx
        .recv_timeout(Duration::from_secs(1))
        .unwrap_or(false);
    release_tx.send(()).unwrap();
    open_thread.join().unwrap();
    let reclaim_result = reclaim_thread.join().unwrap();
    drop(volume);

    assert!(
        !opened_during_window,
        "concurrent open acquired the retired active inode"
    );
    reclaim_result.expect("reclaim must complete as one single-writer swap");
    let reopened = HostedFileVolume::open(&path).unwrap();
    let mut bytes = vec![0_u8; 256 * 1024];
    reopened
        .read_region_at(&region, 0, &mut bytes)
        .expect("active path remains readable");
    assert!(bytes.iter().all(|byte| *byte == 0xCD));
    assert!(!reclaim::temp_path(&path).exists());
    assert!(!reclaim::previous_path(&path).exists());
}

#[test]
fn volume_file_has_independent_clone_cursors() {
    let temporary = tempfile::tempdir().unwrap();
    let volume: Arc<dyn AstridVolume> =
        HostedFileVolume::open(temporary.path().join("astrid.volume")).unwrap();
    let region = VolumeRegion::new("roots").unwrap();
    let mut first = VolumeFile::open(Arc::clone(&volume), region, true).unwrap();
    first.write_all(b"roots").unwrap();
    let mut second = first.try_clone().unwrap();
    second.seek(SeekFrom::Start(1)).unwrap();
    let mut bytes = [0; 3];
    second.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"oot");
    assert_eq!(second.seek(SeekFrom::End(-1)).unwrap(), 4);
    assert!(second.seek(SeekFrom::Current(-5)).is_err());
    assert_eq!(second.stream_position().unwrap(), 4);
    assert_eq!(second.seek(SeekFrom::Start(u64::MAX)).unwrap(), u64::MAX);
    assert!(second.seek(SeekFrom::Current(1)).is_err());
    assert_eq!(second.stream_position().unwrap(), u64::MAX);
    second.rewind().unwrap();
    assert_eq!(second.stream_position().unwrap(), 0);
    assert_eq!(first.stream_position().unwrap(), 5);
}

#[test]
fn torn_tail_is_retired_on_reopen() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("astrid.volume");
    let region = VolumeRegion::new("objects").unwrap();
    {
        let volume = HostedFileVolume::open(&path).unwrap();
        volume.create_region(&region, true).unwrap();
        volume.write_region_at(&region, 0, b"durable").unwrap();
        volume.sync().unwrap();
    }
    let valid = std::fs::metadata(&path).unwrap().len();
    OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(b"torn")
        .unwrap();
    let volume = HostedFileVolume::open(&path).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().len(), valid);
    let mut bytes = [0; 7];
    volume.read_region_at(&region, 0, &mut bytes).unwrap();
    assert_eq!(&bytes, b"durable");
}

#[test]
fn complete_or_checksum_damaged_uncommitted_record_is_retired() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("astrid.volume");
    let region = VolumeRegion::new("objects").unwrap();
    {
        let volume = HostedFileVolume::open(&path).unwrap();
        volume.create_region(&region, true).unwrap();
        volume.write_region_at(&region, 0, b"durable").unwrap();
        volume.sync().unwrap();
    }
    let committed_len = std::fs::metadata(&path).unwrap().len();
    append_valid_uncommitted_write(&path, 4, b"pending");

    let volume = HostedFileVolume::open(&path).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().len(), committed_len);
    let mut bytes = [0; 7];
    volume.read_region_at(&region, 0, &mut bytes).unwrap();
    assert_eq!(&bytes, b"durable");
    drop(volume);

    append_valid_uncommitted_write(&path, 4, b"corrupt!");
    let mut bytes = std::fs::read(&path).unwrap();
    let checksum_offset = usize::try_from(committed_len)
        .unwrap()
        .checked_add(43)
        .unwrap();
    bytes[checksum_offset] ^= 0x80;
    std::fs::write(&path, bytes).unwrap();
    let volume = HostedFileVolume::open(&path).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().len(), committed_len);
    let mut recovered = [0_u8; 7];
    volume.read_region_at(&region, 0, &mut recovered).unwrap();
    assert_eq!(&recovered, b"durable");
}

#[test]
fn concurrent_volume_writes_recover_in_a_single_durable_generation() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("astrid.volume");
    let region = VolumeRegion::new("shared").unwrap();
    let volume = HostedFileVolume::open(&path).unwrap();
    volume.create_region(&region, true).unwrap();
    volume.sync().unwrap();

    std::thread::scope(|scope| {
        for index in 0_u8..8 {
            let volume = Arc::clone(&volume);
            let region = region.clone();
            scope.spawn(move || {
                volume
                    .write_region_at(&region, u64::from(index) * 2, &[index, index + 1])
                    .unwrap();
            });
        }
    });
    volume.sync().unwrap();
    drop(volume);

    let volume = HostedFileVolume::open(&path).unwrap();
    let mut bytes = [0_u8; 16];
    assert_eq!(volume.read_region_at(&region, 0, &mut bytes).unwrap(), 16);
    for index in 0_u8..8 {
        assert_eq!(
            &bytes[usize::from(index) * 2..usize::from(index) * 2 + 2],
            &[index, index + 1]
        );
    }
}

#[test]
fn metadata_transaction_recovers_as_one_namespace_commit() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("astrid.volume");
    let active = VolumeRegion::new("objects.arena").unwrap();
    let replacement = VolumeRegion::new("objects.arena.compacting").unwrap();
    let prepared = VolumeRegion::new("system/gc-outbox/receipt.prepared").unwrap();
    let ready = VolumeRegion::new("system/gc-outbox/receipt.ready").unwrap();
    {
        let volume = HostedFileVolume::open(&path).unwrap();
        for (region, bytes) in [
            (&active, b"old".as_slice()),
            (&replacement, b"new".as_slice()),
            (&prepared, b"proof".as_slice()),
        ] {
            volume.create_region(region, true).unwrap();
            volume.write_region_at(region, 0, bytes).unwrap();
        }
        volume
            .commit_metadata(&[
                VolumeMetadataMutation::Replace {
                    source: replacement.clone(),
                    destination: active.clone(),
                },
                VolumeMetadataMutation::Rename {
                    source: prepared.clone(),
                    destination: ready.clone(),
                },
            ])
            .unwrap();
        volume.sync().unwrap();
    }
    let volume = HostedFileVolume::open(&path).unwrap();
    assert!(!volume.region_exists(&replacement).unwrap());
    assert!(!volume.region_exists(&prepared).unwrap());
    let mut current = [0; 3];
    volume.read_region_at(&active, 0, &mut current).unwrap();
    assert_eq!(&current, b"new");
    let mut proof = [0; 5];
    volume.read_region_at(&ready, 0, &mut proof).unwrap();
    assert_eq!(&proof, b"proof");
}

#[test]
fn torn_metadata_transaction_exposes_neither_namespace_mutation() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("astrid.volume");
    let active = VolumeRegion::new("objects.arena").unwrap();
    let replacement = VolumeRegion::new("objects.arena.compacting").unwrap();
    let prepared = VolumeRegion::new("system/gc-outbox/receipt.prepared").unwrap();
    let ready = VolumeRegion::new("system/gc-outbox/receipt.ready").unwrap();
    let committed_len;
    let transaction_len;
    {
        let volume = HostedFileVolume::open(&path).unwrap();
        for (region, bytes) in [
            (&active, b"old".as_slice()),
            (&replacement, b"new".as_slice()),
            (&prepared, b"proof".as_slice()),
        ] {
            volume.create_region(region, true).unwrap();
            volume.write_region_at(region, 0, bytes).unwrap();
        }
        volume.sync().unwrap();
        committed_len = std::fs::metadata(&path).unwrap().len();
        volume
            .commit_metadata(&[
                VolumeMetadataMutation::Replace {
                    source: replacement.clone(),
                    destination: active.clone(),
                },
                VolumeMetadataMutation::Rename {
                    source: prepared.clone(),
                    destination: ready.clone(),
                },
            ])
            .unwrap();
        volume.sync().unwrap();
        transaction_len = std::fs::metadata(&path).unwrap().len() - committed_len;
    }
    OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(committed_len + transaction_len / 2)
        .unwrap();

    let volume = HostedFileVolume::open(&path).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().len(), committed_len);
    assert!(volume.region_exists(&replacement).unwrap());
    assert!(volume.region_exists(&prepared).unwrap());
    assert!(!volume.region_exists(&ready).unwrap());
    let mut current = [0; 3];
    volume.read_region_at(&active, 0, &mut current).unwrap();
    assert_eq!(&current, b"old");
}

#[test]
fn corrupt_record_length_cannot_hide_a_valid_successor() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("astrid.volume");
    let region = VolumeRegion::new("objects").unwrap();
    {
        let volume = HostedFileVolume::open(&path).unwrap();
        volume.create_region(&region, true).unwrap();
        volume.write_region_at(&region, 0, b"first").unwrap();
        volume.write_region_at(&region, 5, b"second").unwrap();
        volume.sync().unwrap();
    }
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.seek(SeekFrom::Start(VOLUME_MAGIC.len() as u64 + 8))
        .unwrap();
    let mut encoded = [0_u8; 8];
    file.read_exact(&mut encoded).unwrap();
    let create_length = u64::from_le_bytes(encoded);
    let first_write = VOLUME_MAGIC.len() as u64 + create_length;
    file.seek(SeekFrom::Start(first_write + 8)).unwrap();
    file.write_all(&u64::MAX.to_le_bytes()).unwrap();
    let footer_byte = file.metadata().unwrap().len().checked_sub(1).unwrap();
    file.seek(SeekFrom::Start(footer_byte)).unwrap();
    file.read_exact(&mut encoded[..1]).unwrap();
    encoded[0] ^= 0x80;
    file.seek(SeekFrom::Start(footer_byte)).unwrap();
    file.write_all(&encoded[..1]).unwrap();
    file.sync_all().unwrap();

    let error = HostedFileVolume::open(&path).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("interior"), "{error}");
}

#[test]
fn corrupt_write_checksum_does_not_block_footer_open() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("astrid.volume");
    let region = VolumeRegion::new("objects").unwrap();
    {
        let volume = HostedFileVolume::open(&path).unwrap();
        volume.create_region(&region, true).unwrap();
        volume.write_region_at(&region, 0, b"first").unwrap();
        volume.write_region_at(&region, 5, b"second").unwrap();
        volume.sync().unwrap();
    }
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.seek(SeekFrom::Start(VOLUME_MAGIC.len() as u64 + 8))
        .unwrap();
    let mut encoded = [0_u8; 8];
    file.read_exact(&mut encoded).unwrap();
    let create_length = u64::from_le_bytes(encoded);
    let first_write = (VOLUME_MAGIC.len() as u64)
        .checked_add(create_length)
        .unwrap();
    let checksum = first_write.checked_add(43).unwrap();
    file.seek(SeekFrom::Start(checksum)).unwrap();
    let mut byte = [0_u8; 1];
    file.read_exact(&mut byte).unwrap();
    byte[0] ^= 0x80;
    file.seek(SeekFrom::Start(checksum)).unwrap();
    file.write_all(&byte).unwrap();
    file.sync_all().unwrap();

    let volume = HostedFileVolume::open(&path).unwrap();
    let mut recovered = [0_u8; 11];
    volume.read_region_at(&region, 0, &mut recovered).unwrap();
    assert_eq!(&recovered, b"firstsecond");
}

fn plant_unit_byte_extents(volume: &HostedFileVolume, region: &VolumeRegion, count: u64) {
    volume.create_region(region, true).unwrap();
    for index in 0..count {
        let byte = [u8::try_from(index % 251).unwrap()];
        volume.write_region_at(region, index, &byte).unwrap();
    }
    volume.sync().unwrap();
}

fn expected_unit_byte(index: u64) -> u8 {
    u8::try_from(index % 251).unwrap()
}

/// Force an explicit `Paged` publication for a still-encodable map.
///
/// Restored inline selection keeps moderate maps on `Legacy` through ordinary
/// sync; these fixtures call `prepare_checkpoint` then `sync` so Paged cold
/// open / range-read coverage does not depend on the removed `PAGE_BYTES` cutover.
fn publish_explicit_paged_fixture(volume: &HostedFileVolume, region: &VolumeRegion, count: u64) {
    plant_unit_byte_extents(volume, region, count);
    assert_eq!(
        volume.state.lock().checkpoint_format,
        CheckpointFormat::Legacy,
        "encodable maps must stay Legacy until explicitly prepared"
    );
    {
        let mut state = volume.state.lock();
        extent_index::publication::prepare_checkpoint(&mut state)
            .expect("explicit paged prepare for encodable fixture");
        assert_eq!(state.checkpoint_format, CheckpointFormat::Paged);
    }
    volume.sync().unwrap();
    let state = volume.state.lock();
    assert_eq!(state.checkpoint_format, CheckpointFormat::Paged);
    assert!(
        state
            .regions
            .get(region)
            .is_some_and(|region| region.extents.is_empty() && region.root.is_some()),
        "explicit paged sync must install a root and clear legacy extents"
    );
}

#[test]
fn footer_open_reads_only_the_commit_header_for_legacy_page_fit() {
    // 128 single-byte extents stay Legacy under the restored 16 MiB inline bound,
    // so footer open needs only the commit header.
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("astrid.volume");
    let region = VolumeRegion::new("objects").unwrap();
    {
        let volume = HostedFileVolume::open(&path).unwrap();
        plant_unit_byte_extents(&volume, &region, 128);
        assert_eq!(
            volume.state.lock().checkpoint_format,
            CheckpointFormat::Legacy
        );
    }

    recover::reset_read_header_count();
    let volume = HostedFileVolume::open(&path).unwrap();
    assert_eq!(recover::read_header_count(), 1);
    assert_eq!(
        volume.state.lock().checkpoint_format,
        CheckpointFormat::Legacy
    );
    assert_eq!(volume.region_len(&region).unwrap(), 128);
    let mut recovered = [0_u8; 128];
    assert_eq!(
        volume.read_region_at(&region, 0, &mut recovered).unwrap(),
        128
    );
    for (index, byte) in recovered.iter().enumerate() {
        assert_eq!(
            *byte,
            expected_unit_byte(index as u64),
            "legacy byte {index}"
        );
    }
}

#[test]
fn footer_open_reads_paged_index_pages_not_data_headers_for_explicit_fixture() {
    // Explicit Paged fixture: 256 extents overflow one leaf (LEAF_CAPACITY=170)
    // so the prepared tree is commit catalogue + two leaves + branch root.
    // Footer open must verify those index pages, never replay 256 data writes.
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("astrid.volume");
    let region = VolumeRegion::new("objects").unwrap();
    let extent_count = 256_u64;
    let leaf_capacity = u64::try_from(extent_index::codec::LEAF_CAPACITY).unwrap();
    assert!(
        extent_count > leaf_capacity,
        "fixture must overflow one index leaf"
    );
    let leaf_pages = usize::try_from(extent_count.div_ceil(leaf_capacity)).unwrap();
    assert_eq!(
        leaf_pages, 2,
        "256 extents => exactly two leaves at capacity 170"
    );
    let expected_headers = leaf_pages
        .strict_add(1) // branch root over the two leaves
        .strict_add(1); // commit catalogue header
    {
        let volume = HostedFileVolume::open(&path).unwrap();
        publish_explicit_paged_fixture(&volume, &region, extent_count);
        let root = volume
            .state
            .lock()
            .regions
            .get(&region)
            .and_then(|state| state.root)
            .expect("paged region root");
        assert_eq!(root.level().get(), 1);
        assert_eq!(root.extent_count().get(), extent_count);
    }

    recover::reset_read_header_count();
    let volume = HostedFileVolume::open(&path).unwrap();
    assert_eq!(
        recover::read_header_count(),
        expected_headers,
        "paged footer open must read commit + index pages only"
    );
    assert!(
        recover::read_header_count() < usize::try_from(extent_count).unwrap(),
        "must not scan per-write data headers"
    );
    assert_eq!(
        volume.state.lock().checkpoint_format,
        CheckpointFormat::Paged
    );
    assert_eq!(volume.region_len(&region).unwrap(), extent_count);
    let mut recovered = [0_u8; 256];
    assert_eq!(
        volume.read_region_at(&region, 0, &mut recovered).unwrap(),
        256
    );
    for (index, byte) in recovered.iter().enumerate() {
        assert_eq!(
            *byte,
            expected_unit_byte(index as u64),
            "paged byte {index}"
        );
    }
}

#[test]
fn damaged_footer_falls_back_to_headers_and_is_reinstalled() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("astrid.volume");
    let region = VolumeRegion::new("objects").unwrap();
    {
        let volume = HostedFileVolume::open(&path).unwrap();
        volume.create_region(&region, true).unwrap();
        volume.write_region_at(&region, 0, b"durable").unwrap();
        volume.sync().unwrap();
    }
    let committed_len = std::fs::metadata(&path).unwrap().len();
    let mut bytes = std::fs::read(&path).unwrap();
    let last = bytes.len().checked_sub(1).unwrap();
    bytes[last] ^= 0x80;
    std::fs::write(&path, bytes).unwrap();

    let volume = HostedFileVolume::open(&path).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().len(), committed_len);
    let mut recovered = [0_u8; 7];
    volume.read_region_at(&region, 0, &mut recovered).unwrap();
    assert_eq!(&recovered, b"durable");
}

#[test]
fn read_region_at_copies_overlapping_extents_only_for_legacy_map() {
    // Legacy namespaces keep the in-memory extent map; EXTENT_VISITS counts
    // that map walk. 128 extents stay Legacy under the restored 16 MiB bound.
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("astrid.volume");
    let region = VolumeRegion::new("objects").unwrap();
    let volume = HostedFileVolume::open(&path).unwrap();
    plant_unit_byte_extents(&volume, &region, 128);
    assert_eq!(
        volume.state.lock().checkpoint_format,
        CheckpointFormat::Legacy
    );
    assert!(
        volume
            .state
            .lock()
            .regions
            .get(&region)
            .is_some_and(|state| state.root.is_none() && state.extents.len() == 128)
    );

    REGION_STATE_CLONES.with(|count| count.set(0));
    EXTENT_VISITS.with(|count| count.set(0));
    let mut bytes = [0_u8; 4];
    assert_eq!(volume.read_region_at(&region, 10, &mut bytes).unwrap(), 4);
    assert_eq!(&bytes, &[10, 11, 12, 13]);
    assert_eq!(
        REGION_STATE_CLONES.with(std::cell::Cell::get),
        0,
        "read_region_at cloned RegionState"
    );
    assert_eq!(
        EXTENT_VISITS.with(std::cell::Cell::get),
        4,
        "legacy mid-range read must visit only overlapping extents"
    );

    EXTENT_VISITS.with(|count| count.set(0));
    let mut tail = [0_u8; 4];
    assert_eq!(volume.read_region_at(&region, 124, &mut tail).unwrap(), 4);
    assert_eq!(&tail, &[124, 125, 126, 127]);
    assert_eq!(
        EXTENT_VISITS.with(std::cell::Cell::get),
        4,
        "legacy tail read must visit only overlapping extents"
    );
}

#[test]
fn read_region_at_paged_range_bounded_by_index_height_not_extent_walk() {
    // Explicit Paged fixture: authoritative map is the index tree.
    // Range reads must not walk the legacy EXTENT_VISITS map; header reads for
    // the lookup are bounded by root.level+1 (branch root + one leaf here).
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("astrid.volume");
    let region = VolumeRegion::new("objects").unwrap();
    let volume = HostedFileVolume::open(&path).unwrap();
    publish_explicit_paged_fixture(&volume, &region, 256);
    let root = volume
        .state
        .lock()
        .regions
        .get(&region)
        .and_then(|state| state.root)
        .expect("paged region root");
    let header_bound = usize::from(root.level().get()).strict_add(1);
    assert_eq!(header_bound, 2, "level-1 root => root page + one leaf");
    assert!(
        volume
            .state
            .lock()
            .regions
            .get(&region)
            .is_some_and(|state| state.extents.is_empty()),
        "paged checkpoint must clear the legacy extent map"
    );

    REGION_STATE_CLONES.with(|count| count.set(0));
    EXTENT_VISITS.with(|count| count.set(0));
    recover::reset_read_header_count();
    let mut bytes = [0_u8; 4];
    assert_eq!(volume.read_region_at(&region, 10, &mut bytes).unwrap(), 4);
    assert_eq!(&bytes, &[10, 11, 12, 13]);
    assert_eq!(REGION_STATE_CLONES.with(std::cell::Cell::get), 0);
    assert_eq!(
        EXTENT_VISITS.with(std::cell::Cell::get),
        0,
        "paged reads must not use the legacy extent-map visitor"
    );
    assert!(
        recover::read_header_count() <= header_bound,
        "paged mid-range read headers {} exceed root.level+1={header_bound}",
        recover::read_header_count()
    );

    EXTENT_VISITS.with(|count| count.set(0));
    recover::reset_read_header_count();
    let mut tail = [0_u8; 4];
    assert_eq!(volume.read_region_at(&region, 252, &mut tail).unwrap(), 4);
    assert_eq!(&tail, &[1, 2, 3, 4]);
    assert_eq!(EXTENT_VISITS.with(std::cell::Cell::get), 0);
    assert!(
        recover::read_header_count() <= header_bound,
        "paged tail read headers {} exceed root.level+1={header_bound}",
        recover::read_header_count()
    );
}

#[test]
fn live_record_probe_keeps_cursor_and_volume_lock() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("astrid.volume");
    let volume = HostedFileVolume::open(&path).unwrap();
    let region = VolumeRegion::new("probe").unwrap();
    volume.create_region(&region, true).unwrap();
    volume.write_region_at(&region, 0, b"one").unwrap();
    volume.sync().unwrap();
    volume.state.lock().file.seek(SeekFrom::Start(3)).unwrap();
    assert_eq!(
        volume.write_record_payloads().unwrap(),
        vec![("probe".to_owned(), 3)]
    );
    assert_eq!(volume.state.lock().file.stream_position().unwrap(), 3);
    let mut image = Vec::new();
    let copied = volume.write_preclose_volume_image(&mut image).unwrap();
    assert_eq!(usize::try_from(copied).unwrap(), image.len());
    assert_eq!(&image[..VOLUME_MAGIC.len()], VOLUME_MAGIC);
    assert_eq!(volume.state.lock().file.stream_position().unwrap(), 3);
    let mut no_space: &mut [u8] = &mut [];
    let error = volume
        .write_preclose_volume_image(&mut no_space)
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::WriteZero);
    assert_eq!(volume.state.lock().file.stream_position().unwrap(), 3);
    #[cfg(windows)]
    assert_eq!(
        crate::volume::write_record_payloads(&path)
            .unwrap_err()
            .raw_os_error(),
        Some(windows_sys::Win32::Foundation::ERROR_LOCK_VIOLATION.cast_signed())
    );
    volume.write_region_at(&region, 3, b"next").unwrap();
    let mut bytes = [0_u8; 7];
    volume.read_region_at(&region, 0, &mut bytes).unwrap();
    assert_eq!(&bytes, b"onenext");
    let records = volume.write_record_payloads().unwrap();
    drop(volume);
    assert_eq!(
        crate::volume::write_record_payloads(&path).unwrap(),
        records
    );
}

#[test]
fn stream_write_of_known_length_is_one_payload_record() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("astrid.volume");
    let region = VolumeRegion::new("blob").unwrap();
    let payload = vec![0xA5_u8; 256 * 1024];
    {
        let volume = HostedFileVolume::open(&path).unwrap();
        volume.create_region(&region, true).unwrap();
        volume
            .write_region_from(
                &region,
                0,
                u64::try_from(payload.len()).unwrap(),
                &mut payload.as_slice(),
            )
            .unwrap();
        volume.sync().unwrap();
        let mut out = vec![0_u8; payload.len()];
        assert_eq!(
            volume.read_region_at(&region, 0, &mut out).unwrap(),
            payload.len()
        );
        assert_eq!(out, payload);
    }
    let writes = crate::volume::write_record_payloads(&path).unwrap();
    let blob_writes = writes
        .into_iter()
        .filter(|(name, _)| name == "blob")
        .collect::<Vec<_>>();
    assert_eq!(blob_writes, vec![("blob".to_owned(), 256 * 1024)]);
}

#[test]
fn short_stream_write_does_not_publish_a_torn_record() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("astrid.volume");
    let region = VolumeRegion::new("blob").unwrap();
    let volume = HostedFileVolume::open(&path).unwrap();
    volume.create_region(&region, true).unwrap();
    volume.sync().unwrap();
    let before = std::fs::metadata(&path).unwrap().len();
    let error = volume
        .write_region_from(&region, 0, 256 * 1024, &mut &b"short"[..])
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
    assert_eq!(volume.region_len(&region).unwrap(), 0);
    assert_eq!(std::fs::metadata(&path).unwrap().len(), before);
}
