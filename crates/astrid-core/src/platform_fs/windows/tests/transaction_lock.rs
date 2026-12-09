use super::super::executable::acquire_private_file_transaction_lock;
use super::super::path::TrustedPathGuard;
use super::super::private_file::{PRIVATE_FILE_TRANSACTION_JOURNAL, PRIVATE_FILE_TRANSACTION_LOCK};
use crate::platform_fs::retire_private_file_transaction_lock;

#[test]
fn transaction_lock_retirement_preserves_active_or_unexpected_state() {
    let _serial = super::serial_test_guard();
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("retiring");
    crate::platform_fs::ensure_private_directory(&path).unwrap();
    let lock_path = path.join(PRIVATE_FILE_TRANSACTION_LOCK);
    let guard = TrustedPathGuard::capture(&path).unwrap();
    let lock = acquire_private_file_transaction_lock(&path, &guard).unwrap();
    assert!(retire_private_file_transaction_lock(&path).is_err());
    drop(lock);
    let journal = path.join(PRIVATE_FILE_TRANSACTION_JOURNAL);
    std::fs::write(&journal, b"preserve unfinished transaction").unwrap();
    assert!(retire_private_file_transaction_lock(&path).is_err());
    assert!(lock_path.is_file());
    std::fs::remove_file(journal).unwrap();

    std::fs::write(&lock_path, b"unexpected").unwrap();
    assert!(retire_private_file_transaction_lock(&path).is_err());
    assert_eq!(std::fs::read(&lock_path).unwrap(), b"unexpected");
    std::fs::write(&lock_path, b"").unwrap();
    retire_private_file_transaction_lock(&path).unwrap();
    assert!(!lock_path.exists());
    retire_private_file_transaction_lock(&path).unwrap();
}
