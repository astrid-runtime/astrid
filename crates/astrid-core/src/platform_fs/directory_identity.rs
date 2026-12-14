//! Opaque directory identity for platform filesystem receipts.
//!
//! Windows captured directories fill this type from
//! `GetFileInformationByHandleEx(FileIdInfo)`: a 128-bit file ID plus the
//! volume serial. Unix stores the device and inode in the same opaque layout.

use serde::{Deserialize, Serialize};

/// Opaque filesystem directory identity.
///
/// On Windows this is a 128-bit file ID plus volume serial from
/// `GetFileInformationByHandleEx(FileIdInfo)`. Fields stay private so receipts
/// cannot widen or truncate the identifier. Unix identities contain the device number and inode. The
/// byte layout is the stable serde schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DirectoryIdentity {
    volume: u64,
    file_id: [u8; 16],
}

impl DirectoryIdentity {
    #[cfg(unix)]
    pub(super) const fn from_unix_inode(volume: u64, inode: u64) -> Self {
        Self {
            volume,
            file_id: (inode as u128).to_le_bytes(),
        }
    }

    #[cfg(windows)]
    pub(in crate::platform_fs) const fn from_windows_file_id(
        volume: u64,
        file_id: [u8; 16],
    ) -> Self {
        Self { volume, file_id }
    }
}
