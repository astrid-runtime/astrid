//! Exclusive native namespace claims for durable mount IDs.

use std::io;
use std::path::{Path, PathBuf};

use astrid_core::platform_fs::{
    DirectoryIdentity, PrivateFileProjection, create_private_directory, private_directory_identity,
    read_private_file_with_directory_identity,
};

use super::{MountWatermark, NAMESPACE_LIMIT};

const OWNER: &str = "owner-v1.json";
// The record contains the opaque directory identity and fits in a small file.
const MAX_OWNER_RECORD_BYTES: u64 = 1024;

// Windows private-file reads take an exclusive, nonblocking transaction lock.
// Serialize claim observations within the daemon that owns the store singleton.
#[cfg(windows)]
static OWNER_RECORD_READ: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// A previously provisioned, durable registry shared by a native mount domain.
pub struct MountNamespaceRegistry {
    root: PathBuf,
    identity: DirectoryIdentity,
    projection: PrivateFileProjection,
}

impl MountNamespaceRegistry {
    /// Capture the existing private registry directory.
    ///
    /// # Errors
    /// Returns an error if the directory cannot be validated and captured.
    pub fn open(root: &Path) -> io::Result<Self> {
        let identity = private_directory_identity(root)?;
        let projection = PrivateFileProjection::open(root)?;
        if private_directory_identity(root)? != identity {
            return Err(invalid("mount namespace registry changed during open"));
        }
        Ok(Self {
            root: root.to_owned(),
            identity,
            projection,
        })
    }

    pub(super) const fn identity(&self) -> DirectoryIdentity {
        self.identity
    }

    pub(super) fn require_identity(&self, expected: DirectoryIdentity) -> io::Result<()> {
        if self.identity != expected {
            return Err(invalid("mount namespace registry identity changed"));
        }
        Ok(())
    }

    /// Claim an unused namespace for the admitted store directory.
    ///
    /// # Errors
    /// A collision, invalid namespace, changed directory or failed durability
    /// fence returns an error. A possibly created claim remains reserved.
    pub fn claim(&self, namespace: u64, owner: DirectoryIdentity) -> io::Result<()> {
        let directory = self.claim_path(namespace)?;
        create_private_directory(&directory)?;
        let claim_identity = private_directory_identity(&directory)?;
        let claim = PrivateFileProjection::open(&directory)?;
        let bytes = serde_json::to_vec(&owner).map_err(io::Error::other)?;
        claim.write(Path::new(OWNER), &bytes)?;
        claim.sync()?;
        self.projection.sync()?;
        self.require_owner(namespace, owner, Some(claim_identity))
    }

    /// Verify that a recovered watermark still belongs to the admitted store.
    ///
    /// # Errors
    /// Returns an error for a missing, invalid or different claim.
    pub fn verify(&self, watermark: MountWatermark, owner: DirectoryIdentity) -> io::Result<()> {
        self.require_owner(watermark.namespace(), owner, None)
    }

    fn require_owner(
        &self,
        namespace: u64,
        owner: DirectoryIdentity,
        expected_claim: Option<DirectoryIdentity>,
    ) -> io::Result<()> {
        let path = self.claim_path(namespace)?;
        #[cfg(windows)]
        let _read_guard = OWNER_RECORD_READ
            .lock()
            .map_err(|_| io::Error::other("mount namespace owner reader stopped"))?;
        let (identity, bytes) =
            read_private_file_with_directory_identity(&path.join(OWNER), MAX_OWNER_RECORD_BYTES)?;
        let stored: DirectoryIdentity = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        if stored != owner || expected_claim.is_some_and(|expected| expected != identity) {
            return Err(invalid(
                "mount namespace belongs to a different store or directory",
            ));
        }
        if private_directory_identity(&self.root)? != self.identity {
            return Err(invalid(
                "mount namespace registry changed during validation",
            ));
        }
        Ok(())
    }

    fn claim_path(&self, namespace: u64) -> io::Result<PathBuf> {
        if namespace >= NAMESPACE_LIMIT {
            return Err(invalid("mount namespace exceeds 58 bits"));
        }
        if private_directory_identity(&self.root)? != self.identity {
            return Err(invalid("mount namespace registry changed"));
        }
        Ok(self.root.join(format!("{namespace:015x}")))
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests;
