//! Durable per-owner installed-capsule package registry.
//!
//! Capsule packages are deliberately stored as three fixed names in the
//! owner's Astrid content catalog: the canonical `.capsule` bytes, the exact
//! install metadata bytes, and the exact authority receipt bytes. The package
//! archive remains opaque to storage; capsule-install validates and interprets
//! it. Publishing those names in one content batch makes an install/update a
//! single owner-root transition. A private installation identity is written and
//! removed in the same batches. Its catalog prefix keeps older package listing
//! and the three existing package-file names compatible.

use std::collections::BTreeSet;
use std::fmt;
use std::io::Cursor;
use std::sync::Arc;

use crate::content::{
    ContentBatchExpectation, ContentIngest, ContentName, PrincipalContentError,
    PrincipalContentStore,
};
use crate::engine::PrincipalProjectionEngine;

/// Prefix reserved for durable installed-capsule packages.
pub const CAPSULES_PREFIX: &str = "capsules";
const ARCHIVE_BASENAME: &str = "package.capsule";
const META_BASENAME: &str = "meta.json";
const AUTHORITY_BASENAME: &str = "authority.json";
const PUBLICATIONS_PREFIX: &str = "capsule-publications";

/// Check whether an owner-relative path is in the capsule publication namespace.
#[must_use]
pub fn is_capsule_publication_path(path: &str) -> bool {
    let first = path.split('/').next().unwrap_or_default();
    matches!(first, CAPSULES_PREFIX | PUBLICATIONS_PREFIX)
}

#[cfg(target_os = "linux")]
mod launch_authority;
#[cfg(target_os = "linux")]
pub use launch_authority::PackageLaunchAuthority;

/// The three fixed content files making up one installed package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapsulePackage {
    /// Canonical `.capsule` archive bytes.
    pub archive: Vec<u8>,
    /// Exact install metadata bytes.
    pub metadata: Vec<u8>,
    /// Exact authority receipt bytes.
    pub authority: Vec<u8>,
}

impl CapsulePackage {
    /// Construct a package from its canonical bytes.
    #[must_use]
    pub const fn new(archive: Vec<u8>, metadata: Vec<u8>, authority: Vec<u8>) -> Self {
        Self {
            archive,
            metadata,
            authority,
        }
    }

    fn is_empty(&self) -> bool {
        self.archive.is_empty() || self.metadata.is_empty() || self.authority.is_empty()
    }
}

/// Digest and size summary for one durable package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapsulePackageSummary {
    id: String,
    archive_digest: [u8; 32],
    metadata_digest: [u8; 32],
    authority_digest: [u8; 32],
    archive_bytes: u64,
    metadata_bytes: u64,
    authority_bytes: u64,
}

/// Immutable object IDs for all fixed files in one package generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapsulePackageGeneration {
    archive: crate::storage_model::ObjectId,
    metadata: crate::storage_model::ObjectId,
    authority: crate::storage_model::ObjectId,
}

impl CapsulePackageGeneration {
    /// Construct a generation from the three fixed package object IDs.
    #[must_use]
    pub const fn new(
        archive: crate::storage_model::ObjectId,
        metadata: crate::storage_model::ObjectId,
        authority: crate::storage_model::ObjectId,
    ) -> Self {
        Self {
            archive,
            metadata,
            authority,
        }
    }

    /// Return the archive object ID.
    #[must_use]
    pub const fn archive(&self) -> crate::storage_model::ObjectId {
        self.archive
    }

    /// Return the metadata object ID.
    #[must_use]
    pub const fn metadata(&self) -> crate::storage_model::ObjectId {
        self.metadata
    }

    /// Return the authority object ID.
    #[must_use]
    pub const fn authority(&self) -> crate::storage_model::ObjectId {
        self.authority
    }
}

/// Package bytes and installation identity captured from one owner root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapsulePackageSnapshot {
    package: CapsulePackage,
    generation: CapsulePackageGeneration,
    installation: Option<crate::storage_model::ObjectId>,
}

impl CapsulePackageSnapshot {
    /// Borrow the package bytes.
    #[must_use]
    pub const fn package(&self) -> &CapsulePackage {
        &self.package
    }

    /// Return the content generation used by the install wire protocol.
    #[must_use]
    pub const fn generation(&self) -> CapsulePackageGeneration {
        self.generation
    }

    /// Require this exact observed publication for a subsequent mutation.
    #[must_use]
    pub const fn publication_expectation(&self) -> CapsuleInstallExpectation {
        CapsuleInstallExpectation::Publication(self.publication_identity())
    }

    const fn publication_identity(&self) -> CapsulePublicationIdentity {
        CapsulePublicationIdentity {
            generation: self.generation,
            installation: self.installation,
        }
    }
}

/// Identity of one observed durable package publication.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapsulePublicationIdentity {
    generation: CapsulePackageGeneration,
    installation: Option<crate::storage_model::ObjectId>,
}

/// Atomic install/remove expectation for one capsule identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapsuleInstallExpectation {
    /// Permit the operation against any current package generation.
    Any,
    /// Permit only when all fixed package names are currently absent.
    Absent,
    /// Permit only when the current archive has this digest.
    ArchiveDigest([u8; 32]),
    /// Permit only when the three package object IDs match.
    Generation(CapsulePackageGeneration),
    /// Permit only when the package object IDs and installation identity match.
    Publication(CapsulePublicationIdentity),
}

impl CapsulePackageSummary {
    /// Return the canonical capsule identifier.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Return the archive digest.
    #[must_use]
    pub const fn archive_digest(&self) -> [u8; 32] {
        self.archive_digest
    }

    /// Return the metadata digest.
    #[must_use]
    pub const fn metadata_digest(&self) -> [u8; 32] {
        self.metadata_digest
    }

    /// Return the authority receipt digest.
    #[must_use]
    pub const fn authority_digest(&self) -> [u8; 32] {
        self.authority_digest
    }

    /// Return the archive byte length.
    #[must_use]
    pub const fn archive_bytes(&self) -> u64 {
        self.archive_bytes
    }

    /// Return the metadata byte length.
    #[must_use]
    pub const fn metadata_bytes(&self) -> u64 {
        self.metadata_bytes
    }

    /// Return the authority byte length.
    #[must_use]
    pub const fn authority_bytes(&self) -> u64 {
        self.authority_bytes
    }
}

/// Failure to inspect or mutate the durable capsule catalog.
#[derive(Debug, thiserror::Error)]
pub enum CapsuleRegistryError {
    /// Capsule identifier is not in the canonical lowercase/hyphen grammar.
    #[error("invalid capsule identifier: {0}")]
    InvalidId(String),
    /// A package had an empty fixed file or an incomplete catalog set.
    #[error("invalid durable capsule package: {0}")]
    InvalidPackage(String),
    /// The caller supplied an old digest that no longer identifies the
    /// currently installed package.
    #[error("capsule package conflict for {id}")]
    Conflict {
        /// Conflicting capsule identifier.
        id: String,
    },
    /// The underlying owner content projection failed.
    #[error("durable capsule content: {0}")]
    Content(#[source] PrincipalContentError),
}

impl From<PrincipalContentError> for CapsuleRegistryError {
    fn from(error: PrincipalContentError) -> Self {
        Self::Content(error)
    }
}

/// Durable installed-capsule registry bound to one principal-content engine.
pub struct CapsuleRegistry<P: Ord, E> {
    content: Arc<PrincipalContentStore<P, E>>,
}

impl<P: Ord, E> Clone for CapsuleRegistry<P, E> {
    fn clone(&self) -> Self {
        Self {
            content: Arc::clone(&self.content),
        }
    }
}

impl<P, E> fmt::Debug for CapsuleRegistry<P, E>
where
    P: Ord,
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CapsuleRegistry")
            .finish_non_exhaustive()
    }
}

impl<P, E> CapsuleRegistry<P, E>
where
    P: Clone + Ord + Send + Sync,
    E: PrincipalProjectionEngine<P>,
{
    /// Bind the registry to an authoritative named-content projection.
    #[must_use]
    pub fn new(content: Arc<PrincipalContentStore<P, E>>) -> Self {
        Self { content }
    }

    /// List complete package summaries for one owner.
    ///
    /// Any malformed or partial `capsules/` set fails closed instead of being
    /// silently ignored. This prevents a tampered package from being treated
    /// as an absent install after restart.
    ///
    /// # Errors
    ///
    /// Returns an error when a reserved catalog name is malformed, a package
    /// is incomplete, or the owner content graph cannot be decoded.
    pub fn list(&self, owner: &P) -> Result<Vec<CapsulePackageSummary>, CapsuleRegistryError> {
        let entries = self.content.list_prefix(owner, "capsules/")?;
        let mut ids = BTreeSet::new();
        for entry in entries {
            if let Some(id) = parse_reserved_name(entry.name().as_str())? {
                ids.insert(id);
            }
        }
        ids.into_iter().map(|id| self.summary(owner, &id)).collect()
    }

    /// Read one complete package, if installed for the owner.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid identifier, malformed reserved names,
    /// incomplete package files, or a content-graph read failure.
    pub fn get(&self, owner: &P, id: &str) -> Result<Option<CapsulePackage>, CapsuleRegistryError> {
        Ok(self
            .get_snapshot(owner, id)?
            .map(|snapshot| snapshot.package))
    }

    /// Read one package and capture all three fixed object IDs from one
    /// owner-root snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid identifier, malformed reserved names,
    /// incomplete package files, or a content-graph read failure.
    pub fn get_snapshot(
        &self,
        owner: &P,
        id: &str,
    ) -> Result<Option<CapsulePackageSnapshot>, CapsuleRegistryError> {
        validate_id(id)?;
        let names = publication_names(id)?;
        let files = self.content.read_batch(owner, &names)?;
        match files.as_slice() {
            // A downgrade can remove the three known files and leave the
            // private marker. The next install replaces that retired marker.
            [None, None, None, _] => Ok(None),
            [Some(archive), Some(metadata), Some(authority), installation] => {
                let installation = installation
                    .as_ref()
                    .map(|marker| {
                        let identity = uuid::Uuid::from_slice(marker.bytes()).map_err(|_| {
                            CapsuleRegistryError::InvalidPackage(format!(
                                "package {id} has an invalid installation identity"
                            ))
                        })?;
                        if identity.get_version() != Some(uuid::Version::Random)
                            || identity.get_variant() != uuid::Variant::RFC4122
                        {
                            return Err(CapsuleRegistryError::InvalidPackage(format!(
                                "package {id} has an invalid installation identity version"
                            )));
                        }
                        Ok(marker.descriptor().file())
                    })
                    .transpose()?;
                let package = CapsulePackage::new(
                    archive.bytes().to_vec(),
                    metadata.bytes().to_vec(),
                    authority.bytes().to_vec(),
                );
                if package.is_empty() {
                    return Err(CapsuleRegistryError::InvalidPackage(
                        "fixed package file is empty".to_owned(),
                    ));
                }
                Ok(Some(CapsulePackageSnapshot {
                    package,
                    generation: CapsulePackageGeneration {
                        archive: archive.descriptor().file(),
                        metadata: metadata.descriptor().file(),
                        authority: authority.descriptor().file(),
                    },
                    installation,
                }))
            },
            _ => Err(CapsuleRegistryError::InvalidPackage(format!(
                "package {id} does not contain all fixed files"
            ))),
        }
    }

    /// Install or atomically replace one package.
    ///
    /// The expectation is checked against the same owner-root snapshot used
    /// for publication. A byte-for-byte retry is idempotent and avoids another
    /// root publication.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid identifier, empty package file,
    /// expectation conflict, malformed owner content, quota rejection, or a
    /// failed atomic publication.
    pub fn install(
        &self,
        owner: &P,
        id: &str,
        package: &CapsulePackage,
        expectation: CapsuleInstallExpectation,
    ) -> Result<CapsulePackageSummary, CapsuleRegistryError> {
        validate_id(id)?;
        if package.is_empty() {
            return Err(CapsuleRegistryError::InvalidPackage(
                "fixed package file is empty".to_owned(),
            ));
        }
        let existing = self.get_snapshot(owner, id)?;
        let names = publication_names(id)?;
        let expected_entries = expected_entries(id, &names, expectation, existing.as_ref())?;
        if existing
            .as_ref()
            .is_some_and(|current| current.package == *package)
        {
            return Ok(summary_for(id, package));
        }
        self.content.put_streaming_batch_with_expectation(
            owner,
            [
                ContentIngest::new(names[0].clone(), Cursor::new(package.archive.clone())),
                ContentIngest::new(names[1].clone(), Cursor::new(package.metadata.clone())),
                ContentIngest::new(names[2].clone(), Cursor::new(package.authority.clone())),
                ContentIngest::new(
                    names[3].clone(),
                    Cursor::new(uuid::Uuid::new_v4().as_bytes().to_vec()),
                ),
            ],
            &ContentBatchExpectation::exact(expected_entries),
        )?;
        Ok(summary_for(id, package))
    }

    /// Remove one package in one owner-root transition.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid identifier, malformed package, or
    /// failed atomic content mutation.
    pub fn remove(&self, owner: &P, id: &str) -> Result<bool, CapsuleRegistryError> {
        self.remove_checked(owner, id, CapsuleInstallExpectation::Any)
    }

    /// Remove one package only when its current generation matches the
    /// supplied expectation.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid identifier, expectation conflict,
    /// malformed package, or failed atomic content mutation.
    pub fn remove_checked(
        &self,
        owner: &P,
        id: &str,
        expectation: CapsuleInstallExpectation,
    ) -> Result<bool, CapsuleRegistryError> {
        validate_id(id)?;
        let names = publication_names(id)?;
        let existing = self.get_snapshot(owner, id)?;
        let expected_entries = expected_entries(id, &names, expectation, existing.as_ref())?;
        if existing.is_none() {
            return Ok(false);
        }
        self.content
            .delete_batch_if(
                owner,
                &names,
                &ContentBatchExpectation::exact(expected_entries),
            )
            .map_err(Into::into)
    }

    /// Read the current package summary without exposing package bytes.
    ///
    /// # Errors
    ///
    /// Returns an error when the package is absent, malformed, or unreadable.
    pub fn summary(
        &self,
        owner: &P,
        id: &str,
    ) -> Result<CapsulePackageSummary, CapsuleRegistryError> {
        let package = self.get(owner, id)?.ok_or_else(|| {
            CapsuleRegistryError::InvalidPackage(format!("package {id} is not installed"))
        })?;
        Ok(summary_for(id, &package))
    }
}

impl<P, E> CapsuleRegistry<P, E>
where
    P: Clone + Ord + Send + Sync,
    E: PrincipalProjectionEngine<P>,
{
    /// Return the fixed catalog names for one validated identifier.
    ///
    /// # Errors
    ///
    /// Returns an error when `id` is not in the canonical identifier grammar.
    pub fn names(id: &str) -> Result<[ContentName; 3], CapsuleRegistryError> {
        package_names(id)
    }
}

fn expected_entries(
    id: &str,
    names: &[ContentName; 4],
    expectation: CapsuleInstallExpectation,
    existing: Option<&CapsulePackageSnapshot>,
) -> Result<Vec<(ContentName, Option<crate::storage_model::ObjectId>)>, CapsuleRegistryError> {
    use CapsuleInstallExpectation::{Absent, Any, ArchiveDigest, Generation, Publication};

    let current = match (expectation, existing) {
        (Any, _) => return Ok(Vec::new()),
        (Absent, None) => {
            // An older runtime can leave the private marker after removal.
            return Ok(names
                .iter()
                .take(3)
                .cloned()
                .map(|name| (name, None))
                .collect());
        },
        (ArchiveDigest(expected), Some(current))
            if digest(&current.package.archive) == expected =>
        {
            current
        },
        (Generation(expected), Some(current)) if current.generation == expected => current,
        (Publication(expected), Some(current)) if current.publication_identity() == expected => {
            current
        },
        _ => return Err(CapsuleRegistryError::Conflict { id: id.to_owned() }),
    };
    Ok(names
        .iter()
        .cloned()
        .zip([
            Some(current.generation.archive),
            Some(current.generation.metadata),
            Some(current.generation.authority),
            current.installation,
        ])
        .collect())
}

fn validate_id(id: &str) -> Result<(), CapsuleRegistryError> {
    if id.is_empty()
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return Err(CapsuleRegistryError::InvalidId(id.to_owned()));
    }
    Ok(())
}

fn package_names(id: &str) -> Result<[ContentName; 3], CapsuleRegistryError> {
    validate_id(id)?;
    let prefix = format!("{CAPSULES_PREFIX}/{id}");
    Ok([
        ContentName::new(format!("{prefix}/{ARCHIVE_BASENAME}"))?,
        ContentName::new(format!("{prefix}/{META_BASENAME}"))?,
        ContentName::new(format!("{prefix}/{AUTHORITY_BASENAME}"))?,
    ])
}

fn publication_names(id: &str) -> Result<[ContentName; 4], CapsuleRegistryError> {
    let [archive, metadata, authority] = package_names(id)?;
    let installation = ContentName::new(format!("{PUBLICATIONS_PREFIX}/{id}"))?;
    Ok([archive, metadata, authority, installation])
}

fn parse_reserved_name(name: &str) -> Result<Option<String>, CapsuleRegistryError> {
    let mut pieces = name.split('/');
    let Some(prefix) = pieces.next() else {
        return Ok(None);
    };
    if prefix != CAPSULES_PREFIX {
        return Ok(None);
    }
    let Some(id) = pieces.next() else {
        return Err(CapsuleRegistryError::InvalidPackage(
            "reserved capsule path is missing an identifier".to_owned(),
        ));
    };
    let Some(file) = pieces.next() else {
        return Err(CapsuleRegistryError::InvalidPackage(format!(
            "reserved capsule path {name} is missing a fixed file"
        )));
    };
    if pieces.next().is_some() {
        return Err(CapsuleRegistryError::InvalidPackage(format!(
            "reserved capsule path {name} has extra components"
        )));
    }
    validate_id(id)?;
    if !matches!(file, ARCHIVE_BASENAME | META_BASENAME | AUTHORITY_BASENAME) {
        return Err(CapsuleRegistryError::InvalidPackage(format!(
            "reserved capsule path {name} has an unknown fixed file"
        )));
    }
    Ok(Some(id.to_owned()))
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(bytes).as_bytes()
}

fn summary_for(id: &str, package: &CapsulePackage) -> CapsulePackageSummary {
    CapsulePackageSummary {
        id: id.to_owned(),
        archive_digest: digest(&package.archive),
        metadata_digest: digest(&package.metadata),
        authority_digest: digest(&package.authority),
        archive_bytes: package.archive.len() as u64,
        metadata_bytes: package.metadata.len() as u64,
        authority_bytes: package.authority.len() as u64,
    }
}

impl From<crate::content::ContentNameError> for CapsuleRegistryError {
    fn from(error: crate::content::ContentNameError) -> Self {
        Self::InvalidPackage(error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use crate::kv::KvQuotaResolver;
    use crate::{StateOwner, open_runtime_principal_store};
    use astrid_core::dirs::AstridHome;
    use astrid_core::identity::PrincipalUid;

    #[test]
    fn fixed_names_and_id_grammar_are_canonical() {
        let names = package_names("demo-cap").unwrap();
        assert_eq!(names[0].as_str(), "capsules/demo-cap/package.capsule");
        assert_eq!(names[1].as_str(), "capsules/demo-cap/meta.json");
        assert_eq!(names[2].as_str(), "capsules/demo-cap/authority.json");
        assert!(matches!(
            validate_id("Demo"),
            Err(CapsuleRegistryError::InvalidId(_))
        ));
        assert!(matches!(
            validate_id("a/b"),
            Err(CapsuleRegistryError::InvalidId(_))
        ));
    }

    #[test]
    fn reserved_catalog_paths_fail_closed() {
        assert_eq!(parse_reserved_name("other/value").unwrap(), None);
        assert_eq!(
            parse_reserved_name("capsules/demo-cap/meta.json").unwrap(),
            Some("demo-cap".to_owned())
        );
        assert!(parse_reserved_name("capsules/demo-cap/extra").is_err());
        assert!(parse_reserved_name("capsules/demo-cap/meta.json/trailing").is_err());
    }

    fn unlimited_quota() -> Arc<dyn KvQuotaResolver<StateOwner>> {
        Arc::new(|owner: &StateOwner| {
            Ok(match owner {
                StateOwner::System => None,
                StateOwner::Principal(_) | StateOwner::Fleet(_) => Some(u64::MAX),
            })
        })
    }

    fn owner(byte: u8) -> StateOwner {
        StateOwner::Principal(PrincipalUid::from_bytes([byte; 32]))
    }

    fn package(byte: u8) -> CapsulePackage {
        CapsulePackage::new(vec![byte, 1], vec![byte, 2], vec![byte, 3])
    }

    #[tokio::test]
    async fn legacy_removal_then_reinstall_creates_an_installation_identity() {
        let directory = tempfile::tempdir().unwrap();
        let home = AstridHome::from_path(directory.path());
        let store = open_runtime_principal_store(&home, unlimited_quota())
            .await
            .unwrap();
        let registry = store.capsules();
        let alice = owner(1);
        let original = package(4);
        let names = package_names("legacy-cap").unwrap();
        for (name, value) in names.iter().zip([
            original.archive.as_slice(),
            original.metadata.as_slice(),
            original.authority.as_slice(),
        ]) {
            store.content().put(&alice, name, value).unwrap();
        }
        let legacy = registry
            .get_snapshot(&alice, "legacy-cap")
            .unwrap()
            .unwrap();
        assert_eq!(legacy.installation, None);
        assert!(registry.remove(&alice, "legacy-cap").unwrap());
        registry
            .install(
                &alice,
                "legacy-cap",
                &original,
                CapsuleInstallExpectation::Absent,
            )
            .unwrap();

        let reinstalled = registry
            .get_snapshot(&alice, "legacy-cap")
            .unwrap()
            .unwrap();
        assert_eq!(reinstalled.generation(), legacy.generation());
        assert!(reinstalled.installation.is_some());
    }

    #[tokio::test]
    async fn stale_publication_cannot_mutate_an_identical_reinstallation() {
        let directory = tempfile::tempdir().unwrap();
        let home = AstridHome::from_path(directory.path());
        let store = open_runtime_principal_store(&home, unlimited_quota())
            .await
            .unwrap();
        let registry = store.capsules();
        let alice = owner(1);
        let original = package(4);
        let id = "reinstalled";
        registry
            .install(&alice, id, &original, CapsuleInstallExpectation::Absent)
            .unwrap();
        let before = registry.get_snapshot(&alice, id).unwrap().unwrap();
        assert!(registry.remove(&alice, id).unwrap());

        registry
            .install(&alice, id, &original, CapsuleInstallExpectation::Absent)
            .unwrap();
        let after = registry.get_snapshot(&alice, id).unwrap().unwrap();
        assert_eq!(before.generation(), after.generation());

        let stale = before.publication_expectation();
        assert!(matches!(
            registry.install(&alice, id, &package(5), stale),
            Err(CapsuleRegistryError::Conflict { .. }),
        ));
        assert!(matches!(
            registry.remove_checked(&alice, id, stale),
            Err(CapsuleRegistryError::Conflict { .. }),
        ));
        assert_eq!(
            registry.get_snapshot(&alice, id).unwrap(),
            Some(after.clone())
        );
        assert!(
            registry
                .remove_checked(&alice, id, after.publication_expectation())
                .unwrap()
        );
    }

    #[tokio::test]
    async fn package_is_idempotent_reopenable_and_uid_isolated() {
        let directory = tempfile::tempdir().unwrap();
        let home = AstridHome::from_path(directory.path());
        let store = open_runtime_principal_store(&home, unlimited_quota())
            .await
            .unwrap();
        let registry = store.capsules();
        let alice = owner(1);
        let bob = owner(2);
        let first = registry
            .install(
                &alice,
                "demo-cap",
                &package(7),
                CapsuleInstallExpectation::Absent,
            )
            .unwrap();
        for index in 0..128 {
            let name = ContentName::new(format!("home/unrelated/{index:03}"))
                .expect("canonical unrelated content name");
            store
                .content()
                .put(&alice, &name, b"home")
                .expect("write unrelated content");
        }
        let capsule_entries = store.content().list_prefix(&alice, "capsules/").unwrap();
        assert_eq!(capsule_entries.len(), 3);
        assert!(
            capsule_entries
                .iter()
                .all(|entry| entry.name().as_str().starts_with("capsules/"))
        );
        let original = registry.get_snapshot(&alice, "demo-cap").unwrap().unwrap();
        assert!(original.installation.is_some());
        let retry = registry
            .install(
                &alice,
                "demo-cap",
                &package(7),
                CapsuleInstallExpectation::Any,
            )
            .unwrap();
        assert_eq!(first, retry);
        assert_eq!(
            registry.get_snapshot(&alice, "demo-cap").unwrap(),
            Some(original.clone())
        );
        assert_eq!(registry.get(&bob, "demo-cap").unwrap(), None);
        drop(registry);
        drop(store);

        let reopened = open_runtime_principal_store(&home, unlimited_quota())
            .await
            .unwrap();
        let reopened_registry = reopened.capsules();
        assert_eq!(
            reopened_registry.get(&alice, "demo-cap").unwrap(),
            Some(package(7))
        );
        assert_eq!(reopened_registry.list(&alice).unwrap().len(), 1);
        assert_eq!(
            reopened_registry.get_snapshot(&alice, "demo-cap").unwrap(),
            Some(original)
        );
        assert!(reopened_registry.remove(&alice, "demo-cap").unwrap());
        assert!(!reopened_registry.remove(&alice, "demo-cap").unwrap());
    }

    #[tokio::test]
    async fn stale_expected_digest_is_rejected_without_replacing_package() {
        let directory = tempfile::tempdir().unwrap();
        let home = AstridHome::from_path(directory.path());
        let store = open_runtime_principal_store(&home, unlimited_quota())
            .await
            .unwrap();
        let registry = store.capsules();
        let alice = owner(3);
        registry
            .install(
                &alice,
                "demo-cap",
                &package(1),
                CapsuleInstallExpectation::Absent,
            )
            .unwrap();
        let error = registry
            .install(
                &alice,
                "demo-cap",
                &package(2),
                CapsuleInstallExpectation::ArchiveDigest([0; 32]),
            )
            .unwrap_err();
        assert!(matches!(error, CapsuleRegistryError::Conflict { .. }));
        assert_eq!(registry.get(&alice, "demo-cap").unwrap(), Some(package(1)));
    }

    #[tokio::test]
    async fn stale_generation_cannot_overwrite_concurrent_update() {
        let directory = tempfile::tempdir().unwrap();
        let home = AstridHome::from_path(directory.path());
        let store = open_runtime_principal_store(&home, unlimited_quota())
            .await
            .unwrap();
        let registry = store.capsules();
        let alice = owner(5);
        registry
            .install(
                &alice,
                "demo-cap",
                &package(1),
                CapsuleInstallExpectation::Absent,
            )
            .unwrap();
        let generation = registry
            .get_snapshot(&alice, "demo-cap")
            .unwrap()
            .unwrap()
            .generation();
        registry
            .install(
                &alice,
                "demo-cap",
                &package(2),
                CapsuleInstallExpectation::Generation(generation),
            )
            .unwrap();
        let error = registry
            .install(
                &alice,
                "demo-cap",
                &package(3),
                CapsuleInstallExpectation::Generation(generation),
            )
            .unwrap_err();
        assert!(matches!(error, CapsuleRegistryError::Conflict { .. }));
        assert_eq!(registry.get(&alice, "demo-cap").unwrap(), Some(package(2)));
    }

    #[tokio::test]
    async fn partial_reserved_package_fails_closed() {
        let directory = tempfile::tempdir().unwrap();
        let home = AstridHome::from_path(directory.path());
        let store = open_runtime_principal_store(&home, unlimited_quota())
            .await
            .unwrap();
        let owner = owner(4);
        let names = package_names("demo-cap").unwrap();
        store.content().put(&owner, &names[0], b"archive").unwrap();
        assert!(matches!(
            store.capsules().list(&owner),
            Err(CapsuleRegistryError::InvalidPackage(_))
        ));
    }
}
