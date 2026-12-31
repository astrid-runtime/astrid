//! Exact owner-root custody for a journaled package publication and its prior generation.

use super::{
    ARCHIVE_BASENAME, AUTHORITY_BASENAME, CAPSULE_PUBLICATIONS_PREFIX, CapsuleInstallExpectation,
    CapsulePackage, CapsulePublicationIdentity, CapsuleRegistry, CapsuleRegistryError,
    META_BASENAME, expected_entries, inconsistent_install_receipt, publication_names,
};
use std::{collections::BTreeMap, io::Cursor};

use crate::content::{
    CatalogObservation, ContentBatchExpectation, ContentDescriptor, ContentIngest, ContentName,
    PrepareDerivedBatchContent, PrincipalContentError,
};
use crate::engine::PrincipalProjectionEngine;
use crate::storage_model::ObjectId;

mod decision;

const DIGEST_SIZE: usize = 32;
const CURRENT_SIZE: usize = 4 * DIGEST_SIZE;
const MAX_CUSTODY_SIZE: usize = 1 + 2 * CURRENT_SIZE;

struct CustodyRecord<'a> {
    names: &'a Names,
    prior: [Option<ObjectId>; 4],
}

impl PrepareDerivedBatchContent for CustodyRecord<'_> {
    fn prepare(
        &mut self,
        entries: &BTreeMap<ContentName, ContentDescriptor>,
    ) -> Result<(ContentName, Vec<u8>), PrincipalContentError> {
        let count = decision::prior_file_count(&self.prior)
            .ok_or(PrincipalContentError::BatchPreconditionFailed)?;
        let mut bytes = Vec::with_capacity(MAX_CUSTODY_SIZE);
        bytes.push(count);
        for name in &self.names.live {
            let descriptor = entries
                .get(name)
                .ok_or(PrincipalContentError::BatchPreconditionFailed)?;
            bytes.extend_from_slice(descriptor.file().as_bytes());
        }
        for id in self.prior.iter().flatten() {
            bytes.extend_from_slice(id.as_bytes());
        }
        Ok((self.names.decision.clone(), bytes))
    }
}

struct Names {
    live: [ContentName; 4],
    prior: [ContentName; 4],
    decision: ContentName,
}

impl Names {
    fn new(id: &str, attempt: uuid::Uuid) -> Result<Self, CapsuleRegistryError> {
        let live = publication_names(id)?;
        if attempt.get_version() != Some(uuid::Version::Random)
            || attempt.get_variant() != uuid::Variant::RFC4122
        {
            return Err(CapsuleRegistryError::InvalidPackage(
                "invalid install publication attempt".to_owned(),
            ));
        }
        let prefix = format!("{CAPSULE_PUBLICATIONS_PREFIX}/_undo/{id}/{attempt}");
        Ok(Self {
            live,
            prior: [
                ContentName::new(format!("{prefix}/{ARCHIVE_BASENAME}"))?,
                ContentName::new(format!("{prefix}/{META_BASENAME}"))?,
                ContentName::new(format!("{prefix}/{AUTHORITY_BASENAME}"))?,
                ContentName::new(format!("{prefix}/marker"))?,
            ],
            decision: ContentName::new(format!("{prefix}/custody"))?,
        })
    }

    fn observed(&self) -> Vec<ContentName> {
        self.live
            .iter()
            .chain(&self.prior)
            .chain([&self.decision])
            .cloned()
            .collect()
    }

    fn live_ingests(
        &self,
        package: &CapsulePackage,
        marker: uuid::Uuid,
    ) -> Vec<ContentIngest<Cursor<Vec<u8>>>> {
        self.live
            .iter()
            .cloned()
            .zip([
                package.archive.clone(),
                package.metadata.clone(),
                package.authority.clone(),
                marker.as_bytes().to_vec(),
            ])
            .map(|(name, bytes)| ContentIngest::new(name, Cursor::new(bytes)))
            .collect()
    }
}

impl<P, E> CapsuleRegistry<P, E>
where
    P: Clone + Ord + Send + Sync,
    E: PrincipalProjectionEngine<P>,
{
    /// Publish under a durable install attempt, retaining prior package
    /// object identities in the same owner-root commit.
    ///
    /// # Errors
    /// Returns a package, projection, or exact precondition error.
    pub fn install_publication_for_attempt(
        &self,
        owner: &P,
        id: &str,
        package: &CapsulePackage,
        expectation: CapsuleInstallExpectation,
        attempt: uuid::Uuid,
    ) -> Result<CapsulePublicationIdentity, CapsuleRegistryError> {
        let names = Names::new(id, attempt)?;
        if package.is_empty() {
            return Err(CapsuleRegistryError::InvalidPackage(
                "fixed package file is empty".to_owned(),
            ));
        }
        let existing = self.get_snapshot(owner, id)?;
        expected_entries(id, &names.live, expectation, existing.as_ref())?;
        if let Some(existing) = &existing
            && existing.package == *package
            && existing.installation.is_some()
        {
            return Ok(existing.publication_identity());
        }
        let prior_ids = existing.as_ref().map_or([None; 4], |snapshot| {
            snapshot.publication_identity().object_ids()
        });
        let retained: Vec<_> = names
            .live
            .iter()
            .zip(&names.prior)
            .zip(prior_ids)
            .filter(|(_, object)| object.is_some())
            .map(|((source, destination), _)| (source.clone(), destination.clone()))
            .collect();
        let expectations = names.live.iter().cloned().zip(prior_ids).chain(
            names
                .prior
                .iter()
                .chain([&names.decision])
                .cloned()
                .map(|name| (name, None)),
        );
        let mut custody = CustodyRecord {
            names: &names,
            prior: prior_ids,
        };
        let written = self.content.put_streaming_batch_retaining(
            owner,
            names.live_ingests(package, attempt),
            &retained,
            &ContentBatchExpectation::exact(expectations),
            &mut custody,
        )?;
        let package_names = names.live.each_ref().map(ContentName::as_str);
        let receipts = names.live.each_ref().map(|name| {
            written
                .entries()
                .iter()
                .find(|entry| entry.name() == name)
                .map(|entry| (entry.name().as_str(), entry.descriptor().file()))
        });
        let [Some(archive), Some(metadata), Some(authority), Some(marker)] = receipts else {
            return Err(inconsistent_install_receipt(id));
        };
        CapsulePublicationIdentity::from_committed_entries(
            package_names,
            [marker, authority, metadata, archive],
        )
        .ok_or_else(|| inconsistent_install_receipt(id))
    }

    /// Restore the exact retained package or drop its private custody after
    /// the release decision. This never overwrites a replacement installation.
    ///
    /// # Errors
    /// Returns an error if the retained record and live attempt disagree or
    /// any admitted object identity changes before the owner-root CAS.
    pub fn reconcile_install_attempt(
        &self,
        owner: &P,
        id: &str,
        attempt: uuid::Uuid,
        released: bool,
    ) -> Result<(), CapsuleRegistryError> {
        let names = Names::new(id, attempt)?;
        let observed = names.observed();
        let files = self.content.read_small_catalog_entries(
            owner,
            &observed,
            &[
                (&names.live[3], 16),
                (&names.decision, MAX_CUSTODY_SIZE as u64),
            ],
        )?;
        let [
            archive,
            metadata,
            authority,
            marker,
            prior @ ..,
            decision_file,
        ] = files.as_slice()
        else {
            return Err(inconsistent_install_receipt(id));
        };
        let ours = marker.as_ref().and_then(|entry| entry.bytes.as_deref())
            == Some(attempt.as_bytes().as_slice());
        let action = decision::recover_action(
            ours,
            decision_file.is_some() || prior.iter().any(Option::is_some),
            released,
        );
        match action {
            decision::AttemptAction::Nothing => return Ok(()),
            decision::AttemptAction::Refuse => {
                return Err(CapsuleRegistryError::Conflict { id: id.to_owned() });
            },
            decision::AttemptAction::Restore | decision::AttemptAction::Forget => {},
        }
        if archive.is_none() || metadata.is_none() || authority.is_none() {
            return Err(inconsistent_install_receipt(id));
        }
        let count = validate_custody(&files[..4], prior, decision_file.as_ref())
            .ok_or_else(|| inconsistent_install_receipt(id))?;
        let expected = ContentBatchExpectation::exact(
            observed.iter().cloned().zip(
                files
                    .iter()
                    .map(|entry| entry.as_ref().map(|entry| entry.file)),
            ),
        );
        let retained: Vec<_> = names
            .prior
            .iter()
            .take(count)
            .cloned()
            .chain([names.decision])
            .collect();
        let changed = if released {
            self.content.delete_batch_if(owner, &retained, &expected)?
        } else if count == 0 {
            let removal: Vec<_> = names.live.into_iter().chain(retained).collect();
            self.content.delete_batch_if(owner, &removal, &expected)?
        } else {
            let moves: Vec<_> = names
                .prior
                .into_iter()
                .take(count)
                .zip(names.live.iter().cloned())
                .collect();
            let mut replacements = names.live.to_vec();
            replacements.extend(retained.into_iter().skip(count));
            self.content
                .rename_batch_replacing_checked(owner, &moves, &replacements, &expected)?
        };
        if changed {
            Ok(())
        } else {
            Err(inconsistent_install_receipt(id))
        }
    }
}

fn validate_custody(
    current: &[Option<CatalogObservation>],
    prior: &[Option<CatalogObservation>],
    decision: Option<&CatalogObservation>,
) -> Option<usize> {
    let (&count, bytes) = decision?.bytes.as_deref()?.split_first()?;
    if !matches!(count, 0 | 3 | 4) {
        return None;
    }
    let count = usize::from(count);
    let (expected_current, expected_prior) = bytes.split_at_checked(CURRENT_SIZE)?;
    if !exact_files(current, expected_current, 4) || !exact_files(prior, expected_prior, count) {
        return None;
    }
    Some(count)
}

fn exact_files(files: &[Option<CatalogObservation>], expected: &[u8], count: usize) -> bool {
    let (digests, remainder) = expected.as_chunks::<DIGEST_SIZE>();
    let mut expected = digests.iter();
    if expected.len() != count || !remainder.is_empty() {
        return false;
    }
    files.iter().all(|file| match (expected.next(), file) {
        (Some(digest), Some(file)) => file.file.as_bytes().as_slice() == digest,
        (None, None) => true,
        _ => false,
    }) && expected.next().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        capsule_registry::{
            package_names,
            tests::{owner, package, unlimited_quota},
        },
        open_runtime_principal_store,
    };
    use astrid_core::dirs::AstridHome;

    #[test]
    fn custody_codec_rejects_partial_or_displaced_package_entries() {
        assert_eq!(
            decision::prior_file_count(&[None, None, None, None::<u8>]),
            Some(0)
        );
        assert_eq!(
            decision::prior_file_count(&[Some(1), Some(2), Some(3), None]),
            Some(3)
        );
        assert_eq!(
            decision::prior_file_count(&[Some(1), Some(2), Some(3), Some(4)]),
            Some(4)
        );
        assert_eq!(
            decision::prior_file_count(&[Some(1), None, Some(3), Some(4)]),
            None
        );
        assert_eq!(
            decision::prior_file_count(&[Some(1), Some(2), None, None]),
            None
        );
    }

    #[tokio::test]
    async fn install_attempt_cannot_replace_a_superseding_publication_during_recovery() {
        let directory = tempfile::tempdir().unwrap();
        let home = AstridHome::from_path(directory.path());
        let store = open_runtime_principal_store(&home, unlimited_quota())
            .await
            .unwrap();
        let registry = store.capsules();
        let alice = owner(6);
        let id = "replaced-attempt";
        let previous = registry
            .install_publication(&alice, id, &package(1), CapsuleInstallExpectation::Absent)
            .unwrap();
        let attempt = uuid::Uuid::new_v4();
        let tracked = registry
            .install_publication_for_attempt(
                &alice,
                id,
                &package(2),
                CapsuleInstallExpectation::Publication(previous),
                attempt,
            )
            .unwrap();
        let replacement = registry
            .install_publication(
                &alice,
                id,
                &package(3),
                CapsuleInstallExpectation::Publication(tracked),
            )
            .unwrap();
        for released in [false, true] {
            assert!(
                registry
                    .reconcile_install_attempt(&alice, id, attempt, released)
                    .is_err()
            );
        }
        assert_eq!(
            registry
                .get_snapshot(&alice, id)
                .unwrap()
                .unwrap()
                .publication_identity(),
            replacement
        );
    }

    #[tokio::test]
    async fn release_of_an_install_attempt_discards_only_its_retained_custody() {
        let directory = tempfile::tempdir().unwrap();
        let home = AstridHome::from_path(directory.path());
        let store = open_runtime_principal_store(&home, unlimited_quota())
            .await
            .unwrap();
        let registry = store.capsules();
        let alice = owner(7);
        let id = "released-attempt";
        let previous = registry
            .install_publication(&alice, id, &package(1), CapsuleInstallExpectation::Absent)
            .unwrap();
        let attempt = uuid::Uuid::new_v4();
        let tracked = registry
            .install_publication_for_attempt(
                &alice,
                id,
                &package(2),
                CapsuleInstallExpectation::Publication(previous),
                attempt,
            )
            .unwrap();
        registry
            .reconcile_install_attempt(&alice, id, attempt, true)
            .unwrap();
        registry
            .reconcile_install_attempt(&alice, id, attempt, true)
            .unwrap();
        assert!(
            registry
                .reconcile_install_attempt(&alice, id, attempt, false)
                .is_err()
        );
        assert_eq!(
            registry
                .get_snapshot(&alice, id)
                .unwrap()
                .unwrap()
                .publication_identity(),
            tracked
        );
    }
    #[tokio::test]
    async fn markerless_package_recovers_its_exact_old_catalogue_entries() {
        let directory = tempfile::tempdir().unwrap();
        let home = AstridHome::from_path(directory.path());
        let store = open_runtime_principal_store(&home, unlimited_quota())
            .await
            .unwrap();
        let registry = store.capsules();
        let alice = owner(8);
        let id = "markerless-package";
        let old = package(1);
        let [archive, metadata, authority] = package_names(id).unwrap();
        for (name, bytes) in [
            (archive, old.archive.as_slice()),
            (metadata, old.metadata.as_slice()),
            (authority, old.authority.as_slice()),
        ] {
            registry.content.put(&alice, &name, bytes).unwrap();
        }
        let previous = registry
            .get_snapshot(&alice, id)
            .unwrap()
            .unwrap()
            .publication_identity();
        assert!(previous.object_ids()[3].is_none());
        let attempt = uuid::Uuid::new_v4();
        let tracked = registry
            .install_publication_for_attempt(
                &alice,
                id,
                &old,
                CapsuleInstallExpectation::Publication(previous),
                attempt,
            )
            .unwrap();
        assert!(tracked.object_ids()[3].is_some());
        registry
            .reconcile_install_attempt(&alice, id, attempt, false)
            .unwrap();
        assert_eq!(
            registry
                .get_snapshot(&alice, id)
                .unwrap()
                .unwrap()
                .publication_identity(),
            previous
        );
    }
    #[tokio::test]
    async fn unchanged_attempt_marker_cannot_authorize_recovery_of_changed_package_files() {
        let directory = tempfile::tempdir().unwrap();
        let home = AstridHome::from_path(directory.path());
        let store = open_runtime_principal_store(&home, unlimited_quota())
            .await
            .unwrap();
        let registry = store.capsules();
        let alice = owner(9);
        let id = "changed-with-marker";
        let attempt = uuid::Uuid::new_v4();
        registry
            .install_publication_for_attempt(
                &alice,
                id,
                &package(1),
                CapsuleInstallExpectation::Absent,
                attempt,
            )
            .unwrap();
        let [archive, _, _] = package_names(id).unwrap();
        registry
            .content
            .put(&alice, &archive, b"trusted out-of-band replacement")
            .unwrap();
        let changed = registry
            .get_snapshot(&alice, id)
            .unwrap()
            .unwrap()
            .publication_identity();
        assert!(
            registry
                .reconcile_install_attempt(&alice, id, attempt, false)
                .is_err()
        );
        assert!(
            registry
                .reconcile_install_attempt(&alice, id, attempt, true)
                .is_err()
        );
        assert_eq!(
            registry
                .get_snapshot(&alice, id)
                .unwrap()
                .unwrap()
                .publication_identity(),
            changed
        );
    }
}
