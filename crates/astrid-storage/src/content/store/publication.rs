//! Conditional publication of staged content and its durable commit evidence.
use super::{
    BTreeMap, CatalogValue, ContentName, ContentWriteOutcome, ModelError, ObjectId, ObjectRecord,
    PrincipalContentError, PrincipalContentStore, PrincipalProjectionEngine,
    PrincipalProjectionError, VerifiedContent, commit_candidate, insert, invalid,
};

impl<P, E> PrincipalContentStore<P, E>
where
    P: Clone + Ord + Send + Sync,
    E: PrincipalProjectionEngine<P>,
{
    pub(crate) fn publish_deferred(
        &self,
        principal: &P,
        name: &ContentName,
        verified: VerifiedContent,
        staged_records: &[ObjectRecord],
    ) -> Result<ContentWriteOutcome, PrincipalContentError> {
        self.publish_deferred_expected(principal, name, verified, staged_records, None)
    }

    pub(super) fn publish_deferred_expected(
        &self,
        principal: &P,
        name: &ContentName,
        verified: VerifiedContent,
        staged_records: &[ObjectRecord],
        expected_file: Option<ObjectId>,
    ) -> Result<ContentWriteOutcome, PrincipalContentError> {
        self.publish_deferred_with_journal_offset(
            principal,
            name,
            verified,
            staged_records,
            expected_file,
        )
        .map(|(outcome, _)| outcome)
    }

    pub(super) fn publish_deferred_with_journal_offset(
        &self,
        principal: &P,
        name: &ContentName,
        verified: VerifiedContent,
        staged_records: &[ObjectRecord],
        expected_file: Option<ObjectId>,
    ) -> Result<(ContentWriteOutcome, Option<u64>), PrincipalContentError> {
        let descriptor = verified.descriptor();
        loop {
            let epoch = self.validated_kv.memo_epoch();
            let mut header = self.header_at_epoch(principal, epoch)?.as_ref().clone();
            let previous = self.catalog_lookup(principal, header.catalog, name)?;
            header.root = commit_candidate::catalog_write_root(
                header.root,
                expected_file,
                previous.map(|entry| entry.file),
            )
            .map_err(|_| PrincipalContentError::BatchPreconditionFailed)?;
            if let commit_candidate::IdenticalFile::Retained(root) =
                commit_candidate::retained_identical_file_root(
                    header.root,
                    previous.map(|entry| entry.file),
                    descriptor.file(),
                )
            {
                let root = root.ok_or_else(|| {
                    invalid(
                        descriptor.file(),
                        "catalog entry exists without a principal root",
                    )
                })?;
                self.mark_verified(principal, verified);
                return Ok((ContentWriteOutcome::new(descriptor, root, 0), None));
            }
            let mutation = insert(
                header.catalog,
                name,
                CatalogValue {
                    file: descriptor.file(),
                    logical_bytes: descriptor.logical_bytes(),
                },
                &mut |object| self.load_required_for(principal, object),
                &|record| self.engine.identify_object(record),
            )?;
            header.catalog = mutation.root;
            self.enforce_quota(principal, &header)?;
            let mut records = staged_records
                .iter()
                .cloned()
                .map(|record| (self.engine.identify_object(&record), record))
                .collect::<BTreeMap<_, _>>();
            for (_, record) in mutation.records {
                self.insert(&mut records, record)?;
            }
            let transaction =
                self.encode_transaction(principal.clone(), header.clone(), None, records)?;
            let publication = if expected_file.is_some() {
                self.engine.commit_root_with_journal_offset(transaction)
            } else {
                self.engine
                    .commit_root(transaction)
                    .map(|outcome| (outcome, None))
            };
            match publication {
                Ok((outcome, offset)) => {
                    return Ok(commit_candidate::complete_catalog_publication(
                        outcome,
                        (descriptor, offset),
                        |root, objects_inserted, (descriptor, offset)| {
                            self.finish_catalog_commit(principal, header, root, epoch);
                            self.mark_verified(principal, verified);
                            (
                                ContentWriteOutcome::new(descriptor, root, objects_inserted),
                                offset,
                            )
                        },
                    ));
                },
                Err(PrincipalProjectionError::Model(ModelError::RootConflict { .. })) => {},
                Err(error) => return Err(error.into()),
            }
        }
    }
}
