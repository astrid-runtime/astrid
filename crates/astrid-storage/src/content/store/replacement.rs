//! Immutable content capture and conditional streaming publication.

use super::{
    Arc, CachedVerifiedContent, ChunkingProfile, ContentName, ContentWriteOutcome, EngineSource,
    ObjectId, PrincipalContentError, PrincipalContentReadHandle, PrincipalContentStore,
    PrincipalProjectionEngine, Read, RootState, VERIFIED_CONTENT_CACHE_KEY, invalid,
    map_read_error, open_content,
};

impl<P, E> PrincipalContentStore<P, E>
where
    P: Clone + Ord + Send + Sync,
    E: PrincipalProjectionEngine<P>,
{
    /// Stage a replacement and publish it only over the named expected file.
    ///
    /// # Errors
    /// Returns source, quota or publication errors, including
    /// `BatchPreconditionFailed` if the current name no longer selects the file.
    pub fn replace_streaming<R: Read>(
        &self,
        principal: &P,
        name: &ContentName,
        expected_file: ObjectId,
        source: R,
    ) -> Result<ContentWriteOutcome, PrincipalContentError> {
        let profile = ChunkingProfile::ASTRID_V1;
        if let Some((bound, limit)) = self.quota_staging_bound(principal)? {
            let (verified, records) = self.stage_deferred_bounded(source, profile, bound, limit)?;
            self.publish_deferred_expected(principal, name, verified, &records, Some(expected_file))
        } else {
            let (verified, inserted) = self.stage_streaming(source, profile)?;
            self.publish(
                principal,
                name,
                verified,
                None,
                inserted,
                Some(expected_file),
            )
        }
    }

    /// Open one named value for repeated verified reads.
    ///
    /// The principal root, catalog entry, and canonical file descriptor are
    /// resolved once. The resulting handle continues to address that immutable
    /// generation when the same catalog name is later replaced or deleted. A
    /// compaction caller that does not retain a `ReadHandle` root may collect
    /// the old closure; subsequent reads then fail with
    /// [`ContentError::MissingObject`] rather than returning newer bytes.
    ///
    /// # Errors
    ///
    /// Returns a content, principal-graph, or projection error when metadata
    /// is missing or invalid.
    pub fn open_read(
        &self,
        principal: &P,
        name: &ContentName,
    ) -> Result<Option<PrincipalContentReadHandle<P, E>>, PrincipalContentError> {
        let header = self.header(principal)?;
        let Some(entry) = self.catalog_lookup(principal, header.catalog, name)? else {
            return Ok(None);
        };
        let root = header
            .root
            .ok_or_else(|| invalid(entry.file, "catalog entry exists without a principal root"))?;
        self.open_read_entry(principal, root, entry.file, entry.logical_bytes)
            .map(Some)
    }

    pub(super) fn open_read_entry(
        &self,
        principal: &P,
        root: RootState,
        file: ObjectId,
        logical_bytes: u64,
    ) -> Result<PrincipalContentReadHandle<P, E>, PrincipalContentError> {
        let verified = self
            .engine
            .load_projection_cache(principal, file, VERIFIED_CONTENT_CACHE_KEY)
            .and_then(|entry| entry.downcast::<CachedVerifiedContent>())
            .map(|verified| verified.0);
        let opened = match verified {
            Some(verified) => verified.opened_content(),
            None => open_content(
                &EngineSource::<P, E>::new(self.engine.as_ref(), principal),
                file,
            )
            .map_err(map_read_error)?,
        };
        let descriptor = opened.descriptor();
        if descriptor.logical_bytes() != logical_bytes {
            return Err(invalid(file, "catalog and file logical lengths disagree"));
        }
        let lease = self.read_leases.register(principal.clone(), file);
        Ok(PrincipalContentReadHandle {
            engine: Arc::clone(&self.engine),
            opened,
            principal: principal.clone(),
            principal_root: root,
            _lease: lease,
        })
    }
}
