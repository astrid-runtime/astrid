//! Read immutable catalogue identities from one owner-root snapshot.

use super::{
    ContentName, EngineSource, ObjectId, PrincipalContentError, PrincipalContentStore,
    PrincipalProjectionEngine, invalid, map_read_error, open_content,
    read_opened_content_and_verify,
};
use crate::content::ContentReadBatchEntry;

pub(crate) struct CatalogObservation {
    pub(crate) file: ObjectId,
    pub(crate) bytes: Option<Vec<u8>>,
}

impl<P, E> PrincipalContentStore<P, E>
where
    P: Clone + Ord + Send + Sync,
    E: PrincipalProjectionEngine<P>,
{
    /// Read several names from one immutable owner-root snapshot.
    ///
    /// Each returned descriptor and byte vector is tied to the same decoded
    /// catalog header. Callers can use the descriptors as a conditional batch
    /// expectation without a preflight race between separate reads.
    ///
    /// # Errors
    ///
    /// Returns a content, graph, projection, or verification error without
    /// returning partial results.
    pub fn read_batch(
        &self,
        principal: &P,
        names: &[ContentName],
    ) -> Result<Vec<Option<ContentReadBatchEntry>>, PrincipalContentError> {
        let header = self.header(principal)?;
        let source = EngineSource::<P, E>::new(self.engine.as_ref(), principal);
        let mut result = Vec::with_capacity(names.len());
        for name in names {
            let Some(entry) = self.catalog_lookup(principal, header.catalog, name)? else {
                result.push(None);
                continue;
            };
            let opened = open_content(&source, entry.file).map_err(map_read_error)?;
            let descriptor = opened.descriptor();
            if descriptor.logical_bytes() != entry.logical_bytes {
                return Err(invalid(
                    entry.file,
                    "catalog and file logical lengths disagree",
                ));
            }
            let (bytes, verified) =
                read_opened_content_and_verify(&source, opened).map_err(map_read_error)?;
            self.mark_verified(principal, verified);
            result.push(Some(ContentReadBatchEntry { descriptor, bytes }));
        }
        Ok(result)
    }

    /// Observe exact object IDs from one root, reading the bytes only for
    /// the small control files requested by the caller.
    pub(crate) fn read_small_catalog_entries(
        &self,
        principal: &P,
        names: &[ContentName],
        limits: &[(&ContentName, u64)],
    ) -> Result<Vec<Option<CatalogObservation>>, PrincipalContentError> {
        let header = self.header(principal)?;
        let source = EngineSource::<P, E>::new(self.engine.as_ref(), principal);
        names
            .iter()
            .map(|name| {
                let Some(value) = self.catalog_lookup(principal, header.catalog, name)? else {
                    return Ok(None);
                };
                let bytes =
                    if let Some((_, limit)) = limits.iter().find(|(entry, _)| *entry == name) {
                        if value.logical_bytes > *limit {
                            return Err(invalid(
                                value.file,
                                "catalog control value exceeds its byte limit",
                            ));
                        }
                        let opened = open_content(&source, value.file).map_err(map_read_error)?;
                        if opened.descriptor().logical_bytes() != value.logical_bytes {
                            return Err(invalid(
                                value.file,
                                "catalog and file logical lengths disagree",
                            ));
                        }
                        let (bytes, verified) = read_opened_content_and_verify(&source, opened)
                            .map_err(map_read_error)?;
                        self.mark_verified(principal, verified);
                        Some(bytes)
                    } else {
                        None
                    };
                Ok(Some(CatalogObservation {
                    file: value.file,
                    bytes,
                }))
            })
            .collect()
    }
}
