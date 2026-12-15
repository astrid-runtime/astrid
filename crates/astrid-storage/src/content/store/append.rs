use super::{
    ContentDescriptor, ContentName, EngineIdentity, EngineSource, PrincipalContentError,
    PrincipalContentStore, PrincipalProjectionEngine, map_read_error,
};

impl<P, E> PrincipalContentStore<P, E>
where
    P: Clone + Ord + Send + Sync,
    E: PrincipalProjectionEngine<P>,
{
    /// Append using a cached canonical proof, or leave the file untouched.
    ///
    /// A cold/unverified source returns false so the caller can use its validating
    /// streaming path. The read handle pins the old closure through root publication.
    pub(crate) fn try_append(
        &self,
        principal: &P,
        name: &ContentName,
        expected_length: u64,
        bytes: &[u8],
    ) -> Result<bool, PrincipalContentError> {
        self.try_append_if(principal, name, bytes, |descriptor| {
            descriptor.logical_bytes() == expected_length
        })
    }

    pub(crate) fn try_append_expected(
        &self,
        principal: &P,
        name: &ContentName,
        expected: ContentDescriptor,
        bytes: &[u8],
    ) -> Result<bool, PrincipalContentError> {
        self.try_append_if(principal, name, bytes, |descriptor| {
            descriptor.file() == expected.file()
        })
    }

    fn try_append_if(
        &self,
        principal: &P,
        name: &ContentName,
        bytes: &[u8],
        matches: impl FnOnce(ContentDescriptor) -> bool,
    ) -> Result<bool, PrincipalContentError> {
        let Some(handle) = self.open_read(principal, name)? else {
            return Err(PrincipalContentError::BatchPreconditionFailed);
        };
        if !matches(handle.descriptor()) {
            return Err(PrincipalContentError::BatchPreconditionFailed);
        }
        let Some(verified) = handle.verified() else {
            return Ok(false);
        };
        let appended = crate::content_dag::append_verified_content(
            &EngineIdentity::<P, E>::new(self.engine.as_ref()),
            &EngineSource::<P, E>::new(self.engine.as_ref(), principal),
            verified,
            bytes,
        )
        .map_err(map_read_error)?;
        self.publish_deferred_expected(
            principal,
            name,
            appended.verified,
            &appended.records,
            Some(verified.descriptor().file()),
        )?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests;
