//! Read witness frames without changing the active journal cursor.
use super::{
    DurableEngine, DurableError, PersistentObjectIdentity, PrincipalCodec, ROOT_FILE, ROOT_MAGIC,
    RootState, format, io_error, journal_transition,
};

impl<P, I, C> DurableEngine<P, I, C>
where
    P: Clone + Ord,
    I: PersistentObjectIdentity,
    C: PrincipalCodec<P>,
{
    pub(crate) fn root_journal_end_for_test(&self) -> Result<u64, DurableError> {
        let inner = self.lock_usable()?;
        let files = inner.files.as_ref().ok_or(DurableError::Closed)?;
        files
            .roots
            .metadata()
            .map(|metadata| metadata.len())
            .map_err(|source| io_error("read root journal extent", source))
    }

    pub(crate) fn check_root_journal_transition_for_test(
        &self,
        offset: u64,
        owner: &P,
        before: RootState,
        after: RootState,
    ) -> Result<bool, DurableError> {
        let inner = self.lock_usable()?;
        let files = inner.files.as_ref().ok_or(DurableError::Closed)?;
        let frame =
            format::read_frame_at(&files.roots, ROOT_FILE, ROOT_MAGIC, offset, self.limits)?;
        let encoded = journal_transition::encode(
            &self.principal_codec.encode(owner),
            self.identity.scheme().into(),
            Some(before),
            after,
        );
        Ok(encoded == Some(frame.into_payload()))
    }
}
