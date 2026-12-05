use super::{AuditLog, AuditResult, SessionId};

impl AuditLog {
    /// Count total entries.
    ///
    /// # Errors
    ///
    /// Returns an error if the storage backend fails.
    pub async fn count(&self) -> AuditResult<usize> {
        self.storage.count().await
    }

    /// Count entries for a session.
    ///
    /// # Errors
    ///
    /// Returns an error if the storage backend fails.
    pub async fn count_session(&self, session_id: &SessionId) -> AuditResult<usize> {
        self.storage.count_session(session_id).await
    }

    /// List all sessions.
    ///
    /// # Errors
    ///
    /// Returns an error if the storage backend fails.
    pub async fn list_sessions(&self) -> AuditResult<Vec<SessionId>> {
        self.storage.list_sessions().await
    }

    /// Flush pending writes.
    ///
    /// # Errors
    ///
    /// Returns an error if the storage backend fails to flush.
    pub async fn flush(&self) -> AuditResult<()> {
        self.storage.flush().await
    }

    /// Flush and close the audit log, releasing the underlying storage lock.
    ///
    /// The kernel calls this on graceful shutdown so the persistent surrealkv
    /// `LOCK` is released on exit rather than only on process death — otherwise
    /// a wedged/terminating daemon holds the audit lock until `SIGKILL`, and a
    /// restart races the still-held lock. Callable through the kernel's shared
    /// `Arc<AuditLog>`: the storage backend closes through its own
    /// `Arc<dyn KvStore>`, so no exclusive ownership (`&mut self`) is required.
    ///
    /// # Errors
    ///
    /// Returns an error if the storage backend fails to close.
    pub async fn close(&self) -> AuditResult<()> {
        self.storage.close().await
    }

    /// Get the runtime public key.
    #[must_use]
    pub fn runtime_public_key(&self) -> astrid_crypto::PublicKey {
        self.runtime_key.export_public_key()
    }
}
