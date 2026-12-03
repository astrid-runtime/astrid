//! Admission of hosted audit records before routed queue accounting.

use std::sync::Arc;

use astrid_core::PrincipalUid;

use crate::{
    EventMetadata,
    ipc::{IpcMessage, Topic},
};

pub(crate) struct AuditAdmission {
    pub(crate) publisher: Option<Arc<()>>,
    pub(crate) firehose: bool,
    pub(crate) owner: Option<PrincipalUid>,
}

impl std::fmt::Debug for AuditAdmission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditAdmission")
            .field("firehose", &self.firehose)
            .finish_non_exhaustive()
    }
}

impl AuditAdmission {
    pub(crate) fn accepts(&self, metadata: &EventMetadata, message: &IpcMessage) -> bool {
        if message.topic.as_str() != Topic::AUDIT_ENTRY {
            return true;
        }
        let authenticated = self
            .publisher
            .as_ref()
            .zip(metadata.kernel_reply_stamp())
            .is_some_and(|(expected, actual)| Arc::ptr_eq(expected, actual));
        let actor = metadata.audit_principal_uid();
        (self.firehose || message.principal.is_some())
            && super::scope::accepts_audit(
                authenticated,
                self.firehose,
                self.owner.as_ref().map(PrincipalUid::as_bytes),
                actor.as_ref().map(PrincipalUid::as_bytes),
            )
    }
}
