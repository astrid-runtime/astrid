//! Admission of hosted audit records before routed queue accounting.

use std::sync::Arc;

use astrid_core::{PrincipalId, PrincipalUid};

use crate::{EventMetadata, ipc::IpcMessage};

pub(crate) type FirehoseProbe = Arc<dyn Fn() -> bool + Send + Sync>;

pub(crate) struct AuditAdmission {
    pub(crate) publisher: Option<Arc<()>>,
    pub(crate) firehose: Option<FirehoseProbe>,
    pub(crate) owner: Option<(PrincipalId, PrincipalUid)>,
}

impl std::fmt::Debug for AuditAdmission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditAdmission")
            .field("firehose", &self.firehose.is_some())
            .finish_non_exhaustive()
    }
}

impl AuditAdmission {
    pub(crate) fn accepts(&self, metadata: &EventMetadata, message: &IpcMessage) -> bool {
        let authenticated = self
            .publisher
            .as_ref()
            .zip(metadata.kernel_reply_stamp())
            .is_some_and(|(expected, actual)| Arc::ptr_eq(expected, actual));
        let actor = metadata.audit_principal_uid();
        let owner = self.owner.as_ref().and_then(|(alias, uid)| {
            (message.principal.as_deref() == Some(alias.as_str())).then_some(uid.as_bytes())
        });
        super::scope::accepts_audit_with_live_scope(
            authenticated,
            owner,
            actor.as_ref().map(PrincipalUid::as_bytes),
            || self.firehose.as_ref().is_some_and(|probe| probe()),
        )
    }
}
