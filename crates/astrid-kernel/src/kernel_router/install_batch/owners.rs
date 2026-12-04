//! Caller and target generations carried by a hosted install batch.

use astrid_core::{PrincipalId, PrincipalUid, kernel_api::KernelRequest};
use astrid_storage::PrincipalDirectory;

mod identity;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Owner {
    alias: PrincipalId,
    uid: PrincipalUid,
}

impl Owner {
    fn binding(&self) -> identity::Binding<'_> {
        identity::Binding {
            alias: self.alias.as_str().as_bytes(),
            uid: self.uid.as_bytes(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::kernel_router) struct InstallOwners {
    caller: Owner,
    target: Owner,
}

impl InstallOwners {
    pub(super) fn matches(&self, expected: &Self) -> bool {
        identity::matches(
            self.caller.binding(),
            self.target.binding(),
            expected.caller.binding(),
            expected.target.binding(),
        )
    }

    pub(in crate::kernel_router) fn for_request(
        directory: &PrincipalDirectory,
        caller: &PrincipalId,
        authenticated_uid: Option<PrincipalUid>,
        request: &KernelRequest,
    ) -> Result<Option<Self>, String> {
        let target = match request {
            KernelRequest::BeginCapsuleInstallBatch {
                target_principal, ..
            }
            | KernelRequest::FinishCapsuleInstallBatch {
                target_principal, ..
            }
            | KernelRequest::InstallCapsule {
                target_principal, ..
            } => target_principal.as_ref().unwrap_or(caller),
            _ => return Ok(None),
        };
        let caller_uid = directory
            .uid_for(caller)
            .map_err(|error| error.to_string())?;
        if authenticated_uid.is_some_and(|expected| expected != caller_uid) {
            return Err(format!(
                "install caller {caller} changed principal identity"
            ));
        }
        let target_uid = if caller == target {
            caller_uid
        } else {
            directory
                .uid_for(target)
                .map_err(|error| error.to_string())?
        };
        Ok(Some(Self {
            caller: Owner {
                alias: caller.clone(),
                uid: caller_uid,
            },
            target: Owner {
                alias: target.clone(),
                uid: target_uid,
            },
        }))
    }

    pub(in crate::kernel_router) fn current<'a>(
        captured: Option<&'a Self>,
        directory: &PrincipalDirectory,
    ) -> Result<&'a Self, String> {
        let owners = captured.ok_or_else(|| "missing install batch owners".to_owned())?;
        owners.ensure_current(directory)?;
        Ok(owners)
    }

    pub(in crate::kernel_router) fn ensure_current(
        &self,
        directory: &PrincipalDirectory,
    ) -> Result<(), String> {
        for owner in [&self.caller, &self.target] {
            if directory.uid_for(&owner.alias).ok() != Some(owner.uid) {
                return Err(format!(
                    "install principal {} changed identity",
                    owner.alias
                ));
            }
        }
        Ok(())
    }

    pub(in crate::kernel_router) const fn caller_uid(&self) -> PrincipalUid {
        self.caller.uid
    }

    pub(in crate::kernel_router) const fn target_uid(&self) -> PrincipalUid {
        self.target.uid
    }

    pub(in crate::kernel_router) const fn target_alias(&self) -> &PrincipalId {
        &self.target.alias
    }

    #[cfg(test)]
    pub(super) fn test_pair(caller: (&str, u8), target: (&str, u8)) -> Self {
        let owner = |(alias, byte)| Owner {
            alias: PrincipalId::new(alias).unwrap(),
            uid: PrincipalUid::from_bytes([byte; 32]),
        };
        Self {
            caller: owner(caller),
            target: owner(target),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stale_signed_uid_cannot_admit_a_self_target_batch() {
        let directory = PrincipalDirectory::default();
        let caller = PrincipalId::new("worker").unwrap();
        let original = PrincipalUid::from_bytes([1; 32]);
        let current = PrincipalUid::from_bytes([2; 32]);
        directory.register(caller.clone(), current).unwrap();
        let request = KernelRequest::BeginCapsuleInstallBatch {
            target_principal: Some(caller.clone()),
            members: Vec::new(),
        };
        assert!(InstallOwners::for_request(&directory, &caller, Some(original), &request).is_err());

        let owner = InstallOwners::for_request(&directory, &caller, Some(current), &request)
            .unwrap()
            .unwrap();
        assert_eq!(owner.target_uid(), current);
    }
}
