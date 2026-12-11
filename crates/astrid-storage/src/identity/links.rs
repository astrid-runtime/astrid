//! Read link candidates through the backing store's namespace range traversal.

use parking_lot::Mutex;
use std::sync::Arc;

use super::{AstridUserId, FrontendLink, IdentityError, KvIdentityStore, PersistedUser, Uuid};
use crate::StorageError;
use crate::kv::KvRelatedRead;

impl KvIdentityStore {
    /// Use the native projection for both rows when the backend enables it.
    pub(super) async fn resolve_link_snapshot(
        &self,
        address: &str,
    ) -> Result<KvRelatedRead, IdentityError> {
        let first = address.to_owned();
        let selected = Arc::new(Mutex::new(None));
        let capture = Arc::clone(&selected);
        let outcome = self
            .kv
            .backend()
            .get_related(
                self.kv.namespace(),
                address,
                Box::new(move |value| {
                    let key = super::snapshot_address::resolve_user_key(
                        first.as_str(),
                        value,
                        |bytes| {
                            serde_json::from_slice::<FrontendLink>(bytes)
                                .map_err(|error| StorageError::Serialization(error.to_string()))
                        },
                        Self::bind_link_address,
                        |row| row.astrid_user_id.into_bytes(),
                    )
                    .map(Self::user_key_text)?;
                    *capture.lock() = Some(key.clone());
                    Ok(key)
                }),
            )
            .await
            .map_err(super::persistence::storage_error)?;
        match outcome {
            KvRelatedRead::Found(row) => {
                let key = selected.lock();
                super::snapshot_address::require_selected_key(
                    key.as_deref().map(str::as_bytes),
                    row.key.as_bytes(),
                    (),
                    IdentityError::Storage(
                        "identity snapshot did not return the selected user key".into(),
                    ),
                )?;
                Ok(KvRelatedRead::Found(row))
            },
            other => Ok(other),
        }
    }

    pub(super) fn snapshot_user(
        &self,
        row: &crate::kv::KvEntry,
    ) -> Result<AstridUserId, IdentityError> {
        super::snapshot_address::decode_bound_user(
            (self.kv.namespace().as_bytes(), row.namespace.as_bytes()),
            row.key.as_bytes(),
            &row.value,
            |error| {
                use super::snapshot_address::AddressError;
                let message = match error {
                    AddressError::Namespace => "identity read escaped its namespace",
                    AddressError::UserKey => "identity read returned an invalid user address",
                };
                IdentityError::Storage(message.into())
            },
            |value| {
                serde_json::from_slice::<PersistedUser>(value)
                    .map_err(super::persistence::storage_error)
            },
            |id| Self::user_address_mismatch(Uuid::from_bytes(id)),
            |record| record.user.id.into_bytes(),
        )
        .map(|record| record.user)
    }

    pub(super) fn bind_link_address(
        key: &str,
        link: FrontendLink,
    ) -> Result<FrontendLink, StorageError> {
        super::record_binding::bind_link_key(
            link,
            key,
            StorageError::Serialization(format!(
                "stored frontend link does not match address {key}"
            )),
            |row| Self::link_key(&row.platform, &row.platform_user_id),
        )
    }

    pub(super) async fn scan_user_links(
        &self,
        user: Uuid,
    ) -> Result<Vec<(String, FrontendLink)>, IdentityError> {
        let links = Arc::new(Mutex::new(Vec::new()));
        let selected = Arc::clone(&links);
        let expected_namespace = self.kv.namespace().to_owned();
        self.kv
            .visit_entries_with_prefix(
                "link/",
                Box::new(move |namespace, key, value| {
                    // Only the waiting caller and this callback own the result.
                    // A dropped caller cannot consume further decoded rows.
                    if Arc::strong_count(&selected) == 1 {
                        return Err(StorageError::Internal(
                            "identity link scan caller was dropped".to_owned(),
                        ));
                    }
                    if namespace != expected_namespace || !key.starts_with("link/") {
                        return Err(StorageError::Internal(
                            "identity link scan escaped its namespace or prefix".to_owned(),
                        ));
                    }
                    // Validate every row, including foreign users' links. Only the
                    // requested result survives the callback; raw values are borrowed.
                    let link: FrontendLink = serde_json::from_slice(value).map_err(|error| {
                        StorageError::Serialization(format!(
                            "invalid stored frontend link {key}: {error}"
                        ))
                    })?;
                    let bound = Self::bind_link_address(key, link);
                    if let Some(link) = super::record_binding::select_link_for_user(
                        bound,
                        user.into_bytes(),
                        |row| row.astrid_user_id.into_bytes(),
                    )? {
                        selected.lock().push((key.to_owned(), link));
                    }
                    Ok(())
                }),
            )
            .await
            .map_err(|error| IdentityError::Storage(error.to_string()))?;
        let mut links = Arc::into_inner(links)
            .ok_or_else(|| {
                IdentityError::Storage(
                    "identity link visitor outlived its completed scan".to_owned(),
                )
            })?
            .into_inner();
        // Preserve native lexical results even when the checkpoint and overlay
        // were visited independently. Unrelated keys never enter this vector.
        links.sort_unstable_by(|(left, _), (right, _)| left.cmp(right));
        Ok(links)
    }
}
