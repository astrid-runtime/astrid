//! Two-step durable pair-token redemption and reservation operations.
//!
//! Pair-device provisioning is fallible: the handler must prepare the device
//! profile before it can consume the bearer. These methods reserve the exact
//! record that was inspected, then either release that reservation after a
//! preparation failure or consume it after the profile update succeeds.

use super::reservation_plan::{self, RESERVATION_PREFIX, ReservationState};
use super::{DurablePairToken, DurablePairTokenStore, SYSTEM_KV_NAMESPACE, TokenHash, now_epoch};

impl DurablePairTokenStore {
    fn reservation_key(hash: &TokenHash) -> String {
        ReservationState::Reserved.key(hash.as_str())
    }

    /// Read one unexpired token without consuming it.
    ///
    /// The redeem handler uses this before claiming the exact record with
    /// [`Self::reserve_if_unchanged`]. A claimed record is not redeemable by
    /// another caller until its owner releases the reservation.
    ///
    /// # Errors
    ///
    /// Returns a storage error if the record cannot be read or decoded.
    pub async fn redeemable(
        &self,
        token_hash: &str,
    ) -> astrid_storage::StorageResult<Option<DurablePairToken>> {
        let hash = TokenHash::parse(token_hash)?;
        let key = ReservationState::Redeemable.key(hash.as_str());
        let Some(value) = self.backend.get(SYSTEM_KV_NAMESPACE, &key).await? else {
            return Ok(None);
        };
        let token = Self::decode(&value)?;
        if token.expires_at_epoch <= now_epoch() {
            return Ok(None);
        }
        Ok(Some(token))
    }

    /// Reserve the exact token previously returned by [`Self::redeemable`].
    ///
    /// The reservation atomically moves the exact record to a non-redeemable
    /// reservation key. A failed profile update can restore that exact record,
    /// but only while no replacement has occupied the redeemable key.
    ///
    /// # Errors
    ///
    /// Returns a storage error if the conditional mutation cannot be applied.
    pub async fn reserve_if_unchanged(
        &self,
        expected: &DurablePairToken,
    ) -> astrid_storage::StorageResult<bool> {
        self.transfer_token(expected, ReservationState::Redeemable)
            .await
    }

    /// Read the raw outstanding reservation for one identifier.
    async fn reservation(
        &self,
        token_hash: &str,
    ) -> astrid_storage::StorageResult<Option<Vec<u8>>> {
        let hash = TokenHash::parse(token_hash)?;
        self.backend
            .get(SYSTEM_KV_NAMESPACE, &Self::reservation_key(&hash))
            .await
    }

    /// Release the exact reservation back to its original redeemable record.
    ///
    /// Returns `false` if this caller no longer owns the reservation or if a
    /// replacement now occupies the redeemable key. In particular, this cannot
    /// overwrite a replacement issued after the reservation was created.
    ///
    /// # Errors
    ///
    /// Returns a storage error if the conditional mutation cannot be applied.
    pub async fn release_reservation(
        &self,
        expected: &DurablePairToken,
    ) -> astrid_storage::StorageResult<bool> {
        self.transfer_token(expected, ReservationState::Reserved)
            .await
    }

    async fn transfer_token(
        &self,
        expected: &DurablePairToken,
        from: ReservationState,
    ) -> astrid_storage::StorageResult<bool> {
        if expected.expires_at_epoch <= now_epoch() {
            return Ok(false);
        }
        let hash = TokenHash::parse(&expected.token_hash)?;
        let plan = reservation_plan::transfer(from, hash.as_str(), Self::encode(expected)?);
        let source = astrid_storage::KvEntryKey::new(SYSTEM_KV_NAMESPACE, plan.source)?;
        let destination = astrid_storage::KvEntryKey::new(SYSTEM_KV_NAMESPACE, plan.destination)?;
        self.apply(
            vec![
                astrid_storage::KvBatchCondition::ValueEquals {
                    key: source.clone(),
                    expected: Some(plan.expected.clone()),
                },
                astrid_storage::KvBatchCondition::ValueEquals {
                    key: destination.clone(),
                    expected: None,
                },
            ],
            vec![
                astrid_storage::KvBatchMutation::Delete { key: source },
                astrid_storage::KvBatchMutation::Set {
                    key: destination,
                    value: plan.expected,
                },
            ],
        )
        .await
    }

    /// Commit the exact reservation by deleting the token.
    ///
    /// # Errors
    ///
    /// Returns a storage error if the conditional delete cannot be applied.
    pub async fn consume_reservation(
        &self,
        expected: &DurablePairToken,
    ) -> astrid_storage::StorageResult<bool> {
        if expected.expires_at_epoch <= now_epoch() {
            return Ok(false);
        }
        let expected_value = Self::encode(expected)?;
        let hash = TokenHash::parse(&expected.token_hash)?;
        let reservation_key = Self::reservation_key(&hash);
        self.apply(
            vec![astrid_storage::KvBatchCondition::ValueEquals {
                key: astrid_storage::KvEntryKey::new(SYSTEM_KV_NAMESPACE, &reservation_key)?,
                expected: Some(expected_value),
            }],
            vec![astrid_storage::KvBatchMutation::Delete {
                key: astrid_storage::KvEntryKey::new(SYSTEM_KV_NAMESPACE, reservation_key)?,
            }],
        )
        .await
    }

    /// Remove one token by canonical fingerprint.
    ///
    /// A token currently being prepared is revoked from its reservation key;
    /// this prevents the preparation owner from restoring a revoked record.
    ///
    /// # Errors
    ///
    /// Returns a storage error if the conditional delete cannot be applied.
    pub async fn revoke(&self, token_hash: &str) -> astrid_storage::StorageResult<bool> {
        let hash = TokenHash::parse(token_hash)?;
        let key = ReservationState::Redeemable.key(hash.as_str());
        if let Some(value) = self.backend.get(SYSTEM_KV_NAMESPACE, &key).await? {
            Self::decode(&value)?;
            return self
                .apply(
                    vec![astrid_storage::KvBatchCondition::ValueEquals {
                        key: astrid_storage::KvEntryKey::new(SYSTEM_KV_NAMESPACE, &key)?,
                        expected: Some(value),
                    }],
                    vec![astrid_storage::KvBatchMutation::Delete {
                        key: astrid_storage::KvEntryKey::new(SYSTEM_KV_NAMESPACE, key)?,
                    }],
                )
                .await;
        }

        let reservation_key = Self::reservation_key(&hash);
        let Some(value) = self.reservation(token_hash).await? else {
            return Ok(false);
        };
        Self::decode(&value)?;
        self.apply(
            vec![astrid_storage::KvBatchCondition::ValueEquals {
                key: astrid_storage::KvEntryKey::new(SYSTEM_KV_NAMESPACE, &reservation_key)?,
                expected: Some(value),
            }],
            vec![astrid_storage::KvBatchMutation::Delete {
                key: astrid_storage::KvEntryKey::new(SYSTEM_KV_NAMESPACE, reservation_key)?,
            }],
        )
        .await
    }

    /// Prune expired tokens and abandoned reservations with conditional
    /// deletes.
    ///
    /// # Errors
    ///
    /// Returns a storage error if records cannot be read or a conditional
    /// delete cannot be applied.
    pub async fn prune(&self) -> astrid_storage::StorageResult<usize> {
        let reservation_keys = self
            .backend
            .list_keys_with_prefix(SYSTEM_KV_NAMESPACE, RESERVATION_PREFIX)
            .await?;
        let now = now_epoch();
        let mut removed = 0usize;
        for key in reservation_keys {
            let Some(value) = self.backend.get(SYSTEM_KV_NAMESPACE, &key).await? else {
                continue;
            };
            let token = Self::decode(&value)?;
            if token.expires_at_epoch > now {
                continue;
            }
            if self
                .apply(
                    vec![astrid_storage::KvBatchCondition::ValueEquals {
                        key: astrid_storage::KvEntryKey::new(SYSTEM_KV_NAMESPACE, &key)?,
                        expected: Some(value),
                    }],
                    vec![astrid_storage::KvBatchMutation::Delete {
                        key: astrid_storage::KvEntryKey::new(SYSTEM_KV_NAMESPACE, key)?,
                    }],
                )
                .await?
            {
                removed = removed.saturating_add(1);
            }
        }

        let records = self.list().await?;
        for token in records {
            if token.expires_at_epoch > now {
                continue;
            }
            let hash = TokenHash::parse(&token.token_hash)?;
            let key = ReservationState::Redeemable.key(hash.as_str());
            let Some(value) = self.backend.get(SYSTEM_KV_NAMESPACE, &key).await? else {
                continue;
            };
            if self
                .apply(
                    vec![astrid_storage::KvBatchCondition::ValueEquals {
                        key: astrid_storage::KvEntryKey::new(SYSTEM_KV_NAMESPACE, &key)?,
                        expected: Some(value),
                    }],
                    vec![astrid_storage::KvBatchMutation::Delete {
                        key: astrid_storage::KvEntryKey::new(SYSTEM_KV_NAMESPACE, key)?,
                    }],
                )
                .await?
            {
                removed = removed.saturating_add(1);
            }
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pair_token::RECORD_PREFIX;

    #[test]
    fn reservation_state_keys_are_distinct_and_canonical() {
        let hash = TokenHash::parse(&crate::pair_token::hash_token("reservation key"))
            .expect("hash_token emits a canonical fingerprint");
        let redeemable = ReservationState::Redeemable.key(hash.as_str());
        let reserved = ReservationState::Reserved.key(hash.as_str());
        assert_ne!(redeemable, reserved);
        assert!(redeemable.starts_with(RECORD_PREFIX));
        assert!(reserved.starts_with(RESERVATION_PREFIX));
    }

    #[test]
    fn token_hash_rejects_noncanonical_identifiers_before_key_derivation() {
        assert!(TokenHash::parse("sha256:deadbeef").is_err());
        assert!(TokenHash::parse("blake3:ABCDEF").is_err());
    }
}
