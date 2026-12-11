//! Resolve dependent point reads against one captured tree header.

use super::TreeKvStore;
use super::adapter::run_blocking;
use crate::StorageResult;
use crate::engine::KvProjectionEngine;
use crate::kv::principal::KvPrincipalResolver;
use crate::kv::{
    KvEntry, KvRelatedKey, KvRelatedRead, composite_key, validate_key, validate_namespace,
};

impl<P, I, R, E> TreeKvStore<P, I, R, E>
where
    P: Clone + Ord + Send + Sync + 'static,
    I: Send + Sync + 'static,
    E: KvProjectionEngine<P> + 'static,
    R: KvPrincipalResolver<P> + Send + Sync + 'static,
{
    pub(super) async fn read_related(
        &self,
        namespace: &str,
        key: &str,
        select: KvRelatedKey,
    ) -> StorageResult<KvRelatedRead> {
        validate_namespace(namespace)?;
        validate_key(key)?;
        let owner = self.resolver.resolve(namespace)?;
        let first = composite_key(namespace, key);
        let namespace = namespace.to_owned();
        let blocking = self.blocking_store();
        run_blocking(move || {
            blocking.read(owner, |context, header| {
                let pair = super::related_selection::read_pair(
                    context,
                    header,
                    &first,
                    |context, header, key| {
                        let value = context.projected_get(header, key)?;
                        Ok((context, value))
                    },
                    |row| {
                        let key = select(&row)?;
                        validate_key(&key)?;
                        Ok(super::related_selection::address_target(
                            namespace.as_bytes(),
                            key,
                            |namespace, key| super::encoding::composite(namespace, key.as_bytes()),
                        ))
                    },
                    |context, header, (_, key)| context.projected_get(header, key),
                )?;
                Ok(match KvEntry::from_related(namespace, pair) {
                    Some(row) => KvRelatedRead::Found(row),
                    None => KvRelatedRead::Missing,
                })
            })
        })
        .await
    }
}
