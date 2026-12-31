use super::*;
use astrid_storage::{KvStore, StorageResult};

struct RebindDuringRead {
    inner: MemoryKvStore,
    directory: PrincipalDirectory,
    alias: PrincipalId,
    original: PrincipalUid,
    replacement: PrincipalUid,
    pending: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl KvStore for RebindDuringRead {
    async fn get(&self, namespace: &str, key: &str) -> StorageResult<Option<Vec<u8>>> {
        assert!(!namespace.starts_with(&format!("principal-uid:{}:", self.replacement)));
        let value = self.inner.get(namespace, key).await?;
        if self
            .pending
            .swap(false, std::sync::atomic::Ordering::Relaxed)
        {
            self.directory.rename(
                self.original,
                &self.alias,
                PrincipalId::new("former-owner").unwrap(),
            )?;
            self.directory
                .register(self.alias.clone(), self.replacement)?;
        }
        Ok(value)
    }

    async fn set(&self, namespace: &str, key: &str, value: Vec<u8>) -> StorageResult<()> {
        self.inner.set(namespace, key, value).await
    }

    async fn delete(&self, namespace: &str, key: &str) -> StorageResult<bool> {
        self.inner.delete(namespace, key).await
    }

    async fn exists(&self, namespace: &str, key: &str) -> StorageResult<bool> {
        self.inner.exists(namespace, key).await
    }

    async fn list_keys(&self, namespace: &str) -> StorageResult<Vec<String>> {
        self.inner.list_keys(namespace).await
    }

    async fn compare_and_swap(
        &self,
        namespace: &str,
        key: &str,
        expected: Option<&[u8]>,
        new: Vec<u8>,
    ) -> StorageResult<bool> {
        self.inner
            .compare_and_swap(namespace, key, expected, new)
            .await
    }

    async fn clear_namespace(&self, namespace: &str) -> StorageResult<u64> {
        self.inner.clear_namespace(namespace).await
    }
}

#[tokio::test]
async fn activation_withholds_configuration_when_the_owner_changes_during_a_read() {
    let alias = PrincipalId::new("owner").unwrap();
    let original = uid("original");
    let replacement = uid("replacement");
    let directory = PrincipalDirectory::default();
    directory.register(alias.clone(), original).unwrap();
    let backend = Arc::new(RebindDuringRead {
        inner: MemoryKvStore::new(),
        directory: directory.clone(),
        alias: alias.clone(),
        original,
        replacement,
        pending: std::sync::atomic::AtomicBool::new(true),
    });
    let manifest = openai_compat_manifest();
    let env =
        astrid_storage::env::principal_env_store(backend.clone(), original, &manifest.package.name)
            .unwrap();
    set_env(&env, "temperature", "0.7").await.unwrap();
    let ctx = context_for_principal(
        backend,
        directory.clone(),
        alias.clone(),
        "owner:capsule:fixture",
    );
    let mut events = ctx
        .event_bus
        .subscribe_topic("astrid.v1.onboarding.required");

    let result = resolve_env(
        &manifest,
        &ctx,
        &[],
        "test",
        Some(RuntimeScope::Principal(original)),
    )
    .await;
    assert!(matches!(result, Err(error) if error.to_string().contains("changed owners")));
    assert_eq!(directory.uid_for(&alias).unwrap(), replacement);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(20), events.recv())
            .await
            .is_err()
    );
}
