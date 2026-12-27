//! Linux Secret Service lookup with the credential attributes used by keyring v3.
use std::collections::HashMap;

use secret_service::EncryptionType;
use secret_service::blocking::{Item, SecretService};

#[derive(Debug, thiserror::Error)]
pub(super) enum Error {
    #[error("no matching secret")]
    NoEntry,
    #[error("{0} matching credentials")]
    Ambiguous(usize),
    #[error("Secret Service: {0}")]
    Platform(#[from] secret_service::Error),
    #[error("stored password is not valid UTF-8")]
    Encoding,
}

pub(super) struct Entry<'a> {
    service: &'a str,
    username: &'a str,
}

const SESSION_ENCRYPTION: EncryptionType = EncryptionType::Dh;

impl<'a> Entry<'a> {
    pub(super) fn new(service: &'a str, username: &'a str) -> Self {
        Self { service, username }
    }

    fn attributes(&self) -> HashMap<&str, &str> {
        [
            ("service", self.service),
            ("username", self.username),
            ("target", "default"),
        ]
        .into_iter()
        .collect()
    }

    fn with_item<T>(
        &self,
        session: &SecretService<'_>,
        use_item: impl FnOnce(Item<'_>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let mut attributes = self.attributes();
        let found = session.search_items(attributes.clone())?;
        let mut items = found.unlocked;
        items.extend(found.locked);
        if items.is_empty() {
            attributes.remove("target");
            // Older credentials were written without a target in the default collection.
            let default = session.get_default_collection()?;
            return use_item(Self::unique(default.search_items(attributes)?)?);
        }
        use_item(Self::unique(items)?)
    }

    fn unique<T>(mut items: Vec<T>) -> Result<T, Error> {
        match items.len() {
            0 => Err(Error::NoEntry),
            1 => Ok(items.remove(0)),
            count => Err(Error::Ambiguous(count)),
        }
    }

    fn unlock(item: Item<'_>) -> Result<Item<'_>, Error> {
        if item.is_locked()? {
            item.unlock()?;
        }
        Ok(item)
    }

    pub(super) fn set_password(&self, password: &str) -> Result<(), Error> {
        let session = SecretService::connect(SESSION_ENCRYPTION)?;
        match self.with_item(&session, |item| {
            Ok(Self::unlock(item)?.set_secret(password.as_bytes(), "text/plain")?)
        }) {
            Ok(()) => {},
            Err(Error::NoEntry) => {
                let collection = session.get_default_collection()?;
                if collection.is_locked()? {
                    collection.unlock()?;
                }
                let label = format!("{}@{}:default", self.username, self.service);
                let mut attributes = self.attributes();
                attributes.insert("application", "rust-keyring");
                collection.create_item(
                    &label,
                    attributes,
                    password.as_bytes(),
                    true,
                    "text/plain",
                )?;
            },
            Err(error) => return Err(error),
        }
        Ok(())
    }

    pub(super) fn get_password(&self) -> Result<String, Error> {
        let session = SecretService::connect(SESSION_ENCRYPTION)?;
        self.with_item(&session, |item| {
            String::from_utf8(Self::unlock(item)?.get_secret()?).map_err(|_| Error::Encoding)
        })
    }

    pub(super) fn delete_credential(&self) -> Result<(), Error> {
        let session = SecretService::connect(SESSION_ENCRYPTION)?;
        self.with_item(&session, |item| Ok(Self::unlock(item)?.delete()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keychain_sessions_require_encryption() {
        assert!(matches!(SESSION_ENCRYPTION, EncryptionType::Dh));
    }

    #[test]
    fn lookup_uses_existing_attributes_and_rejects_ambiguity() {
        let entry = Entry::new("astrid:fixture", "fixture-key");
        let attrs = entry.attributes();
        assert_eq!(attrs["service"], "astrid:fixture");
        assert_eq!(attrs["username"], "fixture-key");
        assert_eq!(attrs["target"], "default");
        assert!(matches!(
            Entry::unique(Vec::<u8>::new()),
            Err(Error::NoEntry)
        ));
        assert_eq!(Entry::unique(vec![3u8]).unwrap(), 3);
        assert!(matches!(
            Entry::unique(vec![1u8, 2]),
            Err(Error::Ambiguous(2))
        ));
    }
}
