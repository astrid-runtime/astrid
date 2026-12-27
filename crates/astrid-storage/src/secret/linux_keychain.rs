//! Linux Secret Service lookup with the credential attributes used by keyring v3.
use std::collections::HashMap;

use dbus_secret_service::{EncryptionType, Item, SecretService};

#[derive(Debug, thiserror::Error)]
pub(super) enum Error {
    #[error("no matching secret")]
    NoEntry,
    #[error("{0} matching credentials")]
    Ambiguous(usize),
    #[error("Secret Service: {0}")]
    Platform(#[from] dbus_secret_service::Error),
    #[error("stored password is not valid UTF-8")]
    Encoding,
}

pub(super) struct Entry<'a> {
    service: &'a str,
    username: &'a str,
}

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

    fn lookup<'s>(&self, session: &'s SecretService) -> Result<Item<'s>, Error> {
        let mut attributes = self.attributes();
        let found = session.search_items(attributes.clone())?;
        let mut items = found.unlocked;
        items.extend(found.locked);
        if items.is_empty() {
            attributes.remove("target");
            // Preserve keyring's lookup for older items in the default collection.
            let default = session.get_default_collection()?;
            return match default.search_items(attributes)?.as_slice() {
                [] => Err(Error::NoEntry),
                [item] => Self::unlock(Item::new(session, item.path.clone())),
                items => Err(Error::Ambiguous(items.len())),
            };
        }
        Self::unique(items)
    }

    fn unique(mut items: Vec<Item<'_>>) -> Result<Item<'_>, Error> {
        match items.len() {
            0 => Err(Error::NoEntry),
            1 => Self::unlock(items.remove(0)),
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
        let session = SecretService::connect(EncryptionType::Dh)?;
        match self.lookup(&session) {
            Ok(item) => item.set_secret(password.as_bytes(), "text/plain")?,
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
        let session = SecretService::connect(EncryptionType::Dh)?;
        String::from_utf8(self.lookup(&session)?.get_secret()?).map_err(|_| Error::Encoding)
    }

    pub(super) fn delete_credential(&self) -> Result<(), Error> {
        let session = SecretService::connect(EncryptionType::Dh)?;
        Ok(self.lookup(&session)?.delete()?)
    }
}
