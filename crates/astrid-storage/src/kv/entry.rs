//! Namespaced KV result rows.
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::string::StringSliceAdditionalSpecFns;

verus! {

/// A key-value entry with its namespace and key.
#[derive(Debug, Clone)]
pub struct KvEntry {
    /// The namespace this entry belongs to.
    pub namespace: String,
    /// The key within the namespace.
    pub key: String,
    /// The raw value bytes.
    pub value: Vec<u8>,
}

/// Outcome of a related read from a native snapshot.
pub enum KvRelatedRead {
    /// This backend uses the compatibility point-read API.
    Unsupported,
    /// The first or second row was absent at the sampled root.
    Missing,
    /// The exact selected key and its value at the sampled root.
    Found(KvEntry),
}

impl KvRelatedRead {
    /// Publish a native related read without changing its row, absence, or error.
    pub(crate) fn from_native<E>(entry:Result<Option<KvEntry>,E>) -> (out:Result<Self,E>)
        ensures out == match entry {
            Ok(Some(row)) => Ok(Self::Found(row)),
            Ok(None) => Ok(Self::Missing),
            Err(error) => Err(error),
        },
    {
        match entry {
            Ok(Some(row)) => Ok(Self::Found(row)),
            Ok(None) => Ok(Self::Missing),
            Err(error) => Err(error),
        }
    }
}

type RelatedRow = ((String, Vec<u8>), Vec<u8>);

impl KvEntry {
    pub(crate) open spec fn spells_key(&self,bytes:Seq<u8>) -> bool {
        exists|text:&str| #[trigger] text.spec_bytes() == bytes && text@ == self.key@
    }

    pub(crate) fn key_bytes(&self) -> (out:&[u8])
        ensures self.spells_key(out@),
    {
        let text = self.key.as_str();
        let bytes = text.as_bytes();
        assert(exists|s:&str| #[trigger] s.spec_bytes() == bytes@ && s@ == self.key@);
        bytes
    }

    pub(crate) open spec fn spells_namespace(&self,bytes:Seq<u8>) -> bool {
        exists|text:&str| #[trigger] text.spec_bytes() == bytes && text@ == self.namespace@
    }

    pub(crate) fn namespace_bytes(&self) -> (out:&[u8])
        ensures self.spells_namespace(out@),
    {
        let text = self.namespace.as_str();
        let bytes = text.as_bytes();
        assert(exists|s:&str| #[trigger] s.spec_bytes() == bytes@ && s@ == self.namespace@);
        bytes
    }

    /// Convert the dependent read's exact selected key and bytes to a row.
    pub(crate) fn from_related(
        namespace: String, pair: Option<RelatedRow>,
    ) -> (out: Option<Self>)
        ensures match pair {
            None => out.is_none(),
            Some(((key, _), value)) => out matches Some(row)
                && row.namespace == namespace && row.key == key && row.value == value,
        },
    {
        let ((key, _), value) = pair?;
        Some(Self { namespace, key, value })
    }
}

}
