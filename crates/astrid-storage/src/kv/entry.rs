//! Namespaced KV result rows.
use vstd::prelude::*;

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

type RelatedRow = ((String, Vec<u8>), Vec<u8>);

impl KvEntry {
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
