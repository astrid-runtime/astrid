//! Canonical path-copy catalog for principal-owned named content.

use super::{ContentName, ContentNameError};
use crate::storage_model::{ObjectId, ObjectRecord};

pub(crate) mod leaf_reference;
mod legacy;
pub(crate) mod record_construction;
mod summary;
mod tree;

pub(crate) const CONTENT_COMPONENT_LABEL: &[u8] = super::component_labels::CONTENT;

pub(crate) use legacy::decode_catalog as decode_legacy_catalog;
#[cfg(test)]
pub(crate) use legacy::{LegacyCatalog, encode_catalog as encode_legacy_catalog};
pub(crate) use summary::{CatalogRoot, CatalogSummary, CatalogValidation, matches_root};
pub(crate) use tree::{
    CatalogValue, build_catalog, delete, insert, list, list_prefix, lookup, prefix_exists,
    root_from_record, validate_catalog,
};
