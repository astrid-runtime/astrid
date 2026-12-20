//! Native mount wire outcomes shared with the verifier.

use crate::storage_filesystem::StorageFilesystemEntryKindV1;
#[cfg(not(verus_keep_ghost))]
use serde::{Deserialize, Serialize};
use vstd::prelude::*;

verus! {

/// Current private mount-service protocol version.
pub const STORAGE_FILESYSTEM_PROTOCOL_V1: u16 = 1;

/// Version-two framing encodes byte payloads as base64 strings.
pub const STORAGE_FILESYSTEM_PROTOCOL_V2: u16 = 2;

/// Provider-independent filesystem metadata.
#[cfg_attr(not(verus_keep_ghost), derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize))]
#[cfg_attr(not(verus_keep_ghost), serde(deny_unknown_fields))]
pub struct StorageFilesystemEntryV1 {
    /// Final UTF-8 path segment.
    pub name: String,
    /// Entry kind.
    pub kind: StorageFilesystemEntryKindV1,
    /// Logical file length, or zero for a directory.
    pub logical_bytes: u64,
}

/// Successful filesystem result.
#[cfg_attr(not(verus_keep_ghost), derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize))]
#[cfg_attr(not(verus_keep_ghost), serde(rename_all = "kebab-case", tag = "result", content = "value"))]
pub enum StorageFilesystemSuccessV1 {
    /// Operation completed without a value.
    Done,
    /// One entry was found.
    Entry(StorageFilesystemEntryV1),
    /// Directory children in canonical order.
    Entries(Vec<StorageFilesystemEntryV1>),
    /// Exact bytes read.
    Data(Vec<u8>),
    /// A write published this exact logical file length.
    Written(u64),
}

/// Version-two successful result with bounded base64 byte payloads.
#[cfg_attr(not(verus_keep_ghost), derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize))]
#[cfg_attr(not(verus_keep_ghost), serde(rename_all = "kebab-case", tag = "result", content = "value"))]
pub enum StorageFilesystemSuccessV2 {
    /// Operation completed without a value.
    Done,
    /// One entry was found.
    Entry(StorageFilesystemEntryV1),
    /// Directory children in canonical order.
    Entries(Vec<StorageFilesystemEntryV1>),
    /// Exact bytes read as standard base64 with padding.
    Data {
        /// Standard base64 with padding.
        data_base64: String,
    },
    /// A write published this exact logical file length.
    Written(u64),
}

/// Stable error returned to native filesystem adapters.
#[cfg_attr(not(verus_keep_ghost), derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize))]
#[cfg_attr(not(verus_keep_ghost), serde(deny_unknown_fields))]
pub struct StorageFilesystemFailureV1 {
    /// Stable code mapped to the native provider's closest errno/status.
    pub code: String,
    /// Bounded diagnostic safe to log locally.
    pub message: String,
}

/// One callback result.
#[cfg_attr(not(verus_keep_ghost), derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize))]
#[cfg_attr(not(verus_keep_ghost), serde(rename_all = "kebab-case", tag = "status", content = "detail"))]
pub enum StorageFilesystemOutcomeV1 {
    /// The operation completed.
    Success(StorageFilesystemSuccessV1),
    /// The operation failed without changing lease authority.
    Failure(StorageFilesystemFailureV1),
}

/// One response on a private mount callback endpoint.
#[cfg_attr(not(verus_keep_ghost), derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize))]
#[cfg_attr(not(verus_keep_ghost), serde(deny_unknown_fields))]
pub struct StorageFilesystemResponseV1 {
    /// Exact protocol version.
    pub protocol_version: u16,
    /// Correlation identity copied from the request.
    pub request_id: String,
    /// Operation result.
    pub outcome: StorageFilesystemOutcomeV1,
}

/// One version-two callback result.
#[cfg_attr(not(verus_keep_ghost), derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize))]
#[cfg_attr(not(verus_keep_ghost), serde(rename_all = "kebab-case", tag = "status", content = "detail"))]
pub enum StorageFilesystemOutcomeV2 {
    /// The operation completed.
    Success(StorageFilesystemSuccessV2),
    /// The operation failed without changing lease authority.
    Failure(StorageFilesystemFailureV1),
}

/// One version-two response on a private mount callback endpoint.
#[cfg_attr(not(verus_keep_ghost), derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize))]
#[cfg_attr(not(verus_keep_ghost), serde(deny_unknown_fields))]
pub struct StorageFilesystemResponseV2 {
    /// Exact protocol version.
    pub protocol_version: u16,
    /// Correlation identity copied from the request.
    pub request_id: String,
    /// Operation result.
    pub outcome: StorageFilesystemOutcomeV2,
}

/// Response protocol selected by the decoded request.
#[derive(Clone, Copy)]
pub enum StorageFilesystemReplyVersion {
    /// Version one.
    V1,
    /// Version two.
    V2,
}

impl StorageFilesystemReplyVersion {
    /// Select the response version for a decoded request protocol number.
    #[must_use]
    pub fn from_request_protocol(protocol: u16) -> (version: Option<Self>)
        ensures version == match protocol {
            STORAGE_FILESYSTEM_PROTOCOL_V1 => Some(Self::V1),
            STORAGE_FILESYSTEM_PROTOCOL_V2 => Some(Self::V2),
            _ => None,
        },
    {
        match protocol {
            STORAGE_FILESYSTEM_PROTOCOL_V1 => Some(Self::V1),
            STORAGE_FILESYSTEM_PROTOCOL_V2 => Some(Self::V2),
            _ => None,
        }
    }
}

/// Correlated response envelope for the selected callback protocol.
pub enum StorageFilesystemReply {
    /// Version-one envelope.
    V1(StorageFilesystemResponseV1),
    /// Version-two envelope.
    V2(StorageFilesystemResponseV2),
}

impl StorageFilesystemReply {
    /// Pass the exact envelope to its wire-version serializer.
    pub fn serialize_with<R, V1, V2>(self, v1: V1, v2: V2) -> (out: R)
        where V1: FnOnce(StorageFilesystemResponseV1) -> R,
            V2: FnOnce(StorageFilesystemResponseV2) -> R,
        requires match self {
            Self::V1(frame) => v1.requires((frame,)),
            Self::V2(frame) => v2.requires((frame,)),
        },
        ensures match self {
            Self::V1(frame) => v1.ensures((frame,), out),
            Self::V2(frame) => v2.ensures((frame,), out),
        },
    {
        match self {
            Self::V1(frame) => v1(frame),
            Self::V2(frame) => v2(frame),
        }
    }

    /// The exact stale notice is the only envelope exempt from live lease checks.
    pub open spec fn needs_live_lease(&self, stale_message: &str) -> bool {
        match self {
            Self::V1(frame) => !(frame.outcome matches StorageFilesystemOutcomeV1::Failure(error)
                && error.code@ == "stale-lease"@ && error.message@ == stale_message@),
            Self::V2(frame) => !(frame.outcome matches StorageFilesystemOutcomeV2::Failure(error)
                && error.code@ == "stale-lease"@ && error.message@ == stale_message@),
        }
    }

    /// Require a live lease for every envelope except the exact stale notice.
    #[must_use]
    pub fn requires_live_lease(&self, stale_message: &str) -> (live: bool)
        ensures live == self.needs_live_lease(stale_message),
    {
        match self {
            Self::V1(frame) => frame.outcome.requires_live_lease(stale_message),
            Self::V2(frame) => frame.outcome.requires_live_lease(stale_message),
        }
    }

    /// Build the selected envelope and preserve its request identity.
    pub fn for_request<Encode>(
        version: StorageFilesystemReplyVersion, request_id: String,
        outcome: StorageFilesystemOutcomeV1, encode: Encode,
    ) -> (reply: Self)
        where Encode: FnOnce(Vec<u8>) -> String,
        requires match (version, outcome) {
            (StorageFilesystemReplyVersion::V2,
                StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Data(bytes))) =>
                encode.requires((bytes,)),
            _ => true,
        },
        ensures match version {
            StorageFilesystemReplyVersion::V1 => reply matches Self::V1(frame)
                && frame.protocol_version == STORAGE_FILESYSTEM_PROTOCOL_V1
                && frame.request_id == request_id && frame.outcome == outcome,
            StorageFilesystemReplyVersion::V2 => reply matches Self::V2(frame)
                && frame.protocol_version == STORAGE_FILESYSTEM_PROTOCOL_V2
                && frame.request_id == request_id
                && (outcome matches StorageFilesystemOutcomeV1::Failure(error)
                    ==> frame.outcome == StorageFilesystemOutcomeV2::Failure(error))
                && (outcome matches StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Written(length))
                    ==> frame.outcome == StorageFilesystemOutcomeV2::Success(StorageFilesystemSuccessV2::Written(length))),
        },
    {
        match version {
            StorageFilesystemReplyVersion::V1 => Self::V1(StorageFilesystemResponseV1 {
                protocol_version: STORAGE_FILESYSTEM_PROTOCOL_V1,
                request_id,
                outcome,
            }),
            StorageFilesystemReplyVersion::V2 => Self::V2(StorageFilesystemResponseV2 {
                protocol_version: STORAGE_FILESYSTEM_PROTOCOL_V2,
                request_id,
                outcome: outcome.into_v2(encode),
            }),
        }
    }
}

impl StorageFilesystemFailureV1 {
    /// The fixed stale notice contains no backend result and may outlive idle expiry.
    #[must_use]
    pub fn is_stale_notice(&self, stale_message: &str) -> (stale: bool)
        ensures stale == (self.code@ == "stale-lease"@ && self.message@ == stale_message@),
    {
        self.code.as_str() == "stale-lease" && self.message.as_str() == stale_message
    }
}

impl StorageFilesystemOutcomeV2 {
    /// All outcomes except the fixed stale notice require a live lease.
    #[must_use]
    pub fn requires_live_lease(&self, stale_message: &str) -> (live: bool)
        ensures live == !(*self matches Self::Failure(error)
            && error.code@ == "stale-lease"@ && error.message@ == stale_message@),
    {
        match self {
            Self::Success(_) => true,
            Self::Failure(error) => !error.is_stale_notice(stale_message),
        }
    }
}

impl StorageFilesystemOutcomeV1 {
    /// Copy fixed mount refusal fields verbatim into the wire outcome.
    #[must_use]
    pub fn fixed_mount_refusal(code: &str, message: &str) -> (outcome: Self)
        ensures outcome matches Self::Failure(error)
            && error.code@ == code@ && error.message@ == message@,
    {
        Self::Failure(StorageFilesystemFailureV1 {
            code: code.to_owned(),
            message: message.to_owned(),
        })
    }

    /// Build the fixed refusal for a nonmatching mount credential.
    #[must_use]
    pub fn unauthorized_credential() -> (outcome: Self)
        ensures outcome matches Self::Failure(error)
            && error.code@ == "unauthorized"@
            && error.message@ == "storage mount lease token is invalid"@,
    {
        Self::Failure(StorageFilesystemFailureV1 {
            code: "unauthorized".to_owned(),
            message: "storage mount lease token is invalid".to_owned(),
        })
    }

    /// All outcomes except the fixed stale notice require a live lease.
    #[must_use]
    pub fn requires_live_lease(&self, stale_message: &str) -> (live: bool)
        ensures live == !(*self matches Self::Failure(error)
            && error.code@ == "stale-lease"@ && error.message@ == stale_message@),
    {
        match self {
            Self::Success(_) => true,
            Self::Failure(error) => !error.is_stale_notice(stale_message),
        }
    }

    /// Convert the wire variant and encode only the original read bytes.
    pub fn into_v2<Encode>(self, encode: Encode) -> (out: StorageFilesystemOutcomeV2)
        where Encode: FnOnce(Vec<u8>) -> String,
        requires self matches Self::Success(StorageFilesystemSuccessV1::Data(bytes))
            ==> encode.requires((bytes,)),
        ensures match self {
            Self::Failure(error) => out == StorageFilesystemOutcomeV2::Failure(error),
            Self::Success(StorageFilesystemSuccessV1::Done) =>
                out == StorageFilesystemOutcomeV2::Success(StorageFilesystemSuccessV2::Done),
            Self::Success(StorageFilesystemSuccessV1::Entry(entry)) =>
                out == StorageFilesystemOutcomeV2::Success(StorageFilesystemSuccessV2::Entry(entry)),
            Self::Success(StorageFilesystemSuccessV1::Entries(entries)) =>
                out == StorageFilesystemOutcomeV2::Success(StorageFilesystemSuccessV2::Entries(entries)),
            Self::Success(StorageFilesystemSuccessV1::Written(length)) =>
                out == StorageFilesystemOutcomeV2::Success(StorageFilesystemSuccessV2::Written(length)),
            Self::Success(StorageFilesystemSuccessV1::Data(bytes)) =>
                out matches StorageFilesystemOutcomeV2::Success(
                    StorageFilesystemSuccessV2::Data { data_base64 }
                ) && encode.ensures((bytes,), data_base64),
        },
    {
        match self {
            Self::Failure(error) => StorageFilesystemOutcomeV2::Failure(error),
            Self::Success(success) => StorageFilesystemOutcomeV2::Success(match success {
                StorageFilesystemSuccessV1::Done => StorageFilesystemSuccessV2::Done,
                StorageFilesystemSuccessV1::Entry(entry) => StorageFilesystemSuccessV2::Entry(entry),
                StorageFilesystemSuccessV1::Entries(entries) => StorageFilesystemSuccessV2::Entries(entries),
                StorageFilesystemSuccessV1::Written(length) => StorageFilesystemSuccessV2::Written(length),
                StorageFilesystemSuccessV1::Data(bytes) => {
                    StorageFilesystemSuccessV2::Data { data_base64: encode(bytes) }
                },
            }),
        }
    }
}

}
