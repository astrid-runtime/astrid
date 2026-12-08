//! Storage callback framing. The lease authority lives in the parent module.

use std::future::{Future, poll_fn};
use std::io;
use std::task::Poll;

use astrid_core::local_transport::LocalStream;
use astrid_core::storage_filesystem::{
    STORAGE_FILESYSTEM_MAX_IO_BYTES, STORAGE_FILESYSTEM_PROTOCOL_V1,
    STORAGE_FILESYSTEM_PROTOCOL_V2, StorageFilesystemFailureV1, StorageFilesystemOperationV1,
    StorageFilesystemOperationV2, StorageFilesystemOutcomeV1, StorageFilesystemOutcomeV2,
    StorageFilesystemRequestV1, StorageFilesystemRequestV2, StorageFilesystemResponseV1,
    StorageFilesystemResponseV2,
};
use base64::Engine as _;
use tokio::io::{AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

use super::lease_authority::callback::{ReplyCursor, ReplyFrameError, reply_frame_prefix};
use super::{MAX_CALLBACK_FRAME_BYTES, STALE_LEASE, StorageMountLeaseState};

pub(super) struct CallbackRequest {
    pub(super) request: StorageFilesystemRequestV1,
    pub(super) response_version: u16,
}

#[derive(serde::Deserialize)]
struct ProtocolProbe {
    protocol_version: u16,
}

pub(super) enum CallbackResponse {
    V1(StorageFilesystemResponseV1),
    V2(StorageFilesystemResponseV2),
}

#[cfg(any(unix, windows))]
pub(super) async fn read_request(
    stream: &mut LocalStream,
) -> Result<Option<CallbackRequest>, io::Error> {
    let mut length = [0_u8; 4];
    match stream.read_exact(&mut length).await {
        Ok(_) => {},
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
    }
    let Some(length) =
        super::lease_authority::callback::request_frame_length(length, MAX_CALLBACK_FRAME_BYTES)
    else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "mount callback frame exceeds limit",
        ));
    };
    let mut bytes = vec![0_u8; length];
    stream.read_exact(&mut bytes).await?;
    let protocol = serde_json::from_slice::<ProtocolProbe>(&bytes)
        .map_err(io::Error::other)?
        .protocol_version;
    if protocol == STORAGE_FILESYSTEM_PROTOCOL_V2 {
        let request = serde_json::from_slice::<StorageFilesystemRequestV2>(&bytes)
            .map_err(io::Error::other)?;
        let (request_id, lease_token, operation) =
            super::lease_authority::callback::decode_envelope(
                request.request_id,
                request.lease_token,
                request.operation,
                decode_operation_v2,
            )?;
        Ok(Some(CallbackRequest {
            request: StorageFilesystemRequestV1 {
                protocol_version: STORAGE_FILESYSTEM_PROTOCOL_V1,
                request_id,
                lease_token,
                operation,
            },
            response_version: STORAGE_FILESYSTEM_PROTOCOL_V2,
        }))
    } else if protocol == STORAGE_FILESYSTEM_PROTOCOL_V1 {
        let request = serde_json::from_slice::<StorageFilesystemRequestV1>(&bytes)
            .map_err(io::Error::other)?;
        Ok(Some(CallbackRequest {
            request,
            response_version: STORAGE_FILESYSTEM_PROTOCOL_V1,
        }))
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported storage filesystem protocol",
        ))
    }
}

fn decode_operation_v2(
    operation: StorageFilesystemOperationV2,
) -> io::Result<StorageFilesystemOperationV1> {
    Ok(match operation {
        StorageFilesystemOperationV2::VolumeInfo => StorageFilesystemOperationV1::VolumeInfo,
        StorageFilesystemOperationV2::Stat { path } => StorageFilesystemOperationV1::Stat { path },
        StorageFilesystemOperationV2::ReadDirectory { path } => {
            StorageFilesystemOperationV1::ReadDirectory { path }
        },
        StorageFilesystemOperationV2::Read {
            path,
            offset,
            length,
        } => StorageFilesystemOperationV1::Read {
            path,
            offset,
            length,
        },
        StorageFilesystemOperationV2::Write {
            path,
            offset,
            data_base64,
        } => {
            let data = base64::engine::general_purpose::STANDARD
                .decode(data_base64.as_bytes())
                .map_err(|error| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid base64 filesystem payload: {error}"),
                    )
                })?;
            let data_length = u64::try_from(data.len()).unwrap_or(u64::MAX);
            if data_length > STORAGE_FILESYSTEM_MAX_IO_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "filesystem payload exceeds limit",
                ));
            }
            StorageFilesystemOperationV1::Write { path, offset, data }
        },
        StorageFilesystemOperationV2::SetLength { path, length } => {
            StorageFilesystemOperationV1::SetLength { path, length }
        },
        StorageFilesystemOperationV2::Create { path, kind } => {
            StorageFilesystemOperationV1::Create { path, kind }
        },
        StorageFilesystemOperationV2::Remove { path } => {
            StorageFilesystemOperationV1::Remove { path }
        },
        StorageFilesystemOperationV2::Rename { from, to, replace } => {
            StorageFilesystemOperationV1::Rename { from, to, replace }
        },
        StorageFilesystemOperationV2::Sync => StorageFilesystemOperationV1::Sync,
    })
}

#[cfg(any(unix, windows))]
pub(super) async fn write_response<W: AsyncWrite + Unpin>(
    stream: &mut W,
    lease: &StorageMountLeaseState,
    response: CallbackResponse,
) -> Result<(), io::Error> {
    let (requires_live, encoded) = match response {
        CallbackResponse::V1(response) => (
            !matches!(&response.outcome, StorageFilesystemOutcomeV1::Failure(error) if is_stale_notice(error)),
            serde_json::to_vec(&response),
        ),
        CallbackResponse::V2(response) => (
            !matches!(&response.outcome, StorageFilesystemOutcomeV2::Failure(error) if is_stale_notice(error)),
            serde_json::to_vec(&response),
        ),
    };
    let bytes = encoded.map_err(io::Error::other)?;
    let prefix = reply_frame_prefix(bytes.len(), MAX_CALLBACK_FRAME_BYTES).map_err(|error| {
        let message = match error {
            ReplyFrameError::Limit => "mount callback response exceeds limit",
            ReplyFrameError::Unrepresentable => "mount callback response is too large",
        };
        io::Error::new(io::ErrorKind::InvalidData, message)
    })?;
    let mut cursor = ReplyCursor::new(&prefix, &bytes);
    while let Some(remaining) = cursor.next() {
        let written = poll_reply(lease, requires_live, stream.write(remaining)).await?;
        let Some(advanced) = cursor.advance(written) else {
            if written > remaining.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "mount callback writer reported writing past the supplied buffer",
                ));
            }
            return Err(io::ErrorKind::WriteZero.into());
        };
        cursor = advanced;
    }
    poll_reply(lease, requires_live, stream.flush()).await
}

fn is_stale_notice(error: &StorageFilesystemFailureV1) -> bool {
    super::lease_authority::callback::is_stale_notice(&error.code, &error.message, STALE_LEASE)
}

async fn poll_reply<T>(
    lease: &StorageMountLeaseState,
    requires_live: bool,
    io: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    let mut io = std::pin::pin!(io);
    poll_fn(|cx| {
        let observed = lease.with_reply_poll(requires_live, || io.as_mut().poll(cx));
        super::lease_authority::callback::transport_poll_result(observed, || {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "mount reply outlived its lease",
            )))
        })
    })
    .await
}

pub(super) fn response_v2(response: StorageFilesystemResponseV1) -> StorageFilesystemResponseV2 {
    let (request_id, outcome) = super::lease_authority::callback::convert_reply(
        response.request_id,
        response.outcome,
        |outcome: StorageFilesystemOutcomeV1| {
            outcome.into_v2(|bytes| base64::engine::general_purpose::STANDARD.encode(bytes))
        },
    );
    StorageFilesystemResponseV2 {
        protocol_version: STORAGE_FILESYSTEM_PROTOCOL_V2,
        request_id,
        outcome,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use astrid_core::storage_filesystem::{
        StorageFilesystemEntryKindV1, StorageFilesystemEntryV1, StorageFilesystemSuccessV1,
    };
    use serde_json::json;

    #[test]
    fn version_two_reply_preserves_wire_variants_and_correlation() {
        let entry = StorageFilesystemEntryV1 {
            name: "sample".to_owned(),
            kind: StorageFilesystemEntryKindV1::File,
            logical_bytes: 7,
        };
        let entry_json = json!({"name": "sample", "kind": "file", "logical_bytes": 7});
        let cases = [
            (
                StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Done),
                json!({"status": "success", "detail": {"result": "done"}}),
            ),
            (
                StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Entry(
                    entry.clone(),
                )),
                json!({"status": "success", "detail": {"result": "entry", "value": entry_json}}),
            ),
            (
                StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Entries(vec![
                    entry,
                ])),
                json!({"status": "success", "detail": {"result": "entries", "value": [entry_json]}}),
            ),
            (
                StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Written(7)),
                json!({"status": "success", "detail": {"result": "written", "value": 7}}),
            ),
            (
                StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Data(vec![
                    0xfb, 0xff,
                ])),
                json!({"status": "success", "detail": {"result": "data", "value": {"data_base64": "+/8="}}}),
            ),
            (
                StorageFilesystemOutcomeV1::Failure(StorageFilesystemFailureV1 {
                    code: "not-found".to_owned(),
                    message: "missing file".to_owned(),
                }),
                json!({"status": "failure", "detail": {"code": "not-found", "message": "missing file"}}),
            ),
        ];

        for (outcome, expected) in cases {
            let reply = response_v2(StorageFilesystemResponseV1 {
                protocol_version: STORAGE_FILESYSTEM_PROTOCOL_V1,
                request_id: "request-雪".to_owned(),
                outcome,
            });
            assert_eq!(
                serde_json::to_value(reply).unwrap(),
                json!({"protocol_version": 2, "request_id": "request-雪", "outcome": expected}),
            );
        }
    }
}
