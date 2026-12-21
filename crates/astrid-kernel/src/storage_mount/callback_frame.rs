//! Storage callback framing. The lease authority lives in the parent module.

use std::future::{Future, poll_fn};
use std::io;
use std::task::Poll;

use astrid_core::local_transport::LocalStream;
use astrid_core::storage_filesystem::{
    STORAGE_FILESYSTEM_MAX_IO_BYTES, STORAGE_FILESYSTEM_PROTOCOL_V1, StorageFilesystemOperationV1,
    StorageFilesystemOperationV2, StorageFilesystemOutcomeV1, StorageFilesystemReplyVersion,
    StorageFilesystemRequestV1, StorageFilesystemRequestV2,
};
use base64::Engine as _;
use tokio::io::{AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

#[cfg(test)]
use super::lease_authority::callback::{BoundReply, encode_reply_frame};
use super::lease_authority::callback::{
    EncodeReplyError, EncodedReply, ReplyCursor, ReplyFrameError, ReplyWriteError,
    SelectedConnectionFrame,
};
use super::{MAX_CALLBACK_FRAME_BYTES, STALE_LEASE, StorageMountLeaseState};

pub(super) struct CallbackRequest {
    pub(super) request: StorageFilesystemRequestV1,
    pub(super) response_version: StorageFilesystemReplyVersion,
}

#[derive(serde::Deserialize)]
struct ProtocolProbe {
    protocol_version: u16,
}

pub(super) use astrid_core::storage_filesystem::StorageFilesystemReply as CallbackResponse;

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
    let response_version = StorageFilesystemReplyVersion::from_request_protocol(protocol)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported storage filesystem protocol",
            )
        })?;
    let request = match response_version {
        StorageFilesystemReplyVersion::V1 => {
            serde_json::from_slice::<StorageFilesystemRequestV1>(&bytes)
                .map_err(io::Error::other)?
        },
        StorageFilesystemReplyVersion::V2 => {
            let request = serde_json::from_slice::<StorageFilesystemRequestV2>(&bytes)
                .map_err(io::Error::other)?;
            let (request_id, lease_token, operation) =
                super::lease_authority::callback::decode_envelope(
                    request.request_id,
                    request.lease_token,
                    request.operation,
                    decode_operation_v2,
                )?;
            StorageFilesystemRequestV1 {
                protocol_version: STORAGE_FILESYSTEM_PROTOCOL_V1,
                request_id,
                lease_token,
                operation,
            }
        },
    };
    Ok(Some(CallbackRequest {
        request,
        response_version,
    }))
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
pub(super) async fn write_selected_response(
    selected: super::lease_authority::callback::SelectedConnectionReply<
        &mut LocalStream,
        &StorageMountLeaseState,
        CallbackResponse,
    >,
) -> Result<(), io::Error> {
    let frame = selected
        .encode(
            STALE_LEASE,
            |response| serde_json::to_vec(&response),
            |response| serde_json::to_vec(&response),
            MAX_CALLBACK_FRAME_BYTES,
        )
        .map_err(reply_encoding_error)?;
    write_encoded_response(frame).await
}

#[cfg(all(test, any(unix, windows)))]
pub(super) async fn write_response<W: AsyncWrite + Unpin>(
    stream: &mut W,
    response: BoundReply<&StorageMountLeaseState, CallbackResponse>,
) -> Result<(), io::Error> {
    let frame = encode_reply_frame(
        response,
        STALE_LEASE,
        |response| serde_json::to_vec(&response),
        |response| serde_json::to_vec(&response),
        MAX_CALLBACK_FRAME_BYTES,
    )
    .map_err(reply_encoding_error)?;
    write_encoded_response(SelectedConnectionFrame::for_test(stream, frame)).await
}

fn reply_encoding_error(error: EncodeReplyError<serde_json::Error>) -> io::Error {
    match error {
        EncodeReplyError::Serialize(error) => io::Error::other(error),
        EncodeReplyError::Frame(error) => {
            let message = match error {
                ReplyFrameError::Limit => "mount callback response exceeds limit",
                ReplyFrameError::Unrepresentable => "mount callback response is too large",
            };
            io::Error::new(io::ErrorKind::InvalidData, message)
        },
    }
}

#[cfg(any(unix, windows))]
async fn write_encoded_response<W: AsyncWrite + Unpin>(
    selected: SelectedConnectionFrame<&mut W, &StorageMountLeaseState>,
) -> Result<(), io::Error> {
    let (stream, frame) = selected.into_parts();
    let EncodedReply {
        lease,
        requires_live,
        prefix,
        body: bytes,
    } = frame;
    let mut cursor = ReplyCursor::new(&prefix, &bytes);
    #[cfg(all(test, unix))]
    let mut body_started = false;
    while let Some(remaining) = cursor.next() {
        #[cfg(all(test, unix))]
        if !body_started && std::ptr::eq(remaining, bytes.as_slice()) {
            body_started = true;
            super::pause_worker_for_test(&lease.reply_body_test_gate).await;
        }
        let write = stream.write(remaining);
        #[cfg(all(test, unix))]
        let write = async {
            let mut write = std::pin::pin!(write);
            poll_fn(|cx| {
                let result = write.as_mut().poll(cx);
                if result.is_pending()
                    && body_started
                    && remaining.len() < bytes.len()
                    && let Some(pending) = lease.reply_write_pending.lock().unwrap().take()
                {
                    let _ = pending.send(remaining.len());
                }
                result
            })
            .await
        };
        let written = poll_reply(lease, requires_live, write).await?;
        cursor = cursor.accept_write(written).map_err(|error| match error {
            ReplyWriteError::Zero => io::ErrorKind::WriteZero.into(),
            ReplyWriteError::Overrun => io::Error::new(
                io::ErrorKind::InvalidData,
                "mount callback writer reported writing past the supplied buffer",
            ),
        })?;
    }
    poll_reply(lease, requires_live, stream.flush()).await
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

pub(super) fn build_response(
    version: StorageFilesystemReplyVersion,
    request_id: String,
    outcome: StorageFilesystemOutcomeV1,
) -> CallbackResponse {
    CallbackResponse::for_request(version, request_id, outcome, |bytes| {
        base64::engine::general_purpose::STANDARD.encode(bytes)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use astrid_core::storage_filesystem::StorageFilesystemFailureV1;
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
            let CallbackResponse::V2(reply) = build_response(
                StorageFilesystemReplyVersion::V2,
                "request-雪".to_owned(),
                outcome,
            ) else {
                panic!("expected V2 response");
            };
            assert_eq!(
                serde_json::to_value(reply).unwrap(),
                json!({"protocol_version": 2, "request_id": "request-雪", "outcome": expected}),
            );
        }
    }
}
