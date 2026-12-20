use tokio::io::{AsyncWrite, AsyncWriteExt};

use crate::frame_segments::{FrameSegments, WriteProgress, prepare_wire_body};

/// Write one length-prefixed frame. A failed or cancelled write can leave a prefix.
pub(super) async fn write_frame(
    writer: &mut (impl AsyncWrite + Unpin),
    body: &[u8],
) -> std::io::Result<()> {
    let (prefix, body) =
        prepare_wire_body(body).ok_or_else(|| std::io::Error::other("frame exceeds 4 GiB"))?;
    let mut frame = FrameSegments::new(&prefix, body);
    while let Some(bytes) = frame.next_write() {
        let result = writer.write(bytes).await;
        match frame.complete_write_result(bytes, result)? {
            WriteProgress::Advanced => {},
            WriteProgress::WriteZero => return Err(std::io::ErrorKind::WriteZero.into()),
            WriteProgress::BeyondOffer => {
                return Err(std::io::Error::other(
                    "transport reported more bytes than offered",
                ));
            },
        }
    }
    if !frame.ready_to_flush() {
        return Err(std::io::Error::other(
            "cannot flush an incomplete IPC frame",
        ));
    }
    writer.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io,
        pin::Pin,
        task::{Context, Poll},
    };

    /// Accept at most one byte per poll, then optionally refuse a later write.
    #[derive(Default)]
    struct ShortWriter {
        bytes: Vec<u8>,
        stop_at: Option<usize>,
        flushes: usize,
    }

    impl AsyncWrite for ShortWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.stop_at == Some(self.bytes.len()) {
                return Poll::Ready(Err(io::ErrorKind::PermissionDenied.into()));
            }
            self.bytes.extend_from_slice(&bytes[..1]);
            Poll::Ready(Ok(1))
        }

        fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.flushes = self.flushes.strict_add(1);
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn native_frame_flushes_only_after_the_exact_prefix_and_body() {
        let body = br#"{"request_id":"revoke","payload":{"mount_id":"issued"}}"#;
        let mut expected = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
        expected.extend_from_slice(body);

        let mut writer = ShortWriter::default();
        write_frame(&mut writer, body).await.unwrap();
        assert_eq!(writer.bytes, expected);
        assert_eq!(writer.flushes, 1);

        for stop_at in 0..expected.len() {
            let mut writer = ShortWriter {
                stop_at: Some(stop_at),
                ..ShortWriter::default()
            };
            let error = write_frame(&mut writer, body).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(writer.bytes, expected[..stop_at]);
            assert_eq!(writer.flushes, 0);
        }
    }
}
