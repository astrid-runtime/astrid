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
        let count = writer.write(bytes).await?;
        match frame.complete_write(bytes, count) {
            WriteProgress::Advanced => {},
            WriteProgress::WriteZero => return Err(std::io::ErrorKind::WriteZero.into()),
            WriteProgress::BeyondOffer => {
                return Err(std::io::Error::other(
                    "transport reported more bytes than offered",
                ));
            },
        }
    }
    writer.flush().await
}
