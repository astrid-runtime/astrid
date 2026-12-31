//! A positional frame retains the digest already checked against its header.
use std::fmt;

use super::{
    DurableError, DurableIo, FRAME_VERSION, RecoveryLimits, frame_checksum, io_error,
    positional_error, positional_read, positioned_header_error, positioned_payload_error,
};

/// Only the validating reader in this module can construct this proof.
/// Payload bytes are immutable until the verified frame is consumed.
pub(in crate::engine::durable) struct ValidatedFrame {
    payload: Vec<u8>,
    checksum: [u8; 32],
}

impl fmt::Debug for ValidatedFrame {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ValidatedFrame")
            .field("payload_bytes", &self.payload.len())
            .finish_non_exhaustive()
    }
}

impl ValidatedFrame {
    pub(super) const fn checksum(&self) -> [u8; 32] {
        self.checksum
    }
    pub(in crate::engine::durable) fn into_payload(self) -> Vec<u8> {
        self.payload
    }
}

// All positioned reads share framing, size, and checksum validation.
pub(in crate::engine::durable) fn read_frame_at<F: DurableIo>(
    file: &F,
    file_name: &'static str,
    magic: [u8; 8],
    offset: u64,
    limits: RecoveryLimits,
) -> Result<ValidatedFrame, DurableError> {
    let (payload, checksum) = positional_read::authenticated_frame(
        file,
        offset,
        magic,
        FRAME_VERSION,
        limits.max_frame_bytes,
        frame_checksum,
    )
    .map_err(|error| frame_read_error(file_name, offset, limits, error))?;
    Ok(ValidatedFrame { payload, checksum })
}

pub(super) fn frame_read_error(
    file_name: &'static str,
    offset: u64,
    limits: RecoveryLimits,
    error: positional_read::FrameError<std::io::Error, positional_read::AuthenticationError>,
) -> DurableError {
    use positional_read::{AuthenticationError, FrameError};
    match error {
        FrameError::Header(e) => io_error("read indexed durable frame header", positional_error(e)),
        FrameError::Payload(e) => {
            io_error("read indexed durable frame payload", positional_error(e))
        },
        FrameError::Invalid(AuthenticationError::Header(error)) => {
            positioned_header_error(file_name, offset, limits, error)
        },
        FrameError::Invalid(AuthenticationError::Payload(error)) => {
            positioned_payload_error(file_name, offset, &error)
        },
        FrameError::Capacity => DurableError::EncodingOverflow,
    }
}
