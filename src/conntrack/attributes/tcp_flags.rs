// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use std::mem::size_of;

use netlink_packet_core::{append_bytes, EncodeError};
use netlink_packet_core::{DecodeError, DecodeErrorKind, Emitable};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

#[derive(
    Debug,
    PartialEq,
    Eq,
    Clone,
    FromBytes,
    IntoBytes,
    KnownLayout,
    Immutable,
    Unaligned,
)]
#[repr(C, packed)]
pub(crate) struct TCPFlagsBuffer {
    flags: u8,
    mask: u8,
}

/// TCP flags and mask pair (`CTA_PROTOINFO_TCP_FLAGS_*`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NfTcpFlags {
    /// TCP flags byte.
    pub flags: u8,
    /// Mask selecting which flag bits are reported.
    pub mask: u8,
}

impl NfTcpFlags {
    /// Create a new TCP flags value.
    pub const fn new(flags: u8, mask: u8) -> Self {
        Self { flags, mask }
    }

    /// Parse a two-byte TCP flags value.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let expected = size_of::<TCPFlagsBuffer>();
        if payload.len() > expected {
            return Err(DecodeError::new(
                DecodeErrorKind::InvalidLength,
                format!(
                    "invalid TCP flags payload length: expected {expected} bytes, got {}",
                    payload.len()
                ),
            ));
        }
        let (raw, _) =
            TCPFlagsBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(payload.len(), expected)
            })?;
        Ok(Self {
            flags: raw.flags,
            mask: raw.mask,
        })
    }
}

impl From<&NfTcpFlags> for TCPFlagsBuffer {
    fn from(value: &NfTcpFlags) -> Self {
        Self {
            flags: value.flags,
            mask: value.mask,
        }
    }
}

impl Emitable for NfTcpFlags {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = TCPFlagsBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constructor_round_trips() {
        let flags = NfTcpFlags::new(0x12, 0x34);
        let mut buffer = Vec::new();

        flags.emit(&mut buffer).unwrap();

        assert_eq!(NfTcpFlags::parse(&buffer).unwrap(), flags);
    }

    #[test]
    fn parse_requires_exact_two_byte_payload() {
        let short = NfTcpFlags::parse(&[0x12]).unwrap_err();
        assert!(short.is_buffer_too_small());
        assert_eq!(
            NfTcpFlags::parse(&[0x12, 0x34]).unwrap(),
            NfTcpFlags::new(0x12, 0x34)
        );

        let long = NfTcpFlags::parse(&[0x12, 0x34, 0x56]).unwrap_err();
        assert!(long.is_invalid_length());
    }
}
