// SPDX-License-Identifier: MIT

use bitflags::bitflags;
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

bitflags! {
    /// TCP connection tracking flags (`IP_CT_TCP_FLAG_*`).
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
    #[non_exhaustive]
    pub struct NfTcpFlag: u8 {
        /// Window scaling was advertised (`IP_CT_TCP_FLAG_WINDOW_SCALE`).
        const WindowScale = 0x01;
        /// SACK was permitted (`IP_CT_TCP_FLAG_SACK_PERM`).
        const SackPermitted = 0x02;
        /// This side sent FIN first (`IP_CT_TCP_FLAG_CLOSE_INIT`).
        const CloseInit = 0x04;
        /// Be liberal in window checking (`IP_CT_TCP_FLAG_BE_LIBERAL`).
        const BeLiberal = 0x08;
        /// Unacknowledged data is present
        /// (`IP_CT_TCP_FLAG_DATA_UNACKNOWLEDGED`).
        const DataUnacknowledged = 0x10;
        /// `td_maxack` is set (`IP_CT_TCP_FLAG_MAXACK_SET`).
        const MaxackSet = 0x20;
        /// Expected RFC5961 challenge ACK
        /// (`IP_CT_EXP_CHALLENGE_ACK`).
        const ExpectedChallengeAck = 0x40;
        /// Simultaneous open was initialized
        /// (`IP_CT_TCP_SIMULTANEOUS_OPEN`).
        const SimultaneousOpen = 0x80;
        const _ = !0;
    }
}

/// TCP flags and mask pair (`CTA_PROTOINFO_TCP_FLAGS_*`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NfTcpFlags {
    /// TCP flags byte.
    pub flags: NfTcpFlag,
    /// Mask selecting which flag bits are reported.
    pub mask: NfTcpFlag,
}

impl NfTcpFlags {
    /// Create a new TCP flags value.
    pub const fn new(flags: NfTcpFlag, mask: NfTcpFlag) -> Self {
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
            flags: NfTcpFlag::from_bits_retain(raw.flags),
            mask: NfTcpFlag::from_bits_retain(raw.mask),
        })
    }
}

impl From<&NfTcpFlags> for TCPFlagsBuffer {
    fn from(value: &NfTcpFlags) -> Self {
        Self {
            flags: value.flags.bits(),
            mask: value.mask.bits(),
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
        let flags = NfTcpFlags::new(
            NfTcpFlag::SackPermitted | NfTcpFlag::DataUnacknowledged,
            NfTcpFlag::CloseInit
                | NfTcpFlag::DataUnacknowledged
                | NfTcpFlag::MaxackSet,
        );
        let mut buffer = Vec::new();

        flags.emit(&mut buffer).unwrap();

        assert_eq!(NfTcpFlags::parse(&buffer).unwrap(), flags);
    }

    #[test]
    fn parse_requires_exact_two_byte_payload() {
        let short = NfTcpFlags::parse(&[0x12]).unwrap_err();
        assert!(short.is_buffer_too_small());
        let expected = NfTcpFlags::new(
            NfTcpFlag::SackPermitted | NfTcpFlag::DataUnacknowledged,
            NfTcpFlag::CloseInit
                | NfTcpFlag::DataUnacknowledged
                | NfTcpFlag::MaxackSet,
        );
        assert_eq!(NfTcpFlags::parse(&[0x12, 0x34]).unwrap(), expected);

        let long = NfTcpFlags::parse(&[0x12, 0x34, 0x56]).unwrap_err();
        assert!(long.is_invalid_length());
    }

    #[test]
    fn exposes_all_uapi_flag_bits() {
        let flags = NfTcpFlag::WindowScale
            | NfTcpFlag::SackPermitted
            | NfTcpFlag::CloseInit
            | NfTcpFlag::BeLiberal
            | NfTcpFlag::DataUnacknowledged
            | NfTcpFlag::MaxackSet
            | NfTcpFlag::ExpectedChallengeAck
            | NfTcpFlag::SimultaneousOpen;

        assert_eq!(flags.bits(), u8::MAX);
        assert_eq!(NfTcpFlag::from_bits_retain(u8::MAX), flags);
    }
}
