// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use std::mem::size_of;

use netlink_packet_core::{append_bytes, EncodeError};
use netlink_packet_core::{DecodeError, Nla};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::nlas::validate_fixed_payload_len;

const NFULA_CFG_MODE: u16 = libc::NFULA_CFG_MODE as u16;
const NFULNL_COPY_NONE: u8 = libc::NFULNL_COPY_NONE as u8;
const NFULNL_COPY_META: u8 = libc::NFULNL_COPY_META as u8;
const NFULNL_COPY_PACKET: u8 = libc::NFULNL_COPY_PACKET as u8;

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
pub(crate) struct ConfigModeBuffer {
    copy_range: u32,
    copy_mode: u8,
    _pad: [u8; 1],
}

/// NFLOG copy mode (`NFULNL_COPY_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfCopyMode {
    /// Copy nothing (`NFULNL_COPY_NONE`).
    None,
    /// Copy packet metadata only (`NFULNL_COPY_META`).
    Meta,
    /// Copy packet payload up to the configured copy range
    /// (`NFULNL_COPY_PACKET`).
    Packet,
    /// Unknown or unsupported copy mode.
    Other(u8),
}

impl From<NfCopyMode> for u8 {
    fn from(cmd: NfCopyMode) -> Self {
        match cmd {
            NfCopyMode::None => NFULNL_COPY_NONE,
            NfCopyMode::Meta => NFULNL_COPY_META,
            NfCopyMode::Packet => NFULNL_COPY_PACKET,
            NfCopyMode::Other(cmd) => cmd,
        }
    }
}

impl From<u8> for NfCopyMode {
    fn from(cmd: u8) -> Self {
        match cmd {
            NFULNL_COPY_NONE => NfCopyMode::None,
            NFULNL_COPY_META => NfCopyMode::Meta,
            NFULNL_COPY_PACKET => NfCopyMode::Packet,
            cmd => NfCopyMode::Other(cmd),
        }
    }
}

/// NFLOG configuration mode (`NFULA_CFG_MODE`).
///
/// Selects how much of each logged packet is copied to userspace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NfConfigMode {
    copy_range: u32,
    copy_mode: NfCopyMode,
}

impl NfConfigMode {
    /// Copy no packet data (`NFULNL_COPY_NONE`).
    pub const NONE: Self = Self {
        copy_range: 0,
        copy_mode: NfCopyMode::None,
    };

    /// Copy packet metadata only (`NFULNL_COPY_META`).
    pub const META: Self = Self {
        copy_range: 0,
        copy_mode: NfCopyMode::Meta,
    };

    /// Copy packet payload mode with a zero copy range.
    pub const PACKET_MAX: Self = Self {
        copy_range: 0,
        copy_mode: NfCopyMode::Packet,
    };

    /// Create a configuration mode from a copy range and copy mode.
    pub fn new(copy_range: u32, copy_mode: NfCopyMode) -> Self {
        Self {
            copy_range,
            copy_mode,
        }
    }

    /// Create a packet copy configuration with the given copy range.
    pub fn new_packet(copy_range: u32) -> Self {
        Self::new(copy_range, NfCopyMode::Packet)
    }

    /// Return the number of bytes to copy from each packet.
    pub const fn copy_range(&self) -> u32 {
        self.copy_range
    }

    /// Return the copy mode.
    pub const fn copy_mode(&self) -> NfCopyMode {
        self.copy_mode
    }

    /// Parse an NFLOG configuration mode from its 6-byte payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let expected = size_of::<ConfigModeBuffer>();
        validate_fixed_payload_len(payload, expected, "NFULA_CFG_MODE")?;
        let (raw, _) =
            ConfigModeBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(payload.len(), expected)
            })?;
        Ok(Self {
            copy_range: u32::from_be(raw.copy_range),
            copy_mode: raw.copy_mode.into(),
        })
    }
}

impl From<&NfConfigMode> for ConfigModeBuffer {
    fn from(value: &NfConfigMode) -> Self {
        Self {
            copy_range: value.copy_range.to_be(),
            copy_mode: value.copy_mode.into(),
            _pad: [0; 1],
        }
    }
}

impl Nla for NfConfigMode {
    fn kind(&self) -> u16 {
        NFULA_CFG_MODE
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = ConfigModeBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constructor_and_accessors_round_trip() {
        let mode = NfConfigMode::new_packet(128);
        let mut buffer = Vec::new();

        mode.emit_value(&mut EmitWriter::new(&mut buffer)).unwrap();

        assert_eq!(mode.copy_range(), 128);
        assert_eq!(mode.copy_mode(), NfCopyMode::Packet);
        assert_eq!(NfConfigMode::parse(&buffer).unwrap(), mode);
    }

    #[test]
    fn parse_requires_exact_six_byte_payload() {
        let short = NfConfigMode::parse(&[0; 5]).unwrap_err();
        assert!(short.is_buffer_too_small());

        let long = NfConfigMode::parse(&[0; 7]).unwrap_err();
        assert!(long.is_invalid_length());
    }
}
