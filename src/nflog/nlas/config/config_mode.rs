// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use std::mem::size_of;

use netlink_packet_core::{append_bytes, EncodeError};
use netlink_packet_core::{DecodeError, Nla};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfCopyMode {
    None,
    Meta,
    Packet,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NfConfigMode {
    copy_range: u32,
    copy_mode: NfCopyMode,
}

impl NfConfigMode {
    pub const NONE: Self = Self {
        copy_range: 0,
        copy_mode: NfCopyMode::None,
    };

    pub const META: Self = Self {
        copy_range: 0,
        copy_mode: NfCopyMode::Meta,
    };

    pub const PACKET_MAX: Self = Self {
        copy_range: 0,
        copy_mode: NfCopyMode::Packet,
    };

    pub fn new(copy_range: u32, copy_mode: NfCopyMode) -> Self {
        Self {
            copy_range,
            copy_mode,
        }
    }

    pub fn new_packet(copy_range: u32) -> Self {
        Self::new(copy_range, NfCopyMode::Packet)
    }

    pub const fn copy_range(&self) -> u32 {
        self.copy_range
    }

    pub const fn copy_mode(&self) -> NfCopyMode {
        self.copy_mode
    }

    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            ConfigModeBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<ConfigModeBuffer>(),
                )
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
}
