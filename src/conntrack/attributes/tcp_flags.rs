// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use std::mem::size_of;

use netlink_packet_core::{append_bytes, EncodeError};
use netlink_packet_core::{DecodeError, Emitable};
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

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TcpFlags {
    pub flags: u8,
    pub mask: u8,
}

impl TcpFlags {
    pub const fn new(flags: u8, mask: u8) -> Self {
        Self { flags, mask }
    }

    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            TCPFlagsBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<TCPFlagsBuffer>(),
                )
            })?;
        Ok(Self {
            flags: raw.flags,
            mask: raw.mask,
        })
    }
}

impl From<&TcpFlags> for TCPFlagsBuffer {
    fn from(value: &TcpFlags) -> Self {
        Self {
            flags: value.flags,
            mask: value.mask,
        }
    }
}

impl Emitable for TcpFlags {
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
        let flags = TcpFlags::new(0x12, 0x34);
        let mut buffer = Vec::new();

        flags.emit(&mut buffer).unwrap();

        assert_eq!(TcpFlags::parse(&buffer).unwrap(), flags);
    }
}
