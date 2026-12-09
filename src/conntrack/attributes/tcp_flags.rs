// SPDX-License-Identifier: MIT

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
pub struct TCPFlags {
    pub flags: u8,
    pub mask: u8,
}

impl TCPFlags {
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

impl From<&TCPFlags> for TCPFlagsBuffer {
    fn from(value: &TCPFlags) -> Self {
        Self {
            flags: value.flags,
            mask: value.mask,
        }
    }
}

impl Emitable for TCPFlags {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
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
        let flags = TCPFlags::new(0x12, 0x34);
        let mut buffer = Vec::new();

        flags.emit_value(&mut buffer).unwrap();

        assert_eq!(TCPFlags::parse(&buffer).unwrap(), flags);
    }
}
