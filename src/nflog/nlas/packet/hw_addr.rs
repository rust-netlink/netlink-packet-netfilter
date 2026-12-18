// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use std::mem::size_of;

use netlink_packet_core::{append_bytes, EncodeError};
use netlink_packet_core::{DecodeError, Nla};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

const NFULA_HWADDR: u16 = libc::NFULA_HWADDR as u16;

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
pub(crate) struct HwAddrBuffer {
    hw_addr_len: u16,
    _pad: [u8; 2],
    hw_addr: [u8; 8],
}

/// Hardware address in an NFLOG packet message (`NFULA_HWADDR`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NfHwAddr {
    len: u16,
    address: [u8; 8],
}

impl NfHwAddr {
    /// Create a hardware address from up to eight bytes.
    ///
    /// Longer slices are truncated to the eight-byte wire capacity.
    pub fn new(address: &[u8]) -> Self {
        let mut hw_addr = [0; 8];
        let len = address.len().min(hw_addr.len());
        hw_addr[..len].copy_from_slice(&address[..len]);
        Self {
            len: len as u16,
            address: hw_addr,
        }
    }

    /// Return the encoded hardware address length.
    pub const fn len(&self) -> u16 {
        self.len
    }

    /// Return whether the hardware address is empty.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Return the hardware address bytes.
    pub fn address(&self) -> &[u8] {
        &self.address[..usize::from(self.len).min(self.address.len())]
    }

    /// Parse a hardware address from its 12-byte payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            HwAddrBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<HwAddrBuffer>(),
                )
            })?;
        Ok(Self {
            len: u16::from_be(raw.hw_addr_len),
            address: raw.hw_addr,
        })
    }
}

impl From<&NfHwAddr> for HwAddrBuffer {
    fn from(value: &NfHwAddr) -> Self {
        Self {
            hw_addr_len: value.len.to_be(),
            _pad: [0; 2],
            hw_addr: value.address,
        }
    }
}

impl Nla for NfHwAddr {
    fn kind(&self) -> u16 {
        NFULA_HWADDR
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = HwAddrBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constructor_and_accessors_round_trip() {
        let address = NfHwAddr::new(&[0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
        let mut buffer = Vec::new();

        address
            .emit_value(&mut EmitWriter::new(&mut buffer))
            .unwrap();

        assert_eq!(address.len(), 6);
        assert!(!address.is_empty());
        assert_eq!(address.address(), &[0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
        assert_eq!(NfHwAddr::parse(&buffer).unwrap(), address);
    }

    #[test]
    fn constructor_truncates_to_wire_capacity() {
        let address = NfHwAddr::new(&[0xff; 12]);

        assert_eq!(address.len(), 8);
        assert_eq!(address.address(), &[0xff; 8]);
    }
}
