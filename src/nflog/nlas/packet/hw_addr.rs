// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use std::mem::size_of;

use netlink_packet_core::{append_bytes, EncodeError};
use netlink_packet_core::{DecodeError, DecodeErrorKind, Nla};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::nlas::validate_fixed_payload_len;

const NFULA_HWADDR: u16 = libc::NFULA_HWADDR as u16;
const MAX_HW_ADDR_LEN: usize = 8;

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
#[non_exhaustive]
pub struct NfHwAddr {
    len: usize,
    address: [u8; 8],
}

impl NfHwAddr {
    /// Create a hardware address from zero to eight bytes.
    pub fn new(address: impl AsRef<[u8]>) -> Result<Self, EncodeError> {
        let address = address.as_ref();
        if address.len() > MAX_HW_ADDR_LEN {
            return Err(EncodeError::too_large(format!(
                "hardware address is {} bytes; maximum is {MAX_HW_ADDR_LEN}",
                address.len()
            )));
        }
        let mut hw_addr = [0; MAX_HW_ADDR_LEN];
        let len = address.len();
        hw_addr[..len].copy_from_slice(&address[..len]);
        Ok(Self {
            len,
            address: hw_addr,
        })
    }

    /// Return the hardware address length in bytes.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Return whether the hardware address is empty.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Return the hardware address bytes.
    pub fn address(&self) -> &[u8] {
        &self.address[..self.len]
    }

    /// Parse a hardware address from its 12-byte payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let expected = size_of::<HwAddrBuffer>();
        validate_fixed_payload_len(payload, expected, "NFULA_HWADDR")?;
        let (raw, _) =
            HwAddrBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(payload.len(), expected)
            })?;
        let len = usize::from(u16::from_be(raw.hw_addr_len));
        if len > MAX_HW_ADDR_LEN {
            return Err(DecodeError::new(
                DecodeErrorKind::InvalidLength,
                format!(
                    "hardware address length {len} exceeds the maximum of \
                     {MAX_HW_ADDR_LEN} bytes"
                ),
            ));
        }
        Ok(Self {
            len,
            address: raw.hw_addr,
        })
    }
}

impl From<&NfHwAddr> for HwAddrBuffer {
    fn from(value: &NfHwAddr) -> Self {
        Self {
            hw_addr_len: (value.len as u16).to_be(),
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
    use netlink_packet_core::EncodeErrorKind;

    #[test]
    fn constructor_and_accessors_round_trip() {
        let address =
            NfHwAddr::new([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]).unwrap();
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
    fn constructor_rejects_oversized_addresses() {
        let error = NfHwAddr::new([0xff; 9]).unwrap_err();
        assert_eq!(error.kind(), EncodeErrorKind::TooLarge);
    }

    #[test]
    fn parse_rejects_oversized_address_lengths() {
        let mut payload = [0; size_of::<HwAddrBuffer>()];
        payload[0] = 0;
        payload[1] = 9;

        let error = NfHwAddr::parse(&payload).unwrap_err();
        assert!(error.is_invalid_length());
    }

    #[test]
    fn parse_requires_exact_twelve_byte_payload() {
        let short = NfHwAddr::parse(&[0; 11]).unwrap_err();
        assert!(short.is_buffer_too_small());

        let long = NfHwAddr::parse(&[0; 13]).unwrap_err();
        assert!(long.is_invalid_length());
    }
}
