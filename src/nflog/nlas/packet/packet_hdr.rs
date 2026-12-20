// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use std::mem::size_of;

use netlink_packet_core::{append_bytes, EncodeError, EthernetProtocol};
use netlink_packet_core::{DecodeError, Nla};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::nflog::NfPacketHook;
use crate::NfProtoFamily;

const NFULA_PACKET_HDR: u16 = libc::NFULA_PACKET_HDR as u16;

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
pub(crate) struct PacketHdrBuffer {
    hw_protocol: u16,
    hook: u8,
    pad: u8,
}

/// NFLOG packet header (`NFULA_PACKET_HDR`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NfPacketHdr {
    hw_protocol: EthernetProtocol,
    hook: NfPacketHook,
}

impl NfPacketHdr {
    /// Create a packet header from the hardware protocol and hook number.
    pub const fn new(
        hw_protocol: EthernetProtocol,
        hook: NfPacketHook,
    ) -> Self {
        Self { hw_protocol, hook }
    }

    /// Return the hardware protocol.
    pub const fn hw_protocol(&self) -> EthernetProtocol {
        self.hw_protocol
    }

    /// Return the family-aware netfilter hook number.
    pub const fn hook(&self) -> NfPacketHook {
        self.hook
    }

    /// Parse a packet header from its 4-byte payload.
    ///
    /// Without an `nfgenmsg` family the hook number is preserved as
    /// [`NfPacketHook::Other`].
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        Self::parse_with_family(payload, NfProtoFamily::Unspec)
    }

    /// Parse a packet header using the NFLOG message family.
    pub fn parse_with_family(
        payload: &[u8],
        family: NfProtoFamily,
    ) -> Result<Self, DecodeError> {
        let (raw, _) =
            PacketHdrBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<PacketHdrBuffer>(),
                )
            })?;
        Ok(Self {
            hw_protocol: EthernetProtocol::from(u16::from_be(raw.hw_protocol)),
            hook: NfPacketHook::from_family(raw.hook, family),
        })
    }
}

impl TryFrom<&NfPacketHdr> for PacketHdrBuffer {
    type Error = EncodeError;

    fn try_from(value: &NfPacketHdr) -> Result<Self, Self::Error> {
        Ok(Self {
            hw_protocol: u16::from(value.hw_protocol).to_be(),
            hook: value.hook.try_into()?,
            pad: 0,
        })
    }
}

impl Nla for NfPacketHdr {
    fn kind(&self) -> u16 {
        NFULA_PACKET_HDR
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = PacketHdrBuffer::try_from(self)?;
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constructor_and_accessors_round_trip() {
        let header = NfPacketHdr::new(
            EthernetProtocol::Ip,
            NfPacketHook::Inet(crate::nftables::NfInetHookNumber::LocalIn),
        );
        let mut buffer = Vec::new();

        header
            .emit_value(&mut EmitWriter::new(&mut buffer))
            .unwrap();

        assert_eq!(header.hw_protocol(), EthernetProtocol::Ip);
        assert_eq!(
            header.hook(),
            NfPacketHook::Inet(crate::nftables::NfInetHookNumber::LocalIn)
        );
        assert_eq!(
            NfPacketHdr::parse_with_family(&buffer, NfProtoFamily::Ipv4)
                .unwrap(),
            header
        );
        assert_eq!(
            NfPacketHdr::parse(&buffer).unwrap().hook(),
            NfPacketHook::Other(1)
        );

        let unknown = NfPacketHdr::new(
            EthernetProtocol::Other(0x88b6),
            NfPacketHook::Other(7),
        );
        let mut buffer = Vec::new();
        unknown
            .emit_value(&mut EmitWriter::new(&mut buffer))
            .unwrap();
        assert_eq!(NfPacketHdr::parse(&buffer).unwrap(), unknown);
    }
}
