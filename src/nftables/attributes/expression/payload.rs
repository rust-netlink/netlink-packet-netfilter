// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use bitflags::bitflags;
use netlink_packet_core::{
    append_u32_be, parse_u32_be, DecodeError, DefaultNla, ErrorContext as _,
    Nla, NlaBuffer, Parseable,
};

use crate::nftables::attributes::expression::NfRegister;
use netlink_packet_core::EncodeError;

use crate::nlas::validate_empty_payload;

const NFT_PAYLOAD_CSUM_NONE: u32 = 0;
const NFT_PAYLOAD_CSUM_INET: u32 = 1;
const NFT_PAYLOAD_CSUM_SCTP: u32 = 2;

/// Checksum type for nftables `payload` expressions
/// (`NFT_PAYLOAD_CSUM_*`).
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfChecksumType {
    /// No Checksumming
    None,
    ///internet checksum (RFC 791)
    Inet,
    /// CRC-32c, for use in SCTP header (RFC 3309)
    Sctp,
    /// Unknown or unsupported checksum type.
    Other(u32),
}
impl From<NfChecksumType> for u32 {
    fn from(csum_type: NfChecksumType) -> Self {
        match csum_type {
            NfChecksumType::None => NFT_PAYLOAD_CSUM_NONE,
            NfChecksumType::Inet => NFT_PAYLOAD_CSUM_INET,
            NfChecksumType::Sctp => NFT_PAYLOAD_CSUM_SCTP,
            NfChecksumType::Other(num) => num,
        }
    }
}

impl From<u32> for NfChecksumType {
    fn from(num: u32) -> Self {
        match num {
            NFT_PAYLOAD_CSUM_NONE => Self::None,
            NFT_PAYLOAD_CSUM_INET => Self::Inet,
            NFT_PAYLOAD_CSUM_SCTP => Self::Sctp,
            _ => Self::Other(num),
        }
    }
}

const NFT_PAYLOAD_L4CSUM_PSEUDOHDR: u32 = 1;

bitflags! {
    /// Checksum flags for nftables `payload` expressions.
    #[derive(Clone, Eq, PartialEq, Debug, Copy, Default)]
    #[non_exhaustive]
    pub struct NfChecksumFlags: u32 {
        /// Calculates checksum over pseudo-headers for Layer 4 protocols like TCP/UDP
        const L4PseudoHeader = NFT_PAYLOAD_L4CSUM_PSEUDOHDR;
        const _ = !0;
    }
}

const NFTA_PAYLOAD_UNSPEC: u16 = 0;
const NFTA_PAYLOAD_DREG: u16 = 1;
const NFTA_PAYLOAD_BASE: u16 = 2;
const NFTA_PAYLOAD_OFFSET: u16 = 3;
const NFTA_PAYLOAD_LEN: u16 = 4;
const NFTA_PAYLOAD_SREG: u16 = 5;
const NFTA_PAYLOAD_CSUM_TYPE: u16 = 6;
const NFTA_PAYLOAD_CSUM_OFFSET: u16 = 7;
const NFTA_PAYLOAD_CSUM_FLAGS: u16 = 8;

// Defined in Linux kernel: include/uapi/linux/netfilter/nf_tables.h
const NFT_PAYLOAD_LL_HEADER: u32 = 0;
const NFT_PAYLOAD_NETWORK_HEADER: u32 = 1;
const NFT_PAYLOAD_TRANSPORT_HEADER: u32 = 2;
const NFT_PAYLOAD_INNER_HEADER: u32 = 3;
const NFT_PAYLOAD_TUN_HEADER: u32 = 4;

/// Payload base of an nftables `payload` expression
/// (`enum nft_payload_bases`).
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfPayloadBase {
    /// Link layer header (`NFT_PAYLOAD_LL_HEADER`).
    LinkLayerHeader,
    /// Network header (`NFT_PAYLOAD_NETWORK_HEADER`).
    NetworkHeader,
    /// Transport header (`NFT_PAYLOAD_TRANSPORT_HEADER`).
    TransportHeader,
    /// Inner header (`NFT_PAYLOAD_INNER_HEADER`).
    InnerHeader,
    /// Tunnel header (`NFT_PAYLOAD_TUN_HEADER`).
    TunnelHeader,
    /// Unknown or unsupported payload base.
    Other(u32),
}

impl From<NfPayloadBase> for u32 {
    fn from(base: NfPayloadBase) -> Self {
        match base {
            NfPayloadBase::LinkLayerHeader => NFT_PAYLOAD_LL_HEADER,
            NfPayloadBase::NetworkHeader => NFT_PAYLOAD_NETWORK_HEADER,
            NfPayloadBase::TransportHeader => NFT_PAYLOAD_TRANSPORT_HEADER,
            NfPayloadBase::InnerHeader => NFT_PAYLOAD_INNER_HEADER,
            NfPayloadBase::TunnelHeader => NFT_PAYLOAD_TUN_HEADER,
            NfPayloadBase::Other(base) => base,
        }
    }
}

impl From<u32> for NfPayloadBase {
    fn from(base: u32) -> Self {
        match base {
            NFT_PAYLOAD_LL_HEADER => Self::LinkLayerHeader,
            NFT_PAYLOAD_NETWORK_HEADER => Self::NetworkHeader,
            NFT_PAYLOAD_TRANSPORT_HEADER => Self::TransportHeader,
            NFT_PAYLOAD_INNER_HEADER => Self::InnerHeader,
            NFT_PAYLOAD_TUN_HEADER => Self::TunnelHeader,
            base => Self::Other(base),
        }
    }
}

/// Attribute of an nftables `payload` expression (`NFTA_PAYLOAD_*`).
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfPayload {
    /// Unspecified attribute (`NFTA_PAYLOAD_UNSPEC`).
    Unspecified,
    /// Destination register (`NFTA_PAYLOAD_DREG`).
    DestinationRegister(NfRegister),
    /// Payload base.
    Base(NfPayloadBase),
    /// Payload offset relative to base.
    Offset(u32),
    /// Payload length.
    Len(u32),
    /// Source register (`NFTA_PAYLOAD_SREG`).
    SourceRegister(NfRegister),
    /// Checksum type (`NFTA_PAYLOAD_CSUM_TYPE`).
    CsumType(NfChecksumType),
    /// Checksum offset relative to base.
    CsumOffset(u32),
    /// Checksum flags (`NFTA_PAYLOAD_CSUM_FLAGS`).
    CsumFlags(NfChecksumFlags),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfPayload {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_PAYLOAD_UNSPEC,
            Self::DestinationRegister(_) => NFTA_PAYLOAD_DREG,
            Self::Base(_) => NFTA_PAYLOAD_BASE,
            Self::Offset(_) => NFTA_PAYLOAD_OFFSET,
            Self::Len(_) => NFTA_PAYLOAD_LEN,
            Self::SourceRegister(_) => NFTA_PAYLOAD_SREG,
            Self::CsumType(_) => NFTA_PAYLOAD_CSUM_TYPE,
            Self::CsumOffset(_) => NFTA_PAYLOAD_CSUM_OFFSET,
            Self::CsumFlags(_) => NFTA_PAYLOAD_CSUM_FLAGS,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::DestinationRegister(reg) | Self::SourceRegister(reg) => {
                append_u32_be(out, (*reg).into())
            }
            Self::Base(base) => append_u32_be(out, (*base).into()),
            Self::Offset(value)
            | Self::Len(value)
            | Self::CsumOffset(value) => append_u32_be(out, *value),
            Self::CsumFlags(flags) => append_u32_be(out, flags.bits()),
            Self::CsumType(csum_type) => {
                append_u32_be(out, (*csum_type).into())
            }
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfPayload {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_PAYLOAD_UNSPEC => {
                validate_empty_payload(payload, "NFTA_PAYLOAD_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_PAYLOAD_DREG => Self::DestinationRegister(
                parse_u32_be(payload)
                    .context("invalid NFTA_PAYLOAD_DREG value")?
                    .into(),
            ),
            NFTA_PAYLOAD_BASE => Self::Base(
                parse_u32_be(payload)
                    .context("invalid NFTA_PAYLOAD_BASE value")?
                    .into(),
            ),
            NFTA_PAYLOAD_OFFSET => Self::Offset(
                parse_u32_be(payload)
                    .context("invalid NFTA_PAYLOAD_OFFSET value")?,
            ),
            NFTA_PAYLOAD_LEN => Self::Len(
                parse_u32_be(payload)
                    .context("invalid NFTA_PAYLOAD_LEN value")?,
            ),
            NFTA_PAYLOAD_SREG => Self::SourceRegister(
                parse_u32_be(payload)
                    .context("invalid NFTA_PAYLOAD_SREG value")?
                    .into(),
            ),
            NFTA_PAYLOAD_CSUM_TYPE => Self::CsumType(
                parse_u32_be(payload)
                    .context("invalid NFTA_PAYLOAD_CSUM_TYPE value")?
                    .into(),
            ),
            NFTA_PAYLOAD_CSUM_OFFSET => Self::CsumOffset(
                parse_u32_be(payload)
                    .context("invalid NFTA_PAYLOAD_CSUM_OFFSET value")?,
            ),
            NFTA_PAYLOAD_CSUM_FLAGS => {
                Self::CsumFlags(NfChecksumFlags::from_bits_retain(
                    parse_u32_be(payload)
                        .context("invalid NFTA_PAYLOAD_CSUM_FLAGS value")?,
                ))
            }
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
