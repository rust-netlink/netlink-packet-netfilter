// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_u32_be, append_u8, parse_u32_be, parse_u8, DecodeError, DefaultNla,
    ErrorContext as _, Nla, NlaBuffer, Parseable,
};

use crate::nlas::validate_empty_payload;
use netlink_packet_core::EncodeError;

const NFTA_REJECT_UNSPEC: u16 = 0;
const NFTA_REJECT_TYPE: u16 = 1;
const NFTA_REJECT_ICMP_CODE: u16 = 2;

const NFT_REJECT_ICMP_UNREACH: u32 = 0;
const NFT_REJECT_TCP_RST: u32 = 1;
const NFT_REJECT_ICMPX_UNREACH: u32 = 2;

/// Reject type of an nftables `reject` expression
/// (`enum nft_reject_types`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfRejectType {
    /// Reject with ICMP unreachable (`NFT_REJECT_ICMP_UNREACH`).
    IcmpUnreachable,
    /// Reject with TCP RST (`NFT_REJECT_TCP_RST`).
    TcpReset,
    /// Reject with family-independent ICMP unreachable
    /// (`NFT_REJECT_ICMPX_UNREACH`).
    IcmpUnreachableInet,
    /// Unknown or unsupported reject type.
    Other(u32),
}

impl From<NfRejectType> for u32 {
    fn from(value: NfRejectType) -> Self {
        match value {
            NfRejectType::IcmpUnreachable => NFT_REJECT_ICMP_UNREACH,
            NfRejectType::TcpReset => NFT_REJECT_TCP_RST,
            NfRejectType::IcmpUnreachableInet => NFT_REJECT_ICMPX_UNREACH,
            NfRejectType::Other(value) => value,
        }
    }
}

impl From<u32> for NfRejectType {
    fn from(value: u32) -> Self {
        match value {
            NFT_REJECT_ICMP_UNREACH => Self::IcmpUnreachable,
            NFT_REJECT_TCP_RST => Self::TcpReset,
            NFT_REJECT_ICMPX_UNREACH => Self::IcmpUnreachableInet,
            value => Self::Other(value),
        }
    }
}

/// Attribute of an nftables `reject` expression (`NFTA_REJECT_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfRejectAttribute {
    /// Unspecified attribute (`NFTA_REJECT_UNSPEC`).
    Unspecified,
    /// Reject type (`NFTA_REJECT_TYPE`).
    Type(NfRejectType),
    /// ICMP code (`NFTA_REJECT_ICMP_CODE`).
    IcmpCode(u8),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfRejectAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_REJECT_UNSPEC,
            Self::Type(_) => NFTA_REJECT_TYPE,
            Self::IcmpCode(_) => NFTA_REJECT_ICMP_CODE,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Type(value) => append_u32_be(out, (*value).into()),
            Self::IcmpCode(code) => append_u8(out, *code),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfRejectAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_REJECT_UNSPEC => {
                validate_empty_payload(payload, "NFTA_REJECT_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_REJECT_TYPE => Self::Type(
                parse_u32_be(payload)
                    .context("invalid NFTA_REJECT_TYPE value")?
                    .into(),
            ),
            NFTA_REJECT_ICMP_CODE => Self::IcmpCode(
                parse_u8(payload)
                    .context("invalid NFTA_REJECT_ICMP_CODE value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
