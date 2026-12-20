// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_u32_be, parse_u32_be, DecodeError, DefaultNla, ErrorContext as _,
    Nla, NlaBuffer, Parseable,
};

use crate::nftables::attributes::expression::NfRegister;
use crate::nlas::validate_empty_payload;
use netlink_packet_core::EncodeError;

const NFTA_RT_UNSPEC: u16 = 0;
const NFTA_RT_DREG: u16 = 1;
const NFTA_RT_KEY: u16 = 2;

const NFT_RT_CLASSID: u32 = 0;
const NFT_RT_NEXTHOP4: u32 = 1;
const NFT_RT_NEXTHOP6: u32 = 2;
const NFT_RT_TCPMSS: u32 = 3;
const NFT_RT_XFRM: u32 = 4;

/// Routing key loaded by an nftables `rt` expression
/// (`enum nft_rt_keys`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfRtKey {
    /// Route realm (`NFT_RT_CLASSID`).
    ClassId,
    /// IPv4 nexthop (`NFT_RT_NEXTHOP4`).
    NextHopIpv4,
    /// IPv6 nexthop (`NFT_RT_NEXTHOP6`).
    NextHopIpv6,
    /// Current path TCP MSS (`NFT_RT_TCPMSS`).
    TcpMss,
    /// Whether the route uses XFRM (`NFT_RT_XFRM`).
    Xfrm,
    /// Unknown or unsupported key.
    Other(u32),
}

impl From<NfRtKey> for u32 {
    fn from(value: NfRtKey) -> Self {
        match value {
            NfRtKey::ClassId => NFT_RT_CLASSID,
            NfRtKey::NextHopIpv4 => NFT_RT_NEXTHOP4,
            NfRtKey::NextHopIpv6 => NFT_RT_NEXTHOP6,
            NfRtKey::TcpMss => NFT_RT_TCPMSS,
            NfRtKey::Xfrm => NFT_RT_XFRM,
            NfRtKey::Other(value) => value,
        }
    }
}

impl From<u32> for NfRtKey {
    fn from(value: u32) -> Self {
        match value {
            NFT_RT_CLASSID => Self::ClassId,
            NFT_RT_NEXTHOP4 => Self::NextHopIpv4,
            NFT_RT_NEXTHOP6 => Self::NextHopIpv6,
            NFT_RT_TCPMSS => Self::TcpMss,
            NFT_RT_XFRM => Self::Xfrm,
            value => Self::Other(value),
        }
    }
}

/// Attribute of an nftables `rt` expression (`NFTA_RT_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfRtAttribute {
    /// Unspecified attribute (`NFTA_RT_UNSPEC`).
    Unspecified,
    /// Destination register (`NFTA_RT_DREG`).
    DestinationRegister(NfRegister),
    /// Routing key (`NFTA_RT_KEY`).
    Key(NfRtKey),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfRtAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_RT_UNSPEC,
            Self::DestinationRegister(_) => NFTA_RT_DREG,
            Self::Key(_) => NFTA_RT_KEY,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::DestinationRegister(register) => {
                append_u32_be(out, (*register).into())
            }
            Self::Key(key) => append_u32_be(out, (*key).into()),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfRtAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_RT_UNSPEC => {
                validate_empty_payload(payload, "NFTA_RT_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_RT_DREG => Self::DestinationRegister(
                parse_u32_be(payload)
                    .context("invalid NFTA_RT_DREG value")?
                    .into(),
            ),
            NFTA_RT_KEY => Self::Key(
                parse_u32_be(payload)
                    .context("invalid NFTA_RT_KEY value")?
                    .into(),
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
