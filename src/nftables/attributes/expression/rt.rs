// SPDX-License-Identifier: MIT

use netlink_packet_core::EncodeError;
use netlink_packet_core::{
    append_u32_be, parse_u32_be, DecodeError, DefaultNla, ErrorContext as _,
    Nla, NlaBuffer, Parseable,
};

use crate::nftables::attributes::expression::Register;

const NFT_RT_CLASSID: u32 = 0;
const NFT_RT_NEXTHOP4: u32 = 1;
const NFT_RT_NEXTHOP6: u32 = 2;
const NFT_RT_TCPMSS: u32 = 3;
const NFT_RT_XFRM: u32 = 4;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub enum RouteExpressionKey {
    /// Realm value of packet's route (skb->dst->tclassid)
    Classid,
    /// Routing nexthop for IPv4
    Nexthop4,
    /// Routing nexthop for IPv6
    Nexthop6,
    /// Current path TCP MSS
    TcpMss,
    /// Boolean, whether the route carries an IPsec transform
    /// (skb->dst->xfrm != NULL)
    Xfrm,
    Other(u32),
}

impl From<RouteExpressionKey> for u32 {
    fn from(key: RouteExpressionKey) -> Self {
        match key {
            RouteExpressionKey::Classid => NFT_RT_CLASSID,
            RouteExpressionKey::Nexthop4 => NFT_RT_NEXTHOP4,
            RouteExpressionKey::Nexthop6 => NFT_RT_NEXTHOP6,
            RouteExpressionKey::TcpMss => NFT_RT_TCPMSS,
            RouteExpressionKey::Xfrm => NFT_RT_XFRM,
            RouteExpressionKey::Other(key_num) => key_num,
        }
    }
}

impl From<u32> for RouteExpressionKey {
    fn from(key_num: u32) -> Self {
        match key_num {
            NFT_RT_CLASSID => RouteExpressionKey::Classid,
            NFT_RT_NEXTHOP4 => RouteExpressionKey::Nexthop4,
            NFT_RT_NEXTHOP6 => RouteExpressionKey::Nexthop6,
            NFT_RT_TCPMSS => RouteExpressionKey::TcpMss,
            NFT_RT_XFRM => RouteExpressionKey::Xfrm,
            key_num => RouteExpressionKey::Other(key_num),
        }
    }
}

const NFTA_RT_UNSPEC: u16 = 0;
const NFTA_RT_DREG: u16 = 1;
const NFTA_RT_KEY: u16 = 2;

#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum RouteExpressionAttribute {
    Unspecified,
    DestinationRegister(Register),
    /// Routing data item to load.
    Key(RouteExpressionKey),
    Other(DefaultNla),
}

impl Nla for RouteExpressionAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_RT_UNSPEC,
            Self::DestinationRegister(_) => NFTA_RT_DREG,
            Self::Key(_) => NFTA_RT_KEY,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::DestinationRegister(reg) => append_u32_be(out, (*reg).into()),
            Self::Key(key) => append_u32_be(out, (*key).into()),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for RouteExpressionAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind() {
            NFTA_RT_UNSPEC => Self::Unspecified,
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
