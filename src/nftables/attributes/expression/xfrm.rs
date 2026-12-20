// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_u32_be, append_u8, parse_u32_be, parse_u8, DecodeError, DefaultNla,
    ErrorContext as _, Nla, NlaBuffer, Parseable,
};

use crate::nftables::attributes::expression::NfRegister;
use crate::nlas::validate_empty_payload;
use netlink_packet_core::EncodeError;

const NFTA_XFRM_UNSPEC: u16 = 0;
const NFTA_XFRM_DREG: u16 = 1;
const NFTA_XFRM_KEY: u16 = 2;
const NFTA_XFRM_DIR: u16 = 3;
const NFTA_XFRM_SPNUM: u16 = 4;

const NFT_XFRM_KEY_UNSPEC: u32 = 0;
const NFT_XFRM_KEY_DADDR_IP4: u32 = 1;
const NFT_XFRM_KEY_DADDR_IP6: u32 = 2;
const NFT_XFRM_KEY_SADDR_IP4: u32 = 3;
const NFT_XFRM_KEY_SADDR_IP6: u32 = 4;
const NFT_XFRM_KEY_REQID: u32 = 5;
const NFT_XFRM_KEY_SPI: u32 = 6;

const XFRM_POLICY_IN: u8 = 0;
const XFRM_POLICY_OUT: u8 = 1;
const XFRM_POLICY_FWD: u8 = 2;

/// XFRM key loaded by an nftables `xfrm` expression
/// (`enum nft_xfrm_keys`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfXfrmKey {
    /// Unspecified key (`NFT_XFRM_KEY_UNSPEC`).
    Unspecified,
    /// IPv4 destination address (`NFT_XFRM_KEY_DADDR_IP4`).
    DestinationIpv4,
    /// IPv6 destination address (`NFT_XFRM_KEY_DADDR_IP6`).
    DestinationIpv6,
    /// IPv4 source address (`NFT_XFRM_KEY_SADDR_IP4`).
    SourceIpv4,
    /// IPv6 source address (`NFT_XFRM_KEY_SADDR_IP6`).
    SourceIpv6,
    /// Request ID (`NFT_XFRM_KEY_REQID`).
    RequestId,
    /// Security parameter index (`NFT_XFRM_KEY_SPI`).
    Spi,
    /// Unknown or unsupported key.
    Other(u32),
}

impl From<NfXfrmKey> for u32 {
    fn from(value: NfXfrmKey) -> Self {
        match value {
            NfXfrmKey::Unspecified => NFT_XFRM_KEY_UNSPEC,
            NfXfrmKey::DestinationIpv4 => NFT_XFRM_KEY_DADDR_IP4,
            NfXfrmKey::DestinationIpv6 => NFT_XFRM_KEY_DADDR_IP6,
            NfXfrmKey::SourceIpv4 => NFT_XFRM_KEY_SADDR_IP4,
            NfXfrmKey::SourceIpv6 => NFT_XFRM_KEY_SADDR_IP6,
            NfXfrmKey::RequestId => NFT_XFRM_KEY_REQID,
            NfXfrmKey::Spi => NFT_XFRM_KEY_SPI,
            NfXfrmKey::Other(value) => value,
        }
    }
}

impl From<u32> for NfXfrmKey {
    fn from(value: u32) -> Self {
        match value {
            NFT_XFRM_KEY_UNSPEC => Self::Unspecified,
            NFT_XFRM_KEY_DADDR_IP4 => Self::DestinationIpv4,
            NFT_XFRM_KEY_DADDR_IP6 => Self::DestinationIpv6,
            NFT_XFRM_KEY_SADDR_IP4 => Self::SourceIpv4,
            NFT_XFRM_KEY_SADDR_IP6 => Self::SourceIpv6,
            NFT_XFRM_KEY_REQID => Self::RequestId,
            NFT_XFRM_KEY_SPI => Self::Spi,
            value => Self::Other(value),
        }
    }
}

/// XFRM direction of an nftables `xfrm` expression.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfXfrmDirection {
    /// Inbound policy (`XFRM_POLICY_IN`).
    In,
    /// Outbound policy (`XFRM_POLICY_OUT`).
    Out,
    /// Forward policy (`XFRM_POLICY_FWD`).
    Forward,
    /// Unknown or unsupported direction.
    Other(u8),
}

impl From<NfXfrmDirection> for u8 {
    fn from(value: NfXfrmDirection) -> Self {
        match value {
            NfXfrmDirection::In => XFRM_POLICY_IN,
            NfXfrmDirection::Out => XFRM_POLICY_OUT,
            NfXfrmDirection::Forward => XFRM_POLICY_FWD,
            NfXfrmDirection::Other(value) => value,
        }
    }
}

impl From<u8> for NfXfrmDirection {
    fn from(value: u8) -> Self {
        match value {
            XFRM_POLICY_IN => Self::In,
            XFRM_POLICY_OUT => Self::Out,
            XFRM_POLICY_FWD => Self::Forward,
            value => Self::Other(value),
        }
    }
}

/// Attribute of an nftables `xfrm` expression (`NFTA_XFRM_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfXfrmAttribute {
    /// Unspecified attribute (`NFTA_XFRM_UNSPEC`).
    Unspecified,
    /// Destination register (`NFTA_XFRM_DREG`).
    DestinationRegister(NfRegister),
    /// XFRM key (`NFTA_XFRM_KEY`).
    Key(NfXfrmKey),
    /// XFRM direction (`NFTA_XFRM_DIR`).
    Direction(NfXfrmDirection),
    /// Index in the security path (`NFTA_XFRM_SPNUM`).
    SecurityPathIndex(u32),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfXfrmAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_XFRM_UNSPEC,
            Self::DestinationRegister(_) => NFTA_XFRM_DREG,
            Self::Key(_) => NFTA_XFRM_KEY,
            Self::Direction(_) => NFTA_XFRM_DIR,
            Self::SecurityPathIndex(_) => NFTA_XFRM_SPNUM,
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
            Self::Direction(direction) => append_u8(out, (*direction).into()),
            Self::SecurityPathIndex(index) => append_u32_be(out, *index),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfXfrmAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_XFRM_UNSPEC => {
                validate_empty_payload(payload, "NFTA_XFRM_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_XFRM_DREG => Self::DestinationRegister(
                parse_u32_be(payload)
                    .context("invalid NFTA_XFRM_DREG value")?
                    .into(),
            ),
            NFTA_XFRM_KEY => Self::Key(
                parse_u32_be(payload)
                    .context("invalid NFTA_XFRM_KEY value")?
                    .into(),
            ),
            NFTA_XFRM_DIR => Self::Direction(
                parse_u8(payload)
                    .context("invalid NFTA_XFRM_DIR value")?
                    .into(),
            ),
            NFTA_XFRM_SPNUM => Self::SecurityPathIndex(
                parse_u32_be(payload)
                    .context("invalid NFTA_XFRM_SPNUM value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
