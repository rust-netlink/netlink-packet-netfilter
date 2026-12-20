// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_u32_be, parse_u32_be, DecodeError, DefaultNla, ErrorContext as _,
    Nla, NlaBuffer, Parseable,
};

use crate::nftables::attributes::expression::NfRegister;
use crate::nlas::validate_empty_payload;
use netlink_packet_core::EncodeError;

const NFTA_TUNNEL_UNSPEC: u16 = 0;
const NFTA_TUNNEL_KEY: u16 = 1;
const NFTA_TUNNEL_DREG: u16 = 2;
const NFTA_TUNNEL_MODE: u16 = 3;

const NFT_TUNNEL_PATH: u32 = 0;
const NFT_TUNNEL_ID: u32 = 1;

const NFT_TUNNEL_MODE_NONE: u32 = 0;
const NFT_TUNNEL_MODE_RX: u32 = 1;
const NFT_TUNNEL_MODE_TX: u32 = 2;

/// Metadata key loaded by an nftables `tunnel` expression
/// (`enum nft_tunnel_keys`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfTunnelKey {
    /// Whether a tunnel path is present (`NFT_TUNNEL_PATH`).
    Path,
    /// Tunnel ID (`NFT_TUNNEL_ID`).
    Id,
    /// Unknown or unsupported key.
    Other(u32),
}

impl From<NfTunnelKey> for u32 {
    fn from(value: NfTunnelKey) -> Self {
        match value {
            NfTunnelKey::Path => NFT_TUNNEL_PATH,
            NfTunnelKey::Id => NFT_TUNNEL_ID,
            NfTunnelKey::Other(value) => value,
        }
    }
}

impl From<u32> for NfTunnelKey {
    fn from(value: u32) -> Self {
        match value {
            NFT_TUNNEL_PATH => Self::Path,
            NFT_TUNNEL_ID => Self::Id,
            value => Self::Other(value),
        }
    }
}

/// Direction of an nftables `tunnel` expression (`enum nft_tunnel_mode`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfTunnelMode {
    /// No direction restriction (`NFT_TUNNEL_MODE_NONE`).
    None,
    /// Receive path (`NFT_TUNNEL_MODE_RX`).
    Rx,
    /// Transmit path (`NFT_TUNNEL_MODE_TX`).
    Tx,
    /// Unknown or unsupported mode.
    Other(u32),
}

impl From<NfTunnelMode> for u32 {
    fn from(value: NfTunnelMode) -> Self {
        match value {
            NfTunnelMode::None => NFT_TUNNEL_MODE_NONE,
            NfTunnelMode::Rx => NFT_TUNNEL_MODE_RX,
            NfTunnelMode::Tx => NFT_TUNNEL_MODE_TX,
            NfTunnelMode::Other(value) => value,
        }
    }
}

impl From<u32> for NfTunnelMode {
    fn from(value: u32) -> Self {
        match value {
            NFT_TUNNEL_MODE_NONE => Self::None,
            NFT_TUNNEL_MODE_RX => Self::Rx,
            NFT_TUNNEL_MODE_TX => Self::Tx,
            value => Self::Other(value),
        }
    }
}

/// Attribute of an nftables `tunnel` expression (`NFTA_TUNNEL_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfTunnelExpressionAttribute {
    /// Unspecified attribute (`NFTA_TUNNEL_UNSPEC`).
    Unspecified,
    /// Tunnel key (`NFTA_TUNNEL_KEY`).
    Key(NfTunnelKey),
    /// Destination register (`NFTA_TUNNEL_DREG`).
    DestinationRegister(NfRegister),
    /// Tunnel direction (`NFTA_TUNNEL_MODE`).
    Mode(NfTunnelMode),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfTunnelExpressionAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_TUNNEL_UNSPEC,
            Self::Key(_) => NFTA_TUNNEL_KEY,
            Self::DestinationRegister(_) => NFTA_TUNNEL_DREG,
            Self::Mode(_) => NFTA_TUNNEL_MODE,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Key(key) => append_u32_be(out, (*key).into()),
            Self::DestinationRegister(register) => {
                append_u32_be(out, (*register).into())
            }
            Self::Mode(mode) => append_u32_be(out, (*mode).into()),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfTunnelExpressionAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_TUNNEL_UNSPEC => {
                validate_empty_payload(payload, "NFTA_TUNNEL_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_TUNNEL_KEY => Self::Key(
                parse_u32_be(payload)
                    .context("invalid NFTA_TUNNEL_KEY value")?
                    .into(),
            ),
            NFTA_TUNNEL_DREG => Self::DestinationRegister(
                parse_u32_be(payload)
                    .context("invalid NFTA_TUNNEL_DREG value")?
                    .into(),
            ),
            NFTA_TUNNEL_MODE => Self::Mode(
                parse_u32_be(payload)
                    .context("invalid NFTA_TUNNEL_MODE value")?
                    .into(),
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
