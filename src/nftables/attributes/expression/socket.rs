// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_u32_be, parse_u32_be, DecodeError, DefaultNla, ErrorContext as _,
    Nla, NlaBuffer, Parseable,
};

use crate::nftables::attributes::expression::NfRegister;
use crate::nlas::validate_empty_payload;
use netlink_packet_core::EncodeError;

const NFTA_SOCKET_UNSPEC: u16 = 0;
const NFTA_SOCKET_KEY: u16 = 1;
const NFTA_SOCKET_DREG: u16 = 2;
const NFTA_SOCKET_LEVEL: u16 = 3;

const NFT_SOCKET_TRANSPARENT: u32 = 0;
const NFT_SOCKET_MARK: u32 = 1;
const NFT_SOCKET_WILDCARD: u32 = 2;
const NFT_SOCKET_CGROUPV2: u32 = 3;

/// Socket key loaded by an nftables `socket` expression
/// (`enum nft_socket_keys`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfSocketKey {
    /// Transparent socket option (`NFT_SOCKET_TRANSPARENT`).
    Transparent,
    /// Socket mark (`NFT_SOCKET_MARK`).
    Mark,
    /// Zero-bound wildcard socket (`NFT_SOCKET_WILDCARD`).
    Wildcard,
    /// cgroups v2 socket (`NFT_SOCKET_CGROUPV2`).
    CgroupV2,
    /// Unknown or unsupported key.
    Other(u32),
}

impl From<NfSocketKey> for u32 {
    fn from(value: NfSocketKey) -> Self {
        match value {
            NfSocketKey::Transparent => NFT_SOCKET_TRANSPARENT,
            NfSocketKey::Mark => NFT_SOCKET_MARK,
            NfSocketKey::Wildcard => NFT_SOCKET_WILDCARD,
            NfSocketKey::CgroupV2 => NFT_SOCKET_CGROUPV2,
            NfSocketKey::Other(value) => value,
        }
    }
}

impl From<u32> for NfSocketKey {
    fn from(value: u32) -> Self {
        match value {
            NFT_SOCKET_TRANSPARENT => Self::Transparent,
            NFT_SOCKET_MARK => Self::Mark,
            NFT_SOCKET_WILDCARD => Self::Wildcard,
            NFT_SOCKET_CGROUPV2 => Self::CgroupV2,
            value => Self::Other(value),
        }
    }
}

/// Attribute of an nftables `socket` expression (`NFTA_SOCKET_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfSocketAttribute {
    /// Unspecified attribute (`NFTA_SOCKET_UNSPEC`).
    Unspecified,
    /// Socket key (`NFTA_SOCKET_KEY`).
    Key(NfSocketKey),
    /// Destination register (`NFTA_SOCKET_DREG`).
    DestinationRegister(NfRegister),
    /// cgroups v2 ancestor level (`NFTA_SOCKET_LEVEL`).
    Level(u32),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfSocketAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_SOCKET_UNSPEC,
            Self::Key(_) => NFTA_SOCKET_KEY,
            Self::DestinationRegister(_) => NFTA_SOCKET_DREG,
            Self::Level(_) => NFTA_SOCKET_LEVEL,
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
            Self::Level(level) => append_u32_be(out, *level),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfSocketAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_SOCKET_UNSPEC => {
                validate_empty_payload(payload, "NFTA_SOCKET_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_SOCKET_KEY => Self::Key(
                parse_u32_be(payload)
                    .context("invalid NFTA_SOCKET_KEY value")?
                    .into(),
            ),
            NFTA_SOCKET_DREG => Self::DestinationRegister(
                parse_u32_be(payload)
                    .context("invalid NFTA_SOCKET_DREG value")?
                    .into(),
            ),
            NFTA_SOCKET_LEVEL => Self::Level(
                parse_u32_be(payload)
                    .context("invalid NFTA_SOCKET_LEVEL value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
