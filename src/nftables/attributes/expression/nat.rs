// SPDX-License-Identifier: MIT

use bitflags::bitflags;
use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_u32_be, parse_u32_be, DecodeError, DefaultNla, ErrorContext as _,
    Nla, NlaBuffer, Parseable,
};

use crate::nftables::attributes::expression::NfRegister;
use crate::nlas::parse_nfproto_u32;
use crate::nlas::validate_empty_payload;
use crate::NfProtoFamily;
use netlink_packet_core::EncodeError;

const NFTA_NAT_UNSPEC: u16 = 0;
const NFTA_NAT_TYPE: u16 = 1;
const NFTA_NAT_FAMILY: u16 = 2;
const NFTA_NAT_REG_ADDR_MIN: u16 = 3;
const NFTA_NAT_REG_ADDR_MAX: u16 = 4;
const NFTA_NAT_REG_PROTO_MIN: u16 = 5;
const NFTA_NAT_REG_PROTO_MAX: u16 = 6;
const NFTA_NAT_FLAGS: u16 = 7;

const NFTA_MASQ_UNSPEC: u16 = 0;
const NFTA_MASQ_FLAGS: u16 = 1;
const NFTA_MASQ_REG_PROTO_MIN: u16 = 2;
const NFTA_MASQ_REG_PROTO_MAX: u16 = 3;

const NFTA_REDIR_UNSPEC: u16 = 0;
const NFTA_REDIR_REG_PROTO_MIN: u16 = 1;
const NFTA_REDIR_REG_PROTO_MAX: u16 = 2;
const NFTA_REDIR_FLAGS: u16 = 3;

const NFT_NAT_SNAT: u32 = 0;
const NFT_NAT_DNAT: u32 = 1;

const NF_NAT_RANGE_MAP_IPS: u32 = 1 << 0;
const NF_NAT_RANGE_PROTO_SPECIFIED: u32 = 1 << 1;
const NF_NAT_RANGE_PROTO_RANDOM: u32 = 1 << 2;
const NF_NAT_RANGE_PERSISTENT: u32 = 1 << 3;
const NF_NAT_RANGE_PROTO_RANDOM_FULLY: u32 = 1 << 4;
const NF_NAT_RANGE_PROTO_OFFSET: u32 = 1 << 5;
const NF_NAT_RANGE_NETMAP: u32 = 1 << 6;

/// NAT type of an nftables `nat` expression (`enum nft_nat_types`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfNatType {
    /// Source NAT (`NFT_NAT_SNAT`).
    Source,
    /// Destination NAT (`NFT_NAT_DNAT`).
    Destination,
    /// Unknown or unsupported NAT type.
    Other(u32),
}

impl From<NfNatType> for u32 {
    fn from(value: NfNatType) -> Self {
        match value {
            NfNatType::Source => NFT_NAT_SNAT,
            NfNatType::Destination => NFT_NAT_DNAT,
            NfNatType::Other(value) => value,
        }
    }
}

impl From<u32> for NfNatType {
    fn from(value: u32) -> Self {
        match value {
            NFT_NAT_SNAT => Self::Source,
            NFT_NAT_DNAT => Self::Destination,
            value => Self::Other(value),
        }
    }
}

bitflags! {
    /// NAT range flags (`NF_NAT_RANGE_*`) used by nftables NAT expressions.
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    #[non_exhaustive]
    pub struct NfNatFlags: u32 {
        /// Map IP addresses (`NF_NAT_RANGE_MAP_IPS`).
        const MapIps = NF_NAT_RANGE_MAP_IPS;
        /// A protocol range is specified (`NF_NAT_RANGE_PROTO_SPECIFIED`).
        const ProtocolSpecified = NF_NAT_RANGE_PROTO_SPECIFIED;
        /// Randomize the protocol range (`NF_NAT_RANGE_PROTO_RANDOM`).
        const Random = NF_NAT_RANGE_PROTO_RANDOM;
        /// Use a persistent mapping (`NF_NAT_RANGE_PERSISTENT`).
        const Persistent = NF_NAT_RANGE_PERSISTENT;
        /// Fully randomize the protocol range
        /// (`NF_NAT_RANGE_PROTO_RANDOM_FULLY`).
        const RandomFully = NF_NAT_RANGE_PROTO_RANDOM_FULLY;
        /// Use a protocol offset (`NF_NAT_RANGE_PROTO_OFFSET`).
        const ProtocolOffset = NF_NAT_RANGE_PROTO_OFFSET;
        /// Use a netmap mapping (`NF_NAT_RANGE_NETMAP`).
        const Netmap = NF_NAT_RANGE_NETMAP;
        const _ = !0;
    }
}

/// Attribute of an nftables `nat` expression (`NFTA_NAT_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfNatAttribute {
    /// Unspecified attribute (`NFTA_NAT_UNSPEC`).
    Unspecified,
    /// NAT type (`NFTA_NAT_TYPE`).
    Type(NfNatType),
    /// Address family (`NFTA_NAT_FAMILY`).
    Family(NfProtoFamily),
    /// Address range start register (`NFTA_NAT_REG_ADDR_MIN`).
    AddressMinRegister(NfRegister),
    /// Address range end register (`NFTA_NAT_REG_ADDR_MAX`).
    AddressMaxRegister(NfRegister),
    /// Protocol range start register (`NFTA_NAT_REG_PROTO_MIN`).
    ProtocolMinRegister(NfRegister),
    /// Protocol range end register (`NFTA_NAT_REG_PROTO_MAX`).
    ProtocolMaxRegister(NfRegister),
    /// NAT flags (`NFTA_NAT_FLAGS`).
    Flags(NfNatFlags),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfNatAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_NAT_UNSPEC,
            Self::Type(_) => NFTA_NAT_TYPE,
            Self::Family(_) => NFTA_NAT_FAMILY,
            Self::AddressMinRegister(_) => NFTA_NAT_REG_ADDR_MIN,
            Self::AddressMaxRegister(_) => NFTA_NAT_REG_ADDR_MAX,
            Self::ProtocolMinRegister(_) => NFTA_NAT_REG_PROTO_MIN,
            Self::ProtocolMaxRegister(_) => NFTA_NAT_REG_PROTO_MAX,
            Self::Flags(_) => NFTA_NAT_FLAGS,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Type(value) => append_u32_be(out, (*value).into()),
            Self::Family(family) => {
                append_u32_be(out, u32::from(u8::from(*family)))
            }
            Self::AddressMinRegister(register)
            | Self::AddressMaxRegister(register)
            | Self::ProtocolMinRegister(register)
            | Self::ProtocolMaxRegister(register) => {
                append_u32_be(out, (*register).into())
            }
            Self::Flags(flags) => append_u32_be(out, flags.bits()),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfNatAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_NAT_UNSPEC => {
                validate_empty_payload(payload, "NFTA_NAT_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_NAT_TYPE => Self::Type(
                parse_u32_be(payload)
                    .context("invalid NFTA_NAT_TYPE value")?
                    .into(),
            ),
            NFTA_NAT_FAMILY => {
                Self::Family(parse_nfproto_u32(payload, "NFTA_NAT_FAMILY")?)
            }
            NFTA_NAT_REG_ADDR_MIN => Self::AddressMinRegister(
                parse_u32_be(payload)
                    .context("invalid NFTA_NAT_REG_ADDR_MIN value")?
                    .into(),
            ),
            NFTA_NAT_REG_ADDR_MAX => Self::AddressMaxRegister(
                parse_u32_be(payload)
                    .context("invalid NFTA_NAT_REG_ADDR_MAX value")?
                    .into(),
            ),
            NFTA_NAT_REG_PROTO_MIN => Self::ProtocolMinRegister(
                parse_u32_be(payload)
                    .context("invalid NFTA_NAT_REG_PROTO_MIN value")?
                    .into(),
            ),
            NFTA_NAT_REG_PROTO_MAX => Self::ProtocolMaxRegister(
                parse_u32_be(payload)
                    .context("invalid NFTA_NAT_REG_PROTO_MAX value")?
                    .into(),
            ),
            NFTA_NAT_FLAGS => Self::Flags(NfNatFlags::from_bits_retain(
                parse_u32_be(payload)
                    .context("invalid NFTA_NAT_FLAGS value")?,
            )),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// Attribute of an nftables `masq` expression (`NFTA_MASQ_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfMasqAttribute {
    /// Unspecified attribute (`NFTA_MASQ_UNSPEC`).
    Unspecified,
    /// NAT flags (`NFTA_MASQ_FLAGS`).
    Flags(NfNatFlags),
    /// Protocol range start register (`NFTA_MASQ_REG_PROTO_MIN`).
    ProtocolMinRegister(NfRegister),
    /// Protocol range end register (`NFTA_MASQ_REG_PROTO_MAX`).
    ProtocolMaxRegister(NfRegister),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfMasqAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_MASQ_UNSPEC,
            Self::Flags(_) => NFTA_MASQ_FLAGS,
            Self::ProtocolMinRegister(_) => NFTA_MASQ_REG_PROTO_MIN,
            Self::ProtocolMaxRegister(_) => NFTA_MASQ_REG_PROTO_MAX,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Flags(flags) => append_u32_be(out, flags.bits()),
            Self::ProtocolMinRegister(register)
            | Self::ProtocolMaxRegister(register) => {
                append_u32_be(out, (*register).into())
            }
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfMasqAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_MASQ_UNSPEC => {
                validate_empty_payload(payload, "NFTA_MASQ_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_MASQ_FLAGS => Self::Flags(NfNatFlags::from_bits_retain(
                parse_u32_be(payload)
                    .context("invalid NFTA_MASQ_FLAGS value")?,
            )),
            NFTA_MASQ_REG_PROTO_MIN => Self::ProtocolMinRegister(
                parse_u32_be(payload)
                    .context("invalid NFTA_MASQ_REG_PROTO_MIN value")?
                    .into(),
            ),
            NFTA_MASQ_REG_PROTO_MAX => Self::ProtocolMaxRegister(
                parse_u32_be(payload)
                    .context("invalid NFTA_MASQ_REG_PROTO_MAX value")?
                    .into(),
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// Attribute of an nftables `redirect` expression (`NFTA_REDIR_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfRedirectAttribute {
    /// Unspecified attribute (`NFTA_REDIR_UNSPEC`).
    Unspecified,
    /// Protocol range start register (`NFTA_REDIR_REG_PROTO_MIN`).
    ProtocolMinRegister(NfRegister),
    /// Protocol range end register (`NFTA_REDIR_REG_PROTO_MAX`).
    ProtocolMaxRegister(NfRegister),
    /// NAT flags (`NFTA_REDIR_FLAGS`).
    Flags(NfNatFlags),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfRedirectAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_REDIR_UNSPEC,
            Self::ProtocolMinRegister(_) => NFTA_REDIR_REG_PROTO_MIN,
            Self::ProtocolMaxRegister(_) => NFTA_REDIR_REG_PROTO_MAX,
            Self::Flags(_) => NFTA_REDIR_FLAGS,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::ProtocolMinRegister(register)
            | Self::ProtocolMaxRegister(register) => {
                append_u32_be(out, (*register).into())
            }
            Self::Flags(flags) => append_u32_be(out, flags.bits()),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfRedirectAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_REDIR_UNSPEC => {
                validate_empty_payload(payload, "NFTA_REDIR_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_REDIR_REG_PROTO_MIN => Self::ProtocolMinRegister(
                parse_u32_be(payload)
                    .context("invalid NFTA_REDIR_REG_PROTO_MIN value")?
                    .into(),
            ),
            NFTA_REDIR_REG_PROTO_MAX => Self::ProtocolMaxRegister(
                parse_u32_be(payload)
                    .context("invalid NFTA_REDIR_REG_PROTO_MAX value")?
                    .into(),
            ),
            NFTA_REDIR_FLAGS => Self::Flags(NfNatFlags::from_bits_retain(
                parse_u32_be(payload)
                    .context("invalid NFTA_REDIR_FLAGS value")?,
            )),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
