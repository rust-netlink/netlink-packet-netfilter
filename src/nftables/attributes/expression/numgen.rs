// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_bytes, append_u32_be, parse_string, parse_u32_be, DecodeError,
    DefaultNla, ErrorContext as _, Nla, NlaBuffer, Parseable,
};

use crate::nftables::attributes::expression::NfRegister;
use crate::nlas::validate_empty_payload;
use netlink_packet_core::EncodeError;

const NFTA_NG_UNSPEC: u16 = 0;
const NFTA_NG_DREG: u16 = 1;
const NFTA_NG_MODULUS: u16 = 2;
const NFTA_NG_TYPE: u16 = 3;
const NFTA_NG_OFFSET: u16 = 4;
const NFTA_NG_SET_NAME: u16 = 5;
const NFTA_NG_SET_ID: u16 = 6;

const NFT_NG_INCREMENTAL: u32 = 0;
const NFT_NG_RANDOM: u32 = 1;

/// Generator type of an nftables `numgen` expression
/// (`enum nft_ng_types`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfNumgenType {
    /// Increment the number on each evaluation (`NFT_NG_INCREMENTAL`).
    Incremental,
    /// Generate a random number (`NFT_NG_RANDOM`).
    Random,
    /// Unknown or unsupported generator type.
    Other(u32),
}

impl From<NfNumgenType> for u32 {
    fn from(value: NfNumgenType) -> Self {
        match value {
            NfNumgenType::Incremental => NFT_NG_INCREMENTAL,
            NfNumgenType::Random => NFT_NG_RANDOM,
            NfNumgenType::Other(value) => value,
        }
    }
}

impl From<u32> for NfNumgenType {
    fn from(value: u32) -> Self {
        match value {
            NFT_NG_INCREMENTAL => Self::Incremental,
            NFT_NG_RANDOM => Self::Random,
            value => Self::Other(value),
        }
    }
}

/// Attribute of an nftables `numgen` expression (`NFTA_NG_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfNumgenAttribute {
    /// Unspecified attribute (`NFTA_NG_UNSPEC`).
    Unspecified,
    /// Destination register (`NFTA_NG_DREG`).
    DestinationRegister(NfRegister),
    /// Modulus (`NFTA_NG_MODULUS`).
    Modulus(u32),
    /// Generator type (`NFTA_NG_TYPE`).
    Type(NfNumgenType),
    /// Result offset (`NFTA_NG_OFFSET`).
    Offset(u32),
    /// Deprecated map name (`NFTA_NG_SET_NAME`).
    SetName(String),
    /// Deprecated map ID (`NFTA_NG_SET_ID`).
    SetId(u32),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfNumgenAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_NG_UNSPEC,
            Self::DestinationRegister(_) => NFTA_NG_DREG,
            Self::Modulus(_) => NFTA_NG_MODULUS,
            Self::Type(_) => NFTA_NG_TYPE,
            Self::Offset(_) => NFTA_NG_OFFSET,
            Self::SetName(_) => NFTA_NG_SET_NAME,
            Self::SetId(_) => NFTA_NG_SET_ID,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::DestinationRegister(register) => {
                append_u32_be(out, (*register).into())
            }
            Self::Modulus(value) | Self::Offset(value) | Self::SetId(value) => {
                append_u32_be(out, *value)
            }
            Self::Type(value) => append_u32_be(out, (*value).into()),
            Self::SetName(name) => {
                append_bytes(out, name.as_bytes());
                out.push(0);
            }
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfNumgenAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_NG_UNSPEC => {
                validate_empty_payload(payload, "NFTA_NG_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_NG_DREG => Self::DestinationRegister(
                parse_u32_be(payload)
                    .context("invalid NFTA_NG_DREG value")?
                    .into(),
            ),
            NFTA_NG_MODULUS => Self::Modulus(
                parse_u32_be(payload)
                    .context("invalid NFTA_NG_MODULUS value")?,
            ),
            NFTA_NG_TYPE => Self::Type(
                parse_u32_be(payload)
                    .context("invalid NFTA_NG_TYPE value")?
                    .into(),
            ),
            NFTA_NG_OFFSET => Self::Offset(
                parse_u32_be(payload)
                    .context("invalid NFTA_NG_OFFSET value")?,
            ),
            NFTA_NG_SET_NAME => Self::SetName(
                parse_string(payload)
                    .context("invalid NFTA_NG_SET_NAME value")?,
            ),
            NFTA_NG_SET_ID => Self::SetId(
                parse_u32_be(payload)
                    .context("invalid NFTA_NG_SET_ID value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
