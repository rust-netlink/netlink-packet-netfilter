// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_bytes, append_u32_be, parse_string, parse_u32_be, DecodeError,
    DefaultNla, ErrorContext as _, Nla, NlaBuffer, Parseable,
};

use crate::nftables::attributes::expression::NfRegister;
use crate::nlas::validate_empty_payload;
use netlink_packet_core::EncodeError;

const NFTA_HASH_UNSPEC: u16 = 0;
const NFTA_HASH_SREG: u16 = 1;
const NFTA_HASH_DREG: u16 = 2;
const NFTA_HASH_LEN: u16 = 3;
const NFTA_HASH_MODULUS: u16 = 4;
const NFTA_HASH_SEED: u16 = 5;
const NFTA_HASH_OFFSET: u16 = 6;
const NFTA_HASH_TYPE: u16 = 7;
const NFTA_HASH_SET_NAME: u16 = 8;
const NFTA_HASH_SET_ID: u16 = 9;

const NFT_HASH_JENKINS: u32 = 0;
const NFT_HASH_SYM: u32 = 1;

/// Hash operation of an nftables `hash` expression
/// (`enum nft_hash_types`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfHashType {
    /// Jenkins hash (`NFT_HASH_JENKINS`).
    Jenkins,
    /// Symmetric hash (`NFT_HASH_SYM`).
    Symmetric,
    /// Unknown or unsupported hash operation.
    Other(u32),
}

impl From<NfHashType> for u32 {
    fn from(value: NfHashType) -> Self {
        match value {
            NfHashType::Jenkins => NFT_HASH_JENKINS,
            NfHashType::Symmetric => NFT_HASH_SYM,
            NfHashType::Other(value) => value,
        }
    }
}

impl From<u32> for NfHashType {
    fn from(value: u32) -> Self {
        match value {
            NFT_HASH_JENKINS => Self::Jenkins,
            NFT_HASH_SYM => Self::Symmetric,
            value => Self::Other(value),
        }
    }
}

/// Attribute of an nftables `hash` expression (`NFTA_HASH_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfHashAttribute {
    /// Unspecified attribute (`NFTA_HASH_UNSPEC`).
    Unspecified,
    /// Source register (`NFTA_HASH_SREG`).
    SourceRegister(NfRegister),
    /// Destination register (`NFTA_HASH_DREG`).
    DestinationRegister(NfRegister),
    /// Source data length (`NFTA_HASH_LEN`).
    Length(u32),
    /// Hash modulus (`NFTA_HASH_MODULUS`).
    Modulus(u32),
    /// Hash seed (`NFTA_HASH_SEED`).
    Seed(u32),
    /// Result offset (`NFTA_HASH_OFFSET`).
    Offset(u32),
    /// Hash operation (`NFTA_HASH_TYPE`).
    Type(NfHashType),
    /// Deprecated map name (`NFTA_HASH_SET_NAME`).
    SetName(String),
    /// Deprecated map ID (`NFTA_HASH_SET_ID`).
    SetId(u32),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfHashAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_HASH_UNSPEC,
            Self::SourceRegister(_) => NFTA_HASH_SREG,
            Self::DestinationRegister(_) => NFTA_HASH_DREG,
            Self::Length(_) => NFTA_HASH_LEN,
            Self::Modulus(_) => NFTA_HASH_MODULUS,
            Self::Seed(_) => NFTA_HASH_SEED,
            Self::Offset(_) => NFTA_HASH_OFFSET,
            Self::Type(_) => NFTA_HASH_TYPE,
            Self::SetName(_) => NFTA_HASH_SET_NAME,
            Self::SetId(_) => NFTA_HASH_SET_ID,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::SourceRegister(register)
            | Self::DestinationRegister(register) => {
                append_u32_be(out, (*register).into())
            }
            Self::Length(value)
            | Self::Modulus(value)
            | Self::Seed(value)
            | Self::Offset(value)
            | Self::SetId(value) => append_u32_be(out, *value),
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

impl<'a> Parseable<NlaBuffer<'a>> for NfHashAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_HASH_UNSPEC => {
                validate_empty_payload(payload, "NFTA_HASH_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_HASH_SREG => Self::SourceRegister(
                parse_u32_be(payload)
                    .context("invalid NFTA_HASH_SREG value")?
                    .into(),
            ),
            NFTA_HASH_DREG => Self::DestinationRegister(
                parse_u32_be(payload)
                    .context("invalid NFTA_HASH_DREG value")?
                    .into(),
            ),
            NFTA_HASH_LEN => Self::Length(
                parse_u32_be(payload).context("invalid NFTA_HASH_LEN value")?,
            ),
            NFTA_HASH_MODULUS => Self::Modulus(
                parse_u32_be(payload)
                    .context("invalid NFTA_HASH_MODULUS value")?,
            ),
            NFTA_HASH_SEED => Self::Seed(
                parse_u32_be(payload)
                    .context("invalid NFTA_HASH_SEED value")?,
            ),
            NFTA_HASH_OFFSET => Self::Offset(
                parse_u32_be(payload)
                    .context("invalid NFTA_HASH_OFFSET value")?,
            ),
            NFTA_HASH_TYPE => Self::Type(
                parse_u32_be(payload)
                    .context("invalid NFTA_HASH_TYPE value")?
                    .into(),
            ),
            NFTA_HASH_SET_NAME => Self::SetName(
                parse_string(payload)
                    .context("invalid NFTA_HASH_SET_NAME value")?,
            ),
            NFTA_HASH_SET_ID => Self::SetId(
                parse_u32_be(payload)
                    .context("invalid NFTA_HASH_SET_ID value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
