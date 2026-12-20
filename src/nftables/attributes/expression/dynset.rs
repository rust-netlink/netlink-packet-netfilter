// SPDX-License-Identifier: MIT

use bitflags::bitflags;
use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_bytes, append_u32_be, append_u64_be, parse_string, parse_u32_be,
    parse_u64_be, DecodeError, DefaultNla, Emitable as _, ErrorContext as _,
    Nla, NlaBuffer, Parseable, NLA_F_NESTED,
};

use crate::nftables::attributes::expression::NfRegister;
use crate::nftables::attributes::list::VecListAttribute;
use crate::nftables::attributes::{
    NfExpression, NfExpressionAttribute, NfListAttribute,
};
use crate::nlas::validate_empty_payload;
use crate::NfNlaList;
use netlink_packet_core::EncodeError;

const NFTA_DYNSET_UNSPEC: u16 = 0;
const NFTA_DYNSET_SET_NAME: u16 = 1;
const NFTA_DYNSET_SET_ID: u16 = 2;
const NFTA_DYNSET_OP: u16 = 3;
const NFTA_DYNSET_SREG_KEY: u16 = 4;
const NFTA_DYNSET_SREG_DATA: u16 = 5;
const NFTA_DYNSET_TIMEOUT: u16 = 6;
const NFTA_DYNSET_EXPR: u16 = 7;
const NFTA_DYNSET_FLAGS: u16 = 9;
const NFTA_DYNSET_EXPRESSIONS: u16 = 10;

const NFT_DYNSET_OP_ADD: u32 = 0;
const NFT_DYNSET_OP_UPDATE: u32 = 1;
const NFT_DYNSET_OP_DELETE: u32 = 2;

const NFT_DYNSET_F_INV: u32 = 1 << 0;
const NFT_DYNSET_F_EXPR: u32 = 1 << 1;

/// Operation of an nftables `dynset` expression (`enum nft_dynset_ops`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfDynsetOp {
    /// Add an element (`NFT_DYNSET_OP_ADD`).
    Add,
    /// Update an element (`NFT_DYNSET_OP_UPDATE`).
    Update,
    /// Delete an element (`NFT_DYNSET_OP_DELETE`).
    Delete,
    /// Unknown or unsupported operation.
    Other(u32),
}

impl From<NfDynsetOp> for u32 {
    fn from(value: NfDynsetOp) -> Self {
        match value {
            NfDynsetOp::Add => NFT_DYNSET_OP_ADD,
            NfDynsetOp::Update => NFT_DYNSET_OP_UPDATE,
            NfDynsetOp::Delete => NFT_DYNSET_OP_DELETE,
            NfDynsetOp::Other(value) => value,
        }
    }
}

impl From<u32> for NfDynsetOp {
    fn from(value: u32) -> Self {
        match value {
            NFT_DYNSET_OP_ADD => Self::Add,
            NFT_DYNSET_OP_UPDATE => Self::Update,
            NFT_DYNSET_OP_DELETE => Self::Delete,
            value => Self::Other(value),
        }
    }
}

bitflags! {
    /// Flags of an nftables `dynset` expression (`enum nft_dynset_flags`).
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    #[non_exhaustive]
    pub struct NfDynsetFlags: u32 {
        /// Invert the operation (`NFT_DYNSET_F_INV`).
        const Invert = NFT_DYNSET_F_INV;
        /// The set has attached expressions (`NFT_DYNSET_F_EXPR`).
        const Expression = NFT_DYNSET_F_EXPR;
        const _ = !0;
    }
}

/// Attribute of an nftables `dynset` expression (`NFTA_DYNSET_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfDynsetAttribute {
    /// Unspecified attribute (`NFTA_DYNSET_UNSPEC`).
    Unspecified,
    /// Set name (`NFTA_DYNSET_SET_NAME`).
    SetName(String),
    /// Transaction-local set ID (`NFTA_DYNSET_SET_ID`).
    SetId(u32),
    /// Set operation (`NFTA_DYNSET_OP`).
    Op(NfDynsetOp),
    /// Source register containing the key (`NFTA_DYNSET_SREG_KEY`).
    KeySourceRegister(NfRegister),
    /// Source register containing the data (`NFTA_DYNSET_SREG_DATA`).
    DataSourceRegister(NfRegister),
    /// Timeout for the new element in milliseconds (`NFTA_DYNSET_TIMEOUT`).
    Timeout(u64),
    /// Single attached expression (`NFTA_DYNSET_EXPR`).
    Expression(NfExpression),
    /// Multiple attached expressions (`NFTA_DYNSET_EXPRESSIONS`).
    ListExpressions(NfNlaList<NfListAttribute<NfExpressionAttribute>>),
    /// Dynset flags (`NFTA_DYNSET_FLAGS`).
    Flags(NfDynsetFlags),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfDynsetAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_DYNSET_UNSPEC,
            Self::SetName(_) => NFTA_DYNSET_SET_NAME,
            Self::SetId(_) => NFTA_DYNSET_SET_ID,
            Self::Op(_) => NFTA_DYNSET_OP,
            Self::KeySourceRegister(_) => NFTA_DYNSET_SREG_KEY,
            Self::DataSourceRegister(_) => NFTA_DYNSET_SREG_DATA,
            Self::Timeout(_) => NFTA_DYNSET_TIMEOUT,
            Self::Expression(_) => NFTA_DYNSET_EXPR | NLA_F_NESTED,
            Self::ListExpressions(_) => NFTA_DYNSET_EXPRESSIONS | NLA_F_NESTED,
            Self::Flags(_) => NFTA_DYNSET_FLAGS,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::SetName(name) => {
                append_bytes(out, name.as_bytes());
                out.push(0);
            }
            Self::SetId(value) => append_u32_be(out, *value),
            Self::Op(value) => append_u32_be(out, (*value).into()),
            Self::KeySourceRegister(register)
            | Self::DataSourceRegister(register) => {
                append_u32_be(out, (*register).into())
            }
            Self::Timeout(value) => append_u64_be(out, *value),
            Self::Expression(expression) => expression.emit_nested(out)?,
            Self::ListExpressions(expressions) => {
                expressions.emit_nested(out)?
            }
            Self::Flags(flags) => append_u32_be(out, flags.bits()),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfDynsetAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_DYNSET_UNSPEC => {
                validate_empty_payload(payload, "NFTA_DYNSET_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_DYNSET_SET_NAME => Self::SetName(
                parse_string(payload)
                    .context("invalid NFTA_DYNSET_SET_NAME value")?,
            ),
            NFTA_DYNSET_SET_ID => Self::SetId(
                parse_u32_be(payload)
                    .context("invalid NFTA_DYNSET_SET_ID value")?,
            ),
            NFTA_DYNSET_OP => Self::Op(
                parse_u32_be(payload)
                    .context("invalid NFTA_DYNSET_OP value")?
                    .into(),
            ),
            NFTA_DYNSET_SREG_KEY => Self::KeySourceRegister(
                parse_u32_be(payload)
                    .context("invalid NFTA_DYNSET_SREG_KEY value")?
                    .into(),
            ),
            NFTA_DYNSET_SREG_DATA => Self::DataSourceRegister(
                parse_u32_be(payload)
                    .context("invalid NFTA_DYNSET_SREG_DATA value")?
                    .into(),
            ),
            NFTA_DYNSET_TIMEOUT => Self::Timeout(
                parse_u64_be(payload)
                    .context("invalid NFTA_DYNSET_TIMEOUT value")?,
            ),
            NFTA_DYNSET_EXPR => Self::Expression(
                NfExpression::parse(payload)
                    .context("invalid NFTA_DYNSET_EXPR value")?,
            ),
            NFTA_DYNSET_EXPRESSIONS => Self::ListExpressions(
                VecListAttribute::parse(payload)
                    .context("invalid NFTA_DYNSET_EXPRESSIONS value")?
                    .0,
            ),
            NFTA_DYNSET_FLAGS => Self::Flags(NfDynsetFlags::from_bits_retain(
                parse_u32_be(payload)
                    .context("invalid NFTA_DYNSET_FLAGS value")?,
            )),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
