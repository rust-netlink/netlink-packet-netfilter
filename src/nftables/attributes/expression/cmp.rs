// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_u32_be, parse_u32_be, DecodeError, DefaultNla, ErrorContext as _,
    Nla, NlaBuffer, Parseable, NLA_F_NESTED,
};

use crate::nftables::attributes::{expression::NfRegister, NfDataAttribute};
use crate::NfNla;
use netlink_packet_core::EncodeError;

use crate::nlas::validate_empty_payload;

/**
 * enum nft_cmp_ops - nf_tables relational operator
 *
 * @NFT_CMP_EQ: equal
 * @NFT_CMP_NEQ: not equal
 * @NFT_CMP_LT: less than
 * @NFT_CMP_LTE: less than or equal to
 * @NFT_CMP_GT: greater than
 * @NFT_CMP_GTE: greater than or equal to
 */
const NFT_CMP_EQ: u32 = 0;
const NFT_CMP_NEQ: u32 = 1;
const NFT_CMP_LT: u32 = 2;
const NFT_CMP_LTE: u32 = 3;
const NFT_CMP_GT: u32 = 4;
const NFT_CMP_GTE: u32 = 5;

/// Relational operator for an nftables `cmp` expression (`NFT_CMP_*`).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfOperator {
    /// Equal (`NFT_CMP_EQ`).
    Equal,
    /// Not equal (`NFT_CMP_NEQ`).
    NotEqual,
    /// Less than (`NFT_CMP_LT`).
    LessThan,
    /// Less than or equal (`NFT_CMP_LTE`).
    LessThanEqual,
    /// Greater than (`NFT_CMP_GT`).
    GreaterThan,
    /// Greater than or equal (`NFT_CMP_GTE`).
    GreaterThanEqual,
    /// Unknown or unsupported operator.
    Other(u32),
}

impl From<NfOperator> for u32 {
    fn from(op: NfOperator) -> Self {
        match op {
            NfOperator::Equal => NFT_CMP_EQ,
            NfOperator::NotEqual => NFT_CMP_NEQ,
            NfOperator::LessThan => NFT_CMP_LT,
            NfOperator::LessThanEqual => NFT_CMP_LTE,
            NfOperator::GreaterThan => NFT_CMP_GT,
            NfOperator::GreaterThanEqual => NFT_CMP_GTE,
            NfOperator::Other(op_num) => op_num,
        }
    }
}

impl From<u32> for NfOperator {
    fn from(op_num: u32) -> Self {
        match op_num {
            NFT_CMP_EQ => NfOperator::Equal,
            NFT_CMP_NEQ => NfOperator::NotEqual,
            NFT_CMP_LT => NfOperator::LessThan,
            NFT_CMP_LTE => NfOperator::LessThanEqual,
            NFT_CMP_GT => NfOperator::GreaterThan,
            NFT_CMP_GTE => NfOperator::GreaterThanEqual,
            op_num => NfOperator::Other(op_num),
        }
    }
}

const NFTA_CMP_UNSPEC: u16 = 0;
const NFTA_CMP_SREG: u16 = 1;
const NFTA_CMP_OP: u16 = 2;
const NFTA_CMP_DATA: u16 = 3;

/// Attribute of an nftables `cmp` expression (`NFTA_CMP_*`).
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfCmp {
    /// Unspecified attribute (`NFTA_CMP_UNSPEC`).
    Unspecified,
    /// Source register (`NFTA_CMP_SREG`).
    SourceRegister(NfRegister),
    /// Comparison operation.
    Op(NfOperator),
    /// Data to compare against.
    Data(NfNla<NfDataAttribute>),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfCmp {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_CMP_UNSPEC,
            Self::SourceRegister(_) => NFTA_CMP_SREG,
            Self::Op(_) => NFTA_CMP_OP,
            Self::Data(_) => NFTA_CMP_DATA | NLA_F_NESTED,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::SourceRegister(reg) => append_u32_be(out, (*reg).into()),
            Self::Op(value) => append_u32_be(out, (*value).into()),
            Self::Data(data) => data.emit_nested(out)?,
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfCmp {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_CMP_UNSPEC => {
                validate_empty_payload(payload, "NFTA_CMP_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_CMP_SREG => Self::SourceRegister(
                parse_u32_be(payload)
                    .context("invalid NFTA_CMP_SREG value")?
                    .into(),
            ),
            NFTA_CMP_OP => Self::Op(
                parse_u32_be(payload)
                    .context("invalid NFTA_CMP_OP value")?
                    .into(),
            ),
            NFTA_CMP_DATA => {
                let data = NlaBuffer::new(payload)?;
                Self::Data(NfNla::with_raw_kind(
                    data.kind(),
                    NfDataAttribute::parse(&data).context(format!(
                        "invalid NFTA_CMP_DATA {:?}",
                        payload
                    ))?,
                ))
            }
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{Emitable, Parseable};

    use crate::nftables::attributes::NfDataAttribute;
    use crate::{NfNla, NfNlaList};

    use super::{NfCmp, NFTA_CMP_DATA};

    #[test]
    fn data_preserves_inner_raw_nested_flag() {
        for inner_kind in [0x0002u16, 0x8002] {
            let raw = [
                0x08,
                0x00,
                0x03,
                0x80,
                0x04,
                0x00,
                inner_kind as u8,
                (inner_kind >> 8) as u8,
            ];
            let expected = NfNlaList::with_raw_kinds(
                vec![NfCmp::Data(NfNla::with_raw_kind(
                    inner_kind,
                    NfDataAttribute::Verdict(NfNlaList::default()),
                ))],
                vec![NFTA_CMP_DATA | 0x8000],
            )
            .unwrap();

            let parsed = NfNlaList::<NfCmp>::parse(&raw).unwrap();
            assert_eq!(parsed, expected);

            let mut emitted = Vec::new();
            expected.emit(&mut emitted).unwrap();
            assert_eq!(emitted, raw);
        }
    }
}
