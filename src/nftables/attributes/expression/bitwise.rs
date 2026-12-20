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

const NFTA_BITWISE_UNSPEC: u16 = 0;
const NFTA_BITWISE_SREG: u16 = 1;
const NFTA_BITWISE_DREG: u16 = 2;
const NFTA_BITWISE_LEN: u16 = 3;
const NFTA_BITWISE_MASK: u16 = 4;
const NFTA_BITWISE_XOR: u16 = 5;
const NFTA_BITWISE_OP: u16 = 6;
const NFTA_BITWISE_DATA: u16 = 7;
const NFTA_BITWISE_SREG2: u16 = 8;

// Defined in Linux kernel: include/uapi/linux/netfilter/nf_tables.h
const NFT_BITWISE_MASK_XOR: u32 = 0;
const NFT_BITWISE_LSHIFT: u32 = 1;
const NFT_BITWISE_RSHIFT: u32 = 2;
const NFT_BITWISE_AND: u32 = 3;
const NFT_BITWISE_OR: u32 = 4;
const NFT_BITWISE_XOR: u32 = 5;

/// Operation of an nftables `bitwise` expression (`enum nft_bitwise_ops`).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfBitwiseOp {
    /// Mask-and-XOR operation (`NFT_BITWISE_MASK_XOR`, also
    /// `NFT_BITWISE_BOOL`).
    MaskXor,
    /// Left shift (`NFT_BITWISE_LSHIFT`).
    LeftShift,
    /// Right shift (`NFT_BITWISE_RSHIFT`).
    RightShift,
    /// Boolean AND (`NFT_BITWISE_AND`).
    And,
    /// Boolean OR (`NFT_BITWISE_OR`).
    Or,
    /// Boolean XOR (`NFT_BITWISE_XOR`).
    Xor,
    /// Unknown or unsupported bitwise operation.
    Other(u32),
}

impl From<NfBitwiseOp> for u32 {
    fn from(op: NfBitwiseOp) -> Self {
        match op {
            NfBitwiseOp::MaskXor => NFT_BITWISE_MASK_XOR,
            NfBitwiseOp::LeftShift => NFT_BITWISE_LSHIFT,
            NfBitwiseOp::RightShift => NFT_BITWISE_RSHIFT,
            NfBitwiseOp::And => NFT_BITWISE_AND,
            NfBitwiseOp::Or => NFT_BITWISE_OR,
            NfBitwiseOp::Xor => NFT_BITWISE_XOR,
            NfBitwiseOp::Other(op) => op,
        }
    }
}

impl From<u32> for NfBitwiseOp {
    fn from(op: u32) -> Self {
        match op {
            NFT_BITWISE_MASK_XOR => Self::MaskXor,
            NFT_BITWISE_LSHIFT => Self::LeftShift,
            NFT_BITWISE_RSHIFT => Self::RightShift,
            NFT_BITWISE_AND => Self::And,
            NFT_BITWISE_OR => Self::Or,
            NFT_BITWISE_XOR => Self::Xor,
            op => Self::Other(op),
        }
    }
}

/// Attribute of an nftables `bitwise` expression (`NFTA_BITWISE_*`).
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfBitwise {
    /// Unspecified attribute (`NFTA_BITWISE_UNSPEC`).
    Unspecified,
    /// Source register (`NFTA_BITWISE_SREG`).
    SourceRegister(NfRegister),
    /// Destination register (`NFTA_BITWISE_DREG`).
    DestinationRegister(NfRegister),
    /// Data length in bytes (`NFTA_BITWISE_LEN`).
    Length(u32),
    /// Bitmask (`NFTA_BITWISE_MASK`).
    Mask(NfNla<NfDataAttribute>),
    /// XOR value (`NFTA_BITWISE_XOR`).
    Xor(NfNla<NfDataAttribute>),
    /// Operation (`NFTA_BITWISE_OP`).
    Op(NfBitwiseOp),
    /// Argument for non-boolean operations
    Data(NfNla<NfDataAttribute>),
    /// Second source register (`NFTA_BITWISE_SREG2`).
    SourceRegister2(NfRegister),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfBitwise {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_BITWISE_UNSPEC,
            Self::SourceRegister(_) => NFTA_BITWISE_SREG,
            Self::DestinationRegister(_) => NFTA_BITWISE_DREG,
            Self::Length(_) => NFTA_BITWISE_LEN,
            Self::Mask(_) => NFTA_BITWISE_MASK | NLA_F_NESTED,
            Self::Xor(_) => NFTA_BITWISE_XOR | NLA_F_NESTED,
            Self::Op(_) => NFTA_BITWISE_OP,
            Self::Data(_) => NFTA_BITWISE_DATA | NLA_F_NESTED,
            Self::SourceRegister2(_) => NFTA_BITWISE_SREG2,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::SourceRegister(reg)
            | Self::DestinationRegister(reg)
            | Self::SourceRegister2(reg) => append_u32_be(out, (*reg).into()),
            Self::Mask(data) | Self::Xor(data) | Self::Data(data) => {
                data.emit_nested(out)?
            }
            Self::Length(nr) => append_u32_be(out, *nr),
            Self::Op(op) => append_u32_be(out, (*op).into()),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfBitwise {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_BITWISE_UNSPEC => {
                validate_empty_payload(payload, "NFTA_BITWISE_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_BITWISE_SREG => Self::SourceRegister(
                parse_u32_be(payload)
                    .context("invalid NFTA_BITWISE_SREG value")?
                    .into(),
            ),
            NFTA_BITWISE_DREG => Self::DestinationRegister(
                parse_u32_be(payload)
                    .context("invalid NFTA_BITWISE_DREG value")?
                    .into(),
            ),
            NFTA_BITWISE_LEN => Self::Length(
                parse_u32_be(payload)
                    .context("invalid NFTA_BITWISE_LEN value")?,
            ),
            NFTA_BITWISE_MASK => {
                let data = NlaBuffer::new(payload)?;
                Self::Mask(NfNla::with_raw_kind(
                    data.kind(),
                    NfDataAttribute::parse(&data).context(format!(
                        "invalid NFTA_BITWISE_MASK {:?}",
                        payload
                    ))?,
                ))
            }
            NFTA_BITWISE_XOR => {
                let data = NlaBuffer::new(payload)?;
                Self::Xor(NfNla::with_raw_kind(
                    data.kind(),
                    NfDataAttribute::parse(&data).context(format!(
                        "invalid NFTA_BITWISE_XOR {:?}",
                        payload
                    ))?,
                ))
            }
            NFTA_BITWISE_OP => Self::Op(
                parse_u32_be(payload)
                    .context("invalid NFTA_BITWISE_OP value")?
                    .into(),
            ),
            NFTA_BITWISE_DATA => {
                let data = NlaBuffer::new(payload)?;
                Self::Data(NfNla::with_raw_kind(
                    data.kind(),
                    NfDataAttribute::parse(&data).context(format!(
                        "invalid NFTA_BITWISE_DATA {:?}",
                        payload
                    ))?,
                ))
            }
            NFTA_BITWISE_SREG2 => Self::SourceRegister2(
                parse_u32_be(payload)
                    .context("invalid NFTA_BITWISE_SREG2 value")?
                    .into(),
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{Emitable, Parseable};

    use crate::nftables::attributes::NfDataAttribute;
    use crate::{NfNla, NfNlaList};

    use super::{
        NfBitwise, NFTA_BITWISE_DATA, NFTA_BITWISE_MASK, NFTA_BITWISE_XOR,
    };

    #[test]
    fn data_attributes_preserve_inner_raw_nested_flag() {
        for outer_kind in
            [NFTA_BITWISE_MASK, NFTA_BITWISE_XOR, NFTA_BITWISE_DATA]
        {
            for inner_kind in [0x0002u16, 0x8002] {
                let raw = [
                    0x08,
                    0x00,
                    outer_kind as u8,
                    ((outer_kind | 0x8000) >> 8) as u8,
                    0x04,
                    0x00,
                    inner_kind as u8,
                    (inner_kind >> 8) as u8,
                ];
                let data = NfNla::with_raw_kind(
                    inner_kind,
                    NfDataAttribute::Verdict(NfNlaList::default()),
                );
                let value = match outer_kind {
                    NFTA_BITWISE_MASK => NfBitwise::Mask(data),
                    NFTA_BITWISE_XOR => NfBitwise::Xor(data),
                    _ => NfBitwise::Data(data),
                };
                let expected = NfNlaList::with_raw_kinds(
                    vec![value],
                    vec![outer_kind | 0x8000],
                )
                .unwrap();

                let parsed = NfNlaList::<NfBitwise>::parse(&raw).unwrap();
                assert_eq!(parsed, expected);

                let mut emitted = Vec::new();
                expected.emit(&mut emitted).unwrap();
                assert_eq!(emitted, raw);
            }
        }
    }
}
