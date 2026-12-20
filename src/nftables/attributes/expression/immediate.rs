// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_u32_be, parse_u32_be, DecodeError, DefaultNla, ErrorContext as _,
    Nla, NlaBuffer, Parseable, NLA_F_NESTED,
};

use crate::nftables::attributes::{expression::NfRegister, NfDataAttribute};
use netlink_packet_core::EncodeError;

use crate::nlas::validate_empty_payload;

const NFTA_IMMEDIATE_UNSPEC: u16 = 0;
const NFTA_IMMEDIATE_DREG: u16 = 1;
const NFTA_IMMEDIATE_DATA: u16 = 2;

/// Attribute of an nftables `immediate` expression
/// (`NFTA_IMMEDIATE_*`).
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfImmediate {
    /// Unspecified attribute (`NFTA_IMMEDIATE_UNSPEC`).
    Unspecified,
    /// Destination register (`NFTA_IMMEDIATE_DREG`).
    DestinationRegister(NfRegister),
    /// Data to load.
    Data(NfDataAttribute),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfImmediate {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_IMMEDIATE_UNSPEC,
            Self::DestinationRegister(_) => NFTA_IMMEDIATE_DREG,
            Self::Data(_) => NFTA_IMMEDIATE_DATA | NLA_F_NESTED,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::DestinationRegister(reg) => append_u32_be(out, (*reg).into()),
            Self::Data(data) => data.emit_nested(out)?,
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }

    fn is_nested(&self) -> bool {
        matches!(self, Self::Data(_)) || (self.kind() & NLA_F_NESTED) != 0
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfImmediate {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_IMMEDIATE_UNSPEC => {
                validate_empty_payload(payload, "NFTA_IMMEDIATE_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_IMMEDIATE_DREG => Self::DestinationRegister(
                parse_u32_be(payload)
                    .context("invalid NFTA_IMMEDIATE_DREG value")?
                    .into(),
            ),
            NFTA_IMMEDIATE_DATA => Self::Data(
                NfDataAttribute::parse(&NlaBuffer::new(payload)?).context(
                    format!("invalid NFTA_IMMEDIATE_DATA {:?}", payload),
                )?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
