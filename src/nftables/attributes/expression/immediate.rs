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
    Data(NfNla<NfDataAttribute>),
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
            NFTA_IMMEDIATE_DATA => {
                let data = NlaBuffer::new(payload)?;
                Self::Data(NfNla::with_raw_kind(
                    data.kind(),
                    NfDataAttribute::parse(&data).context(format!(
                        "invalid NFTA_IMMEDIATE_DATA {:?}",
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

    use super::{NfImmediate, NFTA_IMMEDIATE_DATA};

    #[test]
    fn data_preserves_inner_raw_nested_flag() {
        for inner_kind in [0x0002u16, 0x8002] {
            let raw = [
                0x08,
                0x00,
                0x02,
                0x80,
                0x04,
                0x00,
                inner_kind as u8,
                (inner_kind >> 8) as u8,
            ];
            let expected = NfNlaList::with_raw_kinds(
                vec![NfImmediate::Data(NfNla::with_raw_kind(
                    inner_kind,
                    NfDataAttribute::Verdict(NfNlaList::default()),
                ))],
                vec![NFTA_IMMEDIATE_DATA | 0x8000],
            )
            .unwrap();

            let parsed = NfNlaList::<NfImmediate>::parse(&raw).unwrap();
            assert_eq!(parsed, expected);

            let mut emitted = Vec::new();
            expected.emit(&mut emitted).unwrap();
            assert_eq!(emitted, raw);
        }
    }
}
