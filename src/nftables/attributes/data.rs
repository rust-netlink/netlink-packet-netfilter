// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use std::fmt::Debug;

use netlink_packet_core::{
    DecodeError, DefaultNla, Emitable as _, ErrorContext, Nla, NlaBuffer,
    Parseable, NLA_F_NESTED,
};

use crate::nftables::attributes::NfVerdictAttribute;
use netlink_packet_core::{append_bytes, EncodeError};

use crate::nlas::validate_empty_payload;
use crate::NfNlaList;

const NFTA_DATA_UNSPEC: u16 = 0;
const NFTA_DATA_VALUE: u16 = 1;
const NFTA_DATA_VERDICT: u16 = 2;

/// nftables expression data attribute (`NFTA_DATA_*`).
///
/// When this value is nested inside another typed attribute, wrap it in
/// [`NfNla`](crate::NfNla) so the inner attribute's complete raw type word is
/// preserved. Kernel replies may omit `NLA_F_NESTED` on verdict data.
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfDataAttribute {
    /// Unspecified data (`NFTA_DATA_UNSPEC`).
    Unspecified,
    /// Generic data.
    Value(Vec<u8>),
    /// Verdict data (`NFTA_DATA_VERDICT`).
    Verdict(NfNlaList<NfVerdictAttribute>),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfDataAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_DATA_UNSPEC,
            Self::Value(_) => NFTA_DATA_VALUE,
            Self::Verdict(_) => NFTA_DATA_VERDICT | NLA_F_NESTED,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Value(bytes) => append_bytes(out, bytes),
            Self::Verdict(attr) => attr.emit_nested(out)?,
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfDataAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_DATA_UNSPEC => {
                validate_empty_payload(payload, "NFTA_DATA_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_DATA_VALUE => Self::Value(payload.to_vec()),
            NFTA_DATA_VERDICT => Self::Verdict(
                NfNlaList::parse(payload)
                    .context("invalid NFTA_DATA_VERDICT")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{Emitable, Parseable};

    use crate::NfNlaList;

    use super::{NfDataAttribute, NFTA_DATA_VERDICT};

    #[test]
    fn nested_attribute_emit_matches_raw_kind() {
        for raw in [[0x04, 0x00, 0x02, 0x00], [0x04, 0x00, 0x02, 0x80]] {
            let raw_kind = u16::from_le_bytes([raw[2], raw[3]]);
            assert_eq!(raw_kind & 0x7fff, NFTA_DATA_VERDICT);
            let expected = NfNlaList::with_raw_kinds(
                vec![NfDataAttribute::Verdict(NfNlaList::default())],
                vec![raw_kind],
            )
            .unwrap();

            let parsed = NfNlaList::<NfDataAttribute>::parse(&raw).unwrap();
            assert_eq!(parsed, expected);

            let mut emitted = Vec::new();
            expected.emit(&mut emitted).unwrap();
            assert_eq!(emitted, raw);
        }
    }
}
