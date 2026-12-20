// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_u32_be, append_u64_be, parse_string, parse_u32_be, parse_u64_be,
    DecodeError, DefaultNla, Emitable, ErrorContext as _, Nla, NlaBuffer,
    Parseable, NLA_F_NESTED,
};

use crate::nftables::{
    attributes::{
        list::VecListAttribute, NfDataAttribute, NfExpression,
        NfExpressionAttribute, NfListAttribute,
    },
    set_element::NfSetElementFlags,
};
use crate::{NfNla, NfNlaList};
use netlink_packet_core::{append_bytes, EncodeError};

use crate::nlas::validate_empty_payload;

// Defined in Linux kernel: include/uapi/linux/netfilter/nf_tables.h
const NFTA_SET_ELEM_UNSPEC: u16 = 0;
const NFTA_SET_ELEM_KEY: u16 = 1;
const NFTA_SET_ELEM_DATA: u16 = 2;
const NFTA_SET_ELEM_FLAGS: u16 = 3;
const NFTA_SET_ELEM_TIMEOUT: u16 = 4;
const NFTA_SET_ELEM_EXPIRATION: u16 = 5;
const NFTA_SET_ELEM_USERDATA: u16 = 6;
const NFTA_SET_ELEM_EXPR: u16 = 7;
//const NFTA_SET_ELEM_PAD: u16 = 8;
const NFTA_SET_ELEM_OBJREF: u16 = 9;
const NFTA_SET_ELEM_KEY_END: u16 = 10;
const NFTA_SET_ELEM_EXPRESSIONS: u16 = 11;

/// nftables set element attribute (`NFTA_SET_ELEM_*`).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum NfSetElementAttribute {
    /// Unspecified attribute (`NFTA_SET_ELEM_UNSPEC`).
    Unspecified,
    /// Key value.
    Key(NfNla<NfDataAttribute>),
    /// Data value of mapping.
    Data(NfNla<NfDataAttribute>),
    /// Set element flags (`NFTA_SET_ELEM_FLAGS`).
    Flags(NfSetElementFlags),
    /// Timeout value in milliseconds.
    ///
    /// Zero means never times out.
    Timeout(u64),
    /// Remaining time until expiration in milliseconds
    /// (`NFTA_SET_ELEM_EXPIRATION`).
    Expiration(u64),
    /// User data attached to the element (`NFTA_SET_ELEM_USERDATA`).
    UserData(Vec<u8>),
    /// Element expression (`NFTA_SET_ELEM_EXPR`).
    Expression(NfExpression),
    /// Stateful object reference.
    ObjectReference(String),
    /// Closing key value for the element (`NFTA_SET_ELEM_KEY_END`).
    KeyEnd(NfNla<NfDataAttribute>),
    /// List of element expressions (`NFTA_SET_ELEM_EXPRESSIONS`).
    ListExpressions(NfNlaList<NfListAttribute<NfExpressionAttribute>>),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfSetElementAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_SET_ELEM_UNSPEC,
            Self::Key(_) => NFTA_SET_ELEM_KEY | NLA_F_NESTED,
            Self::Data(_) => NFTA_SET_ELEM_DATA | NLA_F_NESTED,
            Self::Flags(_) => NFTA_SET_ELEM_FLAGS,
            Self::Timeout(_) => NFTA_SET_ELEM_TIMEOUT,
            Self::Expiration(_) => NFTA_SET_ELEM_EXPIRATION,
            Self::UserData(_) => NFTA_SET_ELEM_USERDATA,
            Self::Expression(_) => NFTA_SET_ELEM_EXPR | NLA_F_NESTED,
            Self::ObjectReference(_) => NFTA_SET_ELEM_OBJREF,
            Self::KeyEnd(_) => NFTA_SET_ELEM_KEY_END | NLA_F_NESTED,
            Self::ListExpressions(_) => {
                NFTA_SET_ELEM_EXPRESSIONS | NLA_F_NESTED
            }
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Key(data) | Self::Data(data) | Self::KeyEnd(data) => {
                data.emit_nested(out)?
            }
            Self::Flags(bits) => append_u32_be(out, bits.bits()),
            Self::Timeout(value) | Self::Expiration(value) => {
                append_u64_be(out, *value)
            }
            Self::UserData(bytes) => append_bytes(out, bytes.as_slice()),
            Self::Expression(ex) => ex.emit_nested(out)?,
            Self::ListExpressions(exs) => exs.emit_nested(out)?,
            Self::ObjectReference(string) => {
                append_bytes(out, string.as_bytes());
                out.push(0);
            }
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfSetElementAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_SET_ELEM_UNSPEC => {
                validate_empty_payload(payload, "NFTA_SET_ELEM_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_SET_ELEM_KEY => {
                let data = NlaBuffer::new(payload)?;
                Self::Key(NfNla::with_raw_kind(
                    data.kind(),
                    NfDataAttribute::parse(&data)
                        .context("invalid NFTA_SET_ELEM_KEY value")?,
                ))
            }
            NFTA_SET_ELEM_DATA => {
                let data = NlaBuffer::new(payload)?;
                Self::Data(NfNla::with_raw_kind(
                    data.kind(),
                    NfDataAttribute::parse(&data)
                        .context("invalid NFTA_SET_ELEM_DATA value")?,
                ))
            }
            NFTA_SET_ELEM_FLAGS => {
                Self::Flags(NfSetElementFlags::from_bits_retain(
                    parse_u32_be(payload)
                        .context("invalid NFTA_SET_ELEM_FLAGS value")?,
                ))
            }
            NFTA_SET_ELEM_TIMEOUT => Self::Timeout(
                parse_u64_be(payload)
                    .context("invalid NFTA_SET_ELEM_TIMEOUT value")?,
            ),
            NFTA_SET_ELEM_EXPIRATION => Self::Expiration(
                parse_u64_be(payload)
                    .context("invalid NFTA_SET_ELEM_EXPIRATION value")?,
            ),
            NFTA_SET_ELEM_USERDATA => Self::UserData(payload.to_vec()),
            NFTA_SET_ELEM_EXPR => Self::Expression(
                NfExpression::parse(payload)
                    .context("invalid NFTA_SET_ELEM_EXPR value")?,
            ),
            NFTA_SET_ELEM_OBJREF => Self::ObjectReference(
                parse_string(payload)
                    .context("invalid NFTA_SET_ELEM_OBJREF value")?,
            ),
            NFTA_SET_ELEM_KEY_END => {
                let data = NlaBuffer::new(payload)?;
                Self::KeyEnd(NfNla::with_raw_kind(
                    data.kind(),
                    NfDataAttribute::parse(&data)
                        .context("invalid NFTA_SET_ELEM_KEY_END value")?,
                ))
            }
            NFTA_SET_ELEM_EXPRESSIONS => Self::ListExpressions(
                VecListAttribute::parse(payload)
                    .context("invalid NFTA_SET_ELEM_EXPRESSIONS value")?
                    .0,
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
        NfSetElementAttribute, NFTA_SET_ELEM_DATA, NFTA_SET_ELEM_KEY,
        NFTA_SET_ELEM_KEY_END,
    };

    #[test]
    fn key_data_and_key_end_preserve_inner_raw_nested_flag() {
        for (outer_kind, outer_nested, inner_kind, payload) in [
            (
                NFTA_SET_ELEM_KEY,
                0x8001u16,
                0x0001u16,
                &[192u8, 0, 2, 1][..],
            ),
            (NFTA_SET_ELEM_DATA, 0x0002u16, 0x0002u16, &[][..]),
            (
                NFTA_SET_ELEM_KEY_END,
                0x800au16,
                0x8001u16,
                &[192u8, 0, 2, 2][..],
            ),
        ] {
            let inner_len = 4 + payload.len();
            let outer_len = 4 + inner_len;
            let mut raw = Vec::with_capacity(outer_len);
            raw.extend_from_slice(&(outer_len as u16).to_le_bytes());
            raw.extend_from_slice(&outer_nested.to_le_bytes());
            raw.extend_from_slice(&(inner_len as u16).to_le_bytes());
            raw.extend_from_slice(&inner_kind.to_le_bytes());
            raw.extend_from_slice(payload);

            let value = if inner_kind & 0x7fff == 1 {
                NfDataAttribute::Value(payload.to_vec())
            } else {
                NfDataAttribute::Verdict(NfNlaList::default())
            };
            let data = NfNla::with_raw_kind(inner_kind, value);
            let attribute = match outer_kind {
                NFTA_SET_ELEM_KEY => NfSetElementAttribute::Key(data),
                NFTA_SET_ELEM_DATA => NfSetElementAttribute::Data(data),
                _ => NfSetElementAttribute::KeyEnd(data),
            };
            let expected =
                NfNlaList::with_raw_kinds(vec![attribute], vec![outer_nested])
                    .unwrap();

            let parsed =
                NfNlaList::<NfSetElementAttribute>::parse(&raw).unwrap();
            assert_eq!(parsed, expected);

            let mut emitted = Vec::new();
            expected.emit(&mut emitted).unwrap();
            assert_eq!(emitted, raw);
        }
    }
}
