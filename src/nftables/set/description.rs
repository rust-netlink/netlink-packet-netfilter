// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use std::fmt::Debug;

use netlink_packet_core::EncodeError;
use netlink_packet_core::{
    append_u32_be, parse_u32_be, DecodeError, DefaultNla, Emitable as _,
    ErrorContext, Nla, NlaBuffer, NlasIterator, Parseable,
};

use crate::nftables::attributes::list::NFTA_LIST_ELEM;
use crate::nlas::validate_empty_payload;

const NFTA_SET_DESC_UNSPEC: u16 = 0;
const NFTA_SET_DESC_SIZE: u16 = 1;
const NFTA_SET_DESC_CONCAT: u16 = 2;

const NFTA_SET_FIELD_UNSPEC: u16 = 0;
const NFTA_SET_FIELD_LEN: u16 = 1;

/// Field attribute in a concatenated nftables set description
/// (`NFTA_SET_FIELD_*`).
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfSetField {
    /// Unspecified attribute (`NFTA_SET_FIELD_UNSPEC`).
    Unspecified,
    /// Length of this concatenation field in bytes (`NFTA_SET_FIELD_LEN`).
    ///
    /// The Linux UAPI comment says "bits", but the kernel validates and
    /// compares these values as byte lengths. For example, an IPv4 address
    /// field uses four and a TCP port field uses two.
    Length(u32),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfSetField {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_SET_FIELD_UNSPEC,
            Self::Length(_) => NFTA_SET_FIELD_LEN,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Length(length) => append_u32_be(out, *length),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfSetField {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_SET_FIELD_UNSPEC => {
                validate_empty_payload(payload, "NFTA_SET_FIELD_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_SET_FIELD_LEN => Self::Length(
                parse_u32_be(payload)
                    .context("invalid NFTA_SET_FIELD_LEN value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// One element of the `NFTA_SET_DESC_CONCAT` field list.
///
/// The kernel emits these list elements without `NLA_F_NESTED`, while
/// userspace may set the flag. The raw attribute type is kept so both forms
/// round-trip unchanged.
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfSetConcat {
    /// Concatenation field list element.
    Element {
        /// Raw wire attribute type, including flag bits.
        kind: u16,
        /// Attributes of this concatenation field.
        attributes: Vec<NfSetField>,
    },
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfSetConcat {
    fn kind(&self) -> u16 {
        match self {
            Self::Element { kind, .. } => *kind,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Element { attributes, .. } => {
                attributes.as_slice().emit_nested(out)?
            }
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

/// Set description attribute (`NFTA_SET_DESC_*`).
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfSetDescription {
    /// Unspecified attribute (`NFTA_SET_DESC_UNSPEC`).
    Unspecified,
    /// Number of elements in the set
    Size(u32),
    /// Concatenation description (`NFTA_SET_DESC_CONCAT`).
    Concat(Vec<NfSetConcat>),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfSetDescription {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_SET_DESC_UNSPEC,
            Self::Size(_) => NFTA_SET_DESC_SIZE,
            Self::Concat(_) => NFTA_SET_DESC_CONCAT,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Size(value) => append_u32_be(out, *value),
            Self::Concat(concat) => concat.as_slice().emit_nested(out)?,
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfSetDescription {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_SET_DESC_UNSPEC => {
                validate_empty_payload(payload, "NFTA_SET_DESC_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_SET_DESC_SIZE => Self::Size(
                parse_u32_be(payload).context("invalid NFTA_SET_DESC_SIZE")?,
            ),
            NFTA_SET_DESC_CONCAT => {
                let error_msg = "invalid NFTA_SET_DESC_CONCAT";
                let mut elements = vec![];
                for nla in NlasIterator::new(payload)? {
                    if nla.kind_bare() != NFTA_LIST_ELEM {
                        elements.push(NfSetConcat::Other(
                            DefaultNla::parse(&nla).context(error_msg)?,
                        ));
                        continue;
                    }
                    let mut attributes = vec![];
                    for attr in NlasIterator::new(nla.value())? {
                        attributes
                            .push(NfSetField::parse(&attr).context(error_msg)?);
                    }
                    elements.push(NfSetConcat::Element {
                        kind: nla.kind(),
                        attributes,
                    });
                }
                Self::Concat(elements)
            }
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

pub(crate) struct VecSetDescription(pub(crate) Vec<NfSetDescription>);

impl<T: AsRef<[u8]> + Debug + ?Sized> Parseable<T> for VecSetDescription {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let mut nlas = vec![];
        for nla in NlasIterator::new(buf)? {
            nlas.push(NfSetDescription::parse(&nla)?);
        }
        Ok(Self(nlas))
    }
}
