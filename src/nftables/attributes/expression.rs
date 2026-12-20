// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{append_bytes, EncodeError};
use std::fmt::Debug;

mod bitwise;
mod cmp;
mod immediate;
mod lookup;
mod meta;
mod payload;
mod register;

use crate::nftables::attributes::counter::NfCounterAttribute;
use crate::nftables::attributes::{list::NFTA_LIST_ELEM, NfListAttribute};
use crate::nlas::validate_empty_payload;

pub use self::{
    bitwise::{NfBitwise, NfBitwiseOp},
    cmp::NfCmp,
    cmp::NfOperator,
    immediate::NfImmediate,
    lookup::{NfLookup, NfLookupFlags},
    meta::NfMeta,
    meta::NfMetaKey,
    payload::NfChecksumFlags,
    payload::NfChecksumType,
    payload::NfPayload,
    payload::NfPayloadBase,
    register::NfRegister,
};

use netlink_packet_core::{
    parse_string, DecodeError, DefaultNla, Emitable, ErrorContext, Nla,
    NlaBuffer, NlasIterator, Parseable, ParseableParametrized, NLA_F_NESTED,
};

const NFTA_EXPR_UNSPEC: u16 = 0;
const NFTA_EXPR_NAME: u16 = 1;
const NFTA_EXPR_DATA: u16 = 2;

/// nftables expression payload.
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfExpressions {
    /// `bitwise` expression attributes.
    Bitwise(Vec<NfBitwise>),
    /// `counter` expression attributes.
    Counter(Vec<NfCounterAttribute>),
    /// `cmp` expression attributes.
    Cmp(Vec<NfCmp>),
    /// `immediate` expression attributes.
    Immediate(Vec<NfImmediate>),
    /// `lookup` expression attributes.
    Lookup(Vec<NfLookup>),
    /// `meta` expression attributes.
    Meta(Vec<NfMeta>),
    /// `payload` expression attributes.
    Payload(Vec<NfPayload>),
    /// Expression attributes without a known expression name.
    Unknown(Vec<DefaultNla>),
    /// Unknown expression type with its raw attributes.
    Other {
        /// Expression type name.
        expression_type: String,
        /// Raw expression attributes.
        attributes: Vec<DefaultNla>,
    },
}

/// Attribute inside an nftables expression (`NFTA_EXPR_*`).
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfExpressionAttribute {
    /// Unspecified attribute (`NFTA_EXPR_UNSPEC`).
    Unspecified,
    /// Name of the expression type.
    Name(String),
    /// Type specific data.
    Data(NfExpressions),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

/// Complete nftables expression (`NFTA_EXPR_*` list).
///
/// This represents the payload of a single expression container, such as
/// `NFTA_SET_EXPR`, `NFTA_SET_ELEM_EXPR`, or an element of
/// `NFTA_RULE_EXPRESSIONS`.
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct NfExpression {
    /// Ordered expression attributes.
    pub attributes: Vec<NfExpressionAttribute>,
}

impl NfExpression {
    /// Create an expression from its ordered attributes.
    pub fn new(attributes: Vec<NfExpressionAttribute>) -> Self {
        Self { attributes }
    }

    /// Return the expression type name, if present.
    pub fn name(&self) -> Option<&str> {
        self.attributes.iter().find_map(|attr| match attr {
            NfExpressionAttribute::Name(name) => Some(name.as_str()),
            _ => None,
        })
    }

    /// Return the typed expression data, if present.
    pub fn data(&self) -> Option<&NfExpressions> {
        self.attributes.iter().find_map(|attr| match attr {
            NfExpressionAttribute::Data(data) => Some(data),
            _ => None,
        })
    }
}

impl From<NfExpressions> for NfExpression {
    fn from(ex: NfExpressions) -> Self {
        let name = match &ex {
            NfExpressions::Bitwise(_) => Some("bitwise"),
            NfExpressions::Counter(_) => Some("counter"),
            NfExpressions::Cmp(_) => Some("cmp"),
            NfExpressions::Immediate(_) => Some("immediate"),
            NfExpressions::Lookup(_) => Some("lookup"),
            NfExpressions::Meta(_) => Some("meta"),
            NfExpressions::Payload(_) => Some("payload"),
            NfExpressions::Unknown(_) => None,
            NfExpressions::Other {
                ref expression_type,
                ..
            } => Some(expression_type.as_str()),
        };
        Self::new(match name {
            Some(name) => vec![
                NfExpressionAttribute::Name(name.to_string()),
                NfExpressionAttribute::Data(ex),
            ],
            None => vec![NfExpressionAttribute::Data(ex)],
        })
    }
}

impl From<NfExpressions> for NfListAttribute<NfExpressionAttribute> {
    fn from(ex: NfExpressions) -> Self {
        NfListAttribute::Element {
            kind: NFTA_LIST_ELEM,
            attributes: NfExpression::from(ex).attributes,
        }
    }
}

impl Emitable for NfExpression {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.attributes.as_slice().emit_nested(out)
    }
}

impl Parseable<[u8]> for NfExpression {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let mut attributes = Vec::new();
        let mut name = None;
        for nla in NlasIterator::new(buf)? {
            let parse_name = if nla.kind_bare() == NFTA_EXPR_DATA {
                name.clone()
            } else {
                None
            };
            let attribute =
                NfExpressionAttribute::parse_with_param(&nla, parse_name)
                    .context("invalid expression attribute")?;
            if let NfExpressionAttribute::Name(parsed_name) = &attribute {
                name = Some(parsed_name.clone());
            }
            attributes.push(attribute);
        }
        Ok(Self::new(attributes))
    }
}

impl Emitable for NfExpressions {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Bitwise(attrs) => attrs.as_slice().emit_nested(out)?,
            Self::Counter(attrs) => attrs.as_slice().emit_nested(out)?,
            Self::Cmp(attrs) => attrs.as_slice().emit_nested(out)?,
            Self::Immediate(attrs) => attrs.as_slice().emit_nested(out)?,
            Self::Lookup(attrs) => attrs.as_slice().emit_nested(out)?,
            Self::Meta(attrs) => attrs.as_slice().emit_nested(out)?,
            Self::Payload(attrs) => attrs.as_slice().emit_nested(out)?,
            Self::Unknown(attrs) => attrs.as_slice().emit_nested(out)?,
            Self::Other { attributes, .. } => {
                attributes.as_slice().emit_nested(out)?
            }
        }
        Ok(())
    }
}

impl<T: AsRef<[u8]> + ?Sized + Debug> ParseableParametrized<T, Option<String>>
    for NfExpressions
{
    fn parse_with_param(
        buf: &T,
        name: Option<String>,
    ) -> Result<Self, DecodeError> {
        Ok(match name {
            None => {
                let mut nlas = vec![];
                for nla in NlasIterator::new(buf)? {
                    nlas.push(DefaultNla::parse(&nla)?);
                }

                Self::Unknown(nlas)
            }
            Some(name) => match name.as_str() {
                "bitwise" => {
                    let mut nlas = vec![];
                    for nla in NlasIterator::new(buf)? {
                        nlas.push(NfBitwise::parse(&nla)?);
                    }
                    Self::Bitwise(nlas)
                }
                "counter" => {
                    let mut nlas = vec![];
                    for nla in NlasIterator::new(buf)? {
                        nlas.push(NfCounterAttribute::parse(&nla)?);
                    }
                    Self::Counter(nlas)
                }
                "cmp" => {
                    let mut nlas = vec![];
                    for nla in NlasIterator::new(buf)? {
                        nlas.push(NfCmp::parse(&nla)?);
                    }
                    Self::Cmp(nlas)
                }
                "immediate" => {
                    let mut nlas = vec![];
                    for nla in NlasIterator::new(buf)? {
                        nlas.push(NfImmediate::parse(&nla)?);
                    }
                    Self::Immediate(nlas)
                }
                "lookup" => {
                    let mut nlas = vec![];
                    for nla in NlasIterator::new(buf)? {
                        nlas.push(NfLookup::parse(&nla)?);
                    }
                    Self::Lookup(nlas)
                }
                "meta" => {
                    let mut nlas = vec![];
                    for nla in NlasIterator::new(buf)? {
                        nlas.push(NfMeta::parse(&nla)?);
                    }
                    Self::Meta(nlas)
                }
                "payload" => {
                    let mut nlas = vec![];
                    for nla in NlasIterator::new(buf)? {
                        nlas.push(NfPayload::parse(&nla)?);
                    }
                    Self::Payload(nlas)
                }
                name => {
                    let mut nlas = vec![];
                    for nla in NlasIterator::new(buf)? {
                        nlas.push(DefaultNla::parse(&nla)?);
                    }
                    Self::Other {
                        expression_type: name.to_string(),
                        attributes: nlas,
                    }
                }
            },
        })
    }
}

impl Nla for NfExpressionAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_EXPR_UNSPEC,
            Self::Name(_) => NFTA_EXPR_NAME,
            Self::Data(_) => NFTA_EXPR_DATA | NLA_F_NESTED,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Name(string) => {
                append_bytes(out, string.as_bytes());
                out.push(0);
            }
            Self::Data(exps) => exps.emit_nested(out)?,
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }

    fn is_nested(&self) -> bool {
        matches!(self, Self::Data(_)) || (self.kind() & NLA_F_NESTED) != 0
    }
}

impl<'a> ParseableParametrized<NlaBuffer<'a>, Option<String>>
    for NfExpressionAttribute
{
    fn parse_with_param(
        buf: &NlaBuffer<'a>,
        name: Option<String>,
    ) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_EXPR_UNSPEC => {
                validate_empty_payload(payload, "NFTA_EXPR_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_EXPR_NAME => Self::Name(
                parse_string(payload).context("invalid NFTA_EXPR_NAME")?,
            ),
            NFTA_EXPR_DATA => Self::Data(
                NfExpressions::parse_with_param(payload, name)
                    .context("invalid NFTA_EXPR_DATA")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
