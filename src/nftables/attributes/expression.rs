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

use crate::nftables::attributes::NfListAttribute;

pub use self::{
    bitwise::NfBitwise, cmp::NfCmp, cmp::NfOperator, immediate::NfImmediate,
    lookup::NfLookup, meta::NfMeta, meta::NfMetaKey, payload::NfChecksumFlags,
    payload::NfChecksumType, payload::NfPayload, register::NfRegister,
};

use netlink_packet_core::{
    parse_string, DecodeError, DefaultNla, Emitable, ErrorContext, Nla,
    NlaBuffer, NlasIterator, Parseable, ParseableParametrized, NLA_F_NESTED,
};

const NFTA_EXPR_UNSPEC: u16 = 0;
const NFTA_EXPR_NAME: u16 = 1;
const NFTA_EXPR_DATA: u16 = 2;

#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfExpressions {
    Bitwise(Vec<NfBitwise>),
    Cmp(Vec<NfCmp>),
    Immediate(Vec<NfImmediate>),
    Lookup(Vec<NfLookup>),
    Meta(Vec<NfMeta>),
    Payload(Vec<NfPayload>),
    Unknown(Vec<DefaultNla>),
    Other {
        expression_type: String,
        attributes: Vec<DefaultNla>,
    },
}

#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfExpressionAttribute {
    Unspec,
    /// Name of the expression type.
    Name(String),
    /// Type specific data.
    Data(NfExpressions),
    Other(DefaultNla),
}

impl From<NfExpressions> for NfListAttribute<NfExpressionAttribute> {
    fn from(ex: NfExpressions) -> Self {
        let name = match &ex {
            NfExpressions::Bitwise(_) => Some("bitwise"),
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
        if let Some(name) = name {
            NfListAttribute::Element(vec![
                NfExpressionAttribute::Name(name.to_string()),
                NfExpressionAttribute::Data(ex),
            ])
        } else {
            NfListAttribute::Element(vec![NfExpressionAttribute::Data(ex)])
        }
    }
}

impl Emitable for NfExpressions {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Bitwise(attrs) => attrs.as_slice().emit_nested(out)?,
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
            Self::Unspec => NFTA_EXPR_UNSPEC,
            Self::Name(_) => NFTA_EXPR_NAME,
            Self::Data(_) => NFTA_EXPR_DATA | NLA_F_NESTED,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspec => {}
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
            NFTA_EXPR_UNSPEC => Self::Unspec,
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
