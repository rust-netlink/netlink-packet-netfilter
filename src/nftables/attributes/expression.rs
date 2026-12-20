// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{append_bytes, EncodeError};
use std::fmt::Debug;

mod bitwise;
mod cmp;
mod ct;
mod dup;
mod dynset;
mod fib;
mod flow;
mod fwd;
mod hash;
mod immediate;
mod last;
mod log;
mod lookup;
mod meta;
mod nat;
mod numgen;
mod objref;
mod osf;
mod payload;
mod queue;
mod register;
mod reject;
mod rt;
mod socket;
mod tproxy;
mod tunnel;
mod xfrm;
mod xt;

use crate::nftables::attributes::counter::NfCounterAttribute;
use crate::nftables::attributes::{list::NFTA_LIST_ELEM, NfListAttribute};
use crate::nftables::object::{
    NfLimitAttribute, NfQuotaAttribute, NfSynproxyAttribute,
};
use crate::nlas::parse_nf_nla_list_with;
use crate::nlas::validate_empty_payload;
use crate::NfNlaList;

pub use self::{
    bitwise::{NfBitwise, NfBitwiseOp},
    cmp::NfCmp,
    cmp::NfOperator,
    ct::{NfCtAttribute, NfCtDirection, NfCtKey},
    dup::NfDupAttribute,
    dynset::{NfDynsetAttribute, NfDynsetFlags, NfDynsetOp},
    fib::{NfFibAttribute, NfFibFlags, NfFibResult},
    flow::NfFlowAttribute,
    fwd::NfFwdAttribute,
    hash::{NfHashAttribute, NfHashType},
    immediate::NfImmediate,
    last::NfLastAttribute,
    log::{NfLogAttribute, NfLogFlags, NfLogLevel},
    lookup::{NfLookup, NfLookupFlags},
    meta::NfMeta,
    meta::NfMetaKey,
    nat::{
        NfMasqAttribute, NfNatAttribute, NfNatFlags, NfNatType,
        NfRedirectAttribute,
    },
    numgen::{NfNumgenAttribute, NfNumgenType},
    objref::NfObjrefAttribute,
    osf::{NfOsfAttribute, NfOsfFlags},
    payload::NfChecksumFlags,
    payload::NfChecksumType,
    payload::NfPayload,
    payload::NfPayloadBase,
    queue::{NfQueueAttribute, NfQueueFlags},
    register::NfRegister,
    reject::{NfRejectAttribute, NfRejectType},
    rt::{NfRtAttribute, NfRtKey},
    socket::{NfSocketAttribute, NfSocketKey},
    tproxy::NfTproxyAttribute,
    tunnel::{NfTunnelExpressionAttribute, NfTunnelKey, NfTunnelMode},
    xfrm::{NfXfrmAttribute, NfXfrmDirection, NfXfrmKey},
    xt::{NfXtMatchAttribute, NfXtTargetAttribute},
};

use netlink_packet_core::{
    parse_string, DecodeError, DefaultNla, Emitable, ErrorContext, Nla,
    NlaBuffer, Parseable, ParseableParametrized, NLA_F_NESTED,
};

const NFTA_EXPR_UNSPEC: u16 = 0;
const NFTA_EXPR_NAME: u16 = 1;
const NFTA_EXPR_DATA: u16 = 2;

/// nftables expression payload.
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfExpressions {
    /// `bitwise` expression attributes.
    Bitwise(NfNlaList<NfBitwise>),
    /// `counter` expression attributes.
    Counter(NfNlaList<NfCounterAttribute>),
    /// `cmp` expression attributes.
    Cmp(NfNlaList<NfCmp>),
    /// `ct` expression attributes.
    Ct(NfNlaList<NfCtAttribute>),
    /// `dup` expression attributes.
    Dup(NfNlaList<NfDupAttribute>),
    /// `dynset` expression attributes.
    Dynset(NfNlaList<NfDynsetAttribute>),
    /// `fib` expression attributes.
    Fib(NfNlaList<NfFibAttribute>),
    /// `flow` expression attributes.
    Flow(NfNlaList<NfFlowAttribute>),
    /// `fwd` expression attributes.
    Fwd(NfNlaList<NfFwdAttribute>),
    /// `hash` expression attributes.
    Hash(NfNlaList<NfHashAttribute>),
    /// `immediate` expression attributes.
    Immediate(NfNlaList<NfImmediate>),
    /// `last` expression attributes.
    Last(NfNlaList<NfLastAttribute>),
    /// `limit` expression attributes.
    Limit(NfNlaList<NfLimitAttribute>),
    /// `log` expression attributes.
    Log(NfNlaList<NfLogAttribute>),
    /// `lookup` expression attributes.
    Lookup(NfNlaList<NfLookup>),
    /// `masq` expression attributes.
    Masq(NfNlaList<NfMasqAttribute>),
    /// `meta` expression attributes.
    Meta(NfNlaList<NfMeta>),
    /// `nat` expression attributes.
    Nat(NfNlaList<NfNatAttribute>),
    /// `numgen` expression attributes.
    Numgen(NfNlaList<NfNumgenAttribute>),
    /// `objref` expression attributes.
    Objref(NfNlaList<NfObjrefAttribute>),
    /// `osf` expression attributes.
    Osf(NfNlaList<NfOsfAttribute>),
    /// `payload` expression attributes.
    Payload(NfNlaList<NfPayload>),
    /// `queue` expression attributes.
    Queue(NfNlaList<NfQueueAttribute>),
    /// `quota` expression attributes.
    Quota(NfNlaList<NfQuotaAttribute>),
    /// `redirect` expression attributes.
    Redirect(NfNlaList<NfRedirectAttribute>),
    /// `reject` expression attributes.
    Reject(NfNlaList<NfRejectAttribute>),
    /// `rt` expression attributes.
    Rt(NfNlaList<NfRtAttribute>),
    /// `socket` expression attributes.
    Socket(NfNlaList<NfSocketAttribute>),
    /// `synproxy` expression attributes.
    Synproxy(NfNlaList<NfSynproxyAttribute>),
    /// `tproxy` expression attributes.
    Tproxy(NfNlaList<NfTproxyAttribute>),
    /// `tunnel` expression attributes.
    Tunnel(NfNlaList<NfTunnelExpressionAttribute>),
    /// `xfrm` expression attributes.
    Xfrm(NfNlaList<NfXfrmAttribute>),
    /// xtables `match` expression attributes.
    Match(NfNlaList<NfXtMatchAttribute>),
    /// xtables `target` expression attributes.
    Target(NfNlaList<NfXtTargetAttribute>),
    /// Expression attributes without a known expression name.
    Unknown(NfNlaList<DefaultNla>),
    /// Unknown expression type with its raw attributes.
    Other {
        /// Expression type name.
        expression_type: String,
        /// Raw expression attributes.
        attributes: NfNlaList<DefaultNla>,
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
    pub attributes: NfNlaList<NfExpressionAttribute>,
}

impl NfExpression {
    /// Create an expression from its ordered attributes.
    pub fn new(attributes: NfNlaList<NfExpressionAttribute>) -> Self {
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
            NfExpressions::Ct(_) => Some("ct"),
            NfExpressions::Dup(_) => Some("dup"),
            NfExpressions::Dynset(_) => Some("dynset"),
            NfExpressions::Fib(_) => Some("fib"),
            NfExpressions::Flow(_) => Some("flow"),
            NfExpressions::Fwd(_) => Some("fwd"),
            NfExpressions::Hash(_) => Some("hash"),
            NfExpressions::Immediate(_) => Some("immediate"),
            NfExpressions::Last(_) => Some("last"),
            NfExpressions::Limit(_) => Some("limit"),
            NfExpressions::Log(_) => Some("log"),
            NfExpressions::Lookup(_) => Some("lookup"),
            NfExpressions::Masq(_) => Some("masq"),
            NfExpressions::Meta(_) => Some("meta"),
            NfExpressions::Nat(_) => Some("nat"),
            NfExpressions::Numgen(_) => Some("numgen"),
            NfExpressions::Objref(_) => Some("objref"),
            NfExpressions::Osf(_) => Some("osf"),
            NfExpressions::Payload(_) => Some("payload"),
            NfExpressions::Queue(_) => Some("queue"),
            NfExpressions::Quota(_) => Some("quota"),
            NfExpressions::Redirect(_) => Some("redir"),
            NfExpressions::Reject(_) => Some("reject"),
            NfExpressions::Rt(_) => Some("rt"),
            NfExpressions::Socket(_) => Some("socket"),
            NfExpressions::Synproxy(_) => Some("synproxy"),
            NfExpressions::Tproxy(_) => Some("tproxy"),
            NfExpressions::Tunnel(_) => Some("tunnel"),
            NfExpressions::Xfrm(_) => Some("xfrm"),
            NfExpressions::Match(_) => Some("match"),
            NfExpressions::Target(_) => Some("target"),
            NfExpressions::Unknown(_) => None,
            NfExpressions::Other {
                ref expression_type,
                ..
            } => Some(expression_type.as_str()),
        };
        Self::new(
            match name {
                Some(name) => vec![
                    NfExpressionAttribute::Name(name.to_string()),
                    NfExpressionAttribute::Data(ex),
                ],
                None => vec![NfExpressionAttribute::Data(ex)],
            }
            .into(),
        )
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
        self.attributes.emit_nested(out)
    }
}

impl Parseable<[u8]> for NfExpression {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let mut name = None;
        let attributes = parse_nf_nla_list_with(buf, |nla| {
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
            Ok(attribute)
        })?;
        Ok(Self::new(attributes))
    }
}

impl Emitable for NfExpressions {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Bitwise(attrs) => attrs.emit_nested(out)?,
            Self::Counter(attrs) => attrs.emit_nested(out)?,
            Self::Cmp(attrs) => attrs.emit_nested(out)?,
            Self::Ct(attrs) => attrs.emit_nested(out)?,
            Self::Dup(attrs) => attrs.emit_nested(out)?,
            Self::Dynset(attrs) => attrs.emit_nested(out)?,
            Self::Fib(attrs) => attrs.emit_nested(out)?,
            Self::Flow(attrs) => attrs.emit_nested(out)?,
            Self::Fwd(attrs) => attrs.emit_nested(out)?,
            Self::Hash(attrs) => attrs.emit_nested(out)?,
            Self::Immediate(attrs) => attrs.emit_nested(out)?,
            Self::Last(attrs) => attrs.emit_nested(out)?,
            Self::Limit(attrs) => attrs.emit_nested(out)?,
            Self::Log(attrs) => attrs.emit_nested(out)?,
            Self::Lookup(attrs) => attrs.emit_nested(out)?,
            Self::Masq(attrs) => attrs.emit_nested(out)?,
            Self::Meta(attrs) => attrs.emit_nested(out)?,
            Self::Nat(attrs) => attrs.emit_nested(out)?,
            Self::Numgen(attrs) => attrs.emit_nested(out)?,
            Self::Objref(attrs) => attrs.emit_nested(out)?,
            Self::Osf(attrs) => attrs.emit_nested(out)?,
            Self::Payload(attrs) => attrs.emit_nested(out)?,
            Self::Queue(attrs) => attrs.emit_nested(out)?,
            Self::Quota(attrs) => attrs.emit_nested(out)?,
            Self::Redirect(attrs) => attrs.emit_nested(out)?,
            Self::Reject(attrs) => attrs.emit_nested(out)?,
            Self::Rt(attrs) => attrs.emit_nested(out)?,
            Self::Socket(attrs) => attrs.emit_nested(out)?,
            Self::Synproxy(attrs) => attrs.emit_nested(out)?,
            Self::Tproxy(attrs) => attrs.emit_nested(out)?,
            Self::Tunnel(attrs) => attrs.emit_nested(out)?,
            Self::Xfrm(attrs) => attrs.emit_nested(out)?,
            Self::Match(attrs) => attrs.emit_nested(out)?,
            Self::Target(attrs) => attrs.emit_nested(out)?,
            Self::Unknown(attrs) => attrs.emit_nested(out)?,
            Self::Other { attributes, .. } => attributes.emit_nested(out)?,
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
            None => Self::Unknown(NfNlaList::parse(buf.as_ref())?),
            Some(name) => match name.as_str() {
                "bitwise" => Self::Bitwise(NfNlaList::parse(buf.as_ref())?),
                "counter" => Self::Counter(NfNlaList::parse(buf.as_ref())?),
                "cmp" => Self::Cmp(NfNlaList::parse(buf.as_ref())?),
                "ct" => Self::Ct(NfNlaList::parse(buf.as_ref())?),
                "dup" => Self::Dup(NfNlaList::parse(buf.as_ref())?),
                "dynset" => Self::Dynset(NfNlaList::parse(buf.as_ref())?),
                "fib" => Self::Fib(NfNlaList::parse(buf.as_ref())?),
                "flow" => Self::Flow(NfNlaList::parse(buf.as_ref())?),
                "fwd" => Self::Fwd(NfNlaList::parse(buf.as_ref())?),
                "hash" => Self::Hash(NfNlaList::parse(buf.as_ref())?),
                "immediate" => Self::Immediate(NfNlaList::parse(buf.as_ref())?),
                "last" => Self::Last(NfNlaList::parse(buf.as_ref())?),
                "limit" => Self::Limit(NfNlaList::parse(buf.as_ref())?),
                "log" => Self::Log(NfNlaList::parse(buf.as_ref())?),
                "lookup" => Self::Lookup(NfNlaList::parse(buf.as_ref())?),
                "masq" => Self::Masq(NfNlaList::parse(buf.as_ref())?),
                "meta" => Self::Meta(NfNlaList::parse(buf.as_ref())?),
                "nat" => Self::Nat(NfNlaList::parse(buf.as_ref())?),
                "numgen" => Self::Numgen(NfNlaList::parse(buf.as_ref())?),
                "objref" => Self::Objref(NfNlaList::parse(buf.as_ref())?),
                "osf" => Self::Osf(NfNlaList::parse(buf.as_ref())?),
                "payload" => Self::Payload(NfNlaList::parse(buf.as_ref())?),
                "queue" => Self::Queue(NfNlaList::parse(buf.as_ref())?),
                "quota" => Self::Quota(NfNlaList::parse(buf.as_ref())?),
                "redir" => Self::Redirect(NfNlaList::parse(buf.as_ref())?),
                "reject" => Self::Reject(NfNlaList::parse(buf.as_ref())?),
                "rt" => Self::Rt(NfNlaList::parse(buf.as_ref())?),
                "socket" => Self::Socket(NfNlaList::parse(buf.as_ref())?),
                "synproxy" => Self::Synproxy(NfNlaList::parse(buf.as_ref())?),
                "tproxy" => Self::Tproxy(NfNlaList::parse(buf.as_ref())?),
                "tunnel" => Self::Tunnel(NfNlaList::parse(buf.as_ref())?),
                "xfrm" => Self::Xfrm(NfNlaList::parse(buf.as_ref())?),
                "match" => Self::Match(NfNlaList::parse(buf.as_ref())?),
                "target" => Self::Target(NfNlaList::parse(buf.as_ref())?),
                name => Self::Other {
                    expression_type: name.to_string(),
                    attributes: NfNlaList::parse(buf.as_ref())?,
                },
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

#[cfg(test)]
mod tests {
    use netlink_packet_core::{Emitable, Parseable};

    use super::*;
    use crate::nftables::object::NfLimitType;
    use crate::NfProtoFamily;

    fn assert_expression_round_trip(expressions: NfExpressions) {
        let expression = NfExpression::from(expressions.clone());
        let mut raw = Vec::new();
        expression.emit(&mut raw).unwrap();

        let parsed = NfExpression::parse(&raw).unwrap();
        assert_eq!(parsed, expression);
        assert_eq!(parsed.data(), Some(&expressions));
    }

    #[test]
    fn added_expression_families_round_trip() {
        let cases = vec![
            NfExpressions::Ct(
                vec![
                    NfCtAttribute::Key(NfCtKey::State),
                    NfCtAttribute::Direction(NfCtDirection::Original),
                    NfCtAttribute::DestinationRegister(NfRegister::Reg1),
                    NfCtAttribute::SourceRegister(NfRegister::Reg2),
                ]
                .into(),
            ),
            NfExpressions::Fib(
                vec![
                    NfFibAttribute::DestinationRegister(NfRegister::Reg1),
                    NfFibAttribute::Result(NfFibResult::OutputInterface),
                    NfFibAttribute::Flags(
                        NfFibFlags::SourceAddress | NfFibFlags::Mark,
                    ),
                ]
                .into(),
            ),
            NfExpressions::Hash(
                vec![
                    NfHashAttribute::SourceRegister(NfRegister::Reg1),
                    NfHashAttribute::DestinationRegister(NfRegister::Reg2),
                    NfHashAttribute::Length(4),
                    NfHashAttribute::Modulus(10),
                    NfHashAttribute::Seed(1),
                    NfHashAttribute::Offset(2),
                    NfHashAttribute::Type(NfHashType::Symmetric),
                    NfHashAttribute::SetName("map".to_string()),
                    NfHashAttribute::SetId(3),
                ]
                .into(),
            ),
            NfExpressions::Limit(
                vec![
                    NfLimitAttribute::Rate(10),
                    NfLimitAttribute::Unit(1),
                    NfLimitAttribute::Burst(5),
                    NfLimitAttribute::Type(NfLimitType::PacketBytes),
                    NfLimitAttribute::Flags(
                        crate::nftables::NfLimitFlags::Invert,
                    ),
                ]
                .into(),
            ),
            NfExpressions::Log(
                vec![
                    NfLogAttribute::Group(1),
                    NfLogAttribute::Prefix("nft: ".to_string()),
                    NfLogAttribute::SnapLength(64),
                    NfLogAttribute::QueueThreshold(10),
                    NfLogAttribute::Level(NfLogLevel::Info),
                    NfLogAttribute::Flags(
                        NfLogFlags::TcpSequence | NfLogFlags::MacDecode,
                    ),
                ]
                .into(),
            ),
            NfExpressions::Masq(
                vec![
                    NfMasqAttribute::Flags(NfNatFlags::ProtocolSpecified),
                    NfMasqAttribute::ProtocolMinRegister(NfRegister::Reg1),
                    NfMasqAttribute::ProtocolMaxRegister(NfRegister::Reg2),
                ]
                .into(),
            ),
            NfExpressions::Nat(
                vec![
                    NfNatAttribute::Type(NfNatType::Source),
                    NfNatAttribute::Family(NfProtoFamily::Ipv4),
                    NfNatAttribute::AddressMinRegister(NfRegister::Reg1),
                    NfNatAttribute::AddressMaxRegister(NfRegister::Reg2),
                    NfNatAttribute::ProtocolMinRegister(NfRegister::Reg3),
                    NfNatAttribute::ProtocolMaxRegister(NfRegister::Reg4),
                    NfNatAttribute::Flags(
                        NfNatFlags::MapIps | NfNatFlags::Persistent,
                    ),
                ]
                .into(),
            ),
            NfExpressions::Numgen(
                vec![
                    NfNumgenAttribute::DestinationRegister(NfRegister::Reg1),
                    NfNumgenAttribute::Modulus(10),
                    NfNumgenAttribute::Type(NfNumgenType::Random),
                    NfNumgenAttribute::Offset(2),
                    NfNumgenAttribute::SetName("map".to_string()),
                    NfNumgenAttribute::SetId(3),
                ]
                .into(),
            ),
            NfExpressions::Queue(
                vec![
                    NfQueueAttribute::Number(1),
                    NfQueueAttribute::Total(4),
                    NfQueueAttribute::Flags(
                        NfQueueFlags::Bypass | NfQueueFlags::CpuFanout,
                    ),
                    NfQueueAttribute::SourceRegister(NfRegister::Reg1),
                ]
                .into(),
            ),
            NfExpressions::Quota(
                vec![
                    NfQuotaAttribute::Bytes(1024),
                    NfQuotaAttribute::Flags(
                        crate::nftables::NfQuotaFlags::Invert,
                    ),
                    NfQuotaAttribute::Consumed(512),
                ]
                .into(),
            ),
            NfExpressions::Redirect(
                vec![
                    NfRedirectAttribute::ProtocolMinRegister(NfRegister::Reg1),
                    NfRedirectAttribute::ProtocolMaxRegister(NfRegister::Reg2),
                    NfRedirectAttribute::Flags(NfNatFlags::Random),
                ]
                .into(),
            ),
            NfExpressions::Reject(
                vec![
                    NfRejectAttribute::Type(NfRejectType::TcpReset),
                    NfRejectAttribute::IcmpCode(3),
                ]
                .into(),
            ),
            NfExpressions::Rt(
                vec![
                    NfRtAttribute::DestinationRegister(NfRegister::Reg1),
                    NfRtAttribute::Key(NfRtKey::TcpMss),
                ]
                .into(),
            ),
            NfExpressions::Socket(
                vec![
                    NfSocketAttribute::Key(NfSocketKey::Mark),
                    NfSocketAttribute::DestinationRegister(NfRegister::Reg1),
                    NfSocketAttribute::Level(1),
                ]
                .into(),
            ),
            NfExpressions::Synproxy(
                vec![
                    NfSynproxyAttribute::Mss(1460),
                    NfSynproxyAttribute::Wscale(7),
                    NfSynproxyAttribute::Flags(
                        crate::nftables::NfSynproxyFlags::Mss
                            | crate::nftables::NfSynproxyFlags::Wscale,
                    ),
                ]
                .into(),
            ),
            NfExpressions::Tproxy(
                vec![
                    NfTproxyAttribute::Family(NfProtoFamily::Ipv4),
                    NfTproxyAttribute::AddressRegister(NfRegister::Reg1),
                    NfTproxyAttribute::PortRegister(NfRegister::Reg2),
                ]
                .into(),
            ),
            NfExpressions::Tunnel(
                vec![
                    NfTunnelExpressionAttribute::Key(NfTunnelKey::Id),
                    NfTunnelExpressionAttribute::DestinationRegister(
                        NfRegister::Reg1,
                    ),
                    NfTunnelExpressionAttribute::Mode(NfTunnelMode::Rx),
                ]
                .into(),
            ),
            NfExpressions::Dynset(
                vec![
                    NfDynsetAttribute::SetName("set".to_string()),
                    NfDynsetAttribute::SetId(1),
                    NfDynsetAttribute::Op(NfDynsetOp::Update),
                    NfDynsetAttribute::KeySourceRegister(NfRegister::Reg1),
                    NfDynsetAttribute::DataSourceRegister(NfRegister::Reg2),
                    NfDynsetAttribute::Timeout(1000),
                    NfDynsetAttribute::Flags(NfDynsetFlags::Expression),
                ]
                .into(),
            ),
            NfExpressions::Dup(
                vec![
                    NfDupAttribute::AddressSourceRegister(NfRegister::Reg1),
                    NfDupAttribute::DeviceSourceRegister(NfRegister::Reg2),
                ]
                .into(),
            ),
            NfExpressions::Flow(
                vec![NfFlowAttribute::TableName("ft".to_string())].into(),
            ),
            NfExpressions::Fwd(
                vec![
                    NfFwdAttribute::DeviceSourceRegister(NfRegister::Reg1),
                    NfFwdAttribute::AddressSourceRegister(NfRegister::Reg2),
                    NfFwdAttribute::Family(NfProtoFamily::Ipv4),
                ]
                .into(),
            ),
            NfExpressions::Last(
                vec![
                    NfLastAttribute::Set(1),
                    NfLastAttribute::Milliseconds(1000),
                ]
                .into(),
            ),
            NfExpressions::Objref(
                vec![
                    NfObjrefAttribute::ImmediateType(
                        crate::nftables::NfObjectType::Counter,
                    ),
                    NfObjrefAttribute::ImmediateName("counter".to_string()),
                    NfObjrefAttribute::SetSourceRegister(NfRegister::Reg1),
                    NfObjrefAttribute::SetName("map".to_string()),
                    NfObjrefAttribute::SetId(1),
                ]
                .into(),
            ),
            NfExpressions::Osf(
                vec![
                    NfOsfAttribute::DestinationRegister(NfRegister::Reg1),
                    NfOsfAttribute::Ttl(1),
                    NfOsfAttribute::Flags(NfOsfFlags::Version),
                ]
                .into(),
            ),
            NfExpressions::Xfrm(
                vec![
                    NfXfrmAttribute::DestinationRegister(NfRegister::Reg1),
                    NfXfrmAttribute::Key(NfXfrmKey::Spi),
                    NfXfrmAttribute::Direction(NfXfrmDirection::In),
                    NfXfrmAttribute::SecurityPathIndex(0),
                ]
                .into(),
            ),
            NfExpressions::Match(
                vec![
                    NfXtMatchAttribute::Name("tcp".to_string()),
                    NfXtMatchAttribute::Revision(1),
                    NfXtMatchAttribute::Info(vec![0xaa, 0xbb]),
                ]
                .into(),
            ),
            NfExpressions::Target(
                vec![
                    NfXtTargetAttribute::Name("ACCEPT".to_string()),
                    NfXtTargetAttribute::Revision(0),
                    NfXtTargetAttribute::Info(vec![0xcc]),
                ]
                .into(),
            ),
        ];

        for expressions in cases {
            assert_expression_round_trip(expressions);
        }
    }
}
