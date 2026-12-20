// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_bytes, append_u16_be, append_u32_be, append_u64_be, append_u8,
    parse_string, parse_u16_be, parse_u32_be, parse_u64_be, parse_u8,
    DecodeError, DefaultNla, Emitable as _, ErrorContext as _, Nla, NlaBuffer,
    Parseable, NLA_F_NESTED,
};

use crate::nftables::attributes::NfVerdictAttribute;
use crate::nftables::trace::NfTraceType;
use crate::nlas::validate_empty_payload;
use crate::NfNlaList;
use netlink_packet_core::EncodeError;

const NFTA_TRACE_UNSPEC: u16 = 0;
const NFTA_TRACE_TABLE: u16 = 1;
const NFTA_TRACE_CHAIN: u16 = 2;
const NFTA_TRACE_RULE_HANDLE: u16 = 3;
const NFTA_TRACE_TYPE: u16 = 4;
const NFTA_TRACE_VERDICT: u16 = 5;
const NFTA_TRACE_ID: u16 = 6;
const NFTA_TRACE_LL_HEADER: u16 = 7;
const NFTA_TRACE_NETWORK_HEADER: u16 = 8;
const NFTA_TRACE_TRANSPORT_HEADER: u16 = 9;
const NFTA_TRACE_IIF: u16 = 10;
const NFTA_TRACE_IIFTYPE: u16 = 11;
const NFTA_TRACE_OIF: u16 = 12;
const NFTA_TRACE_OIFTYPE: u16 = 13;
const NFTA_TRACE_MARK: u16 = 14;
const NFTA_TRACE_NFPROTO: u16 = 15;
const NFTA_TRACE_POLICY: u16 = 16;
const NFTA_TRACE_CT_ID: u16 = 18;
const NFTA_TRACE_CT_DIRECTION: u16 = 19;
const NFTA_TRACE_CT_STATUS: u16 = 20;
const NFTA_TRACE_CT_STATE: u16 = 21;

/// nftables trace event attribute (`NFTA_TRACE_*`).
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfTraceAttribute {
    /// Unspecified attribute (`NFTA_TRACE_UNSPEC`).
    Unspecified,
    /// Name of the table (`NFTA_TRACE_TABLE`).
    Table(String),
    /// Name of the chain (`NFTA_TRACE_CHAIN`).
    Chain(String),
    /// Numeric handle of the rule (`NFTA_TRACE_RULE_HANDLE`).
    RuleHandle(u64),
    /// Type of the trace event (`NFTA_TRACE_TYPE`).
    Type(NfTraceType),
    /// Verdict returned by the hook (`NFTA_TRACE_VERDICT`).
    Verdict(NfNlaList<NfVerdictAttribute>),
    /// Pseudo-id shared by all events for one packet (`NFTA_TRACE_ID`).
    Id(u32),
    /// Link-layer header (`NFTA_TRACE_LL_HEADER`).
    LlHeader(Vec<u8>),
    /// Network-layer header (`NFTA_TRACE_NETWORK_HEADER`).
    NetworkHeader(Vec<u8>),
    /// Transport-layer header (`NFTA_TRACE_TRANSPORT_HEADER`).
    TransportHeader(Vec<u8>),
    /// Input interface index (`NFTA_TRACE_IIF`).
    Iif(u32),
    /// Input interface type (`NFTA_TRACE_IIFTYPE`).
    IifType(u16),
    /// Output interface index (`NFTA_TRACE_OIF`).
    Oif(u32),
    /// Output interface type (`NFTA_TRACE_OIFTYPE`).
    OifType(u16),
    /// Packet mark (`NFTA_TRACE_MARK`).
    Mark(u32),
    /// Netfilter protocol family value (`NFTA_TRACE_NFPROTO`).
    NfProto(u32),
    /// Policy that decided the packet fate (`NFTA_TRACE_POLICY`).
    Policy(u32),
    /// Connection tracking ID (`NFTA_TRACE_CT_ID`).
    CtId(u32),
    /// Connection tracking packet direction (`NFTA_TRACE_CT_DIRECTION`).
    CtDirection(u8),
    /// Connection tracking status (`NFTA_TRACE_CT_STATUS`).
    CtStatus(u32),
    /// Connection tracking state (`NFTA_TRACE_CT_STATE`).
    CtState(u32),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfTraceAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_TRACE_UNSPEC,
            Self::Table(_) => NFTA_TRACE_TABLE,
            Self::Chain(_) => NFTA_TRACE_CHAIN,
            Self::RuleHandle(_) => NFTA_TRACE_RULE_HANDLE,
            Self::Type(_) => NFTA_TRACE_TYPE,
            Self::Verdict(_) => NFTA_TRACE_VERDICT | NLA_F_NESTED,
            Self::Id(_) => NFTA_TRACE_ID,
            Self::LlHeader(_) => NFTA_TRACE_LL_HEADER,
            Self::NetworkHeader(_) => NFTA_TRACE_NETWORK_HEADER,
            Self::TransportHeader(_) => NFTA_TRACE_TRANSPORT_HEADER,
            Self::Iif(_) => NFTA_TRACE_IIF,
            Self::IifType(_) => NFTA_TRACE_IIFTYPE,
            Self::Oif(_) => NFTA_TRACE_OIF,
            Self::OifType(_) => NFTA_TRACE_OIFTYPE,
            Self::Mark(_) => NFTA_TRACE_MARK,
            Self::NfProto(_) => NFTA_TRACE_NFPROTO,
            Self::Policy(_) => NFTA_TRACE_POLICY,
            Self::CtId(_) => NFTA_TRACE_CT_ID,
            Self::CtDirection(_) => NFTA_TRACE_CT_DIRECTION,
            Self::CtStatus(_) => NFTA_TRACE_CT_STATUS,
            Self::CtState(_) => NFTA_TRACE_CT_STATE,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Table(name) | Self::Chain(name) => {
                append_bytes(out, name.as_bytes());
                out.push(0);
            }
            Self::RuleHandle(handle) => append_u64_be(out, *handle),
            Self::Type(trace_type) => append_u32_be(out, (*trace_type).into()),
            Self::Verdict(verdict) => verdict.emit_nested(out)?,
            Self::Id(value)
            | Self::Iif(value)
            | Self::Oif(value)
            | Self::Mark(value)
            | Self::NfProto(value)
            | Self::Policy(value)
            | Self::CtId(value)
            | Self::CtStatus(value)
            | Self::CtState(value) => append_u32_be(out, *value),
            Self::LlHeader(bytes)
            | Self::NetworkHeader(bytes)
            | Self::TransportHeader(bytes) => {
                append_bytes(out, bytes.as_slice())
            }
            Self::IifType(value) | Self::OifType(value) => {
                append_u16_be(out, *value)
            }
            Self::CtDirection(value) => append_u8(out, *value),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfTraceAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_TRACE_UNSPEC => {
                validate_empty_payload(payload, "NFTA_TRACE_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_TRACE_TABLE => Self::Table(
                parse_string(payload)
                    .context("invalid NFTA_TRACE_TABLE value")?,
            ),
            NFTA_TRACE_CHAIN => Self::Chain(
                parse_string(payload)
                    .context("invalid NFTA_TRACE_CHAIN value")?,
            ),
            NFTA_TRACE_RULE_HANDLE => Self::RuleHandle(
                parse_u64_be(payload)
                    .context("invalid NFTA_TRACE_RULE_HANDLE value")?,
            ),
            NFTA_TRACE_TYPE => Self::Type(
                parse_u32_be(payload)
                    .context("invalid NFTA_TRACE_TYPE value")?
                    .into(),
            ),
            NFTA_TRACE_VERDICT => Self::Verdict(
                NfNlaList::parse(payload)
                    .context("invalid NFTA_TRACE_VERDICT value")?,
            ),
            NFTA_TRACE_ID => Self::Id(
                parse_u32_be(payload).context("invalid NFTA_TRACE_ID value")?,
            ),
            NFTA_TRACE_LL_HEADER => Self::LlHeader(payload.to_vec()),
            NFTA_TRACE_NETWORK_HEADER => Self::NetworkHeader(payload.to_vec()),
            NFTA_TRACE_TRANSPORT_HEADER => {
                Self::TransportHeader(payload.to_vec())
            }
            NFTA_TRACE_IIF => Self::Iif(
                parse_u32_be(payload)
                    .context("invalid NFTA_TRACE_IIF value")?,
            ),
            NFTA_TRACE_IIFTYPE => Self::IifType(
                parse_u16_be(payload)
                    .context("invalid NFTA_TRACE_IIFTYPE value")?,
            ),
            NFTA_TRACE_OIF => Self::Oif(
                parse_u32_be(payload)
                    .context("invalid NFTA_TRACE_OIF value")?,
            ),
            NFTA_TRACE_OIFTYPE => Self::OifType(
                parse_u16_be(payload)
                    .context("invalid NFTA_TRACE_OIFTYPE value")?,
            ),
            NFTA_TRACE_MARK => Self::Mark(
                parse_u32_be(payload)
                    .context("invalid NFTA_TRACE_MARK value")?,
            ),
            NFTA_TRACE_NFPROTO => Self::NfProto(
                parse_u32_be(payload)
                    .context("invalid NFTA_TRACE_NFPROTO value")?,
            ),
            NFTA_TRACE_POLICY => Self::Policy(
                parse_u32_be(payload)
                    .context("invalid NFTA_TRACE_POLICY value")?,
            ),
            NFTA_TRACE_CT_ID => Self::CtId(
                parse_u32_be(payload)
                    .context("invalid NFTA_TRACE_CT_ID value")?,
            ),
            NFTA_TRACE_CT_DIRECTION => Self::CtDirection(
                parse_u8(payload)
                    .context("invalid NFTA_TRACE_CT_DIRECTION value")?,
            ),
            NFTA_TRACE_CT_STATUS => Self::CtStatus(
                parse_u32_be(payload)
                    .context("invalid NFTA_TRACE_CT_STATUS value")?,
            ),
            NFTA_TRACE_CT_STATE => Self::CtState(
                parse_u32_be(payload)
                    .context("invalid NFTA_TRACE_CT_STATE value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
