// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    parse_u8, DecodeError, DefaultNla, Emitable, ErrorContext, Nla, NlaBuffer,
    Parseable,
};

use crate::conntrack::attributes::{
    tcp_flags::NfTcpFlags, tcp_state::NfTcpState,
};
use netlink_packet_core::EncodeError;

const CTA_PROTOINFO_TCP_STATE: u16 = 1;
const CTA_PROTOINFO_TCP_WSCALE_ORIGINAL: u16 = 2;
const CTA_PROTOINFO_TCP_WSCALE_REPLY: u16 = 3;
const CTA_PROTOINFO_TCP_FLAGS_ORIGINAL: u16 = 4;
const CTA_PROTOINFO_TCP_FLAGS_REPLY: u16 = 5;

/// TCP connection tracking information (`CTA_PROTOINFO_TCP_*`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfProtoInfoTcp {
    /// TCP connection state (`CTA_PROTOINFO_TCP_STATE`).
    State(NfTcpState),
    /// Window scale for the original direction
    /// (`CTA_PROTOINFO_TCP_WSCALE_ORIGINAL`).
    OriginalWindowScale(u8),
    /// Window scale for the reply direction
    /// (`CTA_PROTOINFO_TCP_WSCALE_REPLY`).
    ReplyWindowScale(u8),
    /// TCP flags and mask for the original direction
    /// (`CTA_PROTOINFO_TCP_FLAGS_ORIGINAL`).
    OriginalFlags(NfTcpFlags),
    /// TCP flags and mask for the reply direction
    /// (`CTA_PROTOINFO_TCP_FLAGS_REPLY`).
    ReplyFlags(NfTcpFlags),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}
impl Nla for NfProtoInfoTcp {
    fn kind(&self) -> u16 {
        match self {
            NfProtoInfoTcp::State(_) => CTA_PROTOINFO_TCP_STATE,
            NfProtoInfoTcp::OriginalWindowScale(_) => {
                CTA_PROTOINFO_TCP_WSCALE_ORIGINAL
            }
            NfProtoInfoTcp::ReplyWindowScale(_) => {
                CTA_PROTOINFO_TCP_WSCALE_REPLY
            }
            NfProtoInfoTcp::OriginalFlags(_) => {
                CTA_PROTOINFO_TCP_FLAGS_ORIGINAL
            }
            NfProtoInfoTcp::ReplyFlags(_) => CTA_PROTOINFO_TCP_FLAGS_REPLY,
            NfProtoInfoTcp::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            NfProtoInfoTcp::State(attr) => out.push((*attr).into()),
            NfProtoInfoTcp::OriginalWindowScale(attr) => out.push(*attr),
            NfProtoInfoTcp::ReplyWindowScale(attr) => out.push(*attr),
            NfProtoInfoTcp::OriginalFlags(attr) => attr.emit_nested(out)?,
            NfProtoInfoTcp::ReplyFlags(attr) => attr.emit_nested(out)?,
            NfProtoInfoTcp::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}
impl<'buffer> Parseable<NlaBuffer<'buffer>> for NfProtoInfoTcp {
    fn parse(buf: &NlaBuffer<'buffer>) -> Result<Self, DecodeError> {
        let kind = buf.kind_bare();
        let payload = buf.value();
        let nla = match kind {
            CTA_PROTOINFO_TCP_STATE => NfProtoInfoTcp::State(
                parse_u8(payload)
                    .context("invalid CTA_PROTOINFO_TCP_STATE value")?
                    .into(),
            ),
            CTA_PROTOINFO_TCP_WSCALE_ORIGINAL => {
                NfProtoInfoTcp::OriginalWindowScale(parse_u8(payload).context(
                    "invalid CTA_PROTOINFO_TCP_WSCALE_ORIGINAL value",
                )?)
            }
            CTA_PROTOINFO_TCP_WSCALE_REPLY => NfProtoInfoTcp::ReplyWindowScale(
                parse_u8(payload)
                    .context("invalid CTA_PROTOINFO_TCP_WSCALE_REPLY value")?,
            ),
            CTA_PROTOINFO_TCP_FLAGS_ORIGINAL => NfProtoInfoTcp::OriginalFlags(
                NfTcpFlags::parse(payload).context(
                    "invalid CTA_PROTOINFO_TCP_FLAGS_ORIGINAL value",
                )?,
            ),
            CTA_PROTOINFO_TCP_FLAGS_REPLY => NfProtoInfoTcp::ReplyFlags(
                NfTcpFlags::parse(payload)
                    .context("invalid CTA_PROTOINFO_TCP_FLAGS_REPLY value")?,
            ),
            _ => NfProtoInfoTcp::Other(DefaultNla::parse(buf)?),
        };
        Ok(nla)
    }
}
