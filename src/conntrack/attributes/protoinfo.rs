// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    DecodeError, DefaultNla, ErrorContext, Nla, NlaBuffer, Parseable,
    NLA_F_NESTED,
};

use crate::conntrack::attributes::{
    protoinfodccp::NfProtoInfoDccp, protoinfosctp::NfProtoInfoSctp,
    protoinfotcp::NfProtoInfoTcp,
};
use crate::nlas::validate_empty_payload;
use crate::NfNlaList;
use netlink_packet_core::EncodeError;

const CTA_PROTOINFO_UNSPEC: u16 = 0;
const CTA_PROTOINFO_TCP: u16 = 1;
const CTA_PROTOINFO_DCCP: u16 = 2;
const CTA_PROTOINFO_SCTP: u16 = 3;

/// Protocol-specific connection tracking information (`CTA_PROTOINFO_*`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfProtoInfo {
    /// Unspecified attribute (`CTA_PROTOINFO_UNSPEC`).
    Unspecified,
    /// TCP connection tracking information (`CTA_PROTOINFO_TCP`).
    Tcp(NfNlaList<NfProtoInfoTcp>),
    /// DCCP connection tracking information (`CTA_PROTOINFO_DCCP`).
    Dccp(NfNlaList<NfProtoInfoDccp>),
    /// SCTP connection tracking information (`CTA_PROTOINFO_SCTP`).
    Sctp(NfNlaList<NfProtoInfoSctp>),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}
impl Nla for NfProtoInfo {
    fn kind(&self) -> u16 {
        match self {
            NfProtoInfo::Unspecified => CTA_PROTOINFO_UNSPEC,
            NfProtoInfo::Tcp(_) => CTA_PROTOINFO_TCP,
            NfProtoInfo::Dccp(_) => CTA_PROTOINFO_DCCP,
            NfProtoInfo::Sctp(_) => CTA_PROTOINFO_SCTP,
            NfProtoInfo::Other(attr) => attr.kind(),
        }
    }
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            NfProtoInfo::Unspecified => {}
            NfProtoInfo::Tcp(nlas) => {
                for op in nlas {
                    op.emit_nested(out)?;
                }
            }
            NfProtoInfo::Dccp(nlas) => {
                for op in nlas {
                    op.emit_nested(out)?;
                }
            }
            NfProtoInfo::Sctp(nlas) => {
                for op in nlas {
                    op.emit_nested(out)?;
                }
            }
            NfProtoInfo::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
    fn is_nested(&self) -> bool {
        matches!(
            self,
            NfProtoInfo::Tcp(_) | NfProtoInfo::Dccp(_) | NfProtoInfo::Sctp(_)
        ) || (self.kind() & NLA_F_NESTED) != 0
    }
}

impl<'buffer> Parseable<NlaBuffer<'buffer>> for NfProtoInfo {
    fn parse(buf: &NlaBuffer<'buffer>) -> Result<Self, DecodeError> {
        let kind = buf.kind_bare();
        let payload = buf.value();
        let nla = match kind {
            CTA_PROTOINFO_UNSPEC => {
                validate_empty_payload(payload, "CTA_PROTOINFO_UNSPEC")?;
                NfProtoInfo::Unspecified
            }
            CTA_PROTOINFO_TCP => NfProtoInfo::Tcp(
                NfNlaList::parse(payload)
                    .context("invalid CTA_PROTOINFO_TCP value")?,
            ),
            CTA_PROTOINFO_DCCP => NfProtoInfo::Dccp(
                NfNlaList::parse(payload)
                    .context("invalid CTA_PROTOINFO_DCCP value")?,
            ),
            CTA_PROTOINFO_SCTP => NfProtoInfo::Sctp(
                NfNlaList::parse(payload)
                    .context("invalid CTA_PROTOINFO_SCTP value")?,
            ),
            _ => NfProtoInfo::Other(DefaultNla::parse(buf)?),
        };
        Ok(nla)
    }
}
