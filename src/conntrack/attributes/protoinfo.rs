// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    DecodeError, DefaultNla, Nla, NlaBuffer, NlasIterator, Parseable,
    NLA_F_NESTED,
};

use crate::conntrack::attributes::protoinfotcp::NfProtoInfoTcp;
use netlink_packet_core::EncodeError;

const CTA_PROTOINFO_TCP: u16 = 1;

/// Protocol-specific connection tracking information (`CTA_PROTOINFO_*`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfProtoInfo {
    /// TCP connection tracking information (`CTA_PROTOINFO_TCP`).
    TCP(Vec<NfProtoInfoTcp>),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}
impl Nla for NfProtoInfo {
    fn kind(&self) -> u16 {
        match self {
            NfProtoInfo::TCP(_) => CTA_PROTOINFO_TCP,
            NfProtoInfo::Other(attr) => attr.kind(),
        }
    }
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            NfProtoInfo::TCP(nlas) => {
                for op in nlas {
                    op.emit_nested(out)?;
                }
            }
            NfProtoInfo::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
    fn is_nested(&self) -> bool {
        matches!(self, NfProtoInfo::TCP(_)) || (self.kind() & NLA_F_NESTED) != 0
    }
}

impl<'buffer> Parseable<NlaBuffer<'buffer>> for NfProtoInfo {
    fn parse(buf: &NlaBuffer<'buffer>) -> Result<Self, DecodeError> {
        let kind = buf.kind_bare();
        let payload = buf.value();
        let nla = match kind {
            CTA_PROTOINFO_TCP => {
                let mut proto_info_tcps = Vec::new();
                for nlas in NlasIterator::new(payload)? {
                    let nlas = &nlas;
                    proto_info_tcps.push(NfProtoInfoTcp::parse(nlas)?);
                }
                NfProtoInfo::TCP(proto_info_tcps)
            }
            _ => NfProtoInfo::Other(DefaultNla::parse(buf)?),
        };
        Ok(nla)
    }
}
