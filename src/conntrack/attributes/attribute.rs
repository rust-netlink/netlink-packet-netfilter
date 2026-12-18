// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_u32_be, parse_u32_be, DecodeError, DefaultNla, ErrorContext, Nla,
    NlaBuffer, NlasIterator, Parseable,
};

use crate::conntrack::attributes::{
    protoinfo::NfProtoInfo, status::NfStatus, tuple::NfTuple,
};
use netlink_packet_core::EncodeError;

const CTA_TUPLE_ORIG: u16 = 1;
const CTA_TUPLE_REPLY: u16 = 2;
const CTA_PROTOINFO: u16 = 4;
const CTA_STATUS: u16 = 3;
const CTA_TIMEOUT: u16 = 7;
const CTA_MARK: u16 = 8;

/// Connection tracking message attribute (`CTA_*`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfConntrackAttribute {
    /// Tuple for the original direction (`CTA_TUPLE_ORIG`).
    TupleOrig(Vec<NfTuple>),
    /// Tuple for the reply direction (`CTA_TUPLE_REPLY`).
    TupleReply(Vec<NfTuple>),
    /// Protocol-specific connection tracking information (`CTA_PROTOINFO`).
    ProtoInfo(Vec<NfProtoInfo>),
    /// Connection tracking status flags (`CTA_STATUS`).
    Status(NfStatus),
    /// Timeout in seconds (`CTA_TIMEOUT`).
    Timeout(u32),
    /// Connection tracking mark (`CTA_MARK`).
    Mark(u32),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfConntrackAttribute {
    fn kind(&self) -> u16 {
        match self {
            NfConntrackAttribute::TupleOrig(_) => CTA_TUPLE_ORIG,
            NfConntrackAttribute::TupleReply(_) => CTA_TUPLE_REPLY,
            NfConntrackAttribute::ProtoInfo(_) => CTA_PROTOINFO,
            NfConntrackAttribute::Status(_) => CTA_STATUS,
            NfConntrackAttribute::Timeout(_) => CTA_TIMEOUT,
            NfConntrackAttribute::Mark(_) => CTA_MARK,
            NfConntrackAttribute::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            NfConntrackAttribute::TupleOrig(attr) => {
                for op in attr {
                    op.emit_nested(out)?;
                }
            }
            NfConntrackAttribute::TupleReply(attr) => {
                for op in attr {
                    op.emit_nested(out)?;
                }
            }
            NfConntrackAttribute::ProtoInfo(attr) => {
                for op in attr {
                    op.emit_nested(out)?;
                }
            }
            NfConntrackAttribute::Status(attr) => {
                append_u32_be(out, (*attr).bits())
            }
            NfConntrackAttribute::Timeout(attr) => append_u32_be(out, *attr),
            NfConntrackAttribute::Mark(attr) => append_u32_be(out, *attr),
            NfConntrackAttribute::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
    fn is_nested(&self) -> bool {
        matches!(
            self,
            NfConntrackAttribute::TupleOrig(_)
                | NfConntrackAttribute::TupleReply(_)
                | NfConntrackAttribute::ProtoInfo(_)
        ) || matches!(self, NfConntrackAttribute::Other(attr) if attr.is_nested())
    }
}

impl<'buffer> Parseable<NlaBuffer<'buffer>> for NfConntrackAttribute {
    fn parse(buf: &NlaBuffer<'buffer>) -> Result<Self, DecodeError> {
        let kind = buf.kind_bare();
        let payload = buf.value();
        let nla = match kind {
            CTA_TUPLE_ORIG => {
                let mut tuples = Vec::new();
                for nlas in NlasIterator::new(payload)? {
                    let nlas = &nlas;
                    tuples.push(NfTuple::parse(nlas)?);
                }
                NfConntrackAttribute::TupleOrig(tuples)
            }
            CTA_TUPLE_REPLY => {
                let mut tuples = Vec::new();
                for nlas in NlasIterator::new(payload)? {
                    let nlas = &nlas;

                    tuples.push(NfTuple::parse(nlas)?);
                }
                NfConntrackAttribute::TupleReply(tuples)
            }
            CTA_PROTOINFO => {
                let mut proto_infos = Vec::new();
                for nlas in NlasIterator::new(payload)? {
                    let nlas = &nlas;
                    proto_infos.push(NfProtoInfo::parse(nlas)?);
                }
                NfConntrackAttribute::ProtoInfo(proto_infos)
            }
            CTA_STATUS => {
                NfConntrackAttribute::Status(NfStatus::from_bits_retain(
                    parse_u32_be(payload)
                        .context("invalid CTA_STATUS value")?,
                ))
            }
            CTA_TIMEOUT => NfConntrackAttribute::Timeout(
                parse_u32_be(payload).context("invalid CTA_TIMEOUT value")?,
            ),
            CTA_MARK => NfConntrackAttribute::Mark(
                parse_u32_be(payload).context("invalid CTA_MARK value")?,
            ),
            _ => NfConntrackAttribute::Other(DefaultNla::parse(buf)?),
        };
        Ok(nla)
    }
}
