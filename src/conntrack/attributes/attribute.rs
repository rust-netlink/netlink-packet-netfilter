// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_u32_be, parse_u32_be, DecodeError, DefaultNla, ErrorContext, Nla,
    NlaBuffer, NlasIterator, Parseable,
};

use crate::conntrack::attributes::{
    protoinfo::ProtoInfo, status::Status, tuple::Tuple,
};
use netlink_packet_core::EncodeError;

const CTA_TUPLE_ORIG: u16 = 1;
const CTA_TUPLE_REPLY: u16 = 2;
const CTA_PROTOINFO: u16 = 4;
const CTA_STATUS: u16 = 3;
const CTA_TIMEOUT: u16 = 7;
const CTA_MARK: u16 = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConntrackAttribute {
    TupleOrig(Vec<Tuple>),
    TupleReply(Vec<Tuple>),
    ProtoInfo(Vec<ProtoInfo>),
    Status(Status),
    Timeout(u32),
    Mark(u32),
    Other(DefaultNla),
}

impl Nla for ConntrackAttribute {
    fn kind(&self) -> u16 {
        match self {
            ConntrackAttribute::TupleOrig(_) => CTA_TUPLE_ORIG,
            ConntrackAttribute::TupleReply(_) => CTA_TUPLE_REPLY,
            ConntrackAttribute::ProtoInfo(_) => CTA_PROTOINFO,
            ConntrackAttribute::Status(_) => CTA_STATUS,
            ConntrackAttribute::Timeout(_) => CTA_TIMEOUT,
            ConntrackAttribute::Mark(_) => CTA_MARK,
            ConntrackAttribute::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            ConntrackAttribute::TupleOrig(attr) => {
                for op in attr {
                    op.emit_nested(out)?;
                }
            }
            ConntrackAttribute::TupleReply(attr) => {
                for op in attr {
                    op.emit_nested(out)?;
                }
            }
            ConntrackAttribute::ProtoInfo(attr) => {
                for op in attr {
                    op.emit_nested(out)?;
                }
            }
            ConntrackAttribute::Status(attr) => {
                append_u32_be(out, (*attr).bits())
            }
            ConntrackAttribute::Timeout(attr) => append_u32_be(out, *attr),
            ConntrackAttribute::Mark(attr) => append_u32_be(out, *attr),
            ConntrackAttribute::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
    fn is_nested(&self) -> bool {
        matches!(
            self,
            ConntrackAttribute::TupleOrig(_)
                | ConntrackAttribute::TupleReply(_)
                | ConntrackAttribute::ProtoInfo(_)
        ) || matches!(self, ConntrackAttribute::Other(attr) if attr.is_nested())
    }
}

impl<'buffer> Parseable<NlaBuffer<'buffer>> for ConntrackAttribute {
    fn parse(buf: &NlaBuffer<'buffer>) -> Result<Self, DecodeError> {
        let kind = buf.kind_bare();
        let payload = buf.value();
        let nla = match kind {
            CTA_TUPLE_ORIG => {
                let mut tuples = Vec::new();
                for nlas in NlasIterator::new(payload)? {
                    let nlas = &nlas;
                    tuples.push(Tuple::parse(nlas)?);
                }
                ConntrackAttribute::TupleOrig(tuples)
            }
            CTA_TUPLE_REPLY => {
                let mut tuples = Vec::new();
                for nlas in NlasIterator::new(payload)? {
                    let nlas = &nlas;

                    tuples.push(Tuple::parse(nlas)?);
                }
                ConntrackAttribute::TupleReply(tuples)
            }
            CTA_PROTOINFO => {
                let mut proto_infos = Vec::new();
                for nlas in NlasIterator::new(payload)? {
                    let nlas = &nlas;
                    proto_infos.push(ProtoInfo::parse(nlas)?);
                }
                ConntrackAttribute::ProtoInfo(proto_infos)
            }
            CTA_STATUS => ConntrackAttribute::Status(Status::from_bits_retain(
                parse_u32_be(payload).context("invalid CTA_STATUS value")?,
            )),
            CTA_TIMEOUT => ConntrackAttribute::Timeout(
                parse_u32_be(payload).context("invalid CTA_TIMEOUT value")?,
            ),
            CTA_MARK => ConntrackAttribute::Mark(
                parse_u32_be(payload).context("invalid CTA_MARK value")?,
            ),
            _ => ConntrackAttribute::Other(DefaultNla::parse(buf)?),
        };
        Ok(nla)
    }
}
