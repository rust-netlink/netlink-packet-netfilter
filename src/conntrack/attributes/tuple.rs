// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    DecodeError, DefaultNla, Nla, NlaBuffer, NlasIterator, Parseable,
    NLA_F_NESTED,
};

use crate::conntrack::attributes::{iptuple::IpTuple, prototuple::ProtoTuple};
use netlink_packet_core::EncodeError;

const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Tuple {
    Ip(Vec<IpTuple>),
    Proto(Vec<ProtoTuple>),
    Other(DefaultNla),
}

impl Nla for Tuple {
    fn kind(&self) -> u16 {
        match self {
            Tuple::Ip(_) => CTA_TUPLE_IP,
            Tuple::Proto(_) => CTA_TUPLE_PROTO,
            Tuple::Other(attr) => attr.kind(),
        }
    }
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Tuple::Ip(nlas) => {
                for op in nlas {
                    op.emit_nested(out)?;
                }
            }
            Tuple::Proto(nlas) => {
                for op in nlas {
                    op.emit_nested(out)?;
                }
            }
            Tuple::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
    fn is_nested(&self) -> bool {
        matches!(self, Tuple::Ip(_) | Tuple::Proto(_))
            || (self.kind() & NLA_F_NESTED) != 0
    }
}
impl<'buffer> Parseable<NlaBuffer<'buffer>> for Tuple {
    fn parse(buf: &NlaBuffer<'buffer>) -> Result<Self, DecodeError> {
        let kind = buf.kind_bare();
        let payload = buf.value();
        let nla = match kind {
            CTA_TUPLE_IP => {
                let mut ip_tuples = Vec::new();
                for nlas in NlasIterator::new(payload)? {
                    let nlas = &nlas;
                    ip_tuples.push(IpTuple::parse(nlas)?);
                }
                Tuple::Ip(ip_tuples)
            }
            CTA_TUPLE_PROTO => {
                let mut proto_tuples = Vec::new();
                for nlas in NlasIterator::new(payload)? {
                    let nlas = &nlas;
                    proto_tuples.push(ProtoTuple::parse(nlas)?);
                }
                Tuple::Proto(proto_tuples)
            }
            _ => Tuple::Other(DefaultNla::parse(buf)?),
        };
        Ok(nla)
    }
}
