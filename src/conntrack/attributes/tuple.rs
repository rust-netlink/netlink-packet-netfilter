// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_u16_be, parse_u16_be, DecodeError, DefaultNla, ErrorContext, Nla,
    NlaBuffer, NlasIterator, Parseable, NLA_F_NESTED,
};

use crate::conntrack::attributes::{
    iptuple::NfIpTuple, prototuple::NfProtoTuple,
};
use crate::nlas::validate_empty_payload;
use netlink_packet_core::EncodeError;

const CTA_TUPLE_UNSPEC: u16 = 0;
const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;
const CTA_TUPLE_ZONE: u16 = 3;

/// Connection tracking tuple attribute (`CTA_TUPLE_*`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfTuple {
    /// Unspecified attribute (`CTA_TUPLE_UNSPEC`).
    Unspecified,
    /// IP address tuple (`CTA_TUPLE_IP`).
    Ip(Vec<NfIpTuple>),
    /// Protocol tuple (`CTA_TUPLE_PROTO`).
    Proto(Vec<NfProtoTuple>),
    /// Tuple zone (`CTA_TUPLE_ZONE`).
    Zone(u16),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfTuple {
    fn kind(&self) -> u16 {
        match self {
            NfTuple::Unspecified => CTA_TUPLE_UNSPEC,
            NfTuple::Ip(_) => CTA_TUPLE_IP,
            NfTuple::Proto(_) => CTA_TUPLE_PROTO,
            NfTuple::Zone(_) => CTA_TUPLE_ZONE,
            NfTuple::Other(attr) => attr.kind(),
        }
    }
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            NfTuple::Unspecified => {}
            NfTuple::Ip(nlas) => {
                for op in nlas {
                    op.emit_nested(out)?;
                }
            }
            NfTuple::Proto(nlas) => {
                for op in nlas {
                    op.emit_nested(out)?;
                }
            }
            NfTuple::Zone(zone) => append_u16_be(out, *zone),
            NfTuple::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
    fn is_nested(&self) -> bool {
        matches!(self, NfTuple::Ip(_) | NfTuple::Proto(_))
            || (self.kind() & NLA_F_NESTED) != 0
    }
}
impl<'buffer> Parseable<NlaBuffer<'buffer>> for NfTuple {
    fn parse(buf: &NlaBuffer<'buffer>) -> Result<Self, DecodeError> {
        let kind = buf.kind_bare();
        let payload = buf.value();
        let nla = match kind {
            CTA_TUPLE_UNSPEC => {
                validate_empty_payload(payload, "CTA_TUPLE_UNSPEC")?;
                NfTuple::Unspecified
            }
            CTA_TUPLE_IP => {
                let mut ip_tuples = Vec::new();
                for nlas in NlasIterator::new(payload)? {
                    let nlas = &nlas;
                    ip_tuples.push(NfIpTuple::parse(nlas)?);
                }
                NfTuple::Ip(ip_tuples)
            }
            CTA_TUPLE_PROTO => {
                let mut proto_tuples = Vec::new();
                for nlas in NlasIterator::new(payload)? {
                    let nlas = &nlas;
                    proto_tuples.push(NfProtoTuple::parse(nlas)?);
                }
                NfTuple::Proto(proto_tuples)
            }
            CTA_TUPLE_ZONE => NfTuple::Zone(
                parse_u16_be(payload)
                    .context("invalid CTA_TUPLE_ZONE value")?,
            ),
            _ => NfTuple::Other(DefaultNla::parse(buf)?),
        };
        Ok(nla)
    }
}
