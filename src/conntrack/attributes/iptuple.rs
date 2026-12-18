// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{append_bytes, EncodeError};
use netlink_packet_core::{
    parse_ip, DecodeError, DefaultNla, ErrorContext, Nla, NlaBuffer, Parseable,
};
use std::net::IpAddr;

const CTA_IP_V4_SRC: u16 = 1;
const CTA_IP_V6_SRC: u16 = 3;
const CTA_IP_V4_DST: u16 = 2;
const CTA_IP_V6_DST: u16 = 4;

/// IP address attribute in a connection tracking tuple (`CTA_IP_*`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfIpTuple {
    /// Source IP address.
    SourceAddress(IpAddr),
    /// Destination IP address.
    DestinationAddress(IpAddr),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

// Helper function needed for implementing the Nla trait
pub fn emit_ip(addr: &IpAddr, out: &mut EmitWriter<'_>) {
    match addr {
        IpAddr::V4(ip) => {
            append_bytes(out, ip.octets().as_slice());
        }
        IpAddr::V6(ip) => {
            append_bytes(out, ip.octets().as_slice());
        }
    }
}

impl Nla for NfIpTuple {
    fn kind(&self) -> u16 {
        match self {
            NfIpTuple::SourceAddress(attr) => match *attr {
                IpAddr::V4(_) => CTA_IP_V4_SRC,
                IpAddr::V6(_) => CTA_IP_V6_SRC,
            },
            NfIpTuple::DestinationAddress(attr) => match *attr {
                IpAddr::V4(_) => CTA_IP_V4_DST,
                IpAddr::V6(_) => CTA_IP_V6_DST,
            },
            NfIpTuple::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            NfIpTuple::SourceAddress(attr) => emit_ip(attr, out),
            NfIpTuple::DestinationAddress(attr) => emit_ip(attr, out),
            NfIpTuple::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}
impl<'buffer> Parseable<NlaBuffer<'buffer>> for NfIpTuple {
    fn parse(buf: &NlaBuffer<'buffer>) -> Result<Self, DecodeError> {
        let kind = buf.kind_bare();
        let payload = buf.value();
        let nla = match kind {
            CTA_IP_V4_SRC | CTA_IP_V6_SRC => Self::SourceAddress(
                parse_ip(payload).context("invalid SourceAddress value")?,
            ),
            CTA_IP_V4_DST | CTA_IP_V6_DST => Self::DestinationAddress(
                parse_ip(payload)
                    .context("invalid DestinationAddress value")?,
            ),
            _ => NfIpTuple::Other(DefaultNla::parse(buf)?),
        };
        Ok(nla)
    }
}
