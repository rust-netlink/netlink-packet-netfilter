// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{append_bytes, EncodeError};
use netlink_packet_core::{DecodeError, DefaultNla, Nla, NlaBuffer, Parseable};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::nlas::validate_empty_payload;

const CTA_IP_UNSPEC: u16 = 0;
const CTA_IP_V4_SRC: u16 = 1;
const CTA_IP_V6_SRC: u16 = 3;
const CTA_IP_V4_DST: u16 = 2;
const CTA_IP_V6_DST: u16 = 4;

/// IP address attribute in a connection tracking tuple (`CTA_IP_*`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfIpTuple {
    /// Unspecified attribute (`CTA_IP_UNSPEC`).
    Unspecified,
    /// Source IP address.
    SourceAddress(IpAddr),
    /// Destination IP address.
    DestinationAddress(IpAddr),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

// Helper function needed for implementing the Nla trait
fn emit_ip(addr: &IpAddr, out: &mut EmitWriter<'_>) {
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
            NfIpTuple::Unspecified => CTA_IP_UNSPEC,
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
            NfIpTuple::Unspecified => {}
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
            CTA_IP_UNSPEC => {
                validate_empty_payload(payload, "CTA_IP_UNSPEC")?;
                Self::Unspecified
            }
            CTA_IP_V4_SRC => Self::SourceAddress(
                parse_ipv4(payload, "invalid CTA_IP_V4_SRC value")?.into(),
            ),
            CTA_IP_V6_SRC => Self::SourceAddress(
                parse_ipv6(payload, "invalid CTA_IP_V6_SRC value")?.into(),
            ),
            CTA_IP_V4_DST => Self::DestinationAddress(
                parse_ipv4(payload, "invalid CTA_IP_V4_DST value")?.into(),
            ),
            CTA_IP_V6_DST => Self::DestinationAddress(
                parse_ipv6(payload, "invalid CTA_IP_V6_DST value")?.into(),
            ),
            _ => NfIpTuple::Other(DefaultNla::parse(buf)?),
        };
        Ok(nla)
    }
}

fn parse_ipv4(
    payload: &[u8],
    error_msg: &str,
) -> Result<Ipv4Addr, DecodeError> {
    let octets: [u8; 4] = payload.try_into().map_err(|_| {
        DecodeError::from(format!("{error_msg}: expected 4 bytes"))
    })?;
    Ok(Ipv4Addr::from(octets))
}

fn parse_ipv6(
    payload: &[u8],
    error_msg: &str,
) -> Result<Ipv6Addr, DecodeError> {
    let octets: [u8; 16] = payload.try_into().map_err(|_| {
        DecodeError::from(format!("{error_msg}: expected 16 bytes"))
    })?;
    Ok(Ipv6Addr::from(octets))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nla(kind: u16, payload: &[u8]) -> Vec<u8> {
        let length = 4 + payload.len();
        let mut buffer = Vec::with_capacity((length + 3) & !3);
        buffer.extend_from_slice(&(length as u16).to_ne_bytes());
        buffer.extend_from_slice(&kind.to_ne_bytes());
        buffer.extend_from_slice(payload);
        buffer.resize((length + 3) & !3, 0);
        buffer
    }

    #[test]
    fn rejects_payloads_that_do_not_match_wire_family() {
        let v4_with_ipv6 = nla(CTA_IP_V4_SRC, &[0xaa; 16]);
        let buffer = NlaBuffer::new(&v4_with_ipv6).unwrap();
        assert!(NfIpTuple::parse(&buffer).is_err());

        let v6_with_ipv4 = nla(CTA_IP_V6_DST, &[10, 0, 0, 1]);
        let buffer = NlaBuffer::new(&v6_with_ipv4).unwrap();
        assert!(NfIpTuple::parse(&buffer).is_err());
    }
}
