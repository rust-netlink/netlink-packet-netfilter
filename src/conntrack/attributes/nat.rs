// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use std::net::{Ipv4Addr, Ipv6Addr};

use netlink_packet_core::{
    append_u16_be, append_u32_be, parse_u16_be, parse_u32_be, DecodeError,
    DefaultNla, Emitable as _, ErrorContext, Nla, NlaBuffer, NlasIterator,
    Parseable, NLA_F_NESTED,
};

use netlink_packet_core::{append_bytes, EncodeError};

use crate::nlas::validate_empty_payload;

const CTA_NAT_UNSPEC: u16 = 0;
const CTA_NAT_V4_MINIP: u16 = 1;
const CTA_NAT_V4_MAXIP: u16 = 2;
const CTA_NAT_PROTO: u16 = 3;
const CTA_NAT_V6_MINIP: u16 = 4;
const CTA_NAT_V6_MAXIP: u16 = 5;

const CTA_PROTONAT_UNSPEC: u16 = 0;
const CTA_PROTONAT_PORT_MIN: u16 = 1;
const CTA_PROTONAT_PORT_MAX: u16 = 2;

/// Protocol port range in a conntrack NAT attribute (`ctattr_protonat`).
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfConntrackProtoNatAttribute {
    /// Unspecified attribute (`CTA_PROTONAT_UNSPEC`).
    Unspecified,
    /// Lowest port in the range (`CTA_PROTONAT_PORT_MIN`).
    PortMin(u16),
    /// Highest port in the range (`CTA_PROTONAT_PORT_MAX`).
    PortMax(u16),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfConntrackProtoNatAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => CTA_PROTONAT_UNSPEC,
            Self::PortMin(_) => CTA_PROTONAT_PORT_MIN,
            Self::PortMax(_) => CTA_PROTONAT_PORT_MAX,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::PortMin(port) | Self::PortMax(port) => {
                append_u16_be(out, *port)
            }
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfConntrackProtoNatAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            CTA_PROTONAT_UNSPEC => {
                validate_empty_payload(payload, "CTA_PROTONAT_UNSPEC")?;
                Self::Unspecified
            }
            CTA_PROTONAT_PORT_MIN => Self::PortMin(
                parse_u16_be(payload)
                    .context("invalid CTA_PROTONAT_PORT_MIN value")?,
            ),
            CTA_PROTONAT_PORT_MAX => Self::PortMax(
                parse_u16_be(payload)
                    .context("invalid CTA_PROTONAT_PORT_MAX value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// Conntrack NAT range attribute (`ctattr_nat`).
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfConntrackNatAttribute {
    /// Unspecified attribute (`CTA_NAT_UNSPEC`).
    Unspecified,
    /// Minimum IPv4 address (`CTA_NAT_V4_MINIP`).
    Ipv4Min(Ipv4Addr),
    /// Maximum IPv4 address (`CTA_NAT_V4_MAXIP`).
    Ipv4Max(Ipv4Addr),
    /// Protocol port range (`CTA_NAT_PROTO`).
    Protocol(Vec<NfConntrackProtoNatAttribute>),
    /// Minimum IPv6 address (`CTA_NAT_V6_MINIP`).
    Ipv6Min(Ipv6Addr),
    /// Maximum IPv6 address (`CTA_NAT_V6_MAXIP`).
    Ipv6Max(Ipv6Addr),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfConntrackNatAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => CTA_NAT_UNSPEC,
            Self::Ipv4Min(_) => CTA_NAT_V4_MINIP,
            Self::Ipv4Max(_) => CTA_NAT_V4_MAXIP,
            Self::Protocol(_) => CTA_NAT_PROTO | NLA_F_NESTED,
            Self::Ipv6Min(_) => CTA_NAT_V6_MINIP,
            Self::Ipv6Max(_) => CTA_NAT_V6_MAXIP,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Ipv4Min(address) | Self::Ipv4Max(address) => {
                append_u32_be(out, u32::from(*address))
            }
            Self::Protocol(attributes) => {
                attributes.as_slice().emit_nested(out)?
            }
            Self::Ipv6Min(address) | Self::Ipv6Max(address) => {
                append_bytes(out, address.octets().as_slice())
            }
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }

    fn is_nested(&self) -> bool {
        matches!(self, Self::Protocol(_)) || (self.kind() & NLA_F_NESTED) != 0
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfConntrackNatAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            CTA_NAT_UNSPEC => {
                validate_empty_payload(payload, "CTA_NAT_UNSPEC")?;
                Self::Unspecified
            }
            CTA_NAT_V4_MINIP => Self::Ipv4Min(Ipv4Addr::from(
                parse_u32_be(payload)
                    .context("invalid CTA_NAT_V4_MINIP value")?,
            )),
            CTA_NAT_V4_MAXIP => Self::Ipv4Max(Ipv4Addr::from(
                parse_u32_be(payload)
                    .context("invalid CTA_NAT_V4_MAXIP value")?,
            )),
            CTA_NAT_PROTO => {
                let mut attributes = vec![];
                for nla in NlasIterator::new(payload)? {
                    attributes.push(
                        NfConntrackProtoNatAttribute::parse(&nla)
                            .context("invalid CTA_NAT_PROTO value")?,
                    );
                }
                Self::Protocol(attributes)
            }
            CTA_NAT_V6_MINIP => Self::Ipv6Min(parse_ipv6(
                payload,
                "invalid CTA_NAT_V6_MINIP value",
            )?),
            CTA_NAT_V6_MAXIP => Self::Ipv6Max(parse_ipv6(
                payload,
                "invalid CTA_NAT_V6_MAXIP value",
            )?),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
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
