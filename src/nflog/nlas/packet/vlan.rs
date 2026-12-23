// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::EncodeError;
use netlink_packet_core::EthernetProtocol;
use netlink_packet_core::{
    append_u16_be, parse_u16_be, DecodeError, DefaultNla, ErrorContext, Nla,
    NlaBuffer, Parseable,
};

use crate::nlas::validate_fixed_payload_len;

const NFULA_VLAN_UNSPEC: u16 = libc::NFULA_VLAN_UNSPEC as u16;
const NFULA_VLAN_PROTO: u16 = libc::NFULA_VLAN_PROTO as u16;
const NFULA_VLAN_TCI: u16 = libc::NFULA_VLAN_TCI as u16;

/// VLAN information attached to a logged packet (`NFULA_VLAN_*`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfVlanAttribute {
    /// Unspecified attribute (`NFULA_VLAN_UNSPEC`).
    Unspecified,
    /// VLAN protocol (`NFULA_VLAN_PROTO`).
    Protocol(EthernetProtocol),
    /// VLAN tag control information (`NFULA_VLAN_TCI`).
    Tci(u16),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfVlanAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFULA_VLAN_UNSPEC,
            Self::Protocol(_) => NFULA_VLAN_PROTO,
            Self::Tci(_) => NFULA_VLAN_TCI,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Protocol(value) => append_u16_be(out, (*value).into()),
            Self::Tci(value) => append_u16_be(out, *value),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'buffer> Parseable<NlaBuffer<'buffer>> for NfVlanAttribute {
    fn parse(buf: &NlaBuffer<'buffer>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFULA_VLAN_UNSPEC => {
                validate_fixed_payload_len(payload, 0, "NFULA_VLAN_UNSPEC")?;
                Self::Unspecified
            }
            NFULA_VLAN_PROTO => Self::Protocol(
                parse_u16_be(payload)
                    .context("invalid NFULA_VLAN_PROTO value")?
                    .into(),
            ),
            NFULA_VLAN_TCI => Self::Tci(
                parse_u16_be(payload)
                    .context("invalid NFULA_VLAN_TCI value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_round_trips_unknown_ethertype() {
        let attribute =
            NfVlanAttribute::Protocol(EthernetProtocol::Other(0x88b6));
        let mut buffer = Vec::new();

        attribute.emit(&mut buffer).unwrap();

        let parsed =
            NfVlanAttribute::parse(&NlaBuffer::new(&buffer).unwrap()).unwrap();
        assert_eq!(parsed, attribute);
    }

    #[test]
    fn rejects_payload_on_unspecified_attribute() {
        let raw = [0x05, 0x00, 0x00, 0x00, 0xaa, 0x00, 0x00, 0x00];
        let buffer = NlaBuffer::new(&raw).unwrap();

        assert!(NfVlanAttribute::parse(&buffer).is_err());
    }
}
