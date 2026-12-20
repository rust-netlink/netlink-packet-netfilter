// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_u32_be, parse_u32_be, DecodeError, DefaultNla, ErrorContext as _,
    Nla, NlaBuffer, Parseable,
};

use crate::nftables::attributes::expression::NfRegister;
use crate::nlas::parse_nfproto_u32;
use crate::nlas::validate_empty_payload;
use crate::NfProtoFamily;
use netlink_packet_core::EncodeError;

const NFTA_TPROXY_UNSPEC: u16 = 0;
const NFTA_TPROXY_FAMILY: u16 = 1;
const NFTA_TPROXY_REG_ADDR: u16 = 2;
const NFTA_TPROXY_REG_PORT: u16 = 3;

/// Attribute of an nftables `tproxy` expression (`NFTA_TPROXY_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfTproxyAttribute {
    /// Unspecified attribute (`NFTA_TPROXY_UNSPEC`).
    Unspecified,
    /// Target address family (`NFTA_TPROXY_FAMILY`).
    Family(NfProtoFamily),
    /// Target address register (`NFTA_TPROXY_REG_ADDR`).
    AddressRegister(NfRegister),
    /// Target port register (`NFTA_TPROXY_REG_PORT`).
    PortRegister(NfRegister),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfTproxyAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_TPROXY_UNSPEC,
            Self::Family(_) => NFTA_TPROXY_FAMILY,
            Self::AddressRegister(_) => NFTA_TPROXY_REG_ADDR,
            Self::PortRegister(_) => NFTA_TPROXY_REG_PORT,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Family(family) => {
                append_u32_be(out, u32::from(u8::from(*family)))
            }
            Self::AddressRegister(register) | Self::PortRegister(register) => {
                append_u32_be(out, (*register).into())
            }
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfTproxyAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_TPROXY_UNSPEC => {
                validate_empty_payload(payload, "NFTA_TPROXY_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_TPROXY_FAMILY => {
                Self::Family(parse_nfproto_u32(payload, "NFTA_TPROXY_FAMILY")?)
            }
            NFTA_TPROXY_REG_ADDR => Self::AddressRegister(
                parse_u32_be(payload)
                    .context("invalid NFTA_TPROXY_REG_ADDR value")?
                    .into(),
            ),
            NFTA_TPROXY_REG_PORT => Self::PortRegister(
                parse_u32_be(payload)
                    .context("invalid NFTA_TPROXY_REG_PORT value")?
                    .into(),
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
