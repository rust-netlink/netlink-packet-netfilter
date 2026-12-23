// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_u32_be, parse_u32_be, DecodeError, DefaultNla, ErrorContext as _,
    Nla, NlaBuffer, Parseable,
};

use crate::nftables::attributes::expression::NfRegister;
use crate::nlas::{parse_nfproto_u32, validate_empty_payload};
use crate::NfProtoFamily;
use netlink_packet_core::EncodeError;

const NFTA_FWD_UNSPEC: u16 = 0;
const NFTA_FWD_SREG_DEV: u16 = 1;
const NFTA_FWD_SREG_ADDR: u16 = 2;
const NFTA_FWD_NFPROTO: u16 = 3;

/// Attribute of an nftables `fwd` expression (`NFTA_FWD_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfFwdAttribute {
    /// Unspecified attribute (`NFTA_FWD_UNSPEC`).
    Unspecified,
    /// Source register containing the output device
    /// (`NFTA_FWD_SREG_DEV`).
    DeviceSourceRegister(NfRegister),
    /// Source register containing the next-hop address
    /// (`NFTA_FWD_SREG_ADDR`).
    AddressSourceRegister(NfRegister),
    /// Layer 3 family of the address register (`NFTA_FWD_NFPROTO`).
    Family(NfProtoFamily),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfFwdAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_FWD_UNSPEC,
            Self::DeviceSourceRegister(_) => NFTA_FWD_SREG_DEV,
            Self::AddressSourceRegister(_) => NFTA_FWD_SREG_ADDR,
            Self::Family(_) => NFTA_FWD_NFPROTO,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::DeviceSourceRegister(register)
            | Self::AddressSourceRegister(register) => {
                append_u32_be(out, (*register).into())
            }
            Self::Family(family) => {
                append_u32_be(out, u32::from(u8::from(*family)))
            }
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfFwdAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_FWD_UNSPEC => {
                validate_empty_payload(payload, "NFTA_FWD_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_FWD_SREG_DEV => Self::DeviceSourceRegister(
                parse_u32_be(payload)
                    .context("invalid NFTA_FWD_SREG_DEV value")?
                    .into(),
            ),
            NFTA_FWD_SREG_ADDR => Self::AddressSourceRegister(
                parse_u32_be(payload)
                    .context("invalid NFTA_FWD_SREG_ADDR value")?
                    .into(),
            ),
            NFTA_FWD_NFPROTO => {
                Self::Family(parse_nfproto_u32(payload, "NFTA_FWD_NFPROTO")?)
            }
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
