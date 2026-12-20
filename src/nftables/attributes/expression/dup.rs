// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_u32_be, parse_u32_be, DecodeError, DefaultNla, ErrorContext as _,
    Nla, NlaBuffer, Parseable,
};

use crate::nftables::attributes::expression::NfRegister;
use crate::nlas::validate_empty_payload;
use netlink_packet_core::EncodeError;

const NFTA_DUP_UNSPEC: u16 = 0;
const NFTA_DUP_SREG_ADDR: u16 = 1;
const NFTA_DUP_SREG_DEV: u16 = 2;

/// Attribute of an nftables `dup` expression (`NFTA_DUP_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfDupAttribute {
    /// Unspecified attribute (`NFTA_DUP_UNSPEC`).
    Unspecified,
    /// Source register containing the address (`NFTA_DUP_SREG_ADDR`).
    AddressSourceRegister(NfRegister),
    /// Source register containing the output device (`NFTA_DUP_SREG_DEV`).
    DeviceSourceRegister(NfRegister),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfDupAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_DUP_UNSPEC,
            Self::AddressSourceRegister(_) => NFTA_DUP_SREG_ADDR,
            Self::DeviceSourceRegister(_) => NFTA_DUP_SREG_DEV,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::AddressSourceRegister(register)
            | Self::DeviceSourceRegister(register) => {
                append_u32_be(out, (*register).into())
            }
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfDupAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_DUP_UNSPEC => {
                validate_empty_payload(payload, "NFTA_DUP_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_DUP_SREG_ADDR => Self::AddressSourceRegister(
                parse_u32_be(payload)
                    .context("invalid NFTA_DUP_SREG_ADDR value")?
                    .into(),
            ),
            NFTA_DUP_SREG_DEV => Self::DeviceSourceRegister(
                parse_u32_be(payload)
                    .context("invalid NFTA_DUP_SREG_DEV value")?
                    .into(),
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
