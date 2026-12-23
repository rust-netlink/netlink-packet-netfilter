// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_bytes, append_u32_be, parse_string, parse_u32_be, DecodeError,
    DefaultNla, ErrorContext as _, Nla, NlaBuffer, Parseable,
};

use crate::nftables::attributes::expression::NfRegister;
use crate::nftables::NfObjectType;
use crate::nlas::validate_empty_payload;
use netlink_packet_core::EncodeError;

const NFTA_OBJREF_UNSPEC: u16 = 0;
const NFTA_OBJREF_IMM_TYPE: u16 = 1;
const NFTA_OBJREF_IMM_NAME: u16 = 2;
const NFTA_OBJREF_SET_SREG: u16 = 3;
const NFTA_OBJREF_SET_NAME: u16 = 4;
const NFTA_OBJREF_SET_ID: u16 = 5;

/// Attribute of an nftables `objref` expression (`NFTA_OBJREF_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfObjrefAttribute {
    /// Unspecified attribute (`NFTA_OBJREF_UNSPEC`).
    Unspecified,
    /// Immediate object type (`NFTA_OBJREF_IMM_TYPE`).
    ImmediateType(NfObjectType),
    /// Immediate object name (`NFTA_OBJREF_IMM_NAME`).
    ImmediateName(String),
    /// Source register for map lookup (`NFTA_OBJREF_SET_SREG`).
    SetSourceRegister(NfRegister),
    /// Set name for map lookup (`NFTA_OBJREF_SET_NAME`).
    SetName(String),
    /// Transaction-local set ID (`NFTA_OBJREF_SET_ID`).
    SetId(u32),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfObjrefAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_OBJREF_UNSPEC,
            Self::ImmediateType(_) => NFTA_OBJREF_IMM_TYPE,
            Self::ImmediateName(_) => NFTA_OBJREF_IMM_NAME,
            Self::SetSourceRegister(_) => NFTA_OBJREF_SET_SREG,
            Self::SetName(_) => NFTA_OBJREF_SET_NAME,
            Self::SetId(_) => NFTA_OBJREF_SET_ID,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::ImmediateType(object_type) => {
                append_u32_be(out, (*object_type).into())
            }
            Self::ImmediateName(name) | Self::SetName(name) => {
                append_bytes(out, name.as_bytes());
                out.push(0);
            }
            Self::SetSourceRegister(register) => {
                append_u32_be(out, (*register).into())
            }
            Self::SetId(id) => append_u32_be(out, *id),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfObjrefAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_OBJREF_UNSPEC => {
                validate_empty_payload(payload, "NFTA_OBJREF_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_OBJREF_IMM_TYPE => Self::ImmediateType(
                parse_u32_be(payload)
                    .context("invalid NFTA_OBJREF_IMM_TYPE value")?
                    .into(),
            ),
            NFTA_OBJREF_IMM_NAME => Self::ImmediateName(
                parse_string(payload)
                    .context("invalid NFTA_OBJREF_IMM_NAME value")?,
            ),
            NFTA_OBJREF_SET_SREG => Self::SetSourceRegister(
                parse_u32_be(payload)
                    .context("invalid NFTA_OBJREF_SET_SREG value")?
                    .into(),
            ),
            NFTA_OBJREF_SET_NAME => Self::SetName(
                parse_string(payload)
                    .context("invalid NFTA_OBJREF_SET_NAME value")?,
            ),
            NFTA_OBJREF_SET_ID => Self::SetId(
                parse_u32_be(payload)
                    .context("invalid NFTA_OBJREF_SET_ID value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
