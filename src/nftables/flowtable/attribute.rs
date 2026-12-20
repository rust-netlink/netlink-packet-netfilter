// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_bytes, append_u32_be, append_u64_be, parse_string, parse_u32_be,
    parse_u64_be, DecodeError, DefaultNla, Emitable as _, ErrorContext as _,
    Nla, NlaBuffer, Parseable, NLA_F_NESTED,
};

use crate::nftables::flowtable::{NfFlowTableFlags, NfFlowTableHook};
use crate::nlas::validate_empty_payload;
use crate::NfNlaList;
use netlink_packet_core::EncodeError;

const NFTA_FLOWTABLE_UNSPEC: u16 = 0;
const NFTA_FLOWTABLE_TABLE: u16 = 1;
const NFTA_FLOWTABLE_NAME: u16 = 2;
const NFTA_FLOWTABLE_HOOK: u16 = 3;
const NFTA_FLOWTABLE_USE: u16 = 4;
const NFTA_FLOWTABLE_HANDLE: u16 = 5;
const NFTA_FLOWTABLE_FLAGS: u16 = 7;

/// nftables flow table attribute (`NFTA_FLOWTABLE_*`).
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfFlowTableAttribute {
    /// Unspecified attribute (`NFTA_FLOWTABLE_UNSPEC`).
    Unspecified,
    /// Name of the table containing this flow table.
    Table(String),
    /// Name of this flow table.
    Name(String),
    /// Hook configuration (`NFTA_FLOWTABLE_HOOK`).
    Hook(NfNlaList<NfFlowTableHook>),
    /// Number of references to this flow table.
    Use(u32),
    /// Numeric handle of this flow table.
    Handle(u64),
    /// Flow table flags (`NFTA_FLOWTABLE_FLAGS`).
    Flags(NfFlowTableFlags),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfFlowTableAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_FLOWTABLE_UNSPEC,
            Self::Table(_) => NFTA_FLOWTABLE_TABLE,
            Self::Name(_) => NFTA_FLOWTABLE_NAME,
            Self::Hook(_) => NFTA_FLOWTABLE_HOOK | NLA_F_NESTED,
            Self::Use(_) => NFTA_FLOWTABLE_USE,
            Self::Handle(_) => NFTA_FLOWTABLE_HANDLE,
            Self::Flags(_) => NFTA_FLOWTABLE_FLAGS,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Table(name) | Self::Name(name) => {
                append_bytes(out, name.as_bytes());
                out.push(0);
            }
            Self::Hook(hook) => hook.emit_nested(out)?,
            Self::Use(value) => append_u32_be(out, *value),
            Self::Handle(value) => append_u64_be(out, *value),
            Self::Flags(flags) => append_u32_be(out, flags.bits()),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfFlowTableAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_FLOWTABLE_UNSPEC => {
                validate_empty_payload(payload, "NFTA_FLOWTABLE_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_FLOWTABLE_TABLE => Self::Table(
                parse_string(payload)
                    .context("invalid NFTA_FLOWTABLE_TABLE value")?,
            ),
            NFTA_FLOWTABLE_NAME => Self::Name(
                parse_string(payload)
                    .context("invalid NFTA_FLOWTABLE_NAME value")?,
            ),
            NFTA_FLOWTABLE_HOOK => Self::Hook(
                NfNlaList::parse(payload)
                    .context("invalid NFTA_FLOWTABLE_HOOK value")?,
            ),
            NFTA_FLOWTABLE_USE => Self::Use(
                parse_u32_be(payload)
                    .context("invalid NFTA_FLOWTABLE_USE value")?,
            ),
            NFTA_FLOWTABLE_HANDLE => Self::Handle(
                parse_u64_be(payload)
                    .context("invalid NFTA_FLOWTABLE_HANDLE value")?,
            ),
            NFTA_FLOWTABLE_FLAGS => {
                Self::Flags(NfFlowTableFlags::from_bits_retain(
                    parse_u32_be(payload)
                        .context("invalid NFTA_FLOWTABLE_FLAGS value")?,
                ))
            }
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
