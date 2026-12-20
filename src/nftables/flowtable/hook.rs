// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_u32_be, parse_u32_be, DecodeError, DefaultNla, Emitable as _,
    ErrorContext, Nla, NlaBuffer, Parseable, NLA_F_NESTED,
};

use crate::nftables::chain::NfDeviceAttribute;
use crate::nftables::flowtable::NfFlowTableHookNumber;
use crate::nlas::validate_empty_payload;
use crate::NfNlaList;
use netlink_packet_core::EncodeError;

const NFTA_FLOWTABLE_HOOK_UNSPEC: u16 = 0;
const NFTA_FLOWTABLE_HOOK_NUM: u16 = 1;
const NFTA_FLOWTABLE_HOOK_PRIORITY: u16 = 2;
const NFTA_FLOWTABLE_HOOK_DEVS: u16 = 3;

/// Flow table hook attribute (`NFTA_FLOWTABLE_HOOK_*`).
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfFlowTableHook {
    /// Unspecified attribute (`NFTA_FLOWTABLE_HOOK_UNSPEC`).
    Unspecified,
    /// Netfilter hook number (`NFTA_FLOWTABLE_HOOK_NUM`).
    Number(NfFlowTableHookNumber),
    /// Netfilter hook priority (`NFTA_FLOWTABLE_HOOK_PRIORITY`).
    Priority(u32),
    /// Input devices bound to this flow table
    /// (`NFTA_FLOWTABLE_HOOK_DEVS`).
    Devices(NfNlaList<NfDeviceAttribute>),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfFlowTableHook {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_FLOWTABLE_HOOK_UNSPEC,
            Self::Number(_) => NFTA_FLOWTABLE_HOOK_NUM,
            Self::Priority(_) => NFTA_FLOWTABLE_HOOK_PRIORITY,
            Self::Devices(_) => NFTA_FLOWTABLE_HOOK_DEVS | NLA_F_NESTED,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Number(number) => append_u32_be(out, (*number).into()),
            Self::Priority(priority) => append_u32_be(out, *priority),
            Self::Devices(devices) => devices.emit_nested(out)?,
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfFlowTableHook {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_FLOWTABLE_HOOK_UNSPEC => {
                validate_empty_payload(payload, "NFTA_FLOWTABLE_HOOK_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_FLOWTABLE_HOOK_NUM => Self::Number(
                parse_u32_be(payload)
                    .context("invalid NFTA_FLOWTABLE_HOOK_NUM value")?
                    .into(),
            ),
            NFTA_FLOWTABLE_HOOK_PRIORITY => Self::Priority(
                parse_u32_be(payload)
                    .context("invalid NFTA_FLOWTABLE_HOOK_PRIORITY value")?,
            ),
            NFTA_FLOWTABLE_HOOK_DEVS => Self::Devices(
                NfNlaList::parse(payload)
                    .context("invalid NFTA_FLOWTABLE_HOOK_DEVS value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
