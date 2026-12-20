// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_u32_be, append_u64_be, parse_u32_be, parse_u64_be, DecodeError,
    DefaultNla, ErrorContext as _, Nla, NlaBuffer, Parseable,
};

use crate::nlas::validate_empty_payload;
use netlink_packet_core::EncodeError;

const NFTA_LAST_UNSPEC: u16 = 0;
const NFTA_LAST_SET: u16 = 1;
const NFTA_LAST_MSECS: u16 = 2;

/// Attribute of an nftables `last` expression (`NFTA_LAST_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfLastAttribute {
    /// Unspecified attribute (`NFTA_LAST_UNSPEC`).
    Unspecified,
    /// Whether the expression has been evaluated (`NFTA_LAST_SET`).
    Set(u32),
    /// Milliseconds since the last evaluation (`NFTA_LAST_MSECS`).
    Milliseconds(u64),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfLastAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_LAST_UNSPEC,
            Self::Set(_) => NFTA_LAST_SET,
            Self::Milliseconds(_) => NFTA_LAST_MSECS,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Set(value) => append_u32_be(out, *value),
            Self::Milliseconds(value) => append_u64_be(out, *value),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfLastAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_LAST_UNSPEC => {
                validate_empty_payload(payload, "NFTA_LAST_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_LAST_SET => Self::Set(
                parse_u32_be(payload).context("invalid NFTA_LAST_SET value")?,
            ),
            NFTA_LAST_MSECS => Self::Milliseconds(
                parse_u64_be(payload)
                    .context("invalid NFTA_LAST_MSECS value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
