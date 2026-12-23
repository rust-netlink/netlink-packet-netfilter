// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_bytes, parse_string, DecodeError, DefaultNla, ErrorContext, Nla,
    NlaBuffer, Parseable,
};

use netlink_packet_core::EncodeError;

use crate::nlas::validate_empty_payload;

const CTA_HELP_UNSPEC: u16 = 0;
const CTA_HELP_NAME: u16 = 1;
const CTA_HELP_INFO: u16 = 2;

/// Conntrack helper attribute (`ctattr_help`).
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfConntrackHelpAttribute {
    /// Unspecified attribute (`CTA_HELP_UNSPEC`).
    Unspecified,
    /// Helper name (`CTA_HELP_NAME`).
    Name(String),
    /// Helper-private information (`CTA_HELP_INFO`).
    Info(Vec<u8>),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfConntrackHelpAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => CTA_HELP_UNSPEC,
            Self::Name(_) => CTA_HELP_NAME,
            Self::Info(_) => CTA_HELP_INFO,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Name(name) => {
                append_bytes(out, name.as_bytes());
                out.push(0);
            }
            Self::Info(info) => append_bytes(out, info),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfConntrackHelpAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            CTA_HELP_UNSPEC => {
                validate_empty_payload(payload, "CTA_HELP_UNSPEC")?;
                Self::Unspecified
            }
            CTA_HELP_NAME => Self::Name(
                parse_string(payload).context("invalid CTA_HELP_NAME value")?,
            ),
            CTA_HELP_INFO => Self::Info(payload.to_vec()),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
