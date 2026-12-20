// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_bytes, parse_string, DecodeError, DefaultNla, ErrorContext, Nla,
    NlaBuffer, Parseable,
};

use netlink_packet_core::EncodeError;

use crate::nlas::validate_empty_payload;

const CTA_SECCTX_UNSPEC: u16 = 0;
const CTA_SECCTX_NAME: u16 = 1;

/// Connection tracking security context attribute (`ctattr_secctx`).
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfConntrackSecCtxAttribute {
    /// Unspecified attribute (`CTA_SECCTX_UNSPEC`).
    Unspecified,
    /// Security context name (`CTA_SECCTX_NAME`).
    Name(String),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfConntrackSecCtxAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => CTA_SECCTX_UNSPEC,
            Self::Name(_) => CTA_SECCTX_NAME,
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
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfConntrackSecCtxAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            CTA_SECCTX_UNSPEC => {
                validate_empty_payload(payload, "CTA_SECCTX_UNSPEC")?;
                Self::Unspecified
            }
            CTA_SECCTX_NAME => Self::Name(
                parse_string(payload)
                    .context("invalid CTA_SECCTX_NAME value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
