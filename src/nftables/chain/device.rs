// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_bytes, parse_string, DecodeError, DefaultNla, ErrorContext, Nla,
    NlaBuffer, Parseable,
};

use netlink_packet_core::EncodeError;

use crate::nlas::validate_empty_payload;

const NFTA_DEVICE_UNSPEC: u16 = 0;
const NFTA_DEVICE_NAME: u16 = 1;
const NFTA_DEVICE_PREFIX: u16 = 2;

/// Netdevice selector in `NFTA_HOOK_DEVS`
/// (`nft_devices_attributes`).
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfDeviceAttribute {
    /// Unspecified attribute (`NFTA_DEVICE_UNSPEC`).
    Unspecified,
    /// Exact device name (`NFTA_DEVICE_NAME`).
    Name(String),
    /// Device name prefix (`NFTA_DEVICE_PREFIX`).
    Prefix(String),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfDeviceAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_DEVICE_UNSPEC,
            Self::Name(_) => NFTA_DEVICE_NAME,
            Self::Prefix(_) => NFTA_DEVICE_PREFIX,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Name(name) | Self::Prefix(name) => {
                append_bytes(out, name.as_bytes());
                out.push(0);
            }
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfDeviceAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_DEVICE_UNSPEC => {
                validate_empty_payload(payload, "NFTA_DEVICE_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_DEVICE_NAME => Self::Name(
                parse_string(payload)
                    .context("invalid NFTA_DEVICE_NAME value")?,
            ),
            NFTA_DEVICE_PREFIX => Self::Prefix(
                parse_string(payload)
                    .context("invalid NFTA_DEVICE_PREFIX value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
