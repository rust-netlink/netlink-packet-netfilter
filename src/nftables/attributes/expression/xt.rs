// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_bytes, append_u32_be, parse_string, parse_u32_be, DecodeError,
    DefaultNla, ErrorContext as _, Nla, NlaBuffer, Parseable,
};

use crate::nlas::validate_empty_payload;
use netlink_packet_core::EncodeError;

const NFTA_MATCH_UNSPEC: u16 = 0;
const NFTA_MATCH_NAME: u16 = 1;
const NFTA_MATCH_REV: u16 = 2;
const NFTA_MATCH_INFO: u16 = 3;

const NFTA_TARGET_UNSPEC: u16 = 0;
const NFTA_TARGET_NAME: u16 = 1;
const NFTA_TARGET_REV: u16 = 2;
const NFTA_TARGET_INFO: u16 = 3;

/// Attribute of an xtables match expression loaded through `nft_compat`
/// (`NFTA_MATCH_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfXtMatchAttribute {
    /// Unspecified attribute (`NFTA_MATCH_UNSPEC`).
    Unspecified,
    /// Xtables match name (`NFTA_MATCH_NAME`).
    Name(String),
    /// Xtables match revision (`NFTA_MATCH_REV`).
    Revision(u32),
    /// Opaque xtables match information (`NFTA_MATCH_INFO`).
    Info(Vec<u8>),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfXtMatchAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_MATCH_UNSPEC,
            Self::Name(_) => NFTA_MATCH_NAME,
            Self::Revision(_) => NFTA_MATCH_REV,
            Self::Info(_) => NFTA_MATCH_INFO,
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
            Self::Revision(revision) => append_u32_be(out, *revision),
            Self::Info(info) => append_bytes(out, info.as_slice()),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfXtMatchAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_MATCH_UNSPEC => {
                validate_empty_payload(payload, "NFTA_MATCH_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_MATCH_NAME => Self::Name(
                parse_string(payload)
                    .context("invalid NFTA_MATCH_NAME value")?,
            ),
            NFTA_MATCH_REV => Self::Revision(
                parse_u32_be(payload)
                    .context("invalid NFTA_MATCH_REV value")?,
            ),
            NFTA_MATCH_INFO => Self::Info(payload.to_vec()),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// Attribute of an xtables target expression loaded through `nft_compat`
/// (`NFTA_TARGET_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfXtTargetAttribute {
    /// Unspecified attribute (`NFTA_TARGET_UNSPEC`).
    Unspecified,
    /// Xtables target name (`NFTA_TARGET_NAME`).
    Name(String),
    /// Xtables target revision (`NFTA_TARGET_REV`).
    Revision(u32),
    /// Opaque xtables target information (`NFTA_TARGET_INFO`).
    Info(Vec<u8>),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfXtTargetAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_TARGET_UNSPEC,
            Self::Name(_) => NFTA_TARGET_NAME,
            Self::Revision(_) => NFTA_TARGET_REV,
            Self::Info(_) => NFTA_TARGET_INFO,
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
            Self::Revision(revision) => append_u32_be(out, *revision),
            Self::Info(info) => append_bytes(out, info.as_slice()),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfXtTargetAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_TARGET_UNSPEC => {
                validate_empty_payload(payload, "NFTA_TARGET_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_TARGET_NAME => Self::Name(
                parse_string(payload)
                    .context("invalid NFTA_TARGET_NAME value")?,
            ),
            NFTA_TARGET_REV => Self::Revision(
                parse_u32_be(payload)
                    .context("invalid NFTA_TARGET_REV value")?,
            ),
            NFTA_TARGET_INFO => Self::Info(payload.to_vec()),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
