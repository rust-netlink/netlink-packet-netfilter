// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_bytes, parse_string, DecodeError, DefaultNla, ErrorContext as _,
    Nla, NlaBuffer, Parseable,
};

use crate::nlas::validate_empty_payload;
use netlink_packet_core::EncodeError;

const NFTA_FLOW_UNSPEC: u16 = 0;
const NFTA_FLOW_TABLE_NAME: u16 = 1;

/// Attribute of an nftables `flow` expression (`NFTA_FLOW_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfFlowAttribute {
    /// Unspecified attribute (`NFTA_FLOW_UNSPEC`).
    Unspecified,
    /// Flow table name (`NFTA_FLOW_TABLE_NAME`).
    TableName(String),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfFlowAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_FLOW_UNSPEC,
            Self::TableName(_) => NFTA_FLOW_TABLE_NAME,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::TableName(name) => {
                append_bytes(out, name.as_bytes());
                out.push(0);
            }
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfFlowAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_FLOW_UNSPEC => {
                validate_empty_payload(payload, "NFTA_FLOW_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_FLOW_TABLE_NAME => Self::TableName(
                parse_string(payload)
                    .context("invalid NFTA_FLOW_TABLE_NAME value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
