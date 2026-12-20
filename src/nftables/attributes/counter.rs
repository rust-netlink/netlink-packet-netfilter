// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_u64_be, parse_u64_be, DecodeError, DefaultNla, ErrorContext, Nla,
    NlaBuffer, Parseable,
};

use netlink_packet_core::EncodeError;

use crate::nlas::validate_empty_payload;

const NFTA_COUNTER_UNSPEC: u16 = 0;
const NFTA_COUNTER_BYTES: u16 = 1;
const NFTA_COUNTER_PACKETS: u16 = 2;

/// nftables counter attribute (`nft_counter_attributes`).
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfCounterAttribute {
    /// Unspecified attribute (`NFTA_COUNTER_UNSPEC`).
    Unspecified,
    /// Number of bytes (`NFTA_COUNTER_BYTES`).
    Bytes(u64),
    /// Number of packets (`NFTA_COUNTER_PACKETS`).
    Packets(u64),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfCounterAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_COUNTER_UNSPEC,
            Self::Bytes(_) => NFTA_COUNTER_BYTES,
            Self::Packets(_) => NFTA_COUNTER_PACKETS,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Bytes(value) | Self::Packets(value) => {
                append_u64_be(out, *value)
            }
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfCounterAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_COUNTER_UNSPEC => {
                validate_empty_payload(payload, "NFTA_COUNTER_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_COUNTER_BYTES => Self::Bytes(
                parse_u64_be(payload)
                    .context("invalid NFTA_COUNTER_BYTES value")?,
            ),
            NFTA_COUNTER_PACKETS => Self::Packets(
                parse_u64_be(payload)
                    .context("invalid NFTA_COUNTER_PACKETS value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
