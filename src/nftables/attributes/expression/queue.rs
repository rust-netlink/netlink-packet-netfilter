// SPDX-License-Identifier: MIT

use bitflags::bitflags;
use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_u16_be, append_u32_be, parse_u16_be, parse_u32_be, DecodeError,
    DefaultNla, ErrorContext as _, Nla, NlaBuffer, Parseable,
};

use crate::nftables::attributes::expression::NfRegister;
use crate::nlas::validate_empty_payload;
use netlink_packet_core::EncodeError;

const NFTA_QUEUE_UNSPEC: u16 = 0;
const NFTA_QUEUE_NUM: u16 = 1;
const NFTA_QUEUE_TOTAL: u16 = 2;
const NFTA_QUEUE_FLAGS: u16 = 3;
const NFTA_QUEUE_SREG_QNUM: u16 = 4;

const NFT_QUEUE_FLAG_BYPASS: u16 = 0x01;
const NFT_QUEUE_FLAG_CPU_FANOUT: u16 = 0x02;

bitflags! {
    /// Flags of an nftables `queue` expression.
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    #[non_exhaustive]
    pub struct NfQueueFlags: u16 {
        /// Bypass the queue if no listener is present
        /// (`NFT_QUEUE_FLAG_BYPASS`).
        const Bypass = NFT_QUEUE_FLAG_BYPASS;
        /// Fan out to the current CPU (`NFT_QUEUE_FLAG_CPU_FANOUT`).
        const CpuFanout = NFT_QUEUE_FLAG_CPU_FANOUT;
        const _ = !0;
    }
}

/// Attribute of an nftables `queue` expression (`NFTA_QUEUE_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfQueueAttribute {
    /// Unspecified attribute (`NFTA_QUEUE_UNSPEC`).
    Unspecified,
    /// Queue number (`NFTA_QUEUE_NUM`).
    Number(u16),
    /// Number of queues used for load balancing (`NFTA_QUEUE_TOTAL`).
    Total(u16),
    /// Queue flags (`NFTA_QUEUE_FLAGS`).
    Flags(NfQueueFlags),
    /// Source register containing the queue number
    /// (`NFTA_QUEUE_SREG_QNUM`).
    SourceRegister(NfRegister),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfQueueAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_QUEUE_UNSPEC,
            Self::Number(_) => NFTA_QUEUE_NUM,
            Self::Total(_) => NFTA_QUEUE_TOTAL,
            Self::Flags(_) => NFTA_QUEUE_FLAGS,
            Self::SourceRegister(_) => NFTA_QUEUE_SREG_QNUM,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Number(value) | Self::Total(value) => {
                append_u16_be(out, *value)
            }
            Self::Flags(flags) => append_u16_be(out, flags.bits()),
            Self::SourceRegister(register) => {
                append_u32_be(out, (*register).into())
            }
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfQueueAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_QUEUE_UNSPEC => {
                validate_empty_payload(payload, "NFTA_QUEUE_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_QUEUE_NUM => Self::Number(
                parse_u16_be(payload)
                    .context("invalid NFTA_QUEUE_NUM value")?,
            ),
            NFTA_QUEUE_TOTAL => Self::Total(
                parse_u16_be(payload)
                    .context("invalid NFTA_QUEUE_TOTAL value")?,
            ),
            NFTA_QUEUE_FLAGS => Self::Flags(NfQueueFlags::from_bits_retain(
                parse_u16_be(payload)
                    .context("invalid NFTA_QUEUE_FLAGS value")?,
            )),
            NFTA_QUEUE_SREG_QNUM => Self::SourceRegister(
                parse_u32_be(payload)
                    .context("invalid NFTA_QUEUE_SREG_QNUM value")?
                    .into(),
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
