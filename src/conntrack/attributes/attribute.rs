// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_bytes, append_u16_be, append_u32_be, append_u64_be, parse_u16_be,
    parse_u32_be, parse_u64_be, DecodeError, DefaultNla, Emitable as _,
    ErrorContext, Nla, NlaBuffer, Parseable, NLA_F_NESTED,
};

use crate::conntrack::attributes::{
    counters::NfConntrackCounterAttribute, filter::NfConntrackFilterAttribute,
    help::NfConntrackHelpAttribute, nat::NfConntrackNatAttribute,
    protoinfo::NfProtoInfo, secctx::NfConntrackSecCtxAttribute,
    seqadj::NfConntrackSequenceAdjustAttribute, status::NfStatus,
    synproxy::NfConntrackSynProxyAttribute,
    timestamp::NfConntrackTimestampAttribute, tuple::NfTuple,
};
use crate::nlas::{parse_nf_nla_list_with, validate_empty_payload};
use crate::NfNlaList;
use netlink_packet_core::EncodeError;

const CTA_UNSPEC: u16 = 0;
const CTA_TUPLE_ORIG: u16 = 1;
const CTA_TUPLE_REPLY: u16 = 2;
const CTA_STATUS: u16 = 3;
const CTA_PROTOINFO: u16 = 4;
const CTA_HELP: u16 = 5;
const CTA_NAT_SRC: u16 = 6;
const CTA_TIMEOUT: u16 = 7;
const CTA_MARK: u16 = 8;
const CTA_COUNTERS_ORIG: u16 = 9;
const CTA_COUNTERS_REPLY: u16 = 10;
const CTA_USE: u16 = 11;
const CTA_ID: u16 = 12;
const CTA_NAT_DST: u16 = 13;
const CTA_TUPLE_MASTER: u16 = 14;
const CTA_SEQ_ADJ_ORIG: u16 = 15;
const CTA_SEQ_ADJ_REPLY: u16 = 16;
const CTA_SECMARK: u16 = 17;
const CTA_ZONE: u16 = 18;
const CTA_SECCTX: u16 = 19;
const CTA_TIMESTAMP: u16 = 20;
const CTA_MARK_MASK: u16 = 21;
const CTA_LABELS: u16 = 22;
const CTA_LABELS_MASK: u16 = 23;
const CTA_SYNPROXY: u16 = 24;
const CTA_FILTER: u16 = 25;
const CTA_STATUS_MASK: u16 = 26;
const CTA_TIMESTAMP_EVENT: u16 = 27;

/// Connection tracking message attribute (`CTA_*`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfConntrackAttribute {
    /// Unspecified attribute (`CTA_UNSPEC`).
    Unspecified,
    /// Tuple for the original direction (`CTA_TUPLE_ORIG`).
    TupleOrig(NfNlaList<NfTuple>),
    /// Tuple for the reply direction (`CTA_TUPLE_REPLY`).
    TupleReply(NfNlaList<NfTuple>),
    /// Protocol-specific connection tracking information (`CTA_PROTOINFO`).
    ProtoInfo(NfNlaList<NfProtoInfo>),
    /// Connection tracking status flags (`CTA_STATUS`).
    Status(NfStatus),
    /// Helper information (`CTA_HELP`).
    Help(NfNlaList<NfConntrackHelpAttribute>),
    /// Source NAT range (`CTA_NAT_SRC`).
    NatSource(NfNlaList<NfConntrackNatAttribute>),
    /// Timeout in seconds (`CTA_TIMEOUT`).
    Timeout(u32),
    /// Connection tracking mark (`CTA_MARK`).
    Mark(u32),
    /// Original-direction counters (`CTA_COUNTERS_ORIG`).
    CountersOrig(NfNlaList<NfConntrackCounterAttribute>),
    /// Reply-direction counters (`CTA_COUNTERS_REPLY`).
    CountersReply(NfNlaList<NfConntrackCounterAttribute>),
    /// Reference count (`CTA_USE`).
    Use(u32),
    /// Connection tracking entry ID (`CTA_ID`).
    Id(u32),
    /// Destination NAT range (`CTA_NAT_DST`).
    NatDestination(NfNlaList<NfConntrackNatAttribute>),
    /// Master tuple of an expectation (`CTA_TUPLE_MASTER`).
    TupleMaster(NfNlaList<NfTuple>),
    /// Original-direction sequence adjustment (`CTA_SEQ_ADJ_ORIG`).
    SequenceAdjustOrig(NfNlaList<NfConntrackSequenceAdjustAttribute>),
    /// Reply-direction sequence adjustment (`CTA_SEQ_ADJ_REPLY`).
    SequenceAdjustReply(NfNlaList<NfConntrackSequenceAdjustAttribute>),
    /// Obsolete security mark (`CTA_SECMARK`).
    Secmark(u32),
    /// Connection tracking zone (`CTA_ZONE`).
    Zone(u16),
    /// Security context (`CTA_SECCTX`).
    SecCtx(NfNlaList<NfConntrackSecCtxAttribute>),
    /// Connection tracking timestamps (`CTA_TIMESTAMP`).
    Timestamp(NfNlaList<NfConntrackTimestampAttribute>),
    /// Mark comparison mask (`CTA_MARK_MASK`).
    MarkMask(u32),
    /// Connection tracking labels (`CTA_LABELS`).
    Labels(Vec<u8>),
    /// Connection tracking labels mask (`CTA_LABELS_MASK`).
    LabelsMask(Vec<u8>),
    /// SYN proxy state (`CTA_SYNPROXY`).
    SynProxy(NfNlaList<NfConntrackSynProxyAttribute>),
    /// Tuple filter (`CTA_FILTER`).
    Filter(NfNlaList<NfConntrackFilterAttribute>),
    /// Status comparison mask (`CTA_STATUS_MASK`).
    StatusMask(NfStatus),
    /// Event timestamp in nanoseconds (`CTA_TIMESTAMP_EVENT`).
    TimestampEvent(u64),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfConntrackAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => CTA_UNSPEC,
            Self::TupleOrig(_) => CTA_TUPLE_ORIG | NLA_F_NESTED,
            Self::TupleReply(_) => CTA_TUPLE_REPLY | NLA_F_NESTED,
            Self::ProtoInfo(_) => CTA_PROTOINFO | NLA_F_NESTED,
            Self::Status(_) => CTA_STATUS,
            Self::Help(_) => CTA_HELP | NLA_F_NESTED,
            Self::NatSource(_) => CTA_NAT_SRC | NLA_F_NESTED,
            Self::Timeout(_) => CTA_TIMEOUT,
            Self::Mark(_) => CTA_MARK,
            Self::CountersOrig(_) => CTA_COUNTERS_ORIG | NLA_F_NESTED,
            Self::CountersReply(_) => CTA_COUNTERS_REPLY | NLA_F_NESTED,
            Self::Use(_) => CTA_USE,
            Self::Id(_) => CTA_ID,
            Self::NatDestination(_) => CTA_NAT_DST | NLA_F_NESTED,
            Self::TupleMaster(_) => CTA_TUPLE_MASTER | NLA_F_NESTED,
            Self::SequenceAdjustOrig(_) => CTA_SEQ_ADJ_ORIG | NLA_F_NESTED,
            Self::SequenceAdjustReply(_) => CTA_SEQ_ADJ_REPLY | NLA_F_NESTED,
            Self::Secmark(_) => CTA_SECMARK,
            Self::Zone(_) => CTA_ZONE,
            Self::SecCtx(_) => CTA_SECCTX | NLA_F_NESTED,
            Self::Timestamp(_) => CTA_TIMESTAMP | NLA_F_NESTED,
            Self::MarkMask(_) => CTA_MARK_MASK,
            Self::Labels(_) => CTA_LABELS,
            Self::LabelsMask(_) => CTA_LABELS_MASK,
            Self::SynProxy(_) => CTA_SYNPROXY | NLA_F_NESTED,
            Self::Filter(_) => CTA_FILTER | NLA_F_NESTED,
            Self::StatusMask(_) => CTA_STATUS_MASK,
            Self::TimestampEvent(_) => CTA_TIMESTAMP_EVENT,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::TupleOrig(attributes)
            | Self::TupleReply(attributes)
            | Self::TupleMaster(attributes) => {
                attributes.emit_nested(out)?;
            }
            Self::ProtoInfo(attributes) => {
                attributes.emit_nested(out)?;
            }
            Self::Status(status) | Self::StatusMask(status) => {
                append_u32_be(out, status.bits());
            }
            Self::Help(attributes) => {
                attributes.emit_nested(out)?;
            }
            Self::NatSource(attributes) | Self::NatDestination(attributes) => {
                attributes.emit_nested(out)?;
            }
            Self::Timeout(value)
            | Self::Mark(value)
            | Self::Use(value)
            | Self::Id(value)
            | Self::Secmark(value)
            | Self::MarkMask(value) => append_u32_be(out, *value),
            Self::CountersOrig(attributes)
            | Self::CountersReply(attributes) => {
                attributes.emit_nested(out)?;
            }
            Self::SequenceAdjustOrig(attributes)
            | Self::SequenceAdjustReply(attributes) => {
                attributes.emit_nested(out)?;
            }
            Self::Zone(zone) => append_u16_be(out, *zone),
            Self::SecCtx(attributes) => {
                attributes.emit_nested(out)?;
            }
            Self::Timestamp(attributes) => {
                attributes.emit_nested(out)?;
            }
            Self::Labels(labels) | Self::LabelsMask(labels) => {
                append_bytes(out, labels)
            }
            Self::SynProxy(attributes) => {
                attributes.emit_nested(out)?;
            }
            Self::Filter(attributes) => {
                attributes.emit_nested(out)?;
            }
            Self::TimestampEvent(value) => append_u64_be(out, *value),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }

    fn is_nested(&self) -> bool {
        matches!(
            self,
            Self::TupleOrig(_)
                | Self::TupleReply(_)
                | Self::ProtoInfo(_)
                | Self::Help(_)
                | Self::NatSource(_)
                | Self::CountersOrig(_)
                | Self::CountersReply(_)
                | Self::NatDestination(_)
                | Self::TupleMaster(_)
                | Self::SequenceAdjustOrig(_)
                | Self::SequenceAdjustReply(_)
                | Self::SecCtx(_)
                | Self::Timestamp(_)
                | Self::SynProxy(_)
                | Self::Filter(_)
        ) || matches!(self, Self::Other(attr) if attr.is_nested())
    }
}

fn parse_nested<T>(
    payload: &[u8],
    error_msg: &'static str,
) -> Result<NfNlaList<T>, DecodeError>
where
    for<'a> T: Parseable<NlaBuffer<'a>>,
{
    parse_nf_nla_list_with(payload, |nla| T::parse(&nla).context(error_msg))
}

impl<'buffer> Parseable<NlaBuffer<'buffer>> for NfConntrackAttribute {
    fn parse(buf: &NlaBuffer<'buffer>) -> Result<Self, DecodeError> {
        let kind = buf.kind_bare();
        let payload = buf.value();
        let nla = match kind {
            CTA_UNSPEC => {
                validate_empty_payload(payload, "CTA_UNSPEC")?;
                Self::Unspecified
            }
            CTA_TUPLE_ORIG => Self::TupleOrig(parse_nested(
                payload,
                "invalid CTA_TUPLE_ORIG value",
            )?),
            CTA_TUPLE_REPLY => Self::TupleReply(parse_nested(
                payload,
                "invalid CTA_TUPLE_REPLY value",
            )?),
            CTA_PROTOINFO => Self::ProtoInfo(parse_nested(
                payload,
                "invalid CTA_PROTOINFO value",
            )?),
            CTA_STATUS => Self::Status(NfStatus::from_bits_retain(
                parse_u32_be(payload).context("invalid CTA_STATUS value")?,
            )),
            CTA_HELP => {
                Self::Help(parse_nested(payload, "invalid CTA_HELP value")?)
            }
            CTA_NAT_SRC => Self::NatSource(parse_nested(
                payload,
                "invalid CTA_NAT_SRC value",
            )?),
            CTA_TIMEOUT => Self::Timeout(
                parse_u32_be(payload).context("invalid CTA_TIMEOUT value")?,
            ),
            CTA_MARK => Self::Mark(
                parse_u32_be(payload).context("invalid CTA_MARK value")?,
            ),
            CTA_COUNTERS_ORIG => Self::CountersOrig(parse_nested(
                payload,
                "invalid CTA_COUNTERS_ORIG value",
            )?),
            CTA_COUNTERS_REPLY => Self::CountersReply(parse_nested(
                payload,
                "invalid CTA_COUNTERS_REPLY value",
            )?),
            CTA_USE => Self::Use(
                parse_u32_be(payload).context("invalid CTA_USE value")?,
            ),
            CTA_ID => {
                Self::Id(parse_u32_be(payload).context("invalid CTA_ID value")?)
            }
            CTA_NAT_DST => Self::NatDestination(parse_nested(
                payload,
                "invalid CTA_NAT_DST value",
            )?),
            CTA_TUPLE_MASTER => Self::TupleMaster(parse_nested(
                payload,
                "invalid CTA_TUPLE_MASTER value",
            )?),
            CTA_SEQ_ADJ_ORIG => Self::SequenceAdjustOrig(parse_nested(
                payload,
                "invalid CTA_SEQ_ADJ_ORIG value",
            )?),
            CTA_SEQ_ADJ_REPLY => Self::SequenceAdjustReply(parse_nested(
                payload,
                "invalid CTA_SEQ_ADJ_REPLY value",
            )?),
            CTA_SECMARK => Self::Secmark(
                parse_u32_be(payload).context("invalid CTA_SECMARK value")?,
            ),
            CTA_ZONE => Self::Zone(
                parse_u16_be(payload).context("invalid CTA_ZONE value")?,
            ),
            CTA_SECCTX => {
                Self::SecCtx(parse_nested(payload, "invalid CTA_SECCTX value")?)
            }
            CTA_TIMESTAMP => Self::Timestamp(parse_nested(
                payload,
                "invalid CTA_TIMESTAMP value",
            )?),
            CTA_MARK_MASK => Self::MarkMask(
                parse_u32_be(payload).context("invalid CTA_MARK_MASK value")?,
            ),
            CTA_LABELS => Self::Labels(payload.to_vec()),
            CTA_LABELS_MASK => Self::LabelsMask(payload.to_vec()),
            CTA_SYNPROXY => Self::SynProxy(parse_nested(
                payload,
                "invalid CTA_SYNPROXY value",
            )?),
            CTA_FILTER => {
                Self::Filter(parse_nested(payload, "invalid CTA_FILTER value")?)
            }
            CTA_STATUS_MASK => Self::StatusMask(NfStatus::from_bits_retain(
                parse_u32_be(payload)
                    .context("invalid CTA_STATUS_MASK value")?,
            )),
            CTA_TIMESTAMP_EVENT => Self::TimestampEvent(
                parse_u64_be(payload)
                    .context("invalid CTA_TIMESTAMP_EVENT value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        };
        Ok(nla)
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{Emitable, Parseable};

    use crate::NfNlaList;

    use super::NfConntrackAttribute;

    #[test]
    fn typed_nested_attribute_preserves_raw_flag_state() {
        for raw in [[0x04, 0x00, 0x01, 0x00], [0x04, 0x00, 0x01, 0x80]] {
            let list = NfNlaList::<NfConntrackAttribute>::parse(&raw).unwrap();
            assert_eq!(
                list.raw_kind(0),
                Some(raw[2] as u16 | ((raw[3] as u16) << 8))
            );

            let mut emitted = Vec::new();
            list.emit(&mut emitted).unwrap();
            assert_eq!(emitted, raw);
        }
    }
}
