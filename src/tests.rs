// SPDX-License-Identifier: MIT

use std::fmt::Debug;
use std::net::{IpAddr, Ipv4Addr};

use netlink_packet_core::{
    DefaultNla, Emitable, NetlinkMessage, NetlinkPayload, Nla, NlaBuffer,
    Parseable, ParseableParametrized, NLA_F_NESTED,
};

use crate::{
    acct::{NfAcctAttribute, NfAcctFilterAttribute, NfAcctMessage},
    conntrack::{
        NfConntrackAttribute, NfConntrackCounterAttribute,
        NfConntrackFilterAttribute, NfConntrackFilterFlags,
        NfConntrackHelpAttribute, NfConntrackMessage, NfConntrackMessageType,
        NfConntrackNatAttribute, NfConntrackProtoNatAttribute,
        NfConntrackSecCtxAttribute, NfConntrackSequenceAdjustAttribute,
        NfConntrackSynProxyAttribute, NfConntrackTimestampAttribute, NfIpTuple,
        NfProtoInfo, NfProtoInfoTcp, NfProtoTuple, NfProtocol, NfStatus,
        NfTcpFlag, NfTcpFlags, NfTcpState, NfTuple,
    },
    conntrack_expectation::{
        NfConntrackExpectationAttribute, NfConntrackExpectationMessage,
        NfConntrackExpectationNatAttribute,
        NfConntrackExpectationStatsAttribute,
    },
    conntrack_helper::{
        NfConntrackHelperAttribute, NfConntrackHelperMessage,
        NfCtHelperPolicyAttribute, NfCtHelperPolicySetAttribute,
        NfCtHelperTupleAttribute,
    },
    conntrack_timeout::{
        NfConntrackTimeoutAttribute, NfConntrackTimeoutMessage,
    },
    control::NfControlMessage,
    hook::{NfHookChainInfoAttribute, NfHookMessage, NfHookMessageAttribute},
    ipset::{
        NfIpSetAddressAttribute, NfIpSetCadtFlags, NfIpSetCreateAttribute,
        NfIpSetCreateMessageAttribute, NfIpSetElementAttribute,
        NfIpSetElementMessageAttribute, NfIpSetMessage,
    },
    message::{NfProtoFamily, NfSubsystem},
    nflog::{NfPacketHook, NfPacketNla, NfUlogMessage, NfUlogMessageType},
    nft_compat::{NfNftCompatAttribute, NfNftCompatMessage},
    nftables::{
        NfBitwise, NfChainAttribute, NfCmp, NfConnLimitAttribute,
        NfCounterAttribute, NfCtAttribute, NfCtExpectAttribute,
        NfCtHelperAttribute, NfCtTimeoutAttribute, NfDataAttribute,
        NfDeviceAttribute, NfDupAttribute, NfDynsetAttribute,
        NfExpressionAttribute, NfFibAttribute, NfFlowAttribute, NfFwdAttribute,
        NfGenAttribute, NfHashAttribute, NfImmediate, NfInetHookNumber,
        NfLastAttribute, NfLimitAttribute, NfListAttribute, NfLogAttribute,
        NfLookup, NfMasqAttribute, NfMeta, NfNatAttribute, NfNumgenAttribute,
        NfObjrefAttribute, NfOsfAttribute, NfPayload, NfQueueAttribute,
        NfQuotaAttribute, NfRedirectAttribute, NfRejectAttribute,
        NfRtAttribute, NfRuleAttribute, NfRuleCompatAttribute,
        NfSecmarkAttribute, NfSetAttribute, NfSetDescription,
        NfSetElementAttribute, NfSetElementList, NfSetField, NfSocketAttribute,
        NfSynproxyAttribute, NfTableAttribute, NfTproxyAttribute,
        NfTunnelAttribute, NfTunnelErspanAttribute,
        NfTunnelExpressionAttribute, NfTunnelGeneveAttribute,
        NfTunnelIp6Attribute, NfTunnelIpAttribute, NfTunnelOptionAttribute,
        NfTunnelVxlanAttribute, NfVerdictAttribute, NfXfrmAttribute,
        NfXtMatchAttribute, NfXtTargetAttribute, NftablesMessage,
    },
    osf::{
        NfOsfFingerprint, NfOsfMessage, NfOsfMessageAttribute, NfOsfNames,
        NfOsfOption, NfOsfOptionKind, NfOsfWindowSize, NfOsfWindowSizeMode,
    },
    queue::{
        NfQueueAttribute as NfQueuePacketAttribute, NfQueueConfigAttribute,
        NfQueueConfigCommand, NfQueueConfigCommandType, NfQueueConfigFlags,
        NfQueueConfigParams, NfQueueCopyMode, NfQueueMessage,
        NfQueuePacketHeader, NfQueuePacketHwAddr, NfQueuePacketTimestamp,
        NfQueueSkbInfoFlags, NfQueueVerdict, NfQueueVerdictHeader,
        NfQueueVlanAttribute,
    },
    DefaultMessage, NfDefaultMessage, NfHeader, NfMessage, NfMessageInner,
    NfNlaList,
};

fn assert_netfilter_round_trip(
    raw: &[u8],
    message_type: u16,
    expected: &NfMessage,
) {
    let parsed = NfMessage::parse_with_param(raw, message_type).unwrap();
    assert_eq!(&parsed, expected);

    let mut emitted = Vec::new();
    expected.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);
}

fn assert_netlink_round_trip(
    raw: &[u8],
    mut expected: NetlinkMessage<NfMessage>,
) {
    let parsed = NetlinkMessage::<NfMessage>::deserialize(raw).unwrap();
    expected.header.length = parsed.header.length;
    expected.header.message_type = parsed.header.message_type;

    assert_eq!(parsed, expected);

    let mut emitted = Vec::new();
    expected.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);
}

fn assert_empty_attribute_round_trip<T>()
where
    for<'a> T: Parseable<NlaBuffer<'a>>,
    T: Nla + Debug,
{
    let raw = [4, 0, 0, 0];
    let buf = NlaBuffer::new(&raw).unwrap();
    let value = T::parse(&buf).unwrap();
    let mut emitted = Vec::new();
    value.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw, "{}", std::any::type_name::<T>());
}

fn assert_rejects_payload_on_empty_attribute<T>()
where
    for<'a> T: Parseable<NlaBuffer<'a>>,
    T: Debug,
{
    let raw = [8, 0, 0, 0, 0xaa, 0, 0, 0];
    let buf = NlaBuffer::new(&raw).unwrap();
    let error = T::parse(&buf).unwrap_err();
    assert!(
        error.is_invalid_length(),
        "{} did not reject non-empty payload: {error:?}",
        std::any::type_name::<T>()
    );
}

fn assert_wire_attribute_empty_policy<T>()
where
    for<'a> T: Parseable<NlaBuffer<'a>>,
    T: Nla + Debug,
{
    assert_empty_attribute_round_trip::<T>();
    assert_rejects_payload_on_empty_attribute::<T>();
}

#[test]
fn test_message_type_and_subsystem() {
    let message = NfMessage::new(
        NfHeader::new(NfProtoFamily::Unspec, 0, 0),
        NfConntrackMessage::Get(vec![].into()),
    );
    let expected_type = ((u8::from(NfSubsystem::Conntrack) as u16) << 8)
        | (u8::from(NfConntrackMessageType::Get) as u16);

    assert_eq!(message.subsystem(), NfSubsystem::Conntrack);
    assert_eq!(message.message_type(), expected_type);
}

// wireshark capture of nlmon against command (netlink message header removed):
// conntrack -L
#[test]
fn test_dump_conntrack() {
    let raw: Vec<u8> = vec![0x00, 0x00, 0x00, 0x00];

    let expected: NfMessage = NfMessage::new(
        NfHeader::new(NfProtoFamily::Unspec, 0, 0),
        NfConntrackMessage::Get(vec![].into()),
    );

    let mut buffer = Vec::new();
    expected.emit(&mut buffer).unwrap();

    // Check if the serialization was correct
    assert_eq!(buffer, raw);

    let message_type = ((u8::from(NfSubsystem::Conntrack) as u16) << 8)
        | (u8::from(NfConntrackMessageType::Get) as u16);
    // Check if the deserialization was correct
    assert_eq!(
        NfMessage::parse_with_param(&raw, message_type).unwrap(),
        expected
    );
}

// nlmon capture on dev of the kernel reply for `conntrack -L` after:
//   conntrack -I -p 4 -s 192.0.2.3 -d 192.0.2.4 -t 30
// (netlink message header removed)
#[test]
fn test_ipip_conntrack_protocol() {
    let raw: Vec<u8> = vec![
        0x02, 0x00, 0x00, 0x00, 0x24, 0x00, 0x01, 0x80, 0x14, 0x00, 0x01, 0x80,
        0x08, 0x00, 0x01, 0x00, 0xc0, 0x00, 0x02, 0x03, 0x08, 0x00, 0x02, 0x00,
        0xc0, 0x00, 0x02, 0x04, 0x0c, 0x00, 0x02, 0x80, 0x05, 0x00, 0x01, 0x00,
        0x04, 0x00, 0x00, 0x00, 0x24, 0x00, 0x02, 0x80, 0x14, 0x00, 0x01, 0x80,
        0x08, 0x00, 0x01, 0x00, 0xc0, 0x00, 0x02, 0x04, 0x08, 0x00, 0x02, 0x00,
        0xc0, 0x00, 0x02, 0x03, 0x0c, 0x00, 0x02, 0x80, 0x05, 0x00, 0x01, 0x00,
        0x04, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x08,
        0x08, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0c, 0x00,
        0x5e, 0x05, 0x66, 0x96, 0x08, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x08, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x1d, 0x1c, 0x00, 0x18, 0x80,
        0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    let message_type = ((u8::from(NfSubsystem::Conntrack) as u16) << 8)
        | (u8::from(NfConntrackMessageType::New) as u16);
    let parsed = NfMessage::parse_with_param(&raw, message_type).unwrap();
    assert_eq!(parsed.header, NfHeader::new(NfProtoFamily::Ipv4, 0, 0));
    let attributes = match &parsed.inner {
        NfMessageInner::Conntrack(NfConntrackMessage::New(attributes)) => {
            attributes
        }
        inner => panic!("unexpected conntrack message: {inner:?}"),
    };
    assert!(attributes.iter().any(|attr| matches!(
        attr,
        NfConntrackAttribute::TupleOrig(tuples)
            if tuples.iter().any(|tuple| matches!(
                tuple,
                NfTuple::Proto(protos)
                    if protos.contains(&NfProtoTuple::Protocol(
                        NfProtocol::Ipip
                    ))
            ))
    )));
    assert!(attributes.iter().any(|attr| matches!(
        attr,
        NfConntrackAttribute::TupleReply(tuples)
            if tuples.iter().any(|tuple| matches!(
                tuple,
                NfTuple::Proto(protos)
                    if protos.contains(&NfProtoTuple::Protocol(
                        NfProtocol::Ipip
                    ))
            ))
    )));

    let mut emitted = Vec::new();
    parsed.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);
}

// nlmon capture on dev of the kernel reply for `conntrack -L` after:
//   conntrack -I -p tcp --state ESTABLISHED -s 192.0.2.1 -d 192.0.2.2 \
//       --sport 12345 --dport 443 -t 30 -u ASSURED,SEEN_REPLY
// (netlink message header removed)
#[test]
fn test_tcp_conntrack_state() {
    let raw: Vec<u8> = vec![
        0x02, 0x00, 0x00, 0x00, 0x34, 0x00, 0x01, 0x80, 0x14, 0x00, 0x01, 0x80,
        0x08, 0x00, 0x01, 0x00, 0xc0, 0x00, 0x02, 0x01, 0x08, 0x00, 0x02, 0x00,
        0xc0, 0x00, 0x02, 0x02, 0x1c, 0x00, 0x02, 0x80, 0x05, 0x00, 0x01, 0x00,
        0x06, 0x00, 0x00, 0x00, 0x06, 0x00, 0x02, 0x00, 0x30, 0x39, 0x00, 0x00,
        0x06, 0x00, 0x03, 0x00, 0x01, 0xbb, 0x00, 0x00, 0x34, 0x00, 0x02, 0x80,
        0x14, 0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 0x00, 0xc0, 0x00, 0x02, 0x02,
        0x08, 0x00, 0x02, 0x00, 0xc0, 0x00, 0x02, 0x01, 0x1c, 0x00, 0x02, 0x80,
        0x05, 0x00, 0x01, 0x00, 0x06, 0x00, 0x00, 0x00, 0x06, 0x00, 0x02, 0x00,
        0x01, 0xbb, 0x00, 0x00, 0x06, 0x00, 0x03, 0x00, 0x30, 0x39, 0x00, 0x00,
        0x08, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x0e, 0x08, 0x00, 0x08, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0c, 0x00, 0xf4, 0x11, 0x34, 0x4d,
        0x08, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x01, 0x08, 0x00, 0x07, 0x00,
        0x00, 0x00, 0x00, 0x1c, 0x30, 0x00, 0x04, 0x80, 0x2c, 0x00, 0x01, 0x80,
        0x05, 0x00, 0x01, 0x00, 0x03, 0x00, 0x00, 0x00, 0x05, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x04, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x06, 0x00, 0x05, 0x00,
        0x0a, 0x00, 0x00, 0x00, 0x1c, 0x00, 0x18, 0x80, 0x08, 0x00, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    let message_type = ((u8::from(NfSubsystem::Conntrack) as u16) << 8)
        | (u8::from(NfConntrackMessageType::New) as u16);
    let parsed = NfMessage::parse_with_param(&raw, message_type).unwrap();
    let attributes = match &parsed.inner {
        NfMessageInner::Conntrack(NfConntrackMessage::New(attributes)) => {
            attributes
        }
        inner => panic!("unexpected conntrack message: {inner:?}"),
    };
    assert!(attributes.iter().any(|attr| matches!(
        attr,
        NfConntrackAttribute::ProtoInfo(infos)
            if infos.iter().any(|info| matches!(
                info,
                NfProtoInfo::Tcp(tcp_attrs)
                    if tcp_attrs.contains(&NfProtoInfoTcp::State(
                        NfTcpState::Established
                    ))
            ))
    )));

    let mut emitted = Vec::new();
    parsed.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);
}

// nlmon capture on dev of the kernel reply for `conntrack -L` after:
//   conntrack -I -p udp -s 192.0.2.10 -d 192.0.2.20 --sport 5353 \
//       --dport 53 -t 30 -u ASSURED,SEEN_REPLY
// (netlink message header removed)
#[test]
fn test_conntrack_status_flags() {
    let raw: Vec<u8> = vec![
        0x02, 0x00, 0x00, 0x00, 0x34, 0x00, 0x01, 0x80, 0x14, 0x00, 0x01, 0x80,
        0x08, 0x00, 0x01, 0x00, 0xc0, 0x00, 0x02, 0x0a, 0x08, 0x00, 0x02, 0x00,
        0xc0, 0x00, 0x02, 0x14, 0x1c, 0x00, 0x02, 0x80, 0x05, 0x00, 0x01, 0x00,
        0x11, 0x00, 0x00, 0x00, 0x06, 0x00, 0x02, 0x00, 0x14, 0xe9, 0x00, 0x00,
        0x06, 0x00, 0x03, 0x00, 0x00, 0x35, 0x00, 0x00, 0x34, 0x00, 0x02, 0x80,
        0x14, 0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 0x00, 0xc0, 0x00, 0x02, 0x14,
        0x08, 0x00, 0x02, 0x00, 0xc0, 0x00, 0x02, 0x0a, 0x1c, 0x00, 0x02, 0x80,
        0x05, 0x00, 0x01, 0x00, 0x11, 0x00, 0x00, 0x00, 0x06, 0x00, 0x02, 0x00,
        0x00, 0x35, 0x00, 0x00, 0x06, 0x00, 0x03, 0x00, 0x14, 0xe9, 0x00, 0x00,
        0x08, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x0e, 0x08, 0x00, 0x08, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0c, 0x00, 0x8f, 0xfb, 0xd0, 0xc0,
        0x08, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x01, 0x08, 0x00, 0x07, 0x00,
        0x00, 0x00, 0x00, 0x1d, 0x1c, 0x00, 0x18, 0x80, 0x08, 0x00, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    let message_type = ((u8::from(NfSubsystem::Conntrack) as u16) << 8)
        | (u8::from(NfConntrackMessageType::New) as u16);
    let parsed = NfMessage::parse_with_param(&raw, message_type).unwrap();
    let attributes = match &parsed.inner {
        NfMessageInner::Conntrack(NfConntrackMessage::New(attributes)) => {
            attributes
        }
        inner => panic!("unexpected conntrack message: {inner:?}"),
    };
    let status = attributes
        .iter()
        .find_map(|attr| match attr {
            NfConntrackAttribute::Status(status) => Some(status),
            _ => None,
        })
        .expect("missing CTA_STATUS");
    assert_eq!(
        *status,
        NfStatus::SeenReply | NfStatus::Assured | NfStatus::Confirmed
    );

    let mut emitted = Vec::new();
    parsed.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);
}

// wireshark capture of nlmon against command (netlink message header removed):
// conntrack -G -p tcp -s 192.0.2.124 -d 203.0.113.105 --sport 39600 --dport
// 443
#[test]
fn test_get_conntrack_tcp_ipv4() {
    let raw: Vec<u8> = vec![
        0x02, 0x00, 0x00, 0x00, 0x34, 0x00, 0x01, 0x80, 0x14, 0x00, 0x01, 0x80,
        0x08, 0x00, 0x01, 0x00, 0xc0, 0x00, 0x02, 0x7c, 0x08, 0x00, 0x02, 0x00,
        0xcb, 0x00, 0x71, 0x69, 0x1c, 0x00, 0x02, 0x80, 0x05, 0x00, 0x01, 0x00,
        0x06, 0x00, 0x00, 0x00, 0x06, 0x00, 0x02, 0x00, 0x9a, 0xb0, 0x00, 0x00,
        0x06, 0x00, 0x03, 0x00, 0x01, 0xbb, 0x00, 0x00, 0x18, 0x00, 0x04, 0x80,
        0x14, 0x00, 0x01, 0x80, 0x06, 0x00, 0x04, 0x00, 0x0a, 0x0a, 0x00, 0x00,
        0x06, 0x00, 0x05, 0x00, 0x0a, 0x0a, 0x00, 0x00,
    ];

    let src_addr =
        NfIpTuple::SourceAddress(IpAddr::V4("192.0.2.124".parse().unwrap()));
    let dst_addr = NfIpTuple::DestinationAddress(IpAddr::V4(
        "203.0.113.105".parse().unwrap(),
    ));

    let proto_num = NfProtoTuple::Protocol(NfProtocol::Tcp);
    let src_port = NfProtoTuple::SourcePort(39600);
    let dst_port = NfProtoTuple::DestinationPort(443);

    let ip_tuple = NfTuple::Ip(vec![src_addr, dst_addr].into());
    let proto_tuple =
        NfTuple::Proto(vec![proto_num, src_port, dst_port].into());

    let proto_info = NfProtoInfo::Tcp(
        vec![
            NfProtoInfoTcp::OriginalFlags(NfTcpFlags::new(
                NfTcpFlag::SackPermitted | NfTcpFlag::BeLiberal,
                NfTcpFlag::SackPermitted | NfTcpFlag::BeLiberal,
            )),
            NfProtoInfoTcp::ReplyFlags(NfTcpFlags::new(
                NfTcpFlag::SackPermitted | NfTcpFlag::BeLiberal,
                NfTcpFlag::SackPermitted | NfTcpFlag::BeLiberal,
            )),
        ]
        .into(),
    );

    let attributes = vec![
        NfConntrackAttribute::TupleOrig(vec![ip_tuple, proto_tuple].into()),
        NfConntrackAttribute::ProtoInfo(vec![proto_info].into()),
    ];

    let expected: NfMessage = NfMessage::new(
        NfHeader::new(NfProtoFamily::Ipv4, 0, 0),
        NfConntrackMessage::Get(attributes.into()),
    );

    let mut buffer = Vec::new();
    expected.emit(&mut buffer).unwrap();

    // Check if the serialization was correct
    assert_eq!(buffer, raw);

    let message_type = ((u8::from(NfSubsystem::Conntrack) as u16) << 8)
        | (u8::from(NfConntrackMessageType::Get) as u16);
    // Check if the deserialization was correct
    assert_eq!(
        NfMessage::parse_with_param(&raw, message_type).unwrap(),
        expected
    );
}

// wireshark capture of nlmon against command (netlink message header removed):
// conntrack -G -p udp -s 2001:db8:1::a --sport 58456 -d
// 2001:db8:2::a --dport 443
#[test]
fn test_get_conntrack_udp_ipv6() {
    let raw: Vec<u8> = vec![
        0x0a, 0x00, 0x00, 0x00, 0x4c, 0x00, 0x01, 0x80, 0x2c, 0x00, 0x01, 0x80,
        0x14, 0x00, 0x03, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x14, 0x00, 0x04, 0x00,
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x0a, 0x1c, 0x00, 0x02, 0x80, 0x05, 0x00, 0x01, 0x00,
        0x11, 0x00, 0x00, 0x00, 0x06, 0x00, 0x02, 0x00, 0xe4, 0x58, 0x00, 0x00,
        0x06, 0x00, 0x03, 0x00, 0x01, 0xbb, 0x00, 0x00,
    ];

    let src_addr =
        NfIpTuple::SourceAddress(IpAddr::V6("2001:db8:1::a".parse().unwrap()));
    let dst_addr = NfIpTuple::DestinationAddress(IpAddr::V6(
        "2001:db8:2::a".parse().unwrap(),
    ));

    let proto_num = NfProtoTuple::Protocol(NfProtocol::Udp);
    let src_port = NfProtoTuple::SourcePort(58456);
    let dst_port = NfProtoTuple::DestinationPort(443);

    let ip_tuple = NfTuple::Ip(vec![src_addr, dst_addr].into());
    let proto_tuple =
        NfTuple::Proto(vec![proto_num, src_port, dst_port].into());

    let attributes = vec![NfConntrackAttribute::TupleOrig(
        vec![ip_tuple, proto_tuple].into(),
    )];

    let expected: NfMessage = NfMessage::new(
        NfHeader::new(NfProtoFamily::Ipv6, 0, 0),
        NfConntrackMessage::Get(attributes.into()),
    );

    let mut buffer = Vec::new();
    expected.emit(&mut buffer).unwrap();

    // Check if the serialization was correct
    assert_eq!(buffer, raw);

    let message_type = ((u8::from(NfSubsystem::Conntrack) as u16) << 8)
        | (u8::from(NfConntrackMessageType::Get) as u16);
    // Check if the deserialization was correct
    assert_eq!(
        NfMessage::parse_with_param(&raw, message_type).unwrap(),
        expected
    );
}

// wireshark capture of nlmon against command (netlink message header removed):
// conntrack -D -f ipv4 -p tcp --src 192.0.2.100 --sport 39640 --dst
// 203.0.113.26 --dport 443 NOTE: For filtered deletions, conntrack-tools
// issues a dump request to retrieve all conntrack entries, filters them in
// userspace, and then sends delete requests for the matching entries with the
// required attributes.
#[test]
fn test_delete_conntrack_tcp_ipv4() {
    let raw: Vec<u8> = vec![
        0x02, 0x00, 0x00, 0x00, 0x34, 0x00, 0x01, 0x80, 0x14, 0x00, 0x01, 0x80,
        0x08, 0x00, 0x01, 0x00, 0xc0, 0x00, 0x02, 0x64, 0x08, 0x00, 0x02, 0x00,
        0xcb, 0x00, 0x71, 0x1a, 0x1c, 0x00, 0x02, 0x80, 0x05, 0x00, 0x01, 0x00,
        0x06, 0x00, 0x00, 0x00, 0x06, 0x00, 0x02, 0x00, 0x9a, 0xd8, 0x00, 0x00,
        0x06, 0x00, 0x03, 0x00, 0x01, 0xbb, 0x00, 0x00, 0x34, 0x00, 0x02, 0x80,
        0x14, 0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 0x00, 0xcb, 0x00, 0x71, 0x1a,
        0x08, 0x00, 0x02, 0x00, 0xc0, 0x00, 0x02, 0x64, 0x1c, 0x00, 0x02, 0x80,
        0x05, 0x00, 0x01, 0x00, 0x06, 0x00, 0x00, 0x00, 0x06, 0x00, 0x02, 0x00,
        0x01, 0xbb, 0x00, 0x00, 0x06, 0x00, 0x03, 0x00, 0x9a, 0xd8, 0x00, 0x00,
        0x08, 0x00, 0x03, 0x00, 0x00, 0x00, 0x01, 0x8e, 0x08, 0x00, 0x07, 0x00,
        0x00, 0x06, 0x97, 0x77, 0x08, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x30, 0x00, 0x04, 0x80, 0x2c, 0x00, 0x01, 0x80, 0x05, 0x00, 0x01, 0x00,
        0x03, 0x00, 0x00, 0x00, 0x06, 0x00, 0x04, 0x00, 0x23, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x05, 0x00, 0x23, 0x00, 0x00, 0x00, 0x05, 0x00, 0x02, 0x00,
        0x0a, 0x00, 0x00, 0x00, 0x05, 0x00, 0x03, 0x00, 0x0a, 0x00, 0x00, 0x00,
    ];

    let orig_src_addr =
        NfIpTuple::SourceAddress(IpAddr::V4("192.0.2.100".parse().unwrap()));
    let orig_dst_addr = NfIpTuple::DestinationAddress(IpAddr::V4(
        "203.0.113.26".parse().unwrap(),
    ));

    let orig_proto_num = NfProtoTuple::Protocol(NfProtocol::Tcp);
    let orig_src_port = NfProtoTuple::SourcePort(39640);
    let orig_dst_port = NfProtoTuple::DestinationPort(443);

    let orig_ip_tuple = NfTuple::Ip(vec![orig_src_addr, orig_dst_addr].into());
    let orig_proto_tuple = NfTuple::Proto(
        vec![orig_proto_num, orig_src_port, orig_dst_port].into(),
    );

    let reply_src_addr =
        NfIpTuple::SourceAddress(IpAddr::V4("203.0.113.26".parse().unwrap()));
    let reply_dst_addr = NfIpTuple::DestinationAddress(IpAddr::V4(
        "192.0.2.100".parse().unwrap(),
    ));

    let reply_proto_num = NfProtoTuple::Protocol(NfProtocol::Tcp);
    let reply_src_port = NfProtoTuple::SourcePort(443);
    let reply_dst_port = NfProtoTuple::DestinationPort(39640);

    let reply_ip_tuple =
        NfTuple::Ip(vec![reply_src_addr, reply_dst_addr].into());
    let reply_proto_tuple = NfTuple::Proto(
        vec![reply_proto_num, reply_src_port, reply_dst_port].into(),
    );

    let status = NfStatus::DstNatDone
        | NfStatus::SrcNatDone
        | NfStatus::Confirmed
        | NfStatus::Assured
        | NfStatus::SeenReply;

    let timeout = 431991;
    let mark = 0;

    let proto_info = vec![NfProtoInfo::Tcp(
        vec![
            NfProtoInfoTcp::State(NfTcpState::Established),
            NfProtoInfoTcp::OriginalFlags(NfTcpFlags::new(
                NfTcpFlag::WindowScale
                    | NfTcpFlag::SackPermitted
                    | NfTcpFlag::MaxackSet,
                NfTcpFlag::empty(),
            )),
            NfProtoInfoTcp::ReplyFlags(NfTcpFlags::new(
                NfTcpFlag::WindowScale
                    | NfTcpFlag::SackPermitted
                    | NfTcpFlag::MaxackSet,
                NfTcpFlag::empty(),
            )),
            NfProtoInfoTcp::OriginalWindowScale(10),
            NfProtoInfoTcp::ReplyWindowScale(10),
        ]
        .into(),
    )];

    let attributes = vec![
        NfConntrackAttribute::TupleOrig(
            vec![orig_ip_tuple, orig_proto_tuple].into(),
        ),
        NfConntrackAttribute::TupleReply(
            vec![reply_ip_tuple, reply_proto_tuple].into(),
        ),
        NfConntrackAttribute::Status(status),
        NfConntrackAttribute::Timeout(timeout),
        NfConntrackAttribute::Mark(mark),
        NfConntrackAttribute::ProtoInfo(proto_info.into()),
    ];

    let expected: NfMessage = NfMessage::new(
        NfHeader::new(NfProtoFamily::Ipv4, 0, 0),
        NfConntrackMessage::Delete(attributes.into()),
    );

    let mut buffer = Vec::new();
    expected.emit(&mut buffer).unwrap();

    // Check if the serialization was correct
    assert_eq!(buffer, raw);

    let message_type = ((u8::from(NfSubsystem::Conntrack) as u16) << 8)
        | (u8::from(NfConntrackMessageType::Delete) as u16);
    // Check if the deserialization was correct
    assert_eq!(
        NfMessage::parse_with_param(&raw, message_type).unwrap(),
        expected
    );
}
// wireshark capture of nlmon against command (netlink message header removed):
// conntrack -D -f ipv6 -p udp --src 2001:db8:1::b
// --sport 36289 --dst 2001:db8:2::b --dport 443 NOTE: For filtered
// deletions, conntrack-tools issues a dump request to retrieve all conntrack
// entries, filters them in userspace, and then sends delete requests for the
// matching entries with the required attributes.
#[test]
fn test_delete_conntrack_udp_ipv6() {
    let raw: Vec<u8> = vec![
        0x0a, 0x00, 0x00, 0x00, 0x4c, 0x00, 0x01, 0x80, 0x2c, 0x00, 0x01, 0x80,
        0x14, 0x00, 0x03, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0b, 0x14, 0x00, 0x04, 0x00,
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x0b, 0x1c, 0x00, 0x02, 0x80, 0x05, 0x00, 0x01, 0x00,
        0x11, 0x00, 0x00, 0x00, 0x06, 0x00, 0x02, 0x00, 0x8d, 0xc1, 0x00, 0x00,
        0x06, 0x00, 0x03, 0x00, 0x01, 0xbb, 0x00, 0x00, 0x4c, 0x00, 0x02, 0x80,
        0x2c, 0x00, 0x01, 0x80, 0x14, 0x00, 0x03, 0x00, 0x20, 0x01, 0x0d, 0xb8,
        0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0b,
        0x14, 0x00, 0x04, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0b, 0x1c, 0x00, 0x02, 0x80,
        0x05, 0x00, 0x01, 0x00, 0x11, 0x00, 0x00, 0x00, 0x06, 0x00, 0x02, 0x00,
        0x01, 0xbb, 0x00, 0x00, 0x06, 0x00, 0x03, 0x00, 0x8d, 0xc1, 0x00, 0x00,
        0x08, 0x00, 0x03, 0x00, 0x00, 0x00, 0x01, 0x8e, 0x08, 0x00, 0x07, 0x00,
        0x00, 0x00, 0x00, 0x73, 0x08, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    let orig_src_addr =
        NfIpTuple::SourceAddress(IpAddr::V6("2001:db8:1::b".parse().unwrap()));
    let orig_dst_addr = NfIpTuple::DestinationAddress(IpAddr::V6(
        "2001:db8:2::b".parse().unwrap(),
    ));

    let orig_proto_num = NfProtoTuple::Protocol(NfProtocol::Udp);
    let orig_src_port = NfProtoTuple::SourcePort(36289);
    let orig_dst_port = NfProtoTuple::DestinationPort(443);

    let orig_ip_tuple = NfTuple::Ip(vec![orig_src_addr, orig_dst_addr].into());
    let orig_proto_tuple = NfTuple::Proto(
        vec![orig_proto_num, orig_src_port, orig_dst_port].into(),
    );

    let reply_src_addr =
        NfIpTuple::SourceAddress(IpAddr::V6("2001:db8:2::b".parse().unwrap()));
    let reply_dst_addr = NfIpTuple::DestinationAddress(IpAddr::V6(
        "2001:db8:1::b".parse().unwrap(),
    ));

    let reply_proto_num = NfProtoTuple::Protocol(NfProtocol::Udp);
    let reply_src_port = NfProtoTuple::SourcePort(443);
    let reply_dst_port = NfProtoTuple::DestinationPort(36289);

    let reply_ip_tuple =
        NfTuple::Ip(vec![reply_src_addr, reply_dst_addr].into());
    let reply_proto_tuple = NfTuple::Proto(
        vec![reply_proto_num, reply_src_port, reply_dst_port].into(),
    );

    let status = NfStatus::DstNatDone
        | NfStatus::SrcNatDone
        | NfStatus::Confirmed
        | NfStatus::Assured
        | NfStatus::SeenReply;

    let timeout = 115;
    let mark = 0;

    let attributes = vec![
        NfConntrackAttribute::TupleOrig(
            vec![orig_ip_tuple, orig_proto_tuple].into(),
        ),
        NfConntrackAttribute::TupleReply(
            vec![reply_ip_tuple, reply_proto_tuple].into(),
        ),
        NfConntrackAttribute::Status(status),
        NfConntrackAttribute::Timeout(timeout),
        NfConntrackAttribute::Mark(mark),
    ];

    let expected: NfMessage = NfMessage::new(
        NfHeader::new(NfProtoFamily::Ipv6, 0, 0),
        NfConntrackMessage::Delete(attributes.into()),
    );

    let mut buffer = Vec::new();
    expected.emit(&mut buffer).unwrap();

    // Check if the serialization was correct
    assert_eq!(buffer, raw);

    let message_type = ((u8::from(NfSubsystem::Conntrack) as u16) << 8)
        | (u8::from(NfConntrackMessageType::Delete) as u16);
    // Check if the deserialization was correct
    assert_eq!(
        NfMessage::parse_with_param(&raw, message_type).unwrap(),
        expected
    );
}

// wireshark capture of nlmon against command (netlink message header removed):
//  conntrack -I -p tcp --src 192.0.2.200 --dst 198.51.100.1 --sport 12345
// --dport 80 --state SYN_SENT --timeout 60
#[test]
fn test_new_conntrack() {
    let raw: Vec<u8> = vec![
        0x02, 0x00, 0x00, 0x00, 0x34, 0x00, 0x01, 0x80, 0x14, 0x00, 0x01, 0x80,
        0x08, 0x00, 0x01, 0x00, 0xc0, 0x00, 0x02, 0xc8, 0x08, 0x00, 0x02, 0x00,
        0xc6, 0x33, 0x64, 0x01, 0x1c, 0x00, 0x02, 0x80, 0x05, 0x00, 0x01, 0x00,
        0x06, 0x00, 0x00, 0x00, 0x06, 0x00, 0x02, 0x00, 0x30, 0x39, 0x00, 0x00,
        0x06, 0x00, 0x03, 0x00, 0x00, 0x50, 0x00, 0x00, 0x34, 0x00, 0x02, 0x80,
        0x14, 0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 0x00, 0xc6, 0x33, 0x64, 0x01,
        0x08, 0x00, 0x02, 0x00, 0xc0, 0x00, 0x02, 0xc8, 0x1c, 0x00, 0x02, 0x80,
        0x05, 0x00, 0x01, 0x00, 0x06, 0x00, 0x00, 0x00, 0x06, 0x00, 0x02, 0x00,
        0x00, 0x50, 0x00, 0x00, 0x06, 0x00, 0x03, 0x00, 0x30, 0x39, 0x00, 0x00,
        0x08, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x3c, 0x20, 0x00, 0x04, 0x80,
        0x1c, 0x00, 0x01, 0x80, 0x05, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x04, 0x00, 0x0a, 0x0a, 0x00, 0x00, 0x06, 0x00, 0x05, 0x00,
        0x0a, 0x0a, 0x00, 0x00,
    ];

    let orig_src_addr =
        NfIpTuple::SourceAddress(IpAddr::V4("192.0.2.200".parse().unwrap()));
    let orig_dst_addr = NfIpTuple::DestinationAddress(IpAddr::V4(
        "198.51.100.1".parse().unwrap(),
    ));

    let orig_proto_num = NfProtoTuple::Protocol(NfProtocol::Tcp);
    let orig_src_port = NfProtoTuple::SourcePort(12345);
    let orig_dst_port = NfProtoTuple::DestinationPort(80);

    let orig_ip_tuple = NfTuple::Ip(vec![orig_src_addr, orig_dst_addr].into());
    let orig_proto_tuple = NfTuple::Proto(
        vec![orig_proto_num, orig_src_port, orig_dst_port].into(),
    );

    let reply_src_addr =
        NfIpTuple::SourceAddress(IpAddr::V4("198.51.100.1".parse().unwrap()));
    let reply_dst_addr = NfIpTuple::DestinationAddress(IpAddr::V4(
        "192.0.2.200".parse().unwrap(),
    ));

    let reply_proto_num = NfProtoTuple::Protocol(NfProtocol::Tcp);
    let reply_src_port = NfProtoTuple::SourcePort(80);
    let reply_dst_port = NfProtoTuple::DestinationPort(12345);

    let reply_ip_tuple =
        NfTuple::Ip(vec![reply_src_addr, reply_dst_addr].into());
    let reply_proto_tuple = NfTuple::Proto(
        vec![reply_proto_num, reply_src_port, reply_dst_port].into(),
    );

    let timeout = 60;

    let proto_info = NfProtoInfo::Tcp(
        vec![
            NfProtoInfoTcp::State(NfTcpState::SynSent),
            NfProtoInfoTcp::OriginalFlags(NfTcpFlags::new(
                NfTcpFlag::SackPermitted | NfTcpFlag::BeLiberal,
                NfTcpFlag::SackPermitted | NfTcpFlag::BeLiberal,
            )),
            NfProtoInfoTcp::ReplyFlags(NfTcpFlags::new(
                NfTcpFlag::SackPermitted | NfTcpFlag::BeLiberal,
                NfTcpFlag::SackPermitted | NfTcpFlag::BeLiberal,
            )),
        ]
        .into(),
    );

    let attributes = vec![
        NfConntrackAttribute::TupleOrig(
            vec![orig_ip_tuple, orig_proto_tuple].into(),
        ),
        NfConntrackAttribute::TupleReply(
            vec![reply_ip_tuple, reply_proto_tuple].into(),
        ),
        NfConntrackAttribute::Timeout(timeout),
        NfConntrackAttribute::ProtoInfo(vec![proto_info].into()),
    ];

    let expected: NfMessage = NfMessage::new(
        NfHeader::new(NfProtoFamily::Ipv4, 0, 0),
        NfConntrackMessage::New(attributes.into()),
    );

    let mut buffer = Vec::new();
    expected.emit(&mut buffer).unwrap();

    // Check if the serialization was correct
    assert_eq!(buffer, raw);

    let message_type = ((u8::from(NfSubsystem::Conntrack) as u16) << 8)
        | (u8::from(NfConntrackMessageType::New) as u16);
    // Check if the deserialization was correct
    assert_eq!(
        NfMessage::parse_with_param(&raw, message_type).unwrap(),
        expected
    );
}

#[test]
fn test_nested_in_other_conntrack_attr() {
    let raw = vec![
        0x02, 0x00, 0x00, 0x00, 0x24, 0x00, 0x01, 0x80, 0x0c, 0x00, 0x01, 0x80,
        0x08, 0x00, 0x02, 0x00, 0x7f, 0x00, 0x00, 0x01, 0x14, 0x00, 0x02, 0x80,
        0x06, 0x00, 0x03, 0x00, 0x1f, 0x40, 0x00, 0x00, 0x05, 0x00, 0x01, 0x00,
        0x06, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x19, 0x80, 0x08, 0x00, 0x01, 0x00,
        0x2a, 0x00, 0x00, 0x00,
    ];

    let dst_ip = Ipv4Addr::new(127, 0, 0, 1);
    let dst_port = 8000;
    let flags = NfConntrackFilterFlags::IpDst
        | NfConntrackFilterFlags::Protocol
        | NfConntrackFilterFlags::DestinationPort;

    let attributes = vec![
        NfConntrackAttribute::TupleOrig(
            vec![
                NfTuple::Ip(
                    vec![NfIpTuple::DestinationAddress(IpAddr::V4(dst_ip))]
                        .into(),
                ),
                NfTuple::Proto(
                    vec![
                        NfProtoTuple::DestinationPort(dst_port),
                        NfProtoTuple::Protocol(NfProtocol::Tcp),
                    ]
                    .into(),
                ),
            ]
            .into(),
        ),
        NfConntrackAttribute::Filter(
            vec![NfConntrackFilterAttribute::OriginalFlags(flags)].into(),
        ),
    ];

    let expected = NfMessage::new(
        NfHeader::new(NfProtoFamily::Ipv4, 0, 0),
        NfConntrackMessage::Delete(attributes.into()),
    );

    let mut buffer = Vec::new();
    expected.emit(&mut buffer).unwrap();

    assert_eq!(buffer, raw);

    let message_type = ((u8::from(NfSubsystem::Conntrack) as u16) << 8)
        | (u8::from(NfConntrackMessageType::Delete) as u16);

    assert_eq!(
        NfMessage::parse_with_param(&raw, message_type).unwrap(),
        expected
    );
}

// nlmon captures on dev of a `conntrack -L` reply after creating a NATed TCP
// entry with accounting and timestamps enabled, and the corresponding
// `conntrack -I` request.
#[test]
fn test_conntrack_counters_timestamp_and_nat() {
    let reply_raw: Vec<u8> = vec![
        0x38, 0x01, 0x00, 0x00, 0x00, 0x01, 0x02, 0x00, 0x8b, 0x3b, 0x27, 0x6b,
        0x74, 0xa1, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x34, 0x00, 0x01, 0x80,
        0x14, 0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 0x00, 0xc0, 0x00, 0x02, 0x1e,
        0x08, 0x00, 0x02, 0x00, 0xc6, 0x33, 0x64, 0x32, 0x1c, 0x00, 0x02, 0x80,
        0x05, 0x00, 0x01, 0x00, 0x06, 0x00, 0x00, 0x00, 0x06, 0x00, 0x02, 0x00,
        0x9c, 0x40, 0x00, 0x00, 0x06, 0x00, 0x03, 0x00, 0x01, 0xbb, 0x00, 0x00,
        0x34, 0x00, 0x02, 0x80, 0x14, 0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 0x00,
        0xc6, 0x33, 0x64, 0x32, 0x08, 0x00, 0x02, 0x00, 0xcb, 0x00, 0x71, 0x09,
        0x1c, 0x00, 0x02, 0x80, 0x05, 0x00, 0x01, 0x00, 0x06, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x02, 0x00, 0x01, 0xbb, 0x00, 0x00, 0x06, 0x00, 0x03, 0x00,
        0x9c, 0x40, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00, 0x01, 0x98,
        0x08, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0c, 0x00,
        0xc1, 0x21, 0xe8, 0xd0, 0x08, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x08, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x3b, 0x30, 0x00, 0x04, 0x80,
        0x2c, 0x00, 0x01, 0x80, 0x05, 0x00, 0x01, 0x00, 0x03, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x03, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x04, 0x00, 0x0a, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x05, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x1c, 0x00, 0x09, 0x80,
        0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x1c, 0x00, 0x0a, 0x80, 0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x14, 0x80, 0x0c, 0x00, 0x01, 0x00,
        0x18, 0xf2, 0xd4, 0xdf, 0xec, 0x04, 0xd9, 0x67, 0x1c, 0x00, 0x18, 0x80,
        0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let parsed = NetlinkMessage::<NfMessage>::deserialize(&reply_raw).unwrap();
    let message = match &parsed.payload {
        NetlinkPayload::InnerMessage(message) => message,
        payload => panic!("unexpected payload: {payload:?}"),
    };
    let attributes = match &message.inner {
        NfMessageInner::Conntrack(NfConntrackMessage::New(attributes)) => {
            attributes
        }
        inner => panic!("unexpected conntrack message: {inner:?}"),
    };
    assert!(attributes.contains(&NfConntrackAttribute::CountersOrig(
        vec![
            NfConntrackCounterAttribute::Packets(0),
            NfConntrackCounterAttribute::Bytes(0),
        ]
        .into()
    )));
    assert!(attributes.contains(&NfConntrackAttribute::CountersReply(
        vec![
            NfConntrackCounterAttribute::Packets(0),
            NfConntrackCounterAttribute::Bytes(0),
        ]
        .into()
    )));
    assert!(attributes.contains(&NfConntrackAttribute::Timestamp(
        vec![NfConntrackTimestampAttribute::Start(0x18f2_d4df_ec04_d967),]
            .into()
    )));
    assert!(attributes.contains(&NfConntrackAttribute::SynProxy(
        vec![
            NfConntrackSynProxyAttribute::Isn(0),
            NfConntrackSynProxyAttribute::Its(0),
            NfConntrackSynProxyAttribute::Tsoff(0),
        ]
        .into()
    )));
    assert!(attributes.contains(&NfConntrackAttribute::Timeout(59)));
    assert!(attributes.contains(&NfConntrackAttribute::Use(1)));
    assert!(attributes.iter().any(|attr| matches!(
        attr,
        NfConntrackAttribute::TupleReply(tuples)
            if tuples.contains(&NfTuple::Ip(vec![
                NfIpTuple::SourceAddress("198.51.100.50".parse().unwrap()),
                NfIpTuple::DestinationAddress(
                    "203.0.113.9".parse().unwrap()
                ),
            ].into()))
    )));
    let status = attributes
        .iter()
        .find_map(|attr| match attr {
            NfConntrackAttribute::Status(status) => Some(*status),
            _ => None,
        })
        .expect("missing CTA_STATUS");
    assert_eq!(
        status,
        NfStatus::Confirmed
            | NfStatus::SrcNat
            | NfStatus::SrcNatDone
            | NfStatus::DstNatDone
    );

    let mut emitted = Vec::new();
    parsed.emit(&mut emitted).unwrap();
    assert_eq!(emitted, reply_raw);

    let request_raw: Vec<u8> = vec![
        0xb0, 0x00, 0x00, 0x00, 0x00, 0x01, 0x05, 0x06, 0x8b, 0x3b, 0x27, 0x6b,
        0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x34, 0x00, 0x01, 0x80,
        0x14, 0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 0x00, 0xc0, 0x00, 0x02, 0x1e,
        0x08, 0x00, 0x02, 0x00, 0xc6, 0x33, 0x64, 0x32, 0x1c, 0x00, 0x02, 0x80,
        0x05, 0x00, 0x01, 0x00, 0x06, 0x00, 0x00, 0x00, 0x06, 0x00, 0x02, 0x00,
        0x9c, 0x40, 0x00, 0x00, 0x06, 0x00, 0x03, 0x00, 0x01, 0xbb, 0x00, 0x00,
        0x34, 0x00, 0x02, 0x80, 0x14, 0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 0x00,
        0xc6, 0x33, 0x64, 0x32, 0x08, 0x00, 0x02, 0x00, 0xc0, 0x00, 0x02, 0x1e,
        0x1c, 0x00, 0x02, 0x80, 0x05, 0x00, 0x01, 0x00, 0x06, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x02, 0x00, 0x01, 0xbb, 0x00, 0x00, 0x06, 0x00, 0x03, 0x00,
        0x9c, 0x40, 0x00, 0x00, 0x08, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x3c,
        0x20, 0x00, 0x04, 0x80, 0x1c, 0x00, 0x01, 0x80, 0x05, 0x00, 0x01, 0x00,
        0x03, 0x00, 0x00, 0x00, 0x06, 0x00, 0x04, 0x00, 0x0a, 0x0a, 0x00, 0x00,
        0x06, 0x00, 0x05, 0x00, 0x0a, 0x0a, 0x00, 0x00, 0x0c, 0x00, 0x06, 0x80,
        0x08, 0x00, 0x01, 0x00, 0xcb, 0x00, 0x71, 0x09,
    ];
    let parsed =
        NetlinkMessage::<NfMessage>::deserialize(&request_raw).unwrap();
    let message = match &parsed.payload {
        NetlinkPayload::InnerMessage(message) => message,
        payload => panic!("unexpected payload: {payload:?}"),
    };
    let attributes = match &message.inner {
        NfMessageInner::Conntrack(NfConntrackMessage::New(attributes)) => {
            attributes
        }
        inner => panic!("unexpected conntrack message: {inner:?}"),
    };
    assert!(attributes.contains(&NfConntrackAttribute::NatSource(
        vec![NfConntrackNatAttribute::Ipv4Min(
            "203.0.113.9".parse().unwrap()
        ),]
        .into()
    )));

    let mut emitted = Vec::new();
    parsed.emit(&mut emitted).unwrap();
    assert_eq!(emitted, request_raw);
}

// nlmon captures on dev of filtered `conntrack -L` requests using status and
// mark filters.
#[test]
fn test_conntrack_filter_masks() {
    let cases: Vec<(Vec<u8>, Vec<NfConntrackAttribute>)> = vec![
        (
            vec![
                0x24, 0x00, 0x00, 0x00, 0x01, 0x01, 0x01, 0x03, 0x8b, 0x3b,
                0x27, 0x6b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x08, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x04, 0x08, 0x00,
                0x1a, 0x00, 0x00, 0x00, 0x00, 0x04,
            ],
            vec![
                NfConntrackAttribute::Status(NfStatus::Assured),
                NfConntrackAttribute::StatusMask(NfStatus::Assured),
            ],
        ),
        (
            vec![
                0x24, 0x00, 0x00, 0x00, 0x01, 0x01, 0x01, 0x03, 0x8b, 0x3b,
                0x27, 0x6b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x08, 0x00, 0x08, 0x00, 0x00, 0x00, 0x12, 0x34, 0x08, 0x00,
                0x15, 0x00, 0xff, 0xff, 0xff, 0xff,
            ],
            vec![
                NfConntrackAttribute::Mark(0x1234),
                NfConntrackAttribute::MarkMask(0xffff_ffff),
            ],
        ),
    ];

    for (raw, expected_attributes) in cases {
        let expected = NfMessage::new(
            NfHeader::new(NfProtoFamily::Unspec, 0, 0),
            NfConntrackMessage::Get(expected_attributes.into()),
        );
        let mut expected = NetlinkMessage::from(expected);
        expected.header.flags = 0x0301;
        expected.header.sequence_number = 1_797_733_259;
        assert_netlink_round_trip(&raw, expected);
    }
}

// nlmon capture on dev of a conntrack reply with a zone and SYN proxy state.
#[test]
fn test_conntrack_zone_and_synproxy() {
    let raw: Vec<u8> = vec![
        0xc8, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x00, 0xe7, 0x39, 0x27, 0x6b,
        0x4a, 0x90, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x34, 0x00, 0x01, 0x80,
        0x14, 0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 0x00, 0xc0, 0x00, 0x02, 0x0a,
        0x08, 0x00, 0x02, 0x00, 0xc0, 0x00, 0x02, 0x14, 0x1c, 0x00, 0x02, 0x80,
        0x05, 0x00, 0x01, 0x00, 0x11, 0x00, 0x00, 0x00, 0x06, 0x00, 0x02, 0x00,
        0x14, 0xe9, 0x00, 0x00, 0x06, 0x00, 0x03, 0x00, 0x00, 0x35, 0x00, 0x00,
        0x34, 0x00, 0x02, 0x80, 0x14, 0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 0x00,
        0xc0, 0x00, 0x02, 0x14, 0x08, 0x00, 0x02, 0x00, 0xc0, 0x00, 0x02, 0x0a,
        0x1c, 0x00, 0x02, 0x80, 0x05, 0x00, 0x01, 0x00, 0x11, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x02, 0x00, 0x00, 0x35, 0x00, 0x00, 0x06, 0x00, 0x03, 0x00,
        0x14, 0xe9, 0x00, 0x00, 0x06, 0x00, 0x12, 0x00, 0x00, 0x05, 0x00, 0x00,
        0x08, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x0e, 0x08, 0x00, 0x08, 0x00,
        0x00, 0x00, 0x12, 0x34, 0x08, 0x00, 0x0c, 0x00, 0xdf, 0xae, 0xf3, 0x36,
        0x08, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x01, 0x08, 0x00, 0x07, 0x00,
        0x00, 0x00, 0x00, 0x1c, 0x1c, 0x00, 0x18, 0x80, 0x08, 0x00, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    let expected = NfMessage::new(
        NfHeader::new(NfProtoFamily::Ipv4, 0, 0),
        NfConntrackMessage::New(
            vec![
                NfConntrackAttribute::TupleOrig(
                    vec![
                        NfTuple::Ip(
                            vec![
                                NfIpTuple::SourceAddress(
                                    "192.0.2.10".parse().unwrap(),
                                ),
                                NfIpTuple::DestinationAddress(
                                    "192.0.2.20".parse().unwrap(),
                                ),
                            ]
                            .into(),
                        ),
                        NfTuple::Proto(
                            vec![
                                NfProtoTuple::Protocol(NfProtocol::Udp),
                                NfProtoTuple::SourcePort(5353),
                                NfProtoTuple::DestinationPort(53),
                            ]
                            .into(),
                        ),
                    ]
                    .into(),
                ),
                NfConntrackAttribute::TupleReply(
                    vec![
                        NfTuple::Ip(
                            vec![
                                NfIpTuple::SourceAddress(
                                    "192.0.2.20".parse().unwrap(),
                                ),
                                NfIpTuple::DestinationAddress(
                                    "192.0.2.10".parse().unwrap(),
                                ),
                            ]
                            .into(),
                        ),
                        NfTuple::Proto(
                            vec![
                                NfProtoTuple::Protocol(NfProtocol::Udp),
                                NfProtoTuple::SourcePort(53),
                                NfProtoTuple::DestinationPort(5353),
                            ]
                            .into(),
                        ),
                    ]
                    .into(),
                ),
                NfConntrackAttribute::Zone(5),
                NfConntrackAttribute::Status(
                    NfStatus::SeenReply
                        | NfStatus::Assured
                        | NfStatus::Confirmed,
                ),
                NfConntrackAttribute::Mark(0x1234),
                NfConntrackAttribute::Id(3_752_784_694),
                NfConntrackAttribute::Use(1),
                NfConntrackAttribute::Timeout(28),
                NfConntrackAttribute::SynProxy(
                    vec![
                        NfConntrackSynProxyAttribute::Isn(0),
                        NfConntrackSynProxyAttribute::Its(0),
                        NfConntrackSynProxyAttribute::Tsoff(0),
                    ]
                    .into(),
                ),
            ]
            .into(),
        ),
    );

    let mut expected = NetlinkMessage::from(expected);
    expected.header.flags = 2;
    expected.header.sequence_number = 1_797_732_839;
    expected.header.port_number = 36_938;
    assert_netlink_round_trip(&raw, expected);
}

#[test]
fn test_unknown_subsystem_preserves_raw_payload() {
    // Not a valid NLA list: the length field is larger than the payload.
    let payload = vec![0xff, 0x00, 0x01, 0x02, 0x03, 0x00];
    let mut raw = vec![0x02, 0x00, 0x00, 0x00];
    raw.extend_from_slice(&payload);

    let message_type = 0x42fe;
    let expected = NfMessage::new(
        NfHeader::new(NfProtoFamily::Ipv4, 0, 0),
        NfMessageInner::Other(DefaultMessage::new(message_type, payload)),
    );

    assert_eq!(expected.subsystem(), NfSubsystem::Other(0x42));
    assert_eq!(expected.message_type(), message_type);
    assert_netfilter_round_trip(&raw, message_type, &expected);
}

#[test]
fn test_unknown_subsystem_messages_preserve_raw_payload() {
    // Not a valid NLA list: this would fail the old DefaultNla parser.
    let payload = vec![0xff, 0x00, 0x01, 0x02, 0x03];
    let mut raw = vec![0x02, 0x00, 0x00, 0x00];
    raw.extend_from_slice(&payload);

    let cases = vec![
        (
            0x07fe,
            NfMessageInner::Acct(NfAcctMessage::Other(NfDefaultMessage::new(
                0xfe,
                payload.clone(),
            ))),
        ),
        (
            0x02fe,
            NfMessageInner::ConntrackExpectation(
                NfConntrackExpectationMessage::Other(NfDefaultMessage::new(
                    0xfe,
                    payload.clone(),
                )),
            ),
        ),
        (
            0x01fe,
            NfMessageInner::Conntrack(NfConntrackMessage::Other(
                NfDefaultMessage::new(0xfe, payload.clone()),
            )),
        ),
        (
            0x04fe,
            NfMessageInner::Ulog(NfUlogMessage::Other(NfDefaultMessage::new(
                0xfe,
                payload.clone(),
            ))),
        ),
        (
            0x09fe,
            NfMessageInner::ConntrackHelper(NfConntrackHelperMessage::Other(
                NfDefaultMessage::new(0xfe, payload.clone()),
            )),
        ),
        (
            0x0cfe,
            NfMessageInner::Hook(NfHookMessage::Other(NfDefaultMessage::new(
                0xfe,
                payload.clone(),
            ))),
        ),
        (
            0x08fe,
            NfMessageInner::ConntrackTimeout(NfConntrackTimeoutMessage::Other(
                NfDefaultMessage::new(0xfe, payload.clone()),
            )),
        ),
        (
            0x0bfe,
            NfMessageInner::NftCompat(NfNftCompatMessage::Other(
                NfDefaultMessage::new(0xfe, payload.clone()),
            )),
        ),
        (
            0x0afe,
            NfMessageInner::Nftables(NftablesMessage::Other(
                NfDefaultMessage::new(0xfe, payload.clone()),
            )),
        ),
        (
            0x03fe,
            NfMessageInner::Queue(NfQueueMessage::Other(
                NfDefaultMessage::new(0xfe, payload.clone()),
            )),
        ),
        (
            0x05fe,
            NfMessageInner::Osf(NfOsfMessage::Other(NfDefaultMessage::new(
                0xfe,
                payload.clone(),
            ))),
        ),
        (
            0x00fe,
            NfMessageInner::Control(NfControlMessage::Other(
                NfDefaultMessage::new(0xfe, payload.clone()),
            )),
        ),
    ];

    for (message_type, inner) in cases {
        let expected =
            NfMessage::new(NfHeader::new(NfProtoFamily::Ipv4, 0, 0), inner);
        assert_eq!(expected.message_type(), message_type);
        assert_netfilter_round_trip(&raw, message_type, &expected);
    }
}

// nlmon capture on `dev` of the `600`-byte NFNL_SUBSYS_OSF
// `OSF_MSG_ADD` request (netlink header removed) sent over a real netlink
// socket. The kernel accepted it and the matching `OSF_MSG_REMOVE` request.
#[test]
fn test_osf_nlmon_fingerprint_round_trip() {
    let raw = [
        0x02, 0x00, 0x00, 0x00, 0x54, 0x02, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x3c, 0x00, 0xb4, 0x05, 0x02, 0x00,
        0x54, 0x65, 0x73, 0x74, 0x4f, 0x53, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x31, 0x2e, 0x30, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x67, 0x65, 0x6e, 0x65, 0x72, 0x69, 0x63, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x02, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x03, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    let fingerprint = NfOsfFingerprint::new(
        NfOsfWindowSize::new(NfOsfWindowSizeMode::Plain, 0),
        64,
        0,
        60,
        1460,
        NfOsfNames::new("TestOS", "1.0", "generic").unwrap(),
        vec![
            NfOsfOption::new(
                NfOsfOptionKind::MaximumSegmentSize,
                4,
                NfOsfWindowSize::default(),
            ),
            NfOsfOption::new(
                NfOsfOptionKind::WindowScale,
                3,
                NfOsfWindowSize::default(),
            ),
        ],
    )
    .unwrap();
    let add = NfMessage::new(
        NfHeader::new(NfProtoFamily::Ipv4, 0, 0),
        NfOsfMessage::Add(
            vec![NfOsfMessageAttribute::Fingerprint(fingerprint.clone())]
                .into(),
        ),
    );
    let remove = NfMessage::new(
        NfHeader::new(NfProtoFamily::Ipv4, 0, 0),
        NfOsfMessage::Remove(
            vec![NfOsfMessageAttribute::Fingerprint(fingerprint)].into(),
        ),
    );
    assert_netfilter_round_trip(&raw, 0x0500, &add);
    assert_netfilter_round_trip(&raw, 0x0501, &remove);
}

// nlmon capture on `dev` of the ipset type query and reply (netlink header
// removed).
#[test]
fn test_ipset_nlmon_type_round_trip() {
    let request = [
        0x02, 0x00, 0x00, 0x00, 0x05, 0x00, 0x01, 0x00, 0x07, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x03, 0x00, 0x68, 0x61, 0x73, 0x68, 0x3a, 0x69, 0x70, 0x00,
        0x05, 0x00, 0x05, 0x00, 0x02, 0x00, 0x00, 0x00,
    ];
    let reply = [
        0x02, 0x00, 0x00, 0x00, 0x05, 0x00, 0x01, 0x00, 0x07, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x03, 0x00, 0x68, 0x61, 0x73, 0x68, 0x3a, 0x69, 0x70, 0x00,
        0x05, 0x00, 0x05, 0x00, 0x02, 0x00, 0x00, 0x00, 0x05, 0x00, 0x04, 0x00,
        0x06, 0x00, 0x00, 0x00, 0x05, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let expected_request = NfMessage::new(
        NfHeader::new(NfProtoFamily::Ipv4, 0, 0),
        NfIpSetMessage::Type(
            vec![
                NfIpSetCreateMessageAttribute::Protocol(7),
                NfIpSetCreateMessageAttribute::TypeName("hash:ip".to_string()),
                NfIpSetCreateMessageAttribute::Family(NfProtoFamily::Ipv4),
            ]
            .into(),
        ),
    );
    let expected_reply = NfMessage::new(
        NfHeader::new(NfProtoFamily::Ipv4, 0, 0),
        NfIpSetMessage::Type(
            vec![
                NfIpSetCreateMessageAttribute::Protocol(7),
                NfIpSetCreateMessageAttribute::TypeName("hash:ip".to_string()),
                NfIpSetCreateMessageAttribute::Family(NfProtoFamily::Ipv4),
                NfIpSetCreateMessageAttribute::Revision(6),
                NfIpSetCreateMessageAttribute::ProtocolMin(0),
            ]
            .into(),
        ),
    );
    assert_netfilter_round_trip(&request, 0x060d, &expected_request);
    assert_netfilter_round_trip(&reply, 0x060d, &expected_reply);
}

// nlmon capture on `dev` of the ipset create request for a hash:ip set with
// counters, comments, and a timeout (netlink header removed).
#[test]
fn test_ipset_nlmon_create_round_trip() {
    let raw = [
        0x02, 0x00, 0x00, 0x00, 0x05, 0x00, 0x01, 0x00, 0x07, 0x00, 0x00, 0x00,
        0x0b, 0x00, 0x02, 0x00, 0x6e, 0x66, 0x74, 0x65, 0x73, 0x74, 0x00, 0x00,
        0x0c, 0x00, 0x03, 0x00, 0x68, 0x61, 0x73, 0x68, 0x3a, 0x69, 0x70, 0x00,
        0x05, 0x00, 0x04, 0x00, 0x06, 0x00, 0x00, 0x00, 0x05, 0x00, 0x05, 0x00,
        0x02, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x07, 0x80, 0x08, 0x00, 0x12, 0x40,
        0x00, 0x00, 0x04, 0x00, 0x08, 0x00, 0x13, 0x40, 0x00, 0x00, 0x04, 0x00,
        0x08, 0x00, 0x06, 0x40, 0x00, 0x00, 0x00, 0x3c, 0x08, 0x00, 0x08, 0x40,
        0x00, 0x00, 0x00, 0x18, 0x05, 0x00, 0x16, 0x00, 0x01, 0x00, 0x00, 0x00,
    ];
    let expected = NfMessage::new(
        NfHeader::new(NfProtoFamily::Ipv4, 0, 0),
        NfIpSetMessage::Create(
            vec![
                NfIpSetCreateMessageAttribute::Protocol(7),
                NfIpSetCreateMessageAttribute::SetName("nftest".to_string()),
                NfIpSetCreateMessageAttribute::TypeName("hash:ip".to_string()),
                NfIpSetCreateMessageAttribute::Revision(6),
                NfIpSetCreateMessageAttribute::Family(NfProtoFamily::Ipv4),
                NfIpSetCreateMessageAttribute::Data(
                    vec![
                        NfIpSetCreateAttribute::HashSize(1024),
                        NfIpSetCreateAttribute::MaxElem(1024),
                        NfIpSetCreateAttribute::Timeout(60),
                        NfIpSetCreateAttribute::CadtFlags(
                            NfIpSetCadtFlags::WithCounters
                                | NfIpSetCadtFlags::WithComment,
                        ),
                        NfIpSetCreateAttribute::Resize(1),
                    ]
                    .into(),
                ),
            ]
            .into(),
        ),
    );
    assert_netfilter_round_trip(&raw, 0x0602, &expected);
}

// nlmon capture on `dev` of the ipset add request for 192.0.2.10. The kernel
// accepts the inner IPv4 attribute with NLA_F_NET_BYTEORDER (netlink header
// removed).
#[test]
fn test_ipset_nlmon_add_round_trip() {
    let raw = [
        0x02, 0x00, 0x00, 0x00, 0x05, 0x00, 0x01, 0x00, 0x07, 0x00, 0x00, 0x00,
        0x0b, 0x00, 0x02, 0x00, 0x6e, 0x66, 0x74, 0x65, 0x73, 0x74, 0x00, 0x00,
        0x10, 0x00, 0x07, 0x80, 0x0c, 0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 0x40,
        0xc0, 0x00, 0x02, 0x0a,
    ];
    let expected = NfMessage::new(
        NfHeader::new(NfProtoFamily::Ipv4, 0, 0),
        NfIpSetMessage::Add(
            vec![
                NfIpSetElementMessageAttribute::Protocol(7),
                NfIpSetElementMessageAttribute::SetName("nftest".to_string()),
                NfIpSetElementMessageAttribute::Data(
                    vec![NfIpSetElementAttribute::Ip(
                        vec![NfIpSetAddressAttribute::Ipv4(
                            std::net::Ipv4Addr::new(192, 0, 2, 10),
                        )]
                        .into(),
                    )]
                    .into(),
                ),
            ]
            .into(),
        ),
    );
    assert_netfilter_round_trip(&raw, 0x0609, &expected);
}

// nlmon capture on `dev` of the ipset list reply for the set above (netlink
// header removed). The set header lives in DATA and the element lives in a
// nested ADT list. The kernel emits the inner IPv4 attribute without
// NLA_F_NET_BYTEORDER, so the raw type word is preserved explicitly.
#[test]
fn test_ipset_nlmon_list_round_trip() {
    let raw = [
        0x02, 0x00, 0x00, 0x00, 0x05, 0x00, 0x01, 0x00, 0x07, 0x00, 0x00, 0x00,
        0x0b, 0x00, 0x02, 0x00, 0x6e, 0x66, 0x74, 0x65, 0x73, 0x74, 0x00, 0x00,
        0x0c, 0x00, 0x03, 0x00, 0x68, 0x61, 0x73, 0x68, 0x3a, 0x69, 0x70, 0x00,
        0x05, 0x00, 0x05, 0x00, 0x02, 0x00, 0x00, 0x00, 0x05, 0x00, 0x04, 0x00,
        0x06, 0x00, 0x00, 0x00, 0x06, 0x00, 0x0b, 0x40, 0x00, 0x00, 0x00, 0x00,
        0x4c, 0x00, 0x07, 0x80, 0x08, 0x00, 0x12, 0x40, 0x00, 0x00, 0x04, 0x00,
        0x08, 0x00, 0x13, 0x40, 0x00, 0x00, 0x04, 0x00, 0x05, 0x00, 0x15, 0x00,
        0x0c, 0x00, 0x00, 0x00, 0x08, 0x00, 0x11, 0x40, 0xb1, 0xd6, 0x7a, 0xc8,
        0x08, 0x00, 0x19, 0x40, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x1a, 0x40,
        0x00, 0x00, 0x01, 0x48, 0x08, 0x00, 0x18, 0x40, 0x00, 0x00, 0x00, 0x01,
        0x08, 0x00, 0x06, 0x40, 0x00, 0x00, 0x00, 0x3c, 0x08, 0x00, 0x08, 0x40,
        0x00, 0x00, 0x00, 0x18, 0x34, 0x00, 0x08, 0x80, 0x30, 0x00, 0x07, 0x80,
        0x0c, 0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 0x00, 0xc0, 0x00, 0x02, 0x0a,
        0x08, 0x00, 0x06, 0x40, 0x00, 0x00, 0x00, 0x3c, 0x0c, 0x00, 0x18, 0x40,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x19, 0x40,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let element_address = NfNlaList::with_raw_kinds(
        vec![NfIpSetAddressAttribute::Ipv4(std::net::Ipv4Addr::new(
            192, 0, 2, 10,
        ))],
        vec![0x0001],
    )
    .unwrap();
    let expected = NfMessage::new(
        NfHeader::new(NfProtoFamily::Ipv4, 0, 0),
        NfIpSetMessage::List(
            vec![
                NfIpSetCreateMessageAttribute::Protocol(7),
                NfIpSetCreateMessageAttribute::SetName("nftest".to_string()),
                NfIpSetCreateMessageAttribute::TypeName("hash:ip".to_string()),
                NfIpSetCreateMessageAttribute::Family(NfProtoFamily::Ipv4),
                NfIpSetCreateMessageAttribute::Revision(6),
                NfIpSetCreateMessageAttribute::Index(0),
                NfIpSetCreateMessageAttribute::Data(
                    vec![
                        NfIpSetCreateAttribute::HashSize(1024),
                        NfIpSetCreateAttribute::MaxElem(1024),
                        NfIpSetCreateAttribute::BucketSize(12),
                        NfIpSetCreateAttribute::InitVal(0xb1d6_7ac8),
                        NfIpSetCreateAttribute::References(0),
                        NfIpSetCreateAttribute::MemSize(328),
                        NfIpSetCreateAttribute::Elements(1),
                        NfIpSetCreateAttribute::Timeout(60),
                        NfIpSetCreateAttribute::CadtFlags(
                            NfIpSetCadtFlags::WithCounters
                                | NfIpSetCadtFlags::WithComment,
                        ),
                    ]
                    .into(),
                ),
                NfIpSetCreateMessageAttribute::Adt(
                    vec![vec![
                        NfIpSetElementAttribute::Ip(element_address),
                        NfIpSetElementAttribute::Timeout(60),
                        NfIpSetElementAttribute::Bytes(0),
                        NfIpSetElementAttribute::Packets(0),
                    ]
                    .into()]
                    .into(),
                ),
            ]
            .into(),
        ),
    );
    assert_netfilter_round_trip(&raw, 0x0607, &expected);
}

// nlmon capture on `dev` of the ipset destroy request (netlink header
// removed).
#[test]
fn test_ipset_nlmon_destroy_round_trip() {
    let raw = [
        0x02, 0x00, 0x00, 0x00, 0x05, 0x00, 0x01, 0x00, 0x07, 0x00, 0x00, 0x00,
        0x0b, 0x00, 0x02, 0x00, 0x6e, 0x66, 0x74, 0x65, 0x73, 0x74, 0x00, 0x00,
    ];
    let expected = NfMessage::new(
        NfHeader::new(NfProtoFamily::Ipv4, 0, 0),
        NfIpSetMessage::Destroy(
            vec![
                NfIpSetCreateMessageAttribute::Protocol(7),
                NfIpSetCreateMessageAttribute::SetName("nftest".to_string()),
            ]
            .into(),
        ),
    );
    assert_netfilter_round_trip(&raw, 0x0603, &expected);
}

// nlmon capture on `dev` of an NFQUEUE bind and packet-copy request sent over
// a real netlink socket. The netlink header is removed.
#[test]
fn test_queue_nlmon_config_round_trip() {
    let raw = [
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x09, 0x00, 0x02, 0x00, 0x00, 0x00, 0xff, 0xff, 0x02, 0x00, 0x00, 0x00,
    ];
    let expected = NfMessage::new(
        NfHeader::new(NfProtoFamily::Unspec, 0, 0),
        NfQueueMessage::Config(
            vec![
                NfQueueConfigAttribute::Command(NfQueueConfigCommand::new(
                    NfQueueConfigCommandType::Bind,
                    0,
                )),
                NfQueueConfigAttribute::Params(NfQueueConfigParams::new(
                    0xffff,
                    NfQueueCopyMode::Packet,
                )),
            ]
            .into(),
        ),
    );
    assert_netfilter_round_trip(&raw, 0x0302, &expected);
}

// nlmon capture on `dev` of the verdict for the packet below. The netlink
// header is removed.
#[test]
fn test_queue_nlmon_verdict_round_trip() {
    let raw = [
        0x02, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x01,
    ];
    let expected = NfMessage::new(
        NfHeader::new(NfProtoFamily::Ipv4, 0, 0),
        NfQueueMessage::Verdict(
            vec![NfQueuePacketAttribute::VerdictHeader(
                NfQueueVerdictHeader::new(NfQueueVerdict::Accept, 1),
            )]
            .into(),
        ),
    );
    assert_netfilter_round_trip(&raw, 0x0301, &expected);
}

// nlmon capture on `dev` of the queue packet delivered for a four-byte UDP
// datagram to 127.0.0.1:9999 through `queue num 0` after the configuration
// above. The nft rule set mark 0x1234, so NFQA_MARK is present.
#[test]
fn test_queue_nlmon_packet_round_trip() {
    let raw = [
        0x54, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x01, 0x08, 0x00, 0x03, 0x00, 0x08, 0x00, 0x06, 0x00,
        0x00, 0x00, 0x00, 0x01, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00, 0x12, 0x34,
        0x24, 0x00, 0x0a, 0x00, 0x45, 0x00, 0x00, 0x20, 0x6c, 0x66, 0x40, 0x00,
        0x40, 0x11, 0xd0, 0x64, 0x7f, 0x00, 0x00, 0x01, 0x7f, 0x00, 0x00, 0x01,
        0xd9, 0x20, 0x27, 0x0f, 0x00, 0x0c, 0x3c, 0xdd, 0x61, 0x62, 0x63, 0x64,
    ];
    let expected = NetlinkMessage::from(NfMessage::new(
        NfHeader::new(NfProtoFamily::Ipv4, 0, 0),
        NfQueueMessage::Packet(
            vec![
                NfQueuePacketAttribute::PacketHeader(NfQueuePacketHeader::new(
                    1,
                    netlink_packet_core::EthernetProtocol::Ip,
                    3,
                )),
                NfQueuePacketAttribute::IfIndexOutDev(1),
                NfQueuePacketAttribute::Mark(0x1234),
                NfQueuePacketAttribute::Payload(vec![
                    0x45, 0x00, 0x00, 0x20, 0x6c, 0x66, 0x40, 0x00, 0x40, 0x11,
                    0xd0, 0x64, 0x7f, 0x00, 0x00, 0x01, 0x7f, 0x00, 0x00, 0x01,
                    0xd9, 0x20, 0x27, 0x0f, 0x00, 0x0c, 0x3c, 0xdd, 0x61, 0x62,
                    0x63, 0x64,
                ]),
            ]
            .into(),
        ),
    ));
    assert_netlink_round_trip(&raw, expected);
}

#[test]
fn test_queue_packet_attributes_round_trip() {
    let expected = NfMessage::new(
        NfHeader::new(NfProtoFamily::Ipv4, 0, 7),
        NfQueueMessage::Packet(
            vec![
                NfQueuePacketAttribute::PacketHeader(NfQueuePacketHeader::new(
                    0x2a,
                    netlink_packet_core::EthernetProtocol::Ip,
                    3,
                )),
                NfQueuePacketAttribute::Mark(0x10),
                NfQueuePacketAttribute::Timestamp(NfQueuePacketTimestamp::new(
                    1_700_000_000,
                    42,
                )),
                NfQueuePacketAttribute::HwAddr(
                    NfQueuePacketHwAddr::new([2, 0, 0, 0, 0, 1]).unwrap(),
                ),
                NfQueuePacketAttribute::Payload(vec![0x45, 0x00]),
                NfQueuePacketAttribute::SkbInfo(
                    NfQueueSkbInfoFlags::ChecksumNotReady,
                ),
                NfQueuePacketAttribute::Vlan(
                    vec![
                        NfQueueVlanAttribute::Protocol(
                            netlink_packet_core::EthernetProtocol::E8021Q,
                        ),
                        NfQueueVlanAttribute::Tci(42),
                    ]
                    .into(),
                ),
            ]
            .into(),
        ),
    );

    let mut raw = Vec::new();
    expected.emit(&mut raw).unwrap();
    let message_type = expected.message_type();
    assert_netfilter_round_trip(&raw, message_type, &expected);
}

#[test]
fn test_queue_config_round_trip() {
    let expected = NfMessage::new(
        NfHeader::new(NfProtoFamily::Unspec, 0, 7),
        NfQueueMessage::Config(
            vec![
                NfQueueConfigAttribute::Command(NfQueueConfigCommand::new(
                    NfQueueConfigCommandType::Bind,
                    libc::AF_INET as u16,
                )),
                NfQueueConfigAttribute::Params(NfQueueConfigParams::new(
                    0xffff,
                    NfQueueCopyMode::Packet,
                )),
                NfQueueConfigAttribute::QueueMaxLen(1024),
                NfQueueConfigAttribute::Mask(NfQueueConfigFlags::all()),
                NfQueueConfigAttribute::Flags(NfQueueConfigFlags::FailOpen),
            ]
            .into(),
        ),
    );

    let mut raw = Vec::new();
    expected.emit(&mut raw).unwrap();
    let message_type = expected.message_type();
    assert_netfilter_round_trip(&raw, message_type, &expected);
}

#[test]
fn test_unknown_subsystem_netlink_message_round_trip() {
    let payload = vec![0xaa, 0xff, 0x00, 0x01];
    let message_type = 0x42fe;
    let expected = NfMessage::new(
        NfHeader::new(NfProtoFamily::Ipv4, 0, 0),
        NfMessageInner::Other(DefaultMessage::new(message_type, payload)),
    );

    let packet = NetlinkMessage::from(expected.clone());
    let mut bytes = Vec::new();
    packet.emit(&mut bytes).unwrap();

    let parsed = NetlinkMessage::<NfMessage>::deserialize(&bytes).unwrap();
    assert_eq!(parsed.header.message_type, message_type);
    assert_eq!(parsed.payload, NetlinkPayload::InnerMessage(expected));

    let mut reemitted = Vec::new();
    parsed.emit(&mut reemitted).unwrap();
    assert_eq!(reemitted, bytes);
}

#[test]
fn test_unknown_nested_attributes_preserve_nested_flag() {
    let nested = DefaultNla::new(NLA_F_NESTED | 0x1234, vec![0xaa, 0xbb, 0xcc]);
    let message_type = ((u8::from(NfSubsystem::Conntrack) as u16) << 8)
        | (u8::from(NfConntrackMessageType::Delete) as u16);

    let cases = vec![
        NfConntrackAttribute::TupleOrig(
            vec![NfTuple::Other(nested.clone())].into(),
        ),
        NfConntrackAttribute::ProtoInfo(
            vec![NfProtoInfo::Other(nested)].into(),
        ),
    ];

    for attribute in cases {
        let expected = NfMessage::new(
            NfHeader::new(NfProtoFamily::Ipv4, 0, 0),
            NfConntrackMessage::Delete(vec![attribute].into()),
        );

        let mut raw = Vec::new();
        expected.emit(&mut raw).unwrap();
        assert_netfilter_round_trip(&raw, message_type, &expected);
    }
}

// nlmon capture of the NFULA_PACKET_HDR attribute from an IPv4 NFLOG
// packet: EthernetProtocol::Ip with local-out hook 3.
#[test]
fn test_nflog_family_aware_standalone_parsing() {
    let raw_packet_hdr = [0x08, 0x00, 0x01, 0x00, 0x08, 0x00, 0x03, 0x00];

    let nla = NlaBuffer::new(&raw_packet_hdr).unwrap();
    let parsed =
        NfPacketNla::parse_with_family(&nla, NfProtoFamily::Ipv4).unwrap();
    assert!(matches!(
        parsed,
        NfPacketNla::PacketHdr(ref hdr)
            if hdr.hook() == NfPacketHook::Inet(NfInetHookNumber::LocalOut)
    ));

    let parsed = NfPacketNla::parse(&nla).unwrap();
    assert!(matches!(
        parsed,
        NfPacketNla::PacketHdr(ref hdr)
            if hdr.hook() == NfPacketHook::Other(3)
    ));

    let parsed = NfUlogMessage::parse_with_family(
        &raw_packet_hdr,
        u8::from(NfUlogMessageType::Packet),
        NfProtoFamily::Ipv4,
    )
    .unwrap();
    assert!(matches!(
        parsed,
        NfUlogMessage::Packet(ref nlas)
            if matches!(
                nlas.first(),
                Some(NfPacketNla::PacketHdr(hdr))
                    if hdr.hook()
                        == NfPacketHook::Inet(NfInetHookNumber::LocalOut)
            )
    ));

    let parsed = NfUlogMessage::parse_with_param(
        &raw_packet_hdr,
        u8::from(NfUlogMessageType::Packet),
    )
    .unwrap();
    assert!(matches!(
        parsed,
        NfUlogMessage::Packet(ref nlas)
            if matches!(
                nlas.first(),
                Some(NfPacketNla::PacketHdr(hdr))
                    if hdr.hook() == NfPacketHook::Other(3)
            )
    ));
}

#[test]
fn test_unknown_message_preserves_nla_padding() {
    // Valid NLA length, but the three padding bytes are non-zero. Parsing
    // this into DefaultNla and re-emitting it would normalize the padding.
    let payload = vec![0x05, 0x00, 0x01, 0x00, 0xaa, 0xbb, 0xcc, 0xdd];
    let mut raw = vec![0x02, 0x00, 0x00, 0x00];
    raw.extend_from_slice(&payload);

    let message_type = 0x01fe;
    let expected = NfMessage::new(
        NfHeader::new(NfProtoFamily::Ipv4, 0, 0),
        NfConntrackMessage::Other(NfDefaultMessage::new(0xfe, payload)),
    );

    assert_netfilter_round_trip(&raw, message_type, &expected);
}

#[test]
fn test_empty_wire_attributes_preserve_exact_length() {
    type ExpressionList = NfListAttribute<NfExpressionAttribute>;

    assert_wire_attribute_empty_policy::<NfAcctAttribute>();
    assert_wire_attribute_empty_policy::<NfAcctFilterAttribute>();
    assert_wire_attribute_empty_policy::<NfNftCompatAttribute>();
    assert_wire_attribute_empty_policy::<NfConntrackTimeoutAttribute>();
    assert_wire_attribute_empty_policy::<NfConntrackExpectationAttribute>();
    assert_wire_attribute_empty_policy::<NfConntrackExpectationNatAttribute>();
    assert_wire_attribute_empty_policy::<NfConntrackExpectationStatsAttribute>(
    );
    assert_wire_attribute_empty_policy::<NfConntrackHelperAttribute>();
    assert_wire_attribute_empty_policy::<NfHookMessageAttribute>();
    assert_wire_attribute_empty_policy::<NfHookChainInfoAttribute>();
    assert_wire_attribute_empty_policy::<NfCtHelperTupleAttribute>();
    assert_wire_attribute_empty_policy::<NfCtHelperPolicyAttribute>();
    assert_wire_attribute_empty_policy::<NfCtHelperPolicySetAttribute>();
    assert_wire_attribute_empty_policy::<NfConntrackAttribute>();
    assert_wire_attribute_empty_policy::<NfIpTuple>();
    assert_wire_attribute_empty_policy::<NfTuple>();
    assert_wire_attribute_empty_policy::<NfProtoTuple>();
    assert_wire_attribute_empty_policy::<NfProtoInfo>();
    assert_wire_attribute_empty_policy::<NfConntrackCounterAttribute>();
    assert_wire_attribute_empty_policy::<NfConntrackFilterAttribute>();
    assert_wire_attribute_empty_policy::<NfConntrackHelpAttribute>();
    assert_wire_attribute_empty_policy::<NfConntrackProtoNatAttribute>();
    assert_wire_attribute_empty_policy::<NfConntrackNatAttribute>();
    assert_wire_attribute_empty_policy::<NfConntrackSecCtxAttribute>();
    assert_wire_attribute_empty_policy::<NfConntrackSequenceAdjustAttribute>();
    assert_wire_attribute_empty_policy::<NfConntrackSynProxyAttribute>();
    assert_wire_attribute_empty_policy::<NfConntrackTimestampAttribute>();
    assert_wire_attribute_empty_policy::<NfCounterAttribute>();
    assert_wire_attribute_empty_policy::<NfQuotaAttribute>();
    assert_wire_attribute_empty_policy::<NfLimitAttribute>();
    assert_wire_attribute_empty_policy::<NfConnLimitAttribute>();
    assert_wire_attribute_empty_policy::<NfCtHelperAttribute>();
    assert_wire_attribute_empty_policy::<NfCtTimeoutAttribute>();
    assert_wire_attribute_empty_policy::<NfCtExpectAttribute>();
    assert_wire_attribute_empty_policy::<NfSecmarkAttribute>();
    assert_wire_attribute_empty_policy::<NfSynproxyAttribute>();
    assert_wire_attribute_empty_policy::<NfDataAttribute>();
    assert_wire_attribute_empty_policy::<NfListAttribute>();
    assert_wire_attribute_empty_policy::<ExpressionList>();
    assert_wire_attribute_empty_policy::<NfVerdictAttribute>();
    assert_wire_attribute_empty_policy::<NfBitwise>();
    assert_wire_attribute_empty_policy::<NfCmp>();
    assert_wire_attribute_empty_policy::<NfImmediate>();
    assert_wire_attribute_empty_policy::<NfLookup>();
    assert_wire_attribute_empty_policy::<NfMeta>();
    assert_wire_attribute_empty_policy::<NfPayload>();
    assert_wire_attribute_empty_policy::<NfCtAttribute>();
    assert_wire_attribute_empty_policy::<NfFibAttribute>();
    assert_wire_attribute_empty_policy::<NfHashAttribute>();
    assert_wire_attribute_empty_policy::<NfLogAttribute>();
    assert_wire_attribute_empty_policy::<NfMasqAttribute>();
    assert_wire_attribute_empty_policy::<NfNatAttribute>();
    assert_wire_attribute_empty_policy::<NfNumgenAttribute>();
    assert_wire_attribute_empty_policy::<NfQueueAttribute>();
    assert_wire_attribute_empty_policy::<NfRedirectAttribute>();
    assert_wire_attribute_empty_policy::<NfRejectAttribute>();
    assert_wire_attribute_empty_policy::<NfRtAttribute>();
    assert_wire_attribute_empty_policy::<NfSocketAttribute>();
    assert_wire_attribute_empty_policy::<NfTproxyAttribute>();
    assert_wire_attribute_empty_policy::<NfTunnelExpressionAttribute>();
    assert_wire_attribute_empty_policy::<NfTunnelAttribute>();
    assert_wire_attribute_empty_policy::<NfTunnelIpAttribute>();
    assert_wire_attribute_empty_policy::<NfTunnelIp6Attribute>();
    assert_wire_attribute_empty_policy::<NfTunnelOptionAttribute>();
    assert_wire_attribute_empty_policy::<NfTunnelVxlanAttribute>();
    assert_wire_attribute_empty_policy::<NfTunnelErspanAttribute>();
    assert_wire_attribute_empty_policy::<NfTunnelGeneveAttribute>();
    assert_wire_attribute_empty_policy::<NfDupAttribute>();
    assert_wire_attribute_empty_policy::<NfDynsetAttribute>();
    assert_wire_attribute_empty_policy::<NfFlowAttribute>();
    assert_wire_attribute_empty_policy::<NfFwdAttribute>();
    assert_wire_attribute_empty_policy::<NfLastAttribute>();
    assert_wire_attribute_empty_policy::<NfObjrefAttribute>();
    assert_wire_attribute_empty_policy::<NfOsfAttribute>();
    assert_wire_attribute_empty_policy::<NfXfrmAttribute>();
    assert_wire_attribute_empty_policy::<NfXtMatchAttribute>();
    assert_wire_attribute_empty_policy::<NfXtTargetAttribute>();
    assert_wire_attribute_empty_policy::<NfChainAttribute>();
    assert_wire_attribute_empty_policy::<NfDeviceAttribute>();
    assert_wire_attribute_empty_policy::<NfGenAttribute>();
    assert_wire_attribute_empty_policy::<NfRuleAttribute>();
    assert_wire_attribute_empty_policy::<NfRuleCompatAttribute>();
    assert_wire_attribute_empty_policy::<NfSetAttribute>();
    assert_wire_attribute_empty_policy::<NfSetField>();
    assert_wire_attribute_empty_policy::<NfSetDescription>();
    assert_wire_attribute_empty_policy::<NfSetElementAttribute>();
    assert_wire_attribute_empty_policy::<NfSetElementList>();
    assert_wire_attribute_empty_policy::<NfTableAttribute>();

    let zone = [8, 0, 3, 0, 0xaa, 0, 0, 0];
    let buf = NlaBuffer::new(&zone).unwrap();
    assert!(NfConntrackFilterAttribute::parse(&buf)
        .unwrap_err()
        .is_invalid_length());
}

#[test]
fn test_parameterized_empty_expression_attribute_is_exact() {
    let empty = [4, 0, 0, 0];
    let buf = NlaBuffer::new(&empty).unwrap();
    let parsed =
        NfExpressionAttribute::parse_with_param(&buf, None::<String>).unwrap();
    let mut emitted = Vec::new();
    parsed.emit(&mut emitted).unwrap();
    assert_eq!(emitted, empty);

    let payload = [8, 0, 0, 0, 0xaa, 0, 0, 0];
    let buf = NlaBuffer::new(&payload).unwrap();
    assert!(
        NfExpressionAttribute::parse_with_param(&buf, None::<String>)
            .unwrap_err()
            .is_invalid_length()
    );
}
