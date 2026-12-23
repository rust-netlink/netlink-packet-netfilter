// SPDX-License-Identifier: MIT

//! Downstream-style coverage of the public netfilter API.

#![cfg(feature = "all")]

use std::ffi::CString;
use std::fmt::Debug;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use netlink_packet_core::{
    DefaultNla, EmitWriter, Emitable, NetlinkMessage, NetlinkPayload, Nla,
    NLM_F_ACK, NLM_F_REQUEST,
};
use netlink_packet_netfilter::{
    acct::{
        NfAcctAttribute, NfAcctFilterAttribute, NfAcctFlags, NfAcctMessage,
        NfAcctMessageType,
    },
    conntrack::{
        NfConntrackAttribute, NfConntrackCounterAttribute,
        NfConntrackFilterAttribute, NfConntrackFilterFlags,
        NfConntrackHelpAttribute, NfConntrackInfo, NfConntrackMessage,
        NfConntrackMessageType, NfConntrackNatAttribute,
        NfConntrackProtoNatAttribute, NfConntrackSecCtxAttribute,
        NfConntrackSequenceAdjustAttribute, NfConntrackStatsCpuAttribute,
        NfConntrackStatsGlobalAttribute, NfConntrackSynProxyAttribute,
        NfConntrackTimestampAttribute, NfDccpRole, NfDccpState, NfIpTuple,
        NfProtoInfo, NfProtoInfoDccp, NfProtoInfoSctp, NfProtoInfoTcp,
        NfProtoTuple, NfProtocol, NfSctpState, NfStatus, NfTcpFlag, NfTcpFlags,
        NfTcpState, NfTuple,
    },
    conntrack_expectation::{
        NfConntrackExpectationAttribute, NfConntrackExpectationFlags,
        NfConntrackExpectationMessage, NfConntrackExpectationMessageType,
        NfConntrackExpectationNatAttribute, NfConntrackExpectationNatDirection,
        NfConntrackExpectationStatsAttribute,
    },
    conntrack_helper::{
        NfConntrackHelperAttribute, NfConntrackHelperMessage,
        NfConntrackHelperMessageType, NfCtHelperPolicyAttribute,
        NfCtHelperPolicySetAttribute, NfCtHelperStatus,
        NfCtHelperTupleAttribute,
    },
    conntrack_timeout::{
        NfConntrackTimeoutAttribute, NfConntrackTimeoutMessage,
        NfConntrackTimeoutMessageType,
    },
    control::{NfBatchAttribute, NfControlMessage, NfControlMessageType},
    hook::{
        NfHookChainInfoAttribute, NfHookChainType, NfHookMessage,
        NfHookMessageAttribute, NfHookMessageType,
    },
    ipset::{
        NfIpSetAddressAttribute, NfIpSetCadtFlags, NfIpSetCommandFlags,
        NfIpSetCreateAttribute, NfIpSetCreateData,
        NfIpSetCreateMessageAttribute, NfIpSetData, NfIpSetElementAttribute,
        NfIpSetElementData, NfIpSetElementMessageAttribute, NfIpSetMessage,
        NfIpSetMessageType,
    },
    nflog::{
        config_request, NfArpHwType, NfConfigCmd, NfConfigFlags, NfConfigMode,
        NfConfigNla, NfCopyMode, NfHwAddr, NfPacketHdr, NfPacketHook,
        NfPacketNla, NfTimeout, NfTimestamp, NfUlogMessage, NfUlogMessageType,
        NfVlanAttribute,
    },
    nft_compat::{
        NfNftCompatAttribute, NfNftCompatMessage, NfNftCompatMessageType,
        NfNftCompatType,
    },
    nftables::{
        NfArpHookNumber, NfBitwise, NfBitwiseOp, NfBridgeHookNumber,
        NfChainAttribute, NfChainFlags, NfChainMessage, NfChecksumFlags,
        NfChecksumType, NfCmp, NfConnLimitAttribute, NfConnLimitFlags,
        NfCounterAttribute, NfCtAttribute, NfCtDirection, NfCtExpectAttribute,
        NfCtHelperAttribute, NfCtKey, NfCtTimeoutAttribute, NfDataAttribute,
        NfDataType, NfDevHookNumber, NfDeviceAttribute, NfDupAttribute,
        NfDynsetAttribute, NfDynsetFlags, NfDynsetOp, NfExpression,
        NfExpressionAttribute, NfExpressions, NfFibAttribute, NfFibFlags,
        NfFibResult, NfFlowAttribute, NfFlowTableAttribute, NfFlowTableFlags,
        NfFlowTableHook, NfFlowTableMessage, NfFwdAttribute, NfGenAttribute,
        NfGenMessage, NfHashAttribute, NfHashType, NfHook, NfHookNumber,
        NfImmediate, NfInetHookNumber, NfLastAttribute, NfLimitAttribute,
        NfLimitFlags, NfLimitType, NfListAttribute, NfLogAttribute, NfLogFlags,
        NfLogLevel, NfLookup, NfLookupFlags, NfMasqAttribute, NfMeta,
        NfMetaKey, NfNatAttribute, NfNatFlags, NfNatType, NfNumgenAttribute,
        NfNumgenType, NfObjectAttribute, NfObjectData, NfObjectMessage,
        NfObjectType, NfObjrefAttribute, NfOperator, NfOsfAttribute,
        NfOsfFlags, NfPayload, NfPayloadBase, NfQueueAttribute, NfQueueFlags,
        NfQuotaAttribute, NfQuotaFlags, NfRedirectAttribute, NfRegister,
        NfRejectAttribute, NfRejectType, NfRtAttribute, NfRtKey,
        NfRuleAttribute, NfRuleCompatAttribute, NfRuleCompatFlags,
        NfRuleCompatProtocol, NfRuleMessage, NfSecmarkAttribute,
        NfSetAttribute, NfSetConcat, NfSetDescription, NfSetElementAttribute,
        NfSetElementFlags, NfSetElementList, NfSetElementMessage, NfSetField,
        NfSetFlags, NfSetMessage, NfSetPolicy, NfSocketAttribute, NfSocketKey,
        NfSynproxyAttribute, NfSynproxyFlags, NfTableAttribute, NfTableFlags,
        NfTableMessage, NfTproxyAttribute, NfTraceAttribute, NfTraceMessage,
        NfTraceType, NfTunnelAttribute, NfTunnelErspanAttribute,
        NfTunnelExpressionAttribute, NfTunnelFlags, NfTunnelGeneveAttribute,
        NfTunnelIp6Attribute, NfTunnelIpAttribute, NfTunnelKey, NfTunnelMode,
        NfTunnelOptionAttribute, NfTunnelVxlanAttribute, NfVerdict,
        NfVerdictAttribute, NfXfrmAttribute, NfXfrmDirection, NfXfrmKey,
        NfXtMatchAttribute, NfXtTargetAttribute, NftablesMessage,
        NftablesMessageType,
    },
    osf::{
        NfOsfFingerprint, NfOsfMessage, NfOsfMessageAttribute,
        NfOsfMessageType, NfOsfNames, NfOsfOption, NfOsfOptionKind,
        NfOsfWindowSize, NfOsfWindowSizeMode,
    },
    queue::{
        NfQueueAttribute as NfQueuePacketAttribute, NfQueueConfigAttribute,
        NfQueueConfigCommand, NfQueueConfigCommandType, NfQueueConfigFlags,
        NfQueueConfigParams, NfQueueCopyMode, NfQueueMessage,
        NfQueueMessageType, NfQueuePacketHeader, NfQueuePacketHwAddr,
        NfQueuePacketTimestamp, NfQueueSkbInfoFlags, NfQueueVerdict,
        NfQueueVerdictHeader, NfQueueVlanAttribute,
    },
    DefaultMessage, EthernetProtocol, NfDefaultMessage, NfHeader, NfMessage,
    NfMessageInner, NfNlaList, NfNlaParseMode, NfProtoFamily, NfSubsystem,
};

fn assert_u8_roundtrip<T>(value: T, raw: u8)
where
    T: Copy + PartialEq + Debug + From<u8> + Into<u8>,
{
    assert_eq!(T::from(raw), value);
    assert_eq!(Into::<u8>::into(value), raw);
}

fn assert_u32_roundtrip<T>(value: T, raw: u32)
where
    T: Copy + PartialEq + Debug + From<u32> + Into<u32>,
{
    assert_eq!(T::from(raw), value);
    assert_eq!(Into::<u32>::into(value), raw);
}

fn nf_header() -> NfHeader {
    NfHeader::new(NfProtoFamily::Ipv4, 0, 0)
}

fn nftables_other(
    message_type: NftablesMessageType,
    payload: Vec<u8>,
) -> NftablesMessage {
    NftablesMessage::Other(NfDefaultMessage::new(
        u8::from(message_type),
        payload,
    ))
}

fn emit_nla_payload<T: Nla>(value: &T) -> Vec<u8> {
    let mut payload = Vec::new();
    value
        .emit_value(&mut EmitWriter::new(&mut payload))
        .unwrap();
    payload
}

#[test]
fn public_values_are_constructible() {
    let _ = NfProtoFamily::Unspec;
    let _ = NfProtoFamily::Inet;
    let _ = NfProtoFamily::Ipv4;
    let _ = NfProtoFamily::Arp;
    let _ = NfProtoFamily::NetDev;
    let _ = NfProtoFamily::Bridge;
    let _ = NfProtoFamily::Ipv6;
    let _ = NfProtoFamily::Decnet;
    let _ = NfProtoFamily::Other(0xfe);
    assert_u8_roundtrip(NfProtoFamily::Unspec, 0);
    assert_u8_roundtrip(NfProtoFamily::Inet, 1);
    assert_u8_roundtrip(NfProtoFamily::Ipv4, 2);
    assert_u8_roundtrip(NfProtoFamily::Arp, 3);
    assert_u8_roundtrip(NfProtoFamily::NetDev, 5);
    assert_u8_roundtrip(NfProtoFamily::Bridge, 7);
    assert_u8_roundtrip(NfProtoFamily::Ipv6, 10);
    assert_u8_roundtrip(NfProtoFamily::Decnet, 12);
    assert_u8_roundtrip(NfProtoFamily::Other(0xfe), 0xfe);

    let _ = NfNlaParseMode::Strict;
    let _ = NfNlaParseMode::Legacy;
    let _ = NfSubsystem::Control;
    let _ = NfSubsystem::Ulog;
    let _ = NfSubsystem::Conntrack;
    let _ = NfSubsystem::Nftables;
    let _ = NfSubsystem::Other(0x42);
    let subsystems = [
        (NfSubsystem::Control, 0),
        (NfSubsystem::Conntrack, 1),
        (NfSubsystem::ConntrackExpectation, 2),
        (NfSubsystem::Queue, 3),
        (NfSubsystem::Ulog, 4),
        (NfSubsystem::Osf, 5),
        (NfSubsystem::IpSet, 6),
        (NfSubsystem::Acct, 7),
        (NfSubsystem::ConntrackTimeout, 8),
        (NfSubsystem::ConntrackHelper, 9),
        (NfSubsystem::Nftables, 10),
        (NfSubsystem::NftCompat, 11),
        (NfSubsystem::Hook, 12),
    ];
    for (subsystem, raw) in subsystems {
        assert_u8_roundtrip(subsystem, raw);
    }
    assert_u8_roundtrip(NfSubsystem::Other(0x42), 0x42);

    let header = NfHeader::new(NfProtoFamily::Ipv6, 0, 1);
    assert_eq!(header.family, NfProtoFamily::Ipv6);
    assert_eq!(header.version, 0);
    assert_eq!(header.res_id, 1);
    let mut header_buf = Vec::new();
    header.emit(&mut header_buf).unwrap();
    assert_eq!(header_buf, [10, 0, 0, 1]);
    assert_eq!(NfHeader::parse(&header_buf).unwrap(), header);

    let opaque = NfDefaultMessage::new(0xfe, vec![0xaa, 0xbb]);
    assert_eq!(opaque.message_type(), 0xfe);
    assert_eq!(opaque.payload(), &[0xaa, 0xbb]);
    let core_opaque: DefaultMessage = DefaultMessage::new(0x42fe, vec![0xcc]);
    assert_eq!(core_opaque.message_type(), 0x42fe);
    assert_eq!(core_opaque.payload(), &[0xcc]);

    // ipset values.
    let other_nla = DefaultNla::new(0x1234, vec![0xaa]);
    assert_u8_roundtrip(NfIpSetMessageType::None, 0);
    assert_u8_roundtrip(NfIpSetMessageType::Protocol, 1);
    assert_u8_roundtrip(NfIpSetMessageType::Create, 2);
    assert_u8_roundtrip(NfIpSetMessageType::Destroy, 3);
    assert_u8_roundtrip(NfIpSetMessageType::Flush, 4);
    assert_u8_roundtrip(NfIpSetMessageType::Rename, 5);
    assert_u8_roundtrip(NfIpSetMessageType::Swap, 6);
    assert_u8_roundtrip(NfIpSetMessageType::List, 7);
    assert_u8_roundtrip(NfIpSetMessageType::Save, 8);
    assert_u8_roundtrip(NfIpSetMessageType::Add, 9);
    assert_u8_roundtrip(NfIpSetMessageType::Delete, 10);
    assert_u8_roundtrip(NfIpSetMessageType::Test, 11);
    assert_u8_roundtrip(NfIpSetMessageType::Header, 12);
    assert_u8_roundtrip(NfIpSetMessageType::Type, 13);
    assert_u8_roundtrip(NfIpSetMessageType::GetByName, 14);
    assert_u8_roundtrip(NfIpSetMessageType::GetByIndex, 15);
    assert_u8_roundtrip(NfIpSetMessageType::Other(0xfe), 0xfe);
    let _ = NfIpSetCommandFlags::Exist
        | NfIpSetCommandFlags::ListSetName
        | NfIpSetCommandFlags::ListHeader
        | NfIpSetCommandFlags::SkipCounterUpdate
        | NfIpSetCommandFlags::SkipSubcounterUpdate
        | NfIpSetCommandFlags::MatchCounters
        | NfIpSetCommandFlags::ReturnNoMatch
        | NfIpSetCommandFlags::MapSkbMark
        | NfIpSetCommandFlags::MapSkbPrio
        | NfIpSetCommandFlags::MapSkbQueue;
    let _ = NfIpSetCadtFlags::Before
        | NfIpSetCadtFlags::PhysDev
        | NfIpSetCadtFlags::NoMatch
        | NfIpSetCadtFlags::WithCounters
        | NfIpSetCadtFlags::WithComment
        | NfIpSetCadtFlags::WithForceAdd
        | NfIpSetCadtFlags::WithSkbInfo
        | NfIpSetCadtFlags::IfaceWildcard;
    let ipv4_addresses = NfNlaList::from(vec![
        NfIpSetAddressAttribute::Unspecified,
        NfIpSetAddressAttribute::Ipv4(Ipv4Addr::new(192, 0, 2, 10)),
        NfIpSetAddressAttribute::Other(other_nla.clone()),
    ]);
    let ipv6_addresses = NfNlaList::from(vec![NfIpSetAddressAttribute::Ipv6(
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
    )]);
    let create_data = NfIpSetCreateData::from(vec![
        NfIpSetCreateAttribute::Unspecified,
        NfIpSetCreateAttribute::Ip(ipv4_addresses.clone()),
        NfIpSetCreateAttribute::IpTo(ipv6_addresses.clone()),
        NfIpSetCreateAttribute::Cidr(24),
        NfIpSetCreateAttribute::Port(80),
        NfIpSetCreateAttribute::PortTo(443),
        NfIpSetCreateAttribute::Timeout(60),
        NfIpSetCreateAttribute::Protocol(6),
        NfIpSetCreateAttribute::CadtFlags(NfIpSetCadtFlags::WithCounters),
        NfIpSetCreateAttribute::LineNo(1),
        NfIpSetCreateAttribute::Mark(1),
        NfIpSetCreateAttribute::MarkMask(0xffff_ffff),
        NfIpSetCreateAttribute::Bitmask(ipv4_addresses.clone()),
        NfIpSetCreateAttribute::InitVal(1),
        NfIpSetCreateAttribute::HashSize(1024),
        NfIpSetCreateAttribute::MaxElem(1024),
        NfIpSetCreateAttribute::Netmask(24),
        NfIpSetCreateAttribute::BucketSize(12),
        NfIpSetCreateAttribute::Resize(1),
        NfIpSetCreateAttribute::Size(1024),
        NfIpSetCreateAttribute::Elements(1),
        NfIpSetCreateAttribute::References(0),
        NfIpSetCreateAttribute::MemSize(328),
        NfIpSetCreateAttribute::Other(other_nla.clone()),
    ]);
    let element_data = NfIpSetElementData::from(vec![
        NfIpSetElementAttribute::Unspecified,
        NfIpSetElementAttribute::Ip(ipv4_addresses.clone()),
        NfIpSetElementAttribute::IpTo(ipv6_addresses.clone()),
        NfIpSetElementAttribute::Cidr(24),
        NfIpSetElementAttribute::Port(80),
        NfIpSetElementAttribute::PortTo(443),
        NfIpSetElementAttribute::Timeout(60),
        NfIpSetElementAttribute::Protocol(6),
        NfIpSetElementAttribute::CadtFlags(NfIpSetCadtFlags::WithComment),
        NfIpSetElementAttribute::LineNo(1),
        NfIpSetElementAttribute::Mark(1),
        NfIpSetElementAttribute::MarkMask(0xffff_ffff),
        NfIpSetElementAttribute::Bitmask(ipv4_addresses),
        NfIpSetElementAttribute::Ether([2, 0, 0, 0, 0, 1]),
        NfIpSetElementAttribute::Name("set".to_string()),
        NfIpSetElementAttribute::NameRef("ref".to_string()),
        NfIpSetElementAttribute::Ip2(ipv6_addresses.clone()),
        NfIpSetElementAttribute::Cidr2(64),
        NfIpSetElementAttribute::Ip2To(ipv6_addresses),
        NfIpSetElementAttribute::Iface("eth0".to_string()),
        NfIpSetElementAttribute::Bytes(1),
        NfIpSetElementAttribute::Packets(2),
        NfIpSetElementAttribute::Comment("comment".to_string()),
        NfIpSetElementAttribute::SkbMark(1),
        NfIpSetElementAttribute::SkbPriority(1),
        NfIpSetElementAttribute::SkbQueue(1),
        NfIpSetElementAttribute::Pad,
        NfIpSetElementAttribute::Other(other_nla.clone()),
    ]);
    let _: NfIpSetData<NfIpSetCreateAttribute> = create_data.clone();
    let _: NfIpSetData<NfIpSetElementAttribute> = element_data.clone();
    assert_eq!(create_data.attributes().len(), 24);
    assert_eq!(element_data.attributes().len(), 28);
    let create_command = vec![
        NfIpSetCreateMessageAttribute::Unspecified,
        NfIpSetCreateMessageAttribute::Protocol(7),
        NfIpSetCreateMessageAttribute::SetName("set".to_string()),
        NfIpSetCreateMessageAttribute::TypeName("hash:ip".to_string()),
        NfIpSetCreateMessageAttribute::Revision(6),
        NfIpSetCreateMessageAttribute::Family(NfProtoFamily::Ipv4),
        NfIpSetCreateMessageAttribute::Flags(NfIpSetCommandFlags::Exist),
        NfIpSetCreateMessageAttribute::Data(create_data),
        NfIpSetCreateMessageAttribute::Adt(vec![element_data.clone()].into()),
        NfIpSetCreateMessageAttribute::LineNo(1),
        NfIpSetCreateMessageAttribute::ProtocolMin(6),
        NfIpSetCreateMessageAttribute::Index(0),
        NfIpSetCreateMessageAttribute::Other(other_nla.clone()),
    ];
    let element_command = vec![
        NfIpSetElementMessageAttribute::Protocol(7),
        NfIpSetElementMessageAttribute::SetName("set".to_string()),
        NfIpSetElementMessageAttribute::Data(element_data),
        NfIpSetElementMessageAttribute::LineNo(1),
        NfIpSetElementMessageAttribute::Adt(vec![vec![].into()].into()),
    ];
    let _ = create_command;
    let _ = element_command;
    let _ = NfIpSetMessage::None(vec![].into());
    let _ = NfIpSetMessage::Protocol(vec![].into());
    let _ = NfIpSetMessage::Create(vec![].into());
    let _ = NfIpSetMessage::Destroy(vec![].into());
    let _ = NfIpSetMessage::Flush(vec![].into());
    let _ = NfIpSetMessage::Rename(vec![].into());
    let _ = NfIpSetMessage::Swap(vec![].into());
    let _ = NfIpSetMessage::List(vec![].into());
    let _ = NfIpSetMessage::Save(vec![].into());
    let _ = NfIpSetMessage::Add(vec![].into());
    let _ = NfIpSetMessage::Delete(vec![].into());
    let _ = NfIpSetMessage::Test(vec![].into());
    let _ = NfIpSetMessage::Header(vec![].into());
    let _ = NfIpSetMessage::Type(vec![].into());
    let _ = NfIpSetMessage::GetByName(vec![].into());
    let _ = NfIpSetMessage::GetByIndex(vec![].into());
    let _ = NfIpSetMessage::Other(NfDefaultMessage::new(0xfe, vec![]));

    // OS fingerprint values.
    let other_nla = DefaultNla::new(0x1234, vec![0xaa]);
    assert_u8_roundtrip(NfOsfMessageType::Add, 0);
    assert_u8_roundtrip(NfOsfMessageType::Remove, 1);
    assert_u8_roundtrip(NfOsfMessageType::Other(0xfe), 0xfe);
    assert_u32_roundtrip(NfOsfWindowSizeMode::Plain, 0);
    assert_u32_roundtrip(NfOsfWindowSizeMode::Mss, 1);
    assert_u32_roundtrip(NfOsfWindowSizeMode::Mtu, 2);
    assert_u32_roundtrip(NfOsfWindowSizeMode::Modulo, 3);
    assert_u32_roundtrip(NfOsfWindowSizeMode::Other(0xfe), 0xfe);
    let window_size = NfOsfWindowSize::new(NfOsfWindowSizeMode::Mss, 4);
    assert_eq!(window_size.mode(), NfOsfWindowSizeMode::Mss);
    assert_eq!(window_size.value(), 4);
    let option =
        NfOsfOption::new(NfOsfOptionKind::MaximumSegmentSize, 4, window_size);
    assert_eq!(option.kind(), NfOsfOptionKind::MaximumSegmentSize);
    assert_eq!(option.length(), 4);
    assert_eq!(option.window_size(), window_size);
    let names = NfOsfNames::new("Linux", "3.x", "generic").unwrap();
    assert_eq!(names.genre(), b"Linux");
    assert_eq!(names.version(), b"3.x");
    assert_eq!(names.subtype(), b"generic");
    assert_eq!(names.genre_str(), Some("Linux"));
    assert_eq!(names.version_str(), Some("3.x"));
    assert_eq!(names.subtype_str(), Some("generic"));
    assert_eq!(names.raw_genre()[5], 0);
    let fingerprint = NfOsfFingerprint::new(
        window_size,
        64,
        0,
        60,
        1460,
        names,
        vec![option],
    )
    .unwrap();
    assert_eq!(fingerprint.window_size(), window_size);
    assert_eq!(fingerprint.ttl(), 64);
    assert_eq!(fingerprint.df(), 0);
    assert!(!fingerprint.dont_fragment());
    assert_eq!(fingerprint.segment_size(), 60);
    assert_eq!(fingerprint.mss(), 1460);
    assert_eq!(fingerprint.names().genre(), b"Linux");
    assert_eq!(fingerprint.option_count(), 1);
    assert_eq!(fingerprint.options(), &[option]);
    assert_eq!(fingerprint.raw_options().len(), 40);
    let _ = NfOsfMessageAttribute::Unspecified;
    let _ = NfOsfMessageAttribute::Fingerprint(fingerprint.clone());
    let _ = NfOsfMessageAttribute::Other(other_nla.clone());
    let _ = NfOsfMessage::Add(vec![].into());
    let _ = NfOsfMessage::Remove(vec![].into());
    let _ = NfOsfMessage::Other(NfDefaultMessage::new(0xfe, vec![]));

    // Netfilter queue values.
    let other_nla = DefaultNla::new(0x1234, vec![0xaa]);
    assert_u8_roundtrip(NfQueueMessageType::Packet, 0);
    assert_u8_roundtrip(NfQueueMessageType::Verdict, 1);
    assert_u8_roundtrip(NfQueueMessageType::Config, 2);
    assert_u8_roundtrip(NfQueueMessageType::VerdictBatch, 3);
    assert_u8_roundtrip(NfQueueMessageType::Other(0xfe), 0xfe);
    assert_u32_roundtrip(NfQueueVerdict::Drop, 0);
    assert_u32_roundtrip(NfQueueVerdict::Accept, 1);
    assert_u32_roundtrip(NfQueueVerdict::Stolen, 2);
    assert_u32_roundtrip(NfQueueVerdict::Queue, 3);
    assert_u32_roundtrip(NfQueueVerdict::Repeat, 4);
    assert_u32_roundtrip(NfQueueVerdict::Stop, 5);
    assert_u32_roundtrip(NfQueueVerdict::Other(0xfe), 0xfe);
    assert_u8_roundtrip(NfQueueConfigCommandType::None, 0);
    assert_u8_roundtrip(NfQueueConfigCommandType::Bind, 1);
    assert_u8_roundtrip(NfQueueConfigCommandType::Unbind, 2);
    assert_u8_roundtrip(NfQueueConfigCommandType::PfBind, 3);
    assert_u8_roundtrip(NfQueueConfigCommandType::PfUnbind, 4);
    assert_u8_roundtrip(NfQueueConfigCommandType::Other(0xfe), 0xfe);
    assert_u8_roundtrip(NfQueueCopyMode::None, 0);
    assert_u8_roundtrip(NfQueueCopyMode::Meta, 1);
    assert_u8_roundtrip(NfQueueCopyMode::Packet, 2);
    assert_u8_roundtrip(NfQueueCopyMode::Other(0xfe), 0xfe);
    let _ = NfQueueConfigFlags::FailOpen
        | NfQueueConfigFlags::Conntrack
        | NfQueueConfigFlags::Gso
        | NfQueueConfigFlags::UidGid
        | NfQueueConfigFlags::SecCtx;
    let _ = NfQueueSkbInfoFlags::ChecksumNotReady
        | NfQueueSkbInfoFlags::Gso
        | NfQueueSkbInfoFlags::ChecksumNotVerified;

    let packet_header = NfQueuePacketHeader::new(1, EthernetProtocol::Ip, 3);
    assert_eq!(packet_header.packet_id(), 1);
    assert_eq!(packet_header.hw_protocol(), EthernetProtocol::Ip);
    assert_eq!(packet_header.hook(), 3);
    let verdict_header = NfQueueVerdictHeader::new(NfQueueVerdict::Accept, 1);
    assert_eq!(verdict_header.verdict(), NfQueueVerdict::Accept);
    assert_eq!(verdict_header.packet_id(), 1);
    let timestamp = NfQueuePacketTimestamp::new(1, 2);
    assert_eq!(timestamp.sec(), 1);
    assert_eq!(timestamp.usec(), 2);
    let hw_addr = NfQueuePacketHwAddr::new([2, 0, 0, 0, 0, 1]).unwrap();
    assert_eq!(hw_addr.len(), 6);
    assert_eq!(hw_addr.address(), &[2, 0, 0, 0, 0, 1]);
    assert_eq!(hw_addr.pad(), 0);
    let command = NfQueueConfigCommand::new(
        NfQueueConfigCommandType::Bind,
        libc::AF_INET as u16,
    );
    assert_eq!(command.command(), NfQueueConfigCommandType::Bind);
    assert_eq!(command.pf(), libc::AF_INET as u16);
    let params = NfQueueConfigParams::new(1024, NfQueueCopyMode::Packet);
    assert_eq!(params.copy_range(), 1024);
    assert_eq!(params.copy_mode(), NfQueueCopyMode::Packet);
    let _ = vec![
        NfQueueVlanAttribute::Unspecified,
        NfQueueVlanAttribute::Protocol(EthernetProtocol::E8021Q),
        NfQueueVlanAttribute::Tci(1),
        NfQueueVlanAttribute::Other(other_nla.clone()),
    ];
    let _ = vec![
        NfQueueConfigAttribute::Unspecified,
        NfQueueConfigAttribute::Command(command),
        NfQueueConfigAttribute::Params(params),
        NfQueueConfigAttribute::QueueMaxLen(1024),
        NfQueueConfigAttribute::Mask(NfQueueConfigFlags::all()),
        NfQueueConfigAttribute::Flags(NfQueueConfigFlags::FailOpen),
        NfQueueConfigAttribute::Other(other_nla.clone()),
    ];
    let _ = vec![
        NfQueuePacketAttribute::Unspecified,
        NfQueuePacketAttribute::PacketHeader(packet_header),
        NfQueuePacketAttribute::VerdictHeader(verdict_header),
        NfQueuePacketAttribute::Mark(1),
        NfQueuePacketAttribute::Timestamp(timestamp),
        NfQueuePacketAttribute::IfIndexInDev(1),
        NfQueuePacketAttribute::IfIndexOutDev(2),
        NfQueuePacketAttribute::IfIndexPhysInDev(3),
        NfQueuePacketAttribute::IfIndexPhysOutDev(4),
        NfQueuePacketAttribute::HwAddr(hw_addr),
        NfQueuePacketAttribute::Payload(vec![0xaa]),
        NfQueuePacketAttribute::Conntrack(vec![].into()),
        NfQueuePacketAttribute::ConntrackInfo(NfConntrackInfo::New),
        NfQueuePacketAttribute::CaptureLength(1500),
        NfQueuePacketAttribute::SkbInfo(NfQueueSkbInfoFlags::Gso),
        NfQueuePacketAttribute::Expectation(vec![].into()),
        NfQueuePacketAttribute::Uid(1000),
        NfQueuePacketAttribute::Gid(1000),
        NfQueuePacketAttribute::SecCtx(
            "system_u:object_r:unconfined_t:s0".to_string(),
        ),
        NfQueuePacketAttribute::Vlan(vec![].into()),
        NfQueuePacketAttribute::L2Header(vec![0xaa]),
        NfQueuePacketAttribute::Priority(1),
        NfQueuePacketAttribute::CgroupClassId(1),
        NfQueuePacketAttribute::Other(other_nla.clone()),
    ];
    let _ = NfQueueMessage::Packet(vec![].into());
    let _ = NfQueueMessage::Verdict(vec![].into());
    let _ = NfQueueMessage::Config(vec![].into());
    let _ = NfQueueMessage::VerdictBatch(vec![].into());

    // Connection tracking values.
    assert_u8_roundtrip(NfConntrackMessageType::New, 0);
    assert_u8_roundtrip(NfConntrackMessageType::Get, 1);
    assert_u8_roundtrip(NfConntrackMessageType::Delete, 2);
    assert_u8_roundtrip(NfConntrackMessageType::GetCounterZero, 3);
    assert_u8_roundtrip(NfConntrackMessageType::GetStatsCpu, 4);
    assert_u8_roundtrip(NfConntrackMessageType::GetStats, 5);
    assert_u8_roundtrip(NfConntrackMessageType::GetDying, 6);
    assert_u8_roundtrip(NfConntrackMessageType::GetUnconfirmed, 7);
    assert_u8_roundtrip(NfConntrackMessageType::Other(0xfe), 0xfe);

    let protocols = [
        (NfProtocol::Hopopts, 0),
        (NfProtocol::Icmp, 1),
        (NfProtocol::Igmp, 2),
        (NfProtocol::Ipip, 4),
        (NfProtocol::Tcp, 6),
        (NfProtocol::Egp, 8),
        (NfProtocol::Pup, 12),
        (NfProtocol::Udp, 17),
        (NfProtocol::Idp, 22),
        (NfProtocol::Tp, 29),
        (NfProtocol::Dccp, 33),
        (NfProtocol::Ipv6, 41),
        (NfProtocol::Routing, 43),
        (NfProtocol::Fragment, 44),
        (NfProtocol::Rsvp, 46),
        (NfProtocol::Gre, 47),
        (NfProtocol::Esp, 50),
        (NfProtocol::Ah, 51),
        (NfProtocol::Icmpv6, 58),
        (NfProtocol::NoNextHeader, 59),
        (NfProtocol::DstOpts, 60),
        (NfProtocol::Mtp, 92),
        (NfProtocol::Beetph, 94),
        (NfProtocol::Encap, 98),
        (NfProtocol::Pim, 103),
        (NfProtocol::Comp, 108),
        (NfProtocol::L2tp, 115),
        (NfProtocol::Sctp, 132),
        (NfProtocol::MobilityHeader, 135),
        (NfProtocol::Udplite, 136),
        (NfProtocol::Mpls, 137),
        (NfProtocol::Ethernet, 143),
        (NfProtocol::AggFrag, 144),
        (NfProtocol::Raw, 255),
    ];
    for (protocol, raw) in protocols {
        assert_u8_roundtrip(protocol, raw);
    }
    assert_u8_roundtrip(NfProtocol::Other(0xfe), 0xfe);

    let tcp_flags = NfTcpFlags::new(
        NfTcpFlag::SackPermitted | NfTcpFlag::DataUnacknowledged,
        NfTcpFlag::CloseInit
            | NfTcpFlag::DataUnacknowledged
            | NfTcpFlag::MaxackSet,
    );
    assert_eq!(tcp_flags.flags.bits(), 0x12);
    assert_eq!(tcp_flags.mask.bits(), 0x34);
    let mut tcp_flags_buf = Vec::new();
    tcp_flags.emit(&mut tcp_flags_buf).unwrap();
    assert_eq!(NfTcpFlags::parse(&tcp_flags_buf).unwrap(), tcp_flags);

    let tcp_states = [
        (NfTcpState::None, 0u8),
        (NfTcpState::SynSent, 1),
        (NfTcpState::SynRecv, 2),
        (NfTcpState::Established, 3),
        (NfTcpState::FinWait, 4),
        (NfTcpState::CloseWait, 5),
        (NfTcpState::LastAck, 6),
        (NfTcpState::TimeWait, 7),
        (NfTcpState::Close, 8),
        (NfTcpState::Listen, 9),
        (NfTcpState::Other(0xfe), 0xfe),
    ];
    for (state, raw) in tcp_states {
        assert_u8_roundtrip(state, raw);
    }

    let dccp_states = [
        (NfDccpState::None, 0),
        (NfDccpState::Request, 1),
        (NfDccpState::Respond, 2),
        (NfDccpState::PartOpen, 3),
        (NfDccpState::Open, 4),
        (NfDccpState::CloseReq, 5),
        (NfDccpState::Closing, 6),
        (NfDccpState::TimeWait, 7),
        (NfDccpState::Ignore, 8),
        (NfDccpState::Invalid, 9),
        (NfDccpState::Other(0xfe), 0xfe),
    ];
    for (state, raw) in dccp_states {
        assert_u8_roundtrip(state, raw);
    }
    assert_u8_roundtrip(NfDccpRole::Client, 0);
    assert_u8_roundtrip(NfDccpRole::Server, 1);
    assert_u8_roundtrip(NfDccpRole::Other(0xfe), 0xfe);

    let sctp_states = [
        (NfSctpState::None, 0),
        (NfSctpState::Closed, 1),
        (NfSctpState::CookieWait, 2),
        (NfSctpState::CookieEchoed, 3),
        (NfSctpState::Established, 4),
        (NfSctpState::ShutdownSent, 5),
        (NfSctpState::ShutdownRecd, 6),
        (NfSctpState::ShutdownAckSent, 7),
        (NfSctpState::HeartbeatSent, 8),
        (NfSctpState::HeartbeatAcked, 9),
        (NfSctpState::Other(0xfe), 0xfe),
    ];
    for (state, raw) in sctp_states {
        assert_u8_roundtrip(state, raw);
    }

    let status = NfStatus::Expected
        | NfStatus::SeenReply
        | NfStatus::Assured
        | NfStatus::Confirmed
        | NfStatus::SrcNat
        | NfStatus::DstNat
        | NfStatus::SeqAdjust
        | NfStatus::SrcNatDone
        | NfStatus::DstNatDone
        | NfStatus::Dying
        | NfStatus::FixedTimeout
        | NfStatus::Template
        | NfStatus::Untracked
        | NfStatus::Helper
        | NfStatus::Offload
        | NfStatus::HwOffload
        | NfStatus::NatMask
        | NfStatus::NatDoneMask
        | NfStatus::UnchangeableMask;
    assert!(status.contains(NfStatus::Helper));
    assert!(status.contains(NfStatus::HwOffload));
    assert!(status.contains(NfStatus::UnchangeableMask));

    let other_nla = DefaultNla::new(0x1234, vec![0xaa]);
    let conntrack_attrs = vec![
        NfConntrackAttribute::Unspecified,
        NfConntrackAttribute::TupleOrig(
            vec![NfTuple::Ip(
                vec![
                    NfIpTuple::Unspecified,
                    NfIpTuple::SourceAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                    NfIpTuple::DestinationAddress(IpAddr::V6(
                        Ipv6Addr::LOCALHOST,
                    )),
                    NfIpTuple::Other(other_nla.clone()),
                ]
                .into(),
            )]
            .into(),
        ),
        NfConntrackAttribute::TupleReply(
            vec![NfTuple::Proto(
                vec![
                    NfProtoTuple::Unspecified,
                    NfProtoTuple::Protocol(NfProtocol::Tcp),
                    NfProtoTuple::SourcePort(1234),
                    NfProtoTuple::DestinationPort(443),
                    NfProtoTuple::IcmpId(0x1234),
                    NfProtoTuple::IcmpType(8),
                    NfProtoTuple::IcmpCode(3),
                    NfProtoTuple::Icmpv6Id(0xbeef),
                    NfProtoTuple::Icmpv6Type(128),
                    NfProtoTuple::Icmpv6Code(4),
                    NfProtoTuple::Other(other_nla.clone()),
                ]
                .into(),
            )]
            .into(),
        ),
        NfConntrackAttribute::ProtoInfo(
            vec![
                NfProtoInfo::Unspecified,
                NfProtoInfo::Tcp(
                    vec![
                        NfProtoInfoTcp::State(NfTcpState::SynSent),
                        NfProtoInfoTcp::OriginalWindowScale(7),
                        NfProtoInfoTcp::ReplyWindowScale(8),
                        NfProtoInfoTcp::OriginalFlags(tcp_flags.clone()),
                        NfProtoInfoTcp::ReplyFlags(tcp_flags),
                        NfProtoInfoTcp::Other(other_nla.clone()),
                    ]
                    .into(),
                ),
                NfProtoInfo::Dccp(
                    vec![
                        NfProtoInfoDccp::Unspecified,
                        NfProtoInfoDccp::State(NfDccpState::Request),
                        NfProtoInfoDccp::Role(NfDccpRole::Client),
                        NfProtoInfoDccp::HandshakeSequence(
                            0x0102_0304_0506_0708,
                        ),
                        NfProtoInfoDccp::Padding(vec![0]),
                        NfProtoInfoDccp::Other(other_nla.clone()),
                    ]
                    .into(),
                ),
                NfProtoInfo::Sctp(
                    vec![
                        NfProtoInfoSctp::Unspecified,
                        NfProtoInfoSctp::State(NfSctpState::Established),
                        NfProtoInfoSctp::OriginalVerificationTag(0x1234_5678),
                        NfProtoInfoSctp::ReplyVerificationTag(0x8765_4321),
                        NfProtoInfoSctp::Other(other_nla.clone()),
                    ]
                    .into(),
                ),
                NfProtoInfo::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfConntrackAttribute::Status(NfStatus::Confirmed),
        NfConntrackAttribute::Help(
            vec![
                NfConntrackHelpAttribute::Unspecified,
                NfConntrackHelpAttribute::Name("ftp".to_string()),
                NfConntrackHelpAttribute::Info(vec![0xaa]),
                NfConntrackHelpAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfConntrackAttribute::NatSource(
            vec![
                NfConntrackNatAttribute::Unspecified,
                NfConntrackNatAttribute::Ipv4Min(Ipv4Addr::LOCALHOST),
                NfConntrackNatAttribute::Ipv4Max(Ipv4Addr::BROADCAST),
                NfConntrackNatAttribute::Protocol(
                    vec![
                        NfConntrackProtoNatAttribute::Unspecified,
                        NfConntrackProtoNatAttribute::PortMin(1024),
                        NfConntrackProtoNatAttribute::PortMax(65535),
                        NfConntrackProtoNatAttribute::Other(other_nla.clone()),
                    ]
                    .into(),
                ),
                NfConntrackNatAttribute::Ipv6Min(Ipv6Addr::LOCALHOST),
                NfConntrackNatAttribute::Ipv6Max(Ipv6Addr::UNSPECIFIED),
                NfConntrackNatAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfConntrackAttribute::Timeout(30),
        NfConntrackAttribute::Mark(0x1234),
        NfConntrackAttribute::CountersOrig(
            vec![
                NfConntrackCounterAttribute::Unspecified,
                NfConntrackCounterAttribute::Packets(7),
                NfConntrackCounterAttribute::Bytes(1234),
                NfConntrackCounterAttribute::Packets32(8),
                NfConntrackCounterAttribute::Bytes32(1500),
                NfConntrackCounterAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfConntrackAttribute::CountersReply(
            vec![
                NfConntrackCounterAttribute::Packets(9),
                NfConntrackCounterAttribute::Bytes(2000),
            ]
            .into(),
        ),
        NfConntrackAttribute::Use(1),
        NfConntrackAttribute::Id(0x1234_5678),
        NfConntrackAttribute::NatDestination(
            vec![NfConntrackNatAttribute::Ipv4Min(Ipv4Addr::LOCALHOST)].into(),
        ),
        NfConntrackAttribute::TupleMaster(
            vec![
                NfTuple::Unspecified,
                NfTuple::Zone(5),
                NfTuple::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfConntrackAttribute::SequenceAdjustOrig(
            vec![
                NfConntrackSequenceAdjustAttribute::Unspecified,
                NfConntrackSequenceAdjustAttribute::CorrectionPosition(10),
                NfConntrackSequenceAdjustAttribute::OffsetBefore(-5),
                NfConntrackSequenceAdjustAttribute::OffsetAfter(5),
                NfConntrackSequenceAdjustAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfConntrackAttribute::SequenceAdjustReply(
            vec![NfConntrackSequenceAdjustAttribute::CorrectionPosition(20)]
                .into(),
        ),
        NfConntrackAttribute::Secmark(42),
        NfConntrackAttribute::Zone(5),
        NfConntrackAttribute::SecCtx(
            vec![
                NfConntrackSecCtxAttribute::Unspecified,
                NfConntrackSecCtxAttribute::Name(
                    "system_u:object_r:foo_t:s0".to_string(),
                ),
                NfConntrackSecCtxAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfConntrackAttribute::Timestamp(
            vec![
                NfConntrackTimestampAttribute::Unspecified,
                NfConntrackTimestampAttribute::Start(1),
                NfConntrackTimestampAttribute::Stop(2),
                NfConntrackTimestampAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfConntrackAttribute::MarkMask(0xffff_ffff),
        NfConntrackAttribute::Labels(vec![1, 0, 0, 0]),
        NfConntrackAttribute::LabelsMask(vec![0xff, 0xff, 0xff, 0xff]),
        NfConntrackAttribute::SynProxy(
            vec![
                NfConntrackSynProxyAttribute::Unspecified,
                NfConntrackSynProxyAttribute::Isn(1),
                NfConntrackSynProxyAttribute::Its(2),
                NfConntrackSynProxyAttribute::Tsoff(3),
                NfConntrackSynProxyAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfConntrackAttribute::Filter(
            vec![
                NfConntrackFilterAttribute::Unspecified,
                NfConntrackFilterAttribute::OriginalFlags(
                    NfConntrackFilterFlags::IpSrc
                        | NfConntrackFilterFlags::DestinationPort,
                ),
                NfConntrackFilterAttribute::ReplyFlags(
                    NfConntrackFilterFlags::Protocol,
                ),
                NfConntrackFilterAttribute::Zone,
                NfConntrackFilterAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfConntrackAttribute::StatusMask(NfStatus::Assured),
        NfConntrackAttribute::TimestampEvent(123),
        NfConntrackAttribute::Other(other_nla.clone()),
    ];
    let cpu_stats = vec![
        NfConntrackStatsCpuAttribute::Unspecified,
        NfConntrackStatsCpuAttribute::Searched(0),
        NfConntrackStatsCpuAttribute::Found(1),
        NfConntrackStatsCpuAttribute::New(2),
        NfConntrackStatsCpuAttribute::Invalid(3),
        NfConntrackStatsCpuAttribute::Ignore(4),
        NfConntrackStatsCpuAttribute::Delete(5),
        NfConntrackStatsCpuAttribute::DeleteList(6),
        NfConntrackStatsCpuAttribute::Insert(7),
        NfConntrackStatsCpuAttribute::InsertFailed(8),
        NfConntrackStatsCpuAttribute::Drop(9),
        NfConntrackStatsCpuAttribute::EarlyDrop(10),
        NfConntrackStatsCpuAttribute::Error(11),
        NfConntrackStatsCpuAttribute::SearchRestart(12),
        NfConntrackStatsCpuAttribute::ClashResolve(13),
        NfConntrackStatsCpuAttribute::ChainTooLong(14),
        NfConntrackStatsCpuAttribute::Other(other_nla.clone()),
    ];
    let global_stats = vec![
        NfConntrackStatsGlobalAttribute::Unspecified,
        NfConntrackStatsGlobalAttribute::Entries(1),
        NfConntrackStatsGlobalAttribute::MaxEntries(1024),
        NfConntrackStatsGlobalAttribute::Other(other_nla.clone()),
    ];
    let _ = NfConntrackMessage::New(conntrack_attrs.clone().into());
    let _ = NfConntrackMessage::Get(conntrack_attrs.clone().into());
    let _ = NfConntrackMessage::Delete(conntrack_attrs.clone().into());
    let _ = NfConntrackMessage::GetCounterZero(conntrack_attrs.into());
    let _ = NfConntrackMessage::GetStatsCpu(cpu_stats.into());
    let _ = NfConntrackMessage::GetStats(global_stats.into());
    let _ = NfConntrackMessage::GetDying;
    let _ = NfConntrackMessage::GetUnconfirmed;
    let _ = NfConntrackMessage::Other(NfDefaultMessage::new(0xfe, vec![]));
    let _ = NfTuple::Other(other_nla.clone());
    let _ = NfProtoInfo::Other(other_nla.clone());

    // NFLOG values.
    assert_u8_roundtrip(NfUlogMessageType::Packet, 0);
    assert_u8_roundtrip(NfUlogMessageType::Config, 1);
    assert_u8_roundtrip(NfUlogMessageType::Other(0xfe), 0xfe);

    assert_u8_roundtrip(NfConfigCmd::None, 0);
    assert_u8_roundtrip(NfConfigCmd::Bind, 1);
    assert_u8_roundtrip(NfConfigCmd::Unbind, 2);
    assert_u8_roundtrip(NfConfigCmd::PfBind, 3);
    assert_u8_roundtrip(NfConfigCmd::PfUnbind, 4);
    assert_u8_roundtrip(NfConfigCmd::Other(0xfe), 0xfe);

    assert_u8_roundtrip(NfCopyMode::None, 0);
    assert_u8_roundtrip(NfCopyMode::Meta, 1);
    assert_u8_roundtrip(NfCopyMode::Packet, 2);
    assert_u8_roundtrip(NfCopyMode::Other(0xfe), 0xfe);

    let conntrack_infos = [
        (NfConntrackInfo::Established, 0u32),
        (NfConntrackInfo::Related, 1),
        (NfConntrackInfo::New, 2),
        (NfConntrackInfo::EstablishedReply, 3),
        (NfConntrackInfo::RelatedReply, 4),
        (NfConntrackInfo::NewReply, 5),
        (NfConntrackInfo::Untracked, 7),
        (NfConntrackInfo::Other(6), 6),
        (NfConntrackInfo::Other(0xfe), 0xfe),
    ];
    for (info, raw) in conntrack_infos {
        assert_u32_roundtrip(info, raw);
    }
    assert_eq!(NfConntrackInfo::IsReply, NfConntrackInfo::EstablishedReply);

    let _ = NfConfigFlags::Seq
        | NfConfigFlags::SeqGlobal
        | NfConfigFlags::Conntrack;
    let _ = NfConfigMode::NONE;
    let _ = NfConfigMode::META;
    let _ = NfConfigMode::PACKET_MAX;
    let mode = NfConfigMode::new_packet(128);
    assert_eq!(mode.copy_range(), 128);
    assert_eq!(mode.copy_mode(), NfCopyMode::Packet);
    assert_eq!(NfConfigMode::parse(&emit_nla_payload(&mode)).unwrap(), mode);
    let explicit_mode = NfConfigMode::new(64, NfCopyMode::Meta);
    assert_eq!(explicit_mode.copy_mode(), NfCopyMode::Meta);

    let timeout = NfTimeout::new(250);
    assert_eq!(timeout.hundredths(), 250);
    assert_eq!(
        NfTimeout::try_from(Duration::from_millis(2500)).unwrap(),
        timeout
    );

    assert_eq!(u16::from(NfArpHwType::Netrom), 0);
    assert_eq!(NfArpHwType::default(), NfArpHwType::Netrom);
    assert_eq!(u16::from(NfArpHwType::Ether), 1);
    assert_eq!(u16::from(NfArpHwType::Infiniband), 32);
    assert_eq!(u16::from(NfArpHwType::Sixlowpan), 825);
    assert_eq!(u16::from(NfArpHwType::None), 0xfffe);
    assert_eq!(u16::from(NfArpHwType::Void), 0xffff);
    assert_eq!(NfArpHwType::from(1), NfArpHwType::Ether);
    assert_eq!(NfArpHwType::from(0xfe), NfArpHwType::Other(0xfe));

    let hw_addr = NfHwAddr::new([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]).unwrap();
    let hw_addr_len: usize = hw_addr.len();
    assert_eq!(hw_addr_len, 6);
    assert!(!hw_addr.is_empty());
    assert_eq!(hw_addr.address(), &[0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
    assert_eq!(
        NfHwAddr::parse(&emit_nla_payload(&hw_addr)).unwrap(),
        hw_addr
    );
    assert!(NfHwAddr::new([]).unwrap().is_empty());
    assert!(NfHwAddr::new([0xff; 9]).is_err());

    let packet_hdr = NfPacketHdr::new(
        EthernetProtocol::Ip,
        NfPacketHook::Inet(NfInetHookNumber::LocalOut),
    );
    assert_eq!(packet_hdr.hw_protocol(), EthernetProtocol::Ip);
    assert_eq!(
        packet_hdr.hook(),
        NfPacketHook::Inet(NfInetHookNumber::LocalOut)
    );
    let packet_hdr_payload = emit_nla_payload(&packet_hdr);
    assert_eq!(
        NfPacketHdr::parse_with_family(
            &packet_hdr_payload,
            NfProtoFamily::Ipv4
        )
        .unwrap(),
        packet_hdr
    );
    assert_eq!(
        NfPacketHdr::parse(&packet_hdr_payload).unwrap().hook(),
        NfPacketHook::Other(3)
    );
    assert_eq!(
        NfPacketHook::from_family(0, NfProtoFamily::Bridge),
        NfPacketHook::Bridge(NfBridgeHookNumber::PreRouting)
    );
    assert_eq!(
        NfPacketHook::from_family(1, NfProtoFamily::Arp),
        NfPacketHook::Arp(NfArpHookNumber::Out)
    );
    assert_eq!(
        NfPacketHook::from_family(0, NfProtoFamily::NetDev),
        NfPacketHook::Dev(NfDevHookNumber::Ingress)
    );
    assert_eq!(
        NfPacketHook::from_family(0xfe, NfProtoFamily::Unspec),
        NfPacketHook::Other(0xfe)
    );
    assert_eq!(
        u8::try_from(NfPacketHook::Inet(NfInetHookNumber::LocalOut)).unwrap(),
        3
    );
    assert_eq!(u8::try_from(NfPacketHook::Other(0xfe)).unwrap(), 0xfe);

    let timestamp = NfTimestamp::new(1_700_000_000, 123_456);
    assert_eq!(timestamp.sec(), 1_700_000_000);
    assert_eq!(timestamp.usec(), 123_456);
    assert_eq!(
        NfTimestamp::parse(&emit_nla_payload(&timestamp)).unwrap(),
        timestamp
    );

    let config_nlas = vec![
        NfConfigNla::Cmd(NfConfigCmd::Bind),
        NfConfigNla::Mode(mode),
        NfConfigNla::NlBufSize(4096),
        NfConfigNla::Timeout(timeout),
        NfConfigNla::QThresh(1),
        NfConfigNla::Flags(NfConfigFlags::Seq),
        NfConfigNla::Other(other_nla.clone()),
    ];
    assert!(config_nlas[0].is_cmd());
    assert!(config_nlas[1].is_mode());
    assert!(config_nlas[2].is_nl_buf_size());
    assert!(config_nlas[3].is_timeout());
    assert!(config_nlas[4].is_q_thresh());
    assert!(config_nlas[5].is_flags());
    assert!(config_nlas[6].is_other());

    let packet_nlas = vec![
        NfPacketNla::PacketHdr(packet_hdr),
        NfPacketNla::Mark(0x1234),
        NfPacketNla::Timestamp(timestamp),
        NfPacketNla::IfIndexInDev(1),
        NfPacketNla::IfIndexOutDev(2),
        NfPacketNla::IfIndexPhysInDev(3),
        NfPacketNla::IfIndexPhysOutDev(4),
        NfPacketNla::HwAddr(hw_addr),
        NfPacketNla::Payload(vec![0x45, 0x00]),
        NfPacketNla::Prefix(CString::new("nfmon: ").unwrap()),
        NfPacketNla::Uid(1000),
        NfPacketNla::Seq(1),
        NfPacketNla::SeqGlobal(2),
        NfPacketNla::Gid(1000),
        NfPacketNla::HwType(NfArpHwType::Ether),
        NfPacketNla::HwHeader(vec![0xaa, 0xbb]),
        NfPacketNla::HwHeaderLen(2),
        NfPacketNla::Conntrack(vec![NfConntrackAttribute::Timeout(30)].into()),
        NfPacketNla::ConntrackInfo(NfConntrackInfo::New),
        NfPacketNla::Vlan(
            vec![
                NfVlanAttribute::Unspecified,
                NfVlanAttribute::Protocol(EthernetProtocol::E8021Q),
                NfVlanAttribute::Tci(10),
                NfVlanAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfPacketNla::L2Header(vec![0xaa, 0xbb]),
        NfPacketNla::Other(other_nla.clone()),
    ];
    assert!(packet_nlas[0].is_packet_hdr());
    assert!(packet_nlas[1].is_mark());
    assert!(packet_nlas[2].is_timestamp());
    assert!(packet_nlas[3].is_if_index_in_dev());
    assert!(packet_nlas[4].is_if_index_out_dev());
    assert!(packet_nlas[5].is_if_index_phys_in_dev());
    assert!(packet_nlas[6].is_if_index_phys_out_dev());
    assert!(packet_nlas[7].is_hw_addr());
    assert!(packet_nlas[8].is_payload());
    assert!(packet_nlas[9].is_prefix());
    assert!(packet_nlas[10].is_uid());
    assert!(packet_nlas[11].is_seq());
    assert!(packet_nlas[12].is_seq_global());
    assert!(packet_nlas[13].is_gid());
    assert!(packet_nlas[14].is_hw_type());
    assert!(packet_nlas[15].is_hw_header());
    assert!(packet_nlas[16].is_hw_header_len());
    assert!(packet_nlas[17].is_conntrack());
    assert!(packet_nlas[18].is_conntrack_info());
    assert!(packet_nlas[19].is_vlan());
    assert!(packet_nlas[20].is_l2_header());
    assert!(packet_nlas[21].is_other());

    let _ = NfUlogMessage::Config(config_nlas.clone().into());
    let _ = NfUlogMessage::Packet(packet_nlas.into());
    let _ = NfUlogMessage::Other(NfDefaultMessage::new(0xfe, vec![]));
    let request = config_request(NfProtoFamily::Ipv4, 1, config_nlas.into());
    assert_eq!(request.header.flags, NLM_F_REQUEST | NLM_F_ACK);
    assert!(matches!(
        request.payload,
        NetlinkPayload::InnerMessage(NfMessage {
            inner: NfMessageInner::Ulog(NfUlogMessage::Config(_)),
            ..
        })
    ));

    // nftables values.
    let nft_tables_enums = [
        (NftablesMessageType::NewTable, 0u8),
        (NftablesMessageType::GetTable, 1),
        (NftablesMessageType::DeleteTable, 2),
        (NftablesMessageType::NewChain, 3),
        (NftablesMessageType::GetChain, 4),
        (NftablesMessageType::DeleteChain, 5),
        (NftablesMessageType::NewRule, 6),
        (NftablesMessageType::GetRule, 7),
        (NftablesMessageType::DeleteRule, 8),
        (NftablesMessageType::NewSet, 9),
        (NftablesMessageType::GetSet, 10),
        (NftablesMessageType::DeleteSet, 11),
        (NftablesMessageType::NewSetElement, 12),
        (NftablesMessageType::GetSetElement, 13),
        (NftablesMessageType::DeleteSetElement, 14),
        (NftablesMessageType::NewGen, 15),
        (NftablesMessageType::GetGen, 16),
        (NftablesMessageType::Trace, 17),
        (NftablesMessageType::NewObject, 18),
        (NftablesMessageType::GetObject, 19),
        (NftablesMessageType::DeleteObject, 20),
        (NftablesMessageType::GetObjectReset, 21),
        (NftablesMessageType::NewFlowTable, 22),
        (NftablesMessageType::GetFlowTable, 23),
        (NftablesMessageType::DeleteFlowTable, 24),
        (NftablesMessageType::GetRuleReset, 25),
        (NftablesMessageType::DestroyTable, 26),
        (NftablesMessageType::DestroyChain, 27),
        (NftablesMessageType::DestroyRule, 28),
        (NftablesMessageType::DestroySet, 29),
        (NftablesMessageType::DestroySetElement, 30),
        (NftablesMessageType::DestroyObject, 31),
        (NftablesMessageType::DestroyFlowTable, 32),
        (NftablesMessageType::GetSetElementReset, 33),
        (NftablesMessageType::Other(0xfe), 0xfe),
    ];
    for (message_type, raw) in nft_tables_enums {
        assert_u8_roundtrip(message_type, raw);
    }

    let hooks = [
        (NfInetHookNumber::PreRouting, 0u32),
        (NfInetHookNumber::LocalIn, 1),
        (NfInetHookNumber::Forward, 2),
        (NfInetHookNumber::LocalOut, 3),
        (NfInetHookNumber::PostRouting, 4),
        (NfInetHookNumber::Ingress, 5),
        (NfInetHookNumber::Other(0xfe), 0xfe),
    ];
    for (hook, raw) in hooks {
        assert_u32_roundtrip(hook, raw);
    }
    let dev_hooks = [
        (NfDevHookNumber::Ingress, 0u32),
        (NfDevHookNumber::Egress, 1),
        (NfDevHookNumber::Other(0xfe), 0xfe),
    ];
    for (hook, raw) in dev_hooks {
        assert_u32_roundtrip(hook, raw);
    }
    let bridge_hooks = [
        (NfBridgeHookNumber::PreRouting, 0u32),
        (NfBridgeHookNumber::LocalIn, 1),
        (NfBridgeHookNumber::Forward, 2),
        (NfBridgeHookNumber::LocalOut, 3),
        (NfBridgeHookNumber::PostRouting, 4),
        (NfBridgeHookNumber::Brouting, 5),
        (NfBridgeHookNumber::Other(0xfe), 0xfe),
    ];
    for (hook, raw) in bridge_hooks {
        assert_u32_roundtrip(hook, raw);
    }
    let arp_hooks = [
        (NfArpHookNumber::In, 0u32),
        (NfArpHookNumber::Out, 1),
        (NfArpHookNumber::Forward, 2),
        (NfArpHookNumber::Other(0xfe), 0xfe),
    ];
    for (hook, raw) in arp_hooks {
        assert_u32_roundtrip(hook, raw);
    }
    let _ = NfHookNumber::Inet(NfInetHookNumber::Forward);
    let _ = NfHookNumber::Dev(NfDevHookNumber::Ingress);
    let _ = NfHookNumber::Bridge(NfBridgeHookNumber::Brouting);
    let _ = NfHookNumber::Arp(NfArpHookNumber::Forward);
    let _ = NfHookNumber::Other(0xfe);
    assert_eq!(u32::from(NfHookNumber::Inet(NfInetHookNumber::Forward)), 2);
    assert_eq!(u32::from(NfHookNumber::Dev(NfDevHookNumber::Egress)), 1);
    assert_eq!(
        u32::from(NfHookNumber::Bridge(NfBridgeHookNumber::Brouting)),
        5
    );
    assert_eq!(u32::from(NfHookNumber::Arp(NfArpHookNumber::Out)), 1);
    assert_eq!(u32::from(NfHookNumber::Other(0xfe)), 0xfe);

    let operators = [
        (NfOperator::Equal, 0u32),
        (NfOperator::NotEqual, 1),
        (NfOperator::LessThan, 2),
        (NfOperator::LessThanEqual, 3),
        (NfOperator::GreaterThan, 4),
        (NfOperator::GreaterThanEqual, 5),
        (NfOperator::Other(0xfe), 0xfe),
    ];
    for (op, raw) in operators {
        assert_u32_roundtrip(op, raw);
    }

    let lookup_flags =
        NfLookupFlags::Invert | NfLookupFlags::from_bits_retain(0x8000);
    assert_eq!(lookup_flags.bits(), 0x8001);

    let object_types = [
        (NfObjectType::Unspecified, 0u32),
        (NfObjectType::Counter, 1),
        (NfObjectType::Quota, 2),
        (NfObjectType::CtHelper, 3),
        (NfObjectType::Limit, 4),
        (NfObjectType::ConnLimit, 5),
        (NfObjectType::Tunnel, 6),
        (NfObjectType::CtTimeout, 7),
        (NfObjectType::Secmark, 8),
        (NfObjectType::CtExpect, 9),
        (NfObjectType::Synproxy, 10),
        (NfObjectType::Other(0xfe), 0xfe),
    ];
    for (object_type, raw) in object_types {
        assert_u32_roundtrip(object_type, raw);
    }

    let data_types = [
        (NfDataType::Value(8), 8u32),
        (NfDataType::Verdict, 0xffff_ff00),
        (NfDataType::Other(0xffff_ffff), 0xffff_ffff),
    ];
    for (data_type, raw) in data_types {
        assert_u32_roundtrip(data_type, raw);
    }

    let set_policies = [
        (NfSetPolicy::Performance, 0u32),
        (NfSetPolicy::Memory, 1),
        (NfSetPolicy::Other(0xfe), 0xfe),
    ];
    for (policy, raw) in set_policies {
        assert_u32_roundtrip(policy, raw);
    }

    let payload_bases = [
        (NfPayloadBase::LinkLayerHeader, 0u32),
        (NfPayloadBase::NetworkHeader, 1),
        (NfPayloadBase::TransportHeader, 2),
        (NfPayloadBase::InnerHeader, 3),
        (NfPayloadBase::TunnelHeader, 4),
        (NfPayloadBase::Other(0xfe), 0xfe),
    ];
    for (base, raw) in payload_bases {
        assert_u32_roundtrip(base, raw);
    }

    let bitwise_ops = [
        (NfBitwiseOp::MaskXor, 0u32),
        (NfBitwiseOp::LeftShift, 1),
        (NfBitwiseOp::RightShift, 2),
        (NfBitwiseOp::And, 3),
        (NfBitwiseOp::Or, 4),
        (NfBitwiseOp::Xor, 5),
        (NfBitwiseOp::Other(0xfe), 0xfe),
    ];
    for (op, raw) in bitwise_ops {
        assert_u32_roundtrip(op, raw);
    }

    let verdicts = [
        (NfVerdict::Drop, 0u32),
        (NfVerdict::Accept, 1),
        (NfVerdict::Continue, u32::MAX),
        (NfVerdict::Break, u32::MAX - 1),
        (NfVerdict::Jump, u32::MAX - 2),
        (NfVerdict::Goto, u32::MAX - 3),
        (NfVerdict::Return, u32::MAX - 4),
        (NfVerdict::Other(0xfe), 0xfe),
    ];
    for (verdict, raw) in verdicts {
        assert_u32_roundtrip(verdict, raw);
    }

    let checksum_types = [
        (NfChecksumType::None, 0u32),
        (NfChecksumType::Inet, 1),
        (NfChecksumType::Sctp, 2),
        (NfChecksumType::Other(0xfe), 0xfe),
    ];
    for (checksum_type, raw) in checksum_types {
        assert_u32_roundtrip(checksum_type, raw);
    }
    let _ = NfChecksumFlags::L4PseudoHeader;

    let registers = [
        (NfRegister::Verdict, 0u32),
        (NfRegister::Reg1, 1),
        (NfRegister::Reg2, 2),
        (NfRegister::Reg3, 3),
        (NfRegister::Reg4, 4),
        (NfRegister::Reg32_00, 8),
        (NfRegister::Reg32_01, 9),
        (NfRegister::Reg32_02, 10),
        (NfRegister::Reg32_03, 11),
        (NfRegister::Reg32_04, 12),
        (NfRegister::Reg32_05, 13),
        (NfRegister::Reg32_06, 14),
        (NfRegister::Reg32_07, 15),
        (NfRegister::Reg32_08, 16),
        (NfRegister::Reg32_09, 17),
        (NfRegister::Reg32_10, 18),
        (NfRegister::Reg32_11, 19),
        (NfRegister::Reg32_12, 20),
        (NfRegister::Reg32_13, 21),
        (NfRegister::Reg32_14, 22),
        (NfRegister::Reg32_15, 23),
        (NfRegister::Other(0xfe), 0xfe),
    ];
    for (register, raw) in registers {
        assert_u32_roundtrip(register, raw);
    }

    let meta_keys = [
        (NfMetaKey::Length, 0u32),
        (NfMetaKey::EtherTypeProtocol, 1),
        (NfMetaKey::Priority, 2),
        (NfMetaKey::Mark, 3),
        (NfMetaKey::Iif, 4),
        (NfMetaKey::Oif, 5),
        (NfMetaKey::Iifname, 6),
        (NfMetaKey::Oifname, 7),
        (NfMetaKey::Iftype, 8),
        (NfMetaKey::Oiftype, 9),
        (NfMetaKey::SocketUserId, 10),
        (NfMetaKey::SocketGroupId, 11),
        (NfMetaKey::NftraceBit, 12),
        (NfMetaKey::Rtclassid, 13),
        (NfMetaKey::Secmark, 14),
        (NfMetaKey::Nfproto, 15),
        (NfMetaKey::L4Proto, 16),
        (NfMetaKey::BriIifname, 17),
        (NfMetaKey::BriOifname, 18),
        (NfMetaKey::PacketType, 19),
        (NfMetaKey::Cpu, 20),
        (NfMetaKey::Iifgroup, 21),
        (NfMetaKey::Oifgroup, 22),
        (NfMetaKey::Cgroup, 23),
        (NfMetaKey::PseudoRandom, 24),
        (NfMetaKey::Secpath, 25),
        (NfMetaKey::Iifkind, 26),
        (NfMetaKey::Oifkind, 27),
        (NfMetaKey::BriIifpvid, 28),
        (NfMetaKey::BriIifvproto, 29),
        (NfMetaKey::TimeNs, 30),
        (NfMetaKey::TimeDay, 31),
        (NfMetaKey::TimeHour, 32),
        (NfMetaKey::Sdif, 33),
        (NfMetaKey::Sdifname, 34),
        (NfMetaKey::BriBroute, 35),
        (NfMetaKey::BriIifhwaddr, 37),
        (NfMetaKey::Other(0xfe), 0xfe),
    ];
    for (key, raw) in meta_keys {
        assert_u32_roundtrip(key, raw);
    }

    let compat_protocols = [
        (NfRuleCompatProtocol::Hopopts, 0),
        (NfRuleCompatProtocol::Icmp, 1),
        (NfRuleCompatProtocol::Igmp, 2),
        (NfRuleCompatProtocol::Ipip, 4),
        (NfRuleCompatProtocol::Tcp, 6),
        (NfRuleCompatProtocol::Egp, 8),
        (NfRuleCompatProtocol::Pup, 12),
        (NfRuleCompatProtocol::Udp, 17),
        (NfRuleCompatProtocol::Idp, 22),
        (NfRuleCompatProtocol::Tp, 29),
        (NfRuleCompatProtocol::Dccp, 33),
        (NfRuleCompatProtocol::Ipv6, 41),
        (NfRuleCompatProtocol::Routing, 43),
        (NfRuleCompatProtocol::Fragment, 44),
        (NfRuleCompatProtocol::Rsvp, 46),
        (NfRuleCompatProtocol::Gre, 47),
        (NfRuleCompatProtocol::Esp, 50),
        (NfRuleCompatProtocol::Ah, 51),
        (NfRuleCompatProtocol::Icmpv6, 58),
        (NfRuleCompatProtocol::NoNextHeader, 59),
        (NfRuleCompatProtocol::DstOpts, 60),
        (NfRuleCompatProtocol::Mtp, 92),
        (NfRuleCompatProtocol::Beetph, 94),
        (NfRuleCompatProtocol::Encap, 98),
        (NfRuleCompatProtocol::Pim, 103),
        (NfRuleCompatProtocol::Comp, 108),
        (NfRuleCompatProtocol::L2tp, 115),
        (NfRuleCompatProtocol::Sctp, 132),
        (NfRuleCompatProtocol::MobilityHeader, 135),
        (NfRuleCompatProtocol::Udplite, 136),
        (NfRuleCompatProtocol::Mpls, 137),
        (NfRuleCompatProtocol::Ethernet, 143),
        (NfRuleCompatProtocol::AggFrag, 144),
        (NfRuleCompatProtocol::Raw, 255),
        (NfRuleCompatProtocol::Smc, 256),
        (NfRuleCompatProtocol::Mptcp, 262),
        (NfRuleCompatProtocol::Other(0x1234), 0x1234),
    ];
    for (protocol, raw) in compat_protocols {
        assert_u32_roundtrip(protocol, raw);
    }

    let _ = NfStatus::from_bits_retain(0xffff_ffff);
    let _ =
        NfTableFlags::Dormant | NfTableFlags::Owner | NfTableFlags::Persistent;
    let _ =
        NfChainFlags::Base | NfChainFlags::HwOffload | NfChainFlags::Binding;
    let _ = NfSetFlags::Anonymous
        | NfSetFlags::Constant
        | NfSetFlags::Interval
        | NfSetFlags::Map
        | NfSetFlags::Timeout
        | NfSetFlags::Eval
        | NfSetFlags::Object
        | NfSetFlags::Concat
        | NfSetFlags::Expression;
    let _ = NfSetElementFlags::IntervalEnd | NfSetElementFlags::CatchAll;

    let data = NfDataAttribute::Value(vec![0x01]);
    let verdict_attrs = vec![
        NfVerdictAttribute::Unspecified,
        NfVerdictAttribute::Code(NfVerdict::Goto),
        NfVerdictAttribute::Chain("forward".to_string()),
        NfVerdictAttribute::ChainId(1),
        NfVerdictAttribute::Other(other_nla.clone()),
    ];
    let _ = vec![
        NfDataAttribute::Unspecified,
        data.clone(),
        NfDataAttribute::Verdict(verdict_attrs.clone().into()),
        NfDataAttribute::Other(other_nla.clone()),
    ];
    let expr_attr = NfExpressionAttribute::Name("cmp".to_string());
    let expression = NfExpression::new(
        vec![
            expr_attr.clone(),
            NfExpressionAttribute::Data(NfExpressions::Other {
                expression_type: "counter".to_string(),
                attributes: vec![other_nla.clone()].into(),
            }),
        ]
        .into(),
    );
    let set_elem_list_attrs = vec![
        NfListAttribute::Unspecified,
        NfListAttribute::Element {
            kind: 1,
            attributes: vec![NfSetElementAttribute::Unspecified].into(),
        },
        NfListAttribute::Element {
            kind: 2,
            attributes: vec![NfSetElementAttribute::Unspecified].into(),
        },
        NfListAttribute::Other(other_nla.clone()),
    ];
    let expr_list_attrs = vec![
        NfListAttribute::Unspecified,
        NfListAttribute::Element {
            kind: 1,
            attributes: vec![expr_attr.clone()].into(),
        },
        NfListAttribute::Other(other_nla.clone()),
    ];

    let _ = vec![
        NfConntrackExpectationAttribute::Unspecified,
        NfConntrackExpectationAttribute::Master(vec![].into()),
        NfConntrackExpectationAttribute::Tuple(vec![].into()),
        NfConntrackExpectationAttribute::Mask(vec![].into()),
        NfConntrackExpectationAttribute::Timeout(300),
        NfConntrackExpectationAttribute::Id(1),
        NfConntrackExpectationAttribute::HelperName("ftp".to_string()),
        NfConntrackExpectationAttribute::Zone(2),
        NfConntrackExpectationAttribute::Flags(
            NfConntrackExpectationFlags::Permanent
                | NfConntrackExpectationFlags::Userspace,
        ),
        NfConntrackExpectationAttribute::Class(1),
        NfConntrackExpectationAttribute::Nat(
            vec![
                NfConntrackExpectationNatAttribute::Unspecified,
                NfConntrackExpectationNatAttribute::Direction(
                    NfConntrackExpectationNatDirection::Reply,
                ),
                NfConntrackExpectationNatAttribute::Tuple(vec![].into()),
                NfConntrackExpectationNatAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfConntrackExpectationAttribute::FunctionName("expectfn".to_string()),
        NfConntrackExpectationAttribute::Other(other_nla.clone()),
    ];

    let _ = vec![
        NfConntrackExpectationStatsAttribute::Unspecified,
        NfConntrackExpectationStatsAttribute::New(1),
        NfConntrackExpectationStatsAttribute::Create(2),
        NfConntrackExpectationStatsAttribute::Delete(3),
        NfConntrackExpectationStatsAttribute::Other(other_nla.clone()),
    ];

    let _ = vec![
        NfHookMessageAttribute::Unspecified,
        NfHookMessageAttribute::HookNumber(1),
        NfHookMessageAttribute::Priority(-100),
        NfHookMessageAttribute::Device("eth0".to_string()),
        NfHookMessageAttribute::FunctionName("hook_fn".to_string()),
        NfHookMessageAttribute::ModuleName("nf_tables".to_string()),
        NfHookMessageAttribute::ChainInfo(
            vec![
                NfHookChainInfoAttribute::Unspecified,
                NfHookChainInfoAttribute::ChainType(NfHookChainType::Nftables),
                NfHookChainInfoAttribute::Description(
                    vec![DefaultNla::new(1, b"filter\0".to_vec())].into(),
                ),
                NfHookChainInfoAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfHookMessageAttribute::Other(other_nla.clone()),
    ];

    let _ = vec![
        NfConntrackHelperAttribute::Unspecified,
        NfConntrackHelperAttribute::Name("ftp".to_string()),
        NfConntrackHelperAttribute::Tuple(
            vec![
                NfCtHelperTupleAttribute::Unspecified,
                NfCtHelperTupleAttribute::L3Proto(NfProtoFamily::Ipv4),
                NfCtHelperTupleAttribute::L4Proto(6),
                NfCtHelperTupleAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfConntrackHelperAttribute::QueueNumber(1),
        NfConntrackHelperAttribute::Policy(
            vec![
                NfCtHelperPolicyAttribute::Unspecified,
                NfCtHelperPolicyAttribute::SetCount(1),
                NfCtHelperPolicyAttribute::Set {
                    raw_kind: 2,
                    attributes: vec![
                        NfCtHelperPolicySetAttribute::Unspecified,
                        NfCtHelperPolicySetAttribute::Name("ftp".to_string()),
                        NfCtHelperPolicySetAttribute::ExpectMax(1),
                        NfCtHelperPolicySetAttribute::ExpectTimeout(300),
                        NfCtHelperPolicySetAttribute::Other(other_nla.clone()),
                    ]
                    .into(),
                },
                NfCtHelperPolicyAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfConntrackHelperAttribute::PrivateDataLength(16),
        NfConntrackHelperAttribute::Status(NfCtHelperStatus::Enabled),
        NfConntrackHelperAttribute::Other(other_nla.clone()),
    ];

    let _ = vec![
        NfConntrackTimeoutAttribute::Unspecified,
        NfConntrackTimeoutAttribute::Name("default".to_string()),
        NfConntrackTimeoutAttribute::L3Proto(NfProtoFamily::Ipv4),
        NfConntrackTimeoutAttribute::L4Proto(6),
        NfConntrackTimeoutAttribute::Data(
            vec![DefaultNla::new(1, vec![0, 0, 0, 30])].into(),
        ),
        NfConntrackTimeoutAttribute::Use(1),
        NfConntrackTimeoutAttribute::Other(other_nla.clone()),
    ];

    let _ = vec![
        NfNftCompatAttribute::Unspecified,
        NfNftCompatAttribute::Name("tcp".to_string()),
        NfNftCompatAttribute::Revision(1),
        NfNftCompatAttribute::Type(NfNftCompatType::Target),
        NfNftCompatAttribute::Other(other_nla.clone()),
    ];

    let _ = vec![
        NfAcctAttribute::Unspecified,
        NfAcctAttribute::Name("quota".to_string()),
        NfAcctAttribute::Packets(10),
        NfAcctAttribute::Bytes(1024),
        NfAcctAttribute::Use(1),
        NfAcctAttribute::Flags(
            NfAcctFlags::QuotaBytes | NfAcctFlags::OverQuota,
        ),
        NfAcctAttribute::Quota(2048),
        NfAcctAttribute::Filter(
            vec![
                NfAcctFilterAttribute::Unspecified,
                NfAcctFilterAttribute::Mask(NfAcctFlags::QuotaBytes.bits()),
                NfAcctFilterAttribute::Value(NfAcctFlags::OverQuota.bits()),
                NfAcctFilterAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfAcctAttribute::Other(other_nla.clone()),
    ];

    let expressions = vec![
        NfExpressions::Bitwise(
            vec![
                NfBitwise::Unspecified,
                NfBitwise::SourceRegister(NfRegister::Reg1),
                NfBitwise::DestinationRegister(NfRegister::Reg2),
                NfBitwise::Length(4),
                NfBitwise::Mask(data.clone().into()),
                NfBitwise::Xor(data.clone().into()),
                NfBitwise::Op(NfBitwiseOp::LeftShift),
                NfBitwise::Data(data.clone().into()),
                NfBitwise::SourceRegister2(NfRegister::Reg3),
                NfBitwise::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfExpressions::Counter(
            vec![
                NfCounterAttribute::Unspecified,
                NfCounterAttribute::Bytes(0),
                NfCounterAttribute::Packets(0),
                NfCounterAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfExpressions::Cmp(
            vec![
                NfCmp::Unspecified,
                NfCmp::SourceRegister(NfRegister::Reg1),
                NfCmp::Op(NfOperator::Equal),
                NfCmp::Data(data.clone().into()),
                NfCmp::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfExpressions::Immediate(
            vec![
                NfImmediate::Unspecified,
                NfImmediate::DestinationRegister(NfRegister::Verdict),
                NfImmediate::Data(data.clone().into()),
                NfImmediate::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfExpressions::Lookup(
            vec![
                NfLookup::Unspecified,
                NfLookup::Set("bar_map".to_string()),
                NfLookup::SourceRegister(NfRegister::Reg1),
                NfLookup::DestinationRegister(NfRegister::Reg2),
                NfLookup::SetId(1),
                NfLookup::Flags(lookup_flags),
                NfLookup::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfExpressions::Meta(
            vec![
                NfMeta::Unspecified,
                NfMeta::DestinationRegister(NfRegister::Reg1),
                NfMeta::Key(NfMetaKey::L4Proto),
                NfMeta::SourceRegister(NfRegister::Reg2),
                NfMeta::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfExpressions::Payload(
            vec![
                NfPayload::Unspecified,
                NfPayload::DestinationRegister(NfRegister::Reg1),
                NfPayload::Base(NfPayloadBase::NetworkHeader),
                NfPayload::Offset(16),
                NfPayload::Len(4),
                NfPayload::SourceRegister(NfRegister::Reg2),
                NfPayload::CsumType(NfChecksumType::Inet),
                NfPayload::CsumOffset(2),
                NfPayload::CsumFlags(NfChecksumFlags::L4PseudoHeader),
                NfPayload::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfExpressions::Unknown(vec![other_nla.clone()].into()),
        NfExpressions::Other {
            expression_type: "notrack".to_string(),
            attributes: vec![other_nla.clone()].into(),
        },
    ];
    let additional_expressions = vec![
        NfExpressions::Ct(
            vec![
                NfCtAttribute::Unspecified,
                NfCtAttribute::DestinationRegister(NfRegister::Reg1),
                NfCtAttribute::Key(NfCtKey::State),
                NfCtAttribute::Direction(NfCtDirection::Original),
                NfCtAttribute::SourceRegister(NfRegister::Reg2),
                NfCtAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfExpressions::Fib(
            vec![
                NfFibAttribute::Unspecified,
                NfFibAttribute::DestinationRegister(NfRegister::Reg1),
                NfFibAttribute::Result(NfFibResult::OutputInterface),
                NfFibAttribute::Flags(
                    NfFibFlags::SourceAddress | NfFibFlags::Mark,
                ),
                NfFibAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfExpressions::Hash(
            vec![
                NfHashAttribute::Unspecified,
                NfHashAttribute::SourceRegister(NfRegister::Reg1),
                NfHashAttribute::DestinationRegister(NfRegister::Reg2),
                NfHashAttribute::Length(4),
                NfHashAttribute::Modulus(10),
                NfHashAttribute::Seed(1),
                NfHashAttribute::Offset(2),
                NfHashAttribute::Type(NfHashType::Symmetric),
                NfHashAttribute::SetName("map".to_string()),
                NfHashAttribute::SetId(3),
                NfHashAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfExpressions::Limit(
            vec![
                NfLimitAttribute::Unspecified,
                NfLimitAttribute::Rate(10),
                NfLimitAttribute::Unit(1),
                NfLimitAttribute::Burst(5),
                NfLimitAttribute::Type(NfLimitType::PacketBytes),
                NfLimitAttribute::Flags(NfLimitFlags::Invert),
                NfLimitAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfExpressions::Log(
            vec![
                NfLogAttribute::Unspecified,
                NfLogAttribute::Group(1),
                NfLogAttribute::Prefix("nft: ".to_string()),
                NfLogAttribute::SnapLength(64),
                NfLogAttribute::QueueThreshold(10),
                NfLogAttribute::Level(NfLogLevel::Info),
                NfLogAttribute::Flags(
                    NfLogFlags::TcpSequence | NfLogFlags::MacDecode,
                ),
                NfLogAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfExpressions::Masq(
            vec![
                NfMasqAttribute::Unspecified,
                NfMasqAttribute::Flags(NfNatFlags::ProtocolSpecified),
                NfMasqAttribute::ProtocolMinRegister(NfRegister::Reg1),
                NfMasqAttribute::ProtocolMaxRegister(NfRegister::Reg2),
                NfMasqAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfExpressions::Nat(
            vec![
                NfNatAttribute::Unspecified,
                NfNatAttribute::Type(NfNatType::Source),
                NfNatAttribute::Family(NfProtoFamily::Ipv4),
                NfNatAttribute::AddressMinRegister(NfRegister::Reg1),
                NfNatAttribute::AddressMaxRegister(NfRegister::Reg2),
                NfNatAttribute::ProtocolMinRegister(NfRegister::Reg3),
                NfNatAttribute::ProtocolMaxRegister(NfRegister::Reg4),
                NfNatAttribute::Flags(
                    NfNatFlags::MapIps | NfNatFlags::Persistent,
                ),
                NfNatAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfExpressions::Numgen(
            vec![
                NfNumgenAttribute::Unspecified,
                NfNumgenAttribute::DestinationRegister(NfRegister::Reg1),
                NfNumgenAttribute::Modulus(10),
                NfNumgenAttribute::Type(NfNumgenType::Random),
                NfNumgenAttribute::Offset(2),
                NfNumgenAttribute::SetName("map".to_string()),
                NfNumgenAttribute::SetId(3),
                NfNumgenAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfExpressions::Queue(
            vec![
                NfQueueAttribute::Unspecified,
                NfQueueAttribute::Number(1),
                NfQueueAttribute::Total(4),
                NfQueueAttribute::Flags(
                    NfQueueFlags::Bypass | NfQueueFlags::CpuFanout,
                ),
                NfQueueAttribute::SourceRegister(NfRegister::Reg1),
                NfQueueAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfExpressions::Quota(
            vec![
                NfQuotaAttribute::Unspecified,
                NfQuotaAttribute::Bytes(1024),
                NfQuotaAttribute::Flags(
                    NfQuotaFlags::Invert | NfQuotaFlags::Depleted,
                ),
                NfQuotaAttribute::Consumed(512),
                NfQuotaAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfExpressions::Redirect(
            vec![
                NfRedirectAttribute::Unspecified,
                NfRedirectAttribute::ProtocolMinRegister(NfRegister::Reg1),
                NfRedirectAttribute::ProtocolMaxRegister(NfRegister::Reg2),
                NfRedirectAttribute::Flags(NfNatFlags::Random),
                NfRedirectAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfExpressions::Reject(
            vec![
                NfRejectAttribute::Unspecified,
                NfRejectAttribute::Type(NfRejectType::TcpReset),
                NfRejectAttribute::IcmpCode(3),
                NfRejectAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfExpressions::Rt(
            vec![
                NfRtAttribute::Unspecified,
                NfRtAttribute::DestinationRegister(NfRegister::Reg1),
                NfRtAttribute::Key(NfRtKey::TcpMss),
                NfRtAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfExpressions::Socket(
            vec![
                NfSocketAttribute::Unspecified,
                NfSocketAttribute::Key(NfSocketKey::Mark),
                NfSocketAttribute::DestinationRegister(NfRegister::Reg1),
                NfSocketAttribute::Level(1),
                NfSocketAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfExpressions::Synproxy(
            vec![
                NfSynproxyAttribute::Unspecified,
                NfSynproxyAttribute::Mss(1460),
                NfSynproxyAttribute::Wscale(7),
                NfSynproxyAttribute::Flags(
                    NfSynproxyFlags::Mss
                        | NfSynproxyFlags::Wscale
                        | NfSynproxyFlags::SackPerm,
                ),
                NfSynproxyAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfExpressions::Tproxy(
            vec![
                NfTproxyAttribute::Unspecified,
                NfTproxyAttribute::Family(NfProtoFamily::Ipv4),
                NfTproxyAttribute::AddressRegister(NfRegister::Reg1),
                NfTproxyAttribute::PortRegister(NfRegister::Reg2),
                NfTproxyAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfExpressions::Tunnel(
            vec![
                NfTunnelExpressionAttribute::Unspecified,
                NfTunnelExpressionAttribute::Key(NfTunnelKey::Id),
                NfTunnelExpressionAttribute::DestinationRegister(
                    NfRegister::Reg1,
                ),
                NfTunnelExpressionAttribute::Mode(NfTunnelMode::Rx),
                NfTunnelExpressionAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfExpressions::Dynset(
            vec![
                NfDynsetAttribute::Unspecified,
                NfDynsetAttribute::SetName("set".to_string()),
                NfDynsetAttribute::SetId(1),
                NfDynsetAttribute::Op(NfDynsetOp::Update),
                NfDynsetAttribute::KeySourceRegister(NfRegister::Reg1),
                NfDynsetAttribute::DataSourceRegister(NfRegister::Reg2),
                NfDynsetAttribute::Timeout(1000),
                NfDynsetAttribute::Expression(NfExpression::from(
                    NfExpressions::Counter(vec![].into()),
                )),
                NfDynsetAttribute::ListExpressions(
                    vec![NfListAttribute::Element {
                        kind: 1,
                        attributes: vec![NfExpressionAttribute::Name(
                            "counter".to_string(),
                        )]
                        .into(),
                    }]
                    .into(),
                ),
                NfDynsetAttribute::Flags(NfDynsetFlags::Expression),
                NfDynsetAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfExpressions::Dup(
            vec![
                NfDupAttribute::Unspecified,
                NfDupAttribute::AddressSourceRegister(NfRegister::Reg1),
                NfDupAttribute::DeviceSourceRegister(NfRegister::Reg2),
                NfDupAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfExpressions::Flow(
            vec![
                NfFlowAttribute::Unspecified,
                NfFlowAttribute::TableName("ft".to_string()),
                NfFlowAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfExpressions::Fwd(
            vec![
                NfFwdAttribute::Unspecified,
                NfFwdAttribute::DeviceSourceRegister(NfRegister::Reg1),
                NfFwdAttribute::AddressSourceRegister(NfRegister::Reg2),
                NfFwdAttribute::Family(NfProtoFamily::Ipv4),
                NfFwdAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfExpressions::Last(
            vec![
                NfLastAttribute::Unspecified,
                NfLastAttribute::Set(1),
                NfLastAttribute::Milliseconds(1000),
                NfLastAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfExpressions::Objref(
            vec![
                NfObjrefAttribute::Unspecified,
                NfObjrefAttribute::ImmediateType(NfObjectType::Counter),
                NfObjrefAttribute::ImmediateName("counter".to_string()),
                NfObjrefAttribute::SetSourceRegister(NfRegister::Reg1),
                NfObjrefAttribute::SetName("map".to_string()),
                NfObjrefAttribute::SetId(1),
                NfObjrefAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfExpressions::Osf(
            vec![
                NfOsfAttribute::Unspecified,
                NfOsfAttribute::DestinationRegister(NfRegister::Reg1),
                NfOsfAttribute::Ttl(1),
                NfOsfAttribute::Flags(NfOsfFlags::Version),
                NfOsfAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfExpressions::Xfrm(
            vec![
                NfXfrmAttribute::Unspecified,
                NfXfrmAttribute::DestinationRegister(NfRegister::Reg1),
                NfXfrmAttribute::Key(NfXfrmKey::Spi),
                NfXfrmAttribute::Direction(NfXfrmDirection::In),
                NfXfrmAttribute::SecurityPathIndex(0),
                NfXfrmAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfExpressions::Match(
            vec![
                NfXtMatchAttribute::Unspecified,
                NfXtMatchAttribute::Name("tcp".to_string()),
                NfXtMatchAttribute::Revision(1),
                NfXtMatchAttribute::Info(vec![0xaa, 0xbb]),
                NfXtMatchAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfExpressions::Target(
            vec![
                NfXtTargetAttribute::Unspecified,
                NfXtTargetAttribute::Name("ACCEPT".to_string()),
                NfXtTargetAttribute::Revision(0),
                NfXtTargetAttribute::Info(vec![0xcc]),
                NfXtTargetAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
    ];
    for expression in &additional_expressions {
        let converted = NfExpression::from(expression.clone());
        assert_eq!(converted.data(), Some(expression));
    }

    let converted_expressions: Vec<NfExpression> = expressions
        .iter()
        .cloned()
        .map(NfExpression::from)
        .collect();
    assert_eq!(converted_expressions[1].name(), Some("counter"));
    assert_eq!(converted_expressions[2].name(), Some("cmp"));
    assert_eq!(converted_expressions[7].name(), None);
    assert_eq!(converted_expressions[8].name(), Some("notrack"));
    assert_eq!(
        converted_expressions[7].data(),
        Some(&NfExpressions::Unknown(vec![other_nla.clone()].into()))
    );
    let _ = vec![
        NfExpressionAttribute::Unspecified,
        expr_attr.clone(),
        NfExpressionAttribute::Data(NfExpressions::Unknown(vec![].into())),
        NfExpressionAttribute::Other(other_nla.clone()),
    ];

    let mut gen_message = NfGenMessage::default();
    gen_message.attributes = vec![
        NfGenAttribute::Unspecified,
        NfGenAttribute::Id(1),
        NfGenAttribute::ProcPid(1000),
        NfGenAttribute::ProcName("nft".to_string()),
        NfGenAttribute::Other(other_nla.clone()),
    ]
    .into();

    let mut table_message = NfTableMessage::default();
    table_message.attributes = vec![
        NfTableAttribute::Unspecified,
        NfTableAttribute::Name("filter".to_string()),
        NfTableAttribute::Flags(NfTableFlags::Dormant),
        NfTableAttribute::Use(1),
        NfTableAttribute::Handle(2),
        NfTableAttribute::UserData(vec![0xaa]),
        NfTableAttribute::Owner(1000),
        NfTableAttribute::Other(other_nla.clone()),
    ]
    .into();

    let mut chain_message = NfChainMessage::default();
    chain_message.attributes = vec![
        NfChainAttribute::Unspecified,
        NfChainAttribute::Table("filter".to_string()),
        NfChainAttribute::Handle(1),
        NfChainAttribute::Name("input".to_string()),
        NfChainAttribute::Hook(
            vec![
                NfHook::Unspecified,
                NfHook::Number(NfHookNumber::Inet(NfInetHookNumber::LocalIn)),
                NfHook::Priority(-300),
                NfHook::NetDeviceName("lo".to_string()),
                NfHook::NetDevices(
                    vec![
                        NfDeviceAttribute::Unspecified,
                        NfDeviceAttribute::Name("lo".to_string()),
                        NfDeviceAttribute::Prefix("enp".to_string()),
                        NfDeviceAttribute::Other(other_nla.clone()),
                    ]
                    .into(),
                ),
                NfHook::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfChainAttribute::Policy(NfVerdict::Drop),
        NfChainAttribute::Use(0),
        NfChainAttribute::Type("filter".to_string()),
        NfChainAttribute::Counter(
            vec![
                NfCounterAttribute::Unspecified,
                NfCounterAttribute::Bytes(1234),
                NfCounterAttribute::Packets(7),
                NfCounterAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfChainAttribute::Flags(NfChainFlags::Base),
        NfChainAttribute::Id(1),
        NfChainAttribute::UserData(vec![0xaa]),
        NfChainAttribute::Other(other_nla.clone()),
    ]
    .into();
    assert_eq!(
        NfChainMessage::parse_with_family(&[], NfProtoFamily::Inet).unwrap(),
        NfChainMessage::default()
    );
    assert_eq!(
        NftablesMessage::parse_with_family(&[], 3, NfProtoFamily::Inet)
            .unwrap(),
        NftablesMessage::NewChain(NfChainMessage::default())
    );

    let mut rule_message = NfRuleMessage::default();
    rule_message.attributes = vec![
        NfRuleAttribute::Unspecified,
        NfRuleAttribute::Table("filter".to_string()),
        NfRuleAttribute::Chain("input".to_string()),
        NfRuleAttribute::Handle(1),
        NfRuleAttribute::Expressions(expr_list_attrs.clone().into()),
        NfRuleAttribute::Compat(
            vec![
                NfRuleCompatAttribute::Unspecified,
                NfRuleCompatAttribute::Protocol(NfRuleCompatProtocol::Tcp),
                NfRuleCompatAttribute::Flags(
                    NfRuleCompatFlags::Invert | NfRuleCompatFlags::Unused,
                ),
                NfRuleCompatAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfRuleAttribute::Position(0),
        NfRuleAttribute::UserData(vec![0xaa]),
        NfRuleAttribute::Id(1),
        NfRuleAttribute::PositionId(0),
        NfRuleAttribute::ChainId(1),
        NfRuleAttribute::Other(other_nla.clone()),
    ]
    .into();

    let mut set_message = NfSetMessage::default();
    set_message.attributes = vec![
        NfSetAttribute::Unspecified,
        NfSetAttribute::Table("filter".to_string()),
        NfSetAttribute::Name("ports".to_string()),
        NfSetAttribute::Flags(NfSetFlags::Map),
        NfSetAttribute::KeyType(NfDataType::Value(0)),
        NfSetAttribute::KeyLen(4),
        NfSetAttribute::DataType(NfDataType::Value(0)),
        NfSetAttribute::DataLen(4),
        NfSetAttribute::Policy(NfSetPolicy::Performance),
        NfSetAttribute::Description(
            vec![
                NfSetDescription::Unspecified,
                NfSetDescription::Size(16),
                NfSetDescription::Concat(
                    vec![
                        NfSetConcat::Element {
                            kind: 1,
                            attributes: vec![
                                NfSetField::Unspecified,
                                NfSetField::Length(32),
                                NfSetField::Other(other_nla.clone()),
                            ]
                            .into(),
                        },
                        NfSetConcat::Other(other_nla.clone()),
                    ]
                    .into(),
                ),
                NfSetDescription::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfSetAttribute::Id(1),
        NfSetAttribute::Timeout(10),
        NfSetAttribute::GarbageCollectionInterval(5),
        NfSetAttribute::UserData(vec![0xaa]),
        NfSetAttribute::ObjectType(NfObjectType::Unspecified),
        NfSetAttribute::Handle(1),
        NfSetAttribute::Expression(expression.clone()),
        NfSetAttribute::ListExpressions(expr_list_attrs.clone().into()),
        NfSetAttribute::Type("hash".to_string()),
        NfSetAttribute::Count(1),
        NfSetAttribute::Other(other_nla.clone()),
    ]
    .into();

    let mut set_element_message = NfSetElementMessage::default();
    set_element_message.attributes = vec![
        NfSetElementList::Unspecified,
        NfSetElementList::Table("filter".to_string()),
        NfSetElementList::Set("ports".to_string()),
        NfSetElementList::Elements(set_elem_list_attrs.into()),
        NfSetElementList::SetId(1),
        NfSetElementList::Other(other_nla.clone()),
    ]
    .into();

    let mut flow_table_message = NfFlowTableMessage::default();
    flow_table_message.attributes = vec![
        NfFlowTableAttribute::Unspecified,
        NfFlowTableAttribute::Table("filter".to_string()),
        NfFlowTableAttribute::Name("ft".to_string()),
        NfFlowTableAttribute::Hook(
            vec![
                NfFlowTableHook::Unspecified,
                NfFlowTableHook::Number(NfDevHookNumber::Ingress),
                NfFlowTableHook::Priority(0),
                NfFlowTableHook::Devices(
                    vec![NfDeviceAttribute::Name("lo".to_string())].into(),
                ),
                NfFlowTableHook::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfFlowTableAttribute::Use(1),
        NfFlowTableAttribute::Handle(1),
        NfFlowTableAttribute::Flags(NfFlowTableFlags::Counter),
        NfFlowTableAttribute::Other(other_nla.clone()),
    ]
    .into();

    let mut object_message = NfObjectMessage::default();
    object_message.attributes = vec![
        NfObjectAttribute::Unspecified,
        NfObjectAttribute::Table("filter".to_string()),
        NfObjectAttribute::Name("counter".to_string()),
        NfObjectAttribute::Type(NfObjectType::Counter),
        NfObjectAttribute::Data(NfObjectData::Counter(
            vec![NfCounterAttribute::Bytes(1), NfCounterAttribute::Packets(2)]
                .into(),
        )),
        NfObjectAttribute::Use(1),
        NfObjectAttribute::Handle(1),
        NfObjectAttribute::UserData(vec![0xaa]),
        NfObjectAttribute::Other(other_nla.clone()),
    ]
    .into();
    assert_eq!(object_message.object_type(), Some(NfObjectType::Counter));

    let _ = vec![
        NfObjectData::Quota(
            vec![
                NfQuotaAttribute::Unspecified,
                NfQuotaAttribute::Bytes(1024),
                NfQuotaAttribute::Flags(
                    NfQuotaFlags::Invert | NfQuotaFlags::Depleted,
                ),
                NfQuotaAttribute::Consumed(512),
                NfQuotaAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfObjectData::CtHelper(
            vec![
                NfCtHelperAttribute::Unspecified,
                NfCtHelperAttribute::Name("ftp".to_string()),
                NfCtHelperAttribute::L3Proto(NfProtoFamily::Ipv4),
                NfCtHelperAttribute::L4Proto(6),
                NfCtHelperAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfObjectData::Limit(
            vec![
                NfLimitAttribute::Unspecified,
                NfLimitAttribute::Rate(10),
                NfLimitAttribute::Unit(1),
                NfLimitAttribute::Burst(5),
                NfLimitAttribute::Type(NfLimitType::PacketBytes),
                NfLimitAttribute::Flags(NfLimitFlags::Invert),
                NfLimitAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfObjectData::ConnLimit(
            vec![
                NfConnLimitAttribute::Unspecified,
                NfConnLimitAttribute::Count(100),
                NfConnLimitAttribute::Flags(NfConnLimitFlags::Invert),
                NfConnLimitAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfObjectData::CtTimeout(
            vec![
                NfCtTimeoutAttribute::Unspecified,
                NfCtTimeoutAttribute::L3Proto(NfProtoFamily::Ipv6),
                NfCtTimeoutAttribute::L4Proto(17),
                NfCtTimeoutAttribute::Data(vec![].into()),
                NfCtTimeoutAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfObjectData::Secmark(
            vec![
                NfSecmarkAttribute::Unspecified,
                NfSecmarkAttribute::Context(
                    "system_u:object_r:foo_t:s0".to_string(),
                ),
                NfSecmarkAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfObjectData::CtExpect(
            vec![
                NfCtExpectAttribute::Unspecified,
                NfCtExpectAttribute::L3Proto(NfProtoFamily::Ipv4),
                NfCtExpectAttribute::L4Proto(6),
                NfCtExpectAttribute::DestinationPort(21),
                NfCtExpectAttribute::Timeout(300),
                NfCtExpectAttribute::Size(1),
                NfCtExpectAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfObjectData::Synproxy(
            vec![
                NfSynproxyAttribute::Unspecified,
                NfSynproxyAttribute::Mss(1460),
                NfSynproxyAttribute::Wscale(7),
                NfSynproxyAttribute::Flags(
                    NfSynproxyFlags::Mss
                        | NfSynproxyFlags::Wscale
                        | NfSynproxyFlags::SackPerm
                        | NfSynproxyFlags::Timestamp,
                ),
                NfSynproxyAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfObjectData::Tunnel(
            vec![
                NfTunnelAttribute::Unspecified,
                NfTunnelAttribute::Id(42),
                NfTunnelAttribute::Ipv4(
                    vec![
                        NfTunnelIpAttribute::Unspecified,
                        NfTunnelIpAttribute::Source(Ipv4Addr::new(
                            192, 0, 2, 1,
                        )),
                        NfTunnelIpAttribute::Destination(Ipv4Addr::new(
                            198, 51, 100, 1,
                        )),
                        NfTunnelIpAttribute::Other(other_nla.clone()),
                    ]
                    .into(),
                ),
                NfTunnelAttribute::Ipv6(
                    vec![
                        NfTunnelIp6Attribute::Unspecified,
                        NfTunnelIp6Attribute::Source(Ipv6Addr::LOCALHOST),
                        NfTunnelIp6Attribute::Destination(Ipv6Addr::LOCALHOST),
                        NfTunnelIp6Attribute::FlowLabel(1),
                        NfTunnelIp6Attribute::Other(other_nla.clone()),
                    ]
                    .into(),
                ),
                NfTunnelAttribute::Flags(
                    NfTunnelFlags::ZeroChecksumTx | NfTunnelFlags::DontFragment,
                ),
                NfTunnelAttribute::Tos(1),
                NfTunnelAttribute::Ttl(64),
                NfTunnelAttribute::SourcePort(1000),
                NfTunnelAttribute::DestinationPort(2000),
                NfTunnelAttribute::Options(
                    vec![
                        NfTunnelOptionAttribute::Unspecified,
                        NfTunnelOptionAttribute::Vxlan(
                            vec![
                                NfTunnelVxlanAttribute::Unspecified,
                                NfTunnelVxlanAttribute::GroupPolicyId(7),
                                NfTunnelVxlanAttribute::Other(
                                    other_nla.clone(),
                                ),
                            ]
                            .into(),
                        ),
                        NfTunnelOptionAttribute::Erspan(
                            vec![
                                NfTunnelErspanAttribute::Unspecified,
                                NfTunnelErspanAttribute::Version(2),
                                NfTunnelErspanAttribute::V1Index(3),
                                NfTunnelErspanAttribute::V2HardwareId(4),
                                NfTunnelErspanAttribute::V2Direction(1),
                                NfTunnelErspanAttribute::Other(
                                    other_nla.clone(),
                                ),
                            ]
                            .into(),
                        ),
                        NfTunnelOptionAttribute::Geneve(
                            vec![
                                NfTunnelGeneveAttribute::Unspecified,
                                NfTunnelGeneveAttribute::Class(0x1234),
                                NfTunnelGeneveAttribute::Type(1),
                                NfTunnelGeneveAttribute::Data(vec![
                                    0xaa, 0xbb, 0xcc, 0xdd,
                                ]),
                                NfTunnelGeneveAttribute::Other(
                                    other_nla.clone(),
                                ),
                            ]
                            .into(),
                        ),
                        NfTunnelOptionAttribute::Other(other_nla.clone()),
                    ]
                    .into(),
                ),
                NfTunnelAttribute::Other(other_nla.clone()),
            ]
            .into(),
        ),
        NfObjectData::Unknown(vec![].into()),
    ];
    assert!(matches!(
        object_message.data(),
        Some(NfObjectData::Counter(_))
    ));
    let _ = NfObjectData::Unknown(vec![other_nla.clone()].into());

    let mut trace_message = NfTraceMessage::default();
    trace_message.attributes = vec![
        NfTraceAttribute::Unspecified,
        NfTraceAttribute::Table("filter".to_string()),
        NfTraceAttribute::Chain("input".to_string()),
        NfTraceAttribute::RuleHandle(1),
        NfTraceAttribute::Type(NfTraceType::Rule),
        NfTraceAttribute::Verdict(
            vec![NfVerdictAttribute::Code(NfVerdict::Accept)].into(),
        ),
        NfTraceAttribute::Id(1),
        NfTraceAttribute::LlHeader(vec![0xaa]),
        NfTraceAttribute::NetworkHeader(vec![0x45]),
        NfTraceAttribute::TransportHeader(vec![0x06]),
        NfTraceAttribute::Iif(1),
        NfTraceAttribute::IifType(1),
        NfTraceAttribute::Oif(1),
        NfTraceAttribute::OifType(772),
        NfTraceAttribute::Mark(1),
        NfTraceAttribute::NfProto(2),
        NfTraceAttribute::Policy(1),
        NfTraceAttribute::CtId(1),
        NfTraceAttribute::CtDirection(1),
        NfTraceAttribute::CtStatus(1),
        NfTraceAttribute::CtState(1),
        NfTraceAttribute::Other(other_nla.clone()),
    ]
    .into();
    let _ = [
        NfTraceType::Unspecified,
        NfTraceType::Policy,
        NfTraceType::Return,
        NfTraceType::Rule,
        NfTraceType::Other(0xfe),
    ];

    let _ = vec![
        NfSetElementAttribute::Unspecified,
        NfSetElementAttribute::Key(data.clone().into()),
        NfSetElementAttribute::Data(data.clone().into()),
        NfSetElementAttribute::Flags(NfSetElementFlags::CatchAll),
        NfSetElementAttribute::Timeout(10),
        NfSetElementAttribute::Expiration(5),
        NfSetElementAttribute::UserData(vec![0xaa]),
        NfSetElementAttribute::Expression(expression),
        NfSetElementAttribute::ObjectReference("counter".to_string()),
        NfSetElementAttribute::KeyEnd(data.into()),
        NfSetElementAttribute::ListExpressions(expr_list_attrs.into()),
        NfSetElementAttribute::Other(other_nla.clone()),
    ];
    let _ = expressions;

    let _ = vec![
        NfBatchAttribute::Unspecified,
        NfBatchAttribute::GenId(0x1234),
        NfBatchAttribute::Other(other_nla.clone()),
    ];
    let _ = NfControlMessage::BatchBegin(vec![].into());
    let _ = NfControlMessage::BatchBegin(
        vec![NfBatchAttribute::GenId(0x1234)].into(),
    );

    let _ = NftablesMessage::NewTable(table_message.clone());
    let _ = NftablesMessage::GetTable(table_message.clone());
    let _ = NftablesMessage::DeleteTable(table_message);
    let _ = NftablesMessage::NewChain(chain_message.clone());
    let _ = NftablesMessage::GetChain(chain_message.clone());
    let _ = NftablesMessage::DeleteChain(chain_message);
    let _ = NftablesMessage::NewRule(rule_message.clone());
    let _ = NftablesMessage::GetRule(rule_message.clone());
    let _ = NftablesMessage::DeleteRule(rule_message);
    let _ = NftablesMessage::NewSet(set_message.clone());
    let _ = NftablesMessage::GetSet(set_message.clone());
    let _ = NftablesMessage::DeleteSet(set_message);
    let _ = NftablesMessage::NewSetElement(set_element_message.clone());
    let _ = NftablesMessage::GetSetElement(set_element_message.clone());
    let _ = NftablesMessage::DeleteSetElement(set_element_message);
    let _ = NftablesMessage::NewGen(gen_message.clone());
    let _ = NftablesMessage::GetGen(gen_message);
    for message_type in [
        NftablesMessageType::Trace,
        NftablesMessageType::NewObject,
        NftablesMessageType::GetObject,
        NftablesMessageType::DeleteObject,
        NftablesMessageType::GetObjectReset,
        NftablesMessageType::NewFlowTable,
        NftablesMessageType::GetFlowTable,
        NftablesMessageType::DeleteFlowTable,
        NftablesMessageType::GetRuleReset,
        NftablesMessageType::DestroyTable,
        NftablesMessageType::DestroyChain,
        NftablesMessageType::DestroyRule,
        NftablesMessageType::DestroySet,
        NftablesMessageType::DestroySetElement,
        NftablesMessageType::DestroyObject,
        NftablesMessageType::DestroyFlowTable,
        NftablesMessageType::GetSetElementReset,
        NftablesMessageType::Other(0xfe),
    ] {
        let _ = nftables_other(message_type, vec![0xaa]);
    }
}

#[test]
fn message_variants_encode_expected_type() {
    let acct_msgs = [
        (
            NfAcctMessage::New(vec![].into()),
            0x0700u16,
            NfAcctMessageType::New,
        ),
        (
            NfAcctMessage::Get(vec![].into()),
            0x0701,
            NfAcctMessageType::Get,
        ),
        (
            NfAcctMessage::GetCounterZero(vec![].into()),
            0x0702,
            NfAcctMessageType::GetCounterZero,
        ),
        (
            NfAcctMessage::Delete(vec![].into()),
            0x0703,
            NfAcctMessageType::Delete,
        ),
        (
            NfAcctMessage::OverQuota(vec![].into()),
            0x0704,
            NfAcctMessageType::OverQuota,
        ),
        (
            NfAcctMessage::Other(NfDefaultMessage::new(0xfe, vec![])),
            0x07fe,
            NfAcctMessageType::Other(0xfe),
        ),
    ];
    for (message, raw, expected_type) in acct_msgs {
        assert_eq!(message.message_type(), expected_type);
        let nf = NfMessage::new(nf_header(), message);
        assert_eq!(nf.message_type(), raw);
        assert_eq!(nf.subsystem(), NfSubsystem::Acct);
    }

    let ipset_msgs = [
        (
            NfIpSetMessage::None(vec![].into()),
            0x0600u16,
            NfIpSetMessageType::None,
        ),
        (
            NfIpSetMessage::Protocol(vec![].into()),
            0x0601,
            NfIpSetMessageType::Protocol,
        ),
        (
            NfIpSetMessage::Create(vec![].into()),
            0x0602,
            NfIpSetMessageType::Create,
        ),
        (
            NfIpSetMessage::Destroy(vec![].into()),
            0x0603,
            NfIpSetMessageType::Destroy,
        ),
        (
            NfIpSetMessage::Flush(vec![].into()),
            0x0604,
            NfIpSetMessageType::Flush,
        ),
        (
            NfIpSetMessage::Rename(vec![].into()),
            0x0605,
            NfIpSetMessageType::Rename,
        ),
        (
            NfIpSetMessage::Swap(vec![].into()),
            0x0606,
            NfIpSetMessageType::Swap,
        ),
        (
            NfIpSetMessage::List(vec![].into()),
            0x0607,
            NfIpSetMessageType::List,
        ),
        (
            NfIpSetMessage::Save(vec![].into()),
            0x0608,
            NfIpSetMessageType::Save,
        ),
        (
            NfIpSetMessage::Add(vec![].into()),
            0x0609,
            NfIpSetMessageType::Add,
        ),
        (
            NfIpSetMessage::Delete(vec![].into()),
            0x060a,
            NfIpSetMessageType::Delete,
        ),
        (
            NfIpSetMessage::Test(vec![].into()),
            0x060b,
            NfIpSetMessageType::Test,
        ),
        (
            NfIpSetMessage::Header(vec![].into()),
            0x060c,
            NfIpSetMessageType::Header,
        ),
        (
            NfIpSetMessage::Type(vec![].into()),
            0x060d,
            NfIpSetMessageType::Type,
        ),
        (
            NfIpSetMessage::GetByName(vec![].into()),
            0x060e,
            NfIpSetMessageType::GetByName,
        ),
        (
            NfIpSetMessage::GetByIndex(vec![].into()),
            0x060f,
            NfIpSetMessageType::GetByIndex,
        ),
        (
            NfIpSetMessage::Other(NfDefaultMessage::new(0xfe, vec![])),
            0x06fe,
            NfIpSetMessageType::Other(0xfe),
        ),
    ];
    for (message, raw, expected_type) in ipset_msgs {
        assert_eq!(message.message_type(), expected_type);
        let nf = NfMessage::new(nf_header(), message);
        assert_eq!(nf.message_type(), raw);
        assert_eq!(nf.subsystem(), NfSubsystem::IpSet);
    }

    let osf_msgs = [
        (
            NfOsfMessage::Add(vec![].into()),
            0x0500u16,
            NfOsfMessageType::Add,
        ),
        (
            NfOsfMessage::Remove(vec![].into()),
            0x0501,
            NfOsfMessageType::Remove,
        ),
        (
            NfOsfMessage::Other(NfDefaultMessage::new(0xfe, vec![])),
            0x05fe,
            NfOsfMessageType::Other(0xfe),
        ),
    ];
    for (message, raw, expected_type) in osf_msgs {
        assert_eq!(message.message_type(), expected_type);
        let nf = NfMessage::new(nf_header(), message);
        assert_eq!(nf.message_type(), raw);
        assert_eq!(nf.subsystem(), NfSubsystem::Osf);
    }

    let queue_msgs = [
        (
            NfQueueMessage::Packet(vec![].into()),
            0x0300u16,
            NfQueueMessageType::Packet,
        ),
        (
            NfQueueMessage::Verdict(vec![].into()),
            0x0301,
            NfQueueMessageType::Verdict,
        ),
        (
            NfQueueMessage::Config(vec![].into()),
            0x0302,
            NfQueueMessageType::Config,
        ),
        (
            NfQueueMessage::VerdictBatch(vec![].into()),
            0x0303,
            NfQueueMessageType::VerdictBatch,
        ),
        (
            NfQueueMessage::Other(NfDefaultMessage::new(0xfe, vec![])),
            0x03fe,
            NfQueueMessageType::Other(0xfe),
        ),
    ];
    for (message, raw, expected_type) in queue_msgs {
        assert_eq!(message.message_type(), expected_type);
        let nf = NfMessage::new(nf_header(), message);
        assert_eq!(nf.message_type(), raw);
        assert_eq!(nf.subsystem(), NfSubsystem::Queue);
    }

    let conntrack_expectation_msgs = [
        (
            NfConntrackExpectationMessage::New(vec![].into()),
            0x0200u16,
            NfConntrackExpectationMessageType::New,
        ),
        (
            NfConntrackExpectationMessage::Get(vec![].into()),
            0x0201,
            NfConntrackExpectationMessageType::Get,
        ),
        (
            NfConntrackExpectationMessage::Delete(vec![].into()),
            0x0202,
            NfConntrackExpectationMessageType::Delete,
        ),
        (
            NfConntrackExpectationMessage::GetStatsCpu(vec![].into()),
            0x0203,
            NfConntrackExpectationMessageType::GetStatsCpu,
        ),
        (
            NfConntrackExpectationMessage::Other(NfDefaultMessage::new(
                0xfe,
                vec![],
            )),
            0x02fe,
            NfConntrackExpectationMessageType::Other(0xfe),
        ),
    ];
    for (message, raw, expected_type) in conntrack_expectation_msgs {
        assert_eq!(message.message_type(), expected_type);
        let nf = NfMessage::new(nf_header(), message);
        assert_eq!(nf.message_type(), raw);
        assert_eq!(nf.subsystem(), NfSubsystem::ConntrackExpectation);
    }

    let hook_msgs = [
        (
            NfHookMessage::Get(vec![].into()),
            0x0c00u16,
            NfHookMessageType::Get,
        ),
        (
            NfHookMessage::Other(NfDefaultMessage::new(0xfe, vec![])),
            0x0cfe,
            NfHookMessageType::Other(0xfe),
        ),
    ];
    for (message, raw, expected_type) in hook_msgs {
        assert_eq!(message.message_type(), expected_type);
        let nf = NfMessage::new(nf_header(), message);
        assert_eq!(nf.message_type(), raw);
        assert_eq!(nf.subsystem(), NfSubsystem::Hook);
    }

    let conntrack_helper_msgs = [
        (
            NfConntrackHelperMessage::New(vec![].into()),
            0x0900u16,
            NfConntrackHelperMessageType::New,
        ),
        (
            NfConntrackHelperMessage::Get(vec![].into()),
            0x0901,
            NfConntrackHelperMessageType::Get,
        ),
        (
            NfConntrackHelperMessage::Delete(vec![].into()),
            0x0902,
            NfConntrackHelperMessageType::Delete,
        ),
        (
            NfConntrackHelperMessage::Other(NfDefaultMessage::new(
                0xfe,
                vec![],
            )),
            0x09fe,
            NfConntrackHelperMessageType::Other(0xfe),
        ),
    ];
    for (message, raw, expected_type) in conntrack_helper_msgs {
        assert_eq!(message.message_type(), expected_type);
        let nf = NfMessage::new(nf_header(), message);
        assert_eq!(nf.message_type(), raw);
        assert_eq!(nf.subsystem(), NfSubsystem::ConntrackHelper);
    }

    let conntrack_timeout_msgs = [
        (
            NfConntrackTimeoutMessage::New(vec![].into()),
            0x0800u16,
            NfConntrackTimeoutMessageType::New,
        ),
        (
            NfConntrackTimeoutMessage::Get(vec![].into()),
            0x0801,
            NfConntrackTimeoutMessageType::Get,
        ),
        (
            NfConntrackTimeoutMessage::Delete(vec![].into()),
            0x0802,
            NfConntrackTimeoutMessageType::Delete,
        ),
        (
            NfConntrackTimeoutMessage::DefaultSet(vec![].into()),
            0x0803,
            NfConntrackTimeoutMessageType::DefaultSet,
        ),
        (
            NfConntrackTimeoutMessage::DefaultGet(vec![].into()),
            0x0804,
            NfConntrackTimeoutMessageType::DefaultGet,
        ),
        (
            NfConntrackTimeoutMessage::Other(NfDefaultMessage::new(
                0xfe,
                vec![],
            )),
            0x08fe,
            NfConntrackTimeoutMessageType::Other(0xfe),
        ),
    ];
    for (message, raw, expected_type) in conntrack_timeout_msgs {
        assert_eq!(message.message_type(), expected_type);
        let nf = NfMessage::new(nf_header(), message);
        assert_eq!(nf.message_type(), raw);
        assert_eq!(nf.subsystem(), NfSubsystem::ConntrackTimeout);
    }

    let nft_compat_msgs = [
        (
            NfNftCompatMessage::Get(vec![].into()),
            0x0b00u16,
            NfNftCompatMessageType::Get,
        ),
        (
            NfNftCompatMessage::Other(NfDefaultMessage::new(0xfe, vec![])),
            0x0bfe,
            NfNftCompatMessageType::Other(0xfe),
        ),
    ];
    for (message, raw, expected_type) in nft_compat_msgs {
        assert_eq!(message.message_type(), expected_type);
        let nf = NfMessage::new(nf_header(), message);
        assert_eq!(nf.message_type(), raw);
        assert_eq!(nf.subsystem(), NfSubsystem::NftCompat);
    }

    let control_msgs = [
        (
            NfControlMessage::BatchBegin(vec![].into()),
            0x0010u16,
            NfSubsystem::Control,
        ),
        (
            NfControlMessage::BatchBegin(
                vec![NfBatchAttribute::GenId(0x12345678)].into(),
            ),
            0x0010,
            NfSubsystem::Control,
        ),
        (NfControlMessage::BatchEnd, 0x0011, NfSubsystem::Control),
        (
            NfControlMessage::Other(NfDefaultMessage::new(0xfe, vec![])),
            0x00fe,
            NfSubsystem::Control,
        ),
    ];
    for (message, raw, subsystem) in control_msgs {
        assert_eq!(
            message.message_type(),
            NfControlMessageType::from(raw as u8)
        );
        let nf = NfMessage::new(nf_header(), message);
        assert_eq!(nf.message_type(), raw);
        assert_eq!(nf.subsystem(), subsystem);
    }
    assert_eq!(
        NfControlMessageType::from(0xfe),
        NfControlMessageType::Other(0xfe)
    );

    let conntrack_msgs = [
        (
            NfConntrackMessage::New(vec![].into()),
            0x0100u16,
            NfConntrackMessageType::New,
        ),
        (
            NfConntrackMessage::Get(vec![].into()),
            0x0101,
            NfConntrackMessageType::Get,
        ),
        (
            NfConntrackMessage::Delete(vec![].into()),
            0x0102,
            NfConntrackMessageType::Delete,
        ),
        (
            NfConntrackMessage::GetCounterZero(vec![].into()),
            0x0103,
            NfConntrackMessageType::GetCounterZero,
        ),
        (
            NfConntrackMessage::GetStatsCpu(vec![].into()),
            0x0104,
            NfConntrackMessageType::GetStatsCpu,
        ),
        (
            NfConntrackMessage::GetStats(vec![].into()),
            0x0105,
            NfConntrackMessageType::GetStats,
        ),
        (
            NfConntrackMessage::GetDying,
            0x0106,
            NfConntrackMessageType::GetDying,
        ),
        (
            NfConntrackMessage::GetUnconfirmed,
            0x0107,
            NfConntrackMessageType::GetUnconfirmed,
        ),
        (
            NfConntrackMessage::Other(NfDefaultMessage::new(0xfe, vec![])),
            0x01fe,
            NfConntrackMessageType::Other(0xfe),
        ),
    ];
    for (message, raw, message_type) in conntrack_msgs {
        assert_eq!(message.message_type(), message_type);
        let nf = NfMessage::new(nf_header(), message);
        assert_eq!(nf.message_type(), raw);
        assert_eq!(nf.subsystem(), NfSubsystem::Conntrack);
    }

    let ulog_msgs = [
        (
            NfUlogMessage::Config(vec![].into()),
            0x0401u16,
            NfUlogMessageType::Config,
        ),
        (
            NfUlogMessage::Packet(vec![].into()),
            0x0400,
            NfUlogMessageType::Packet,
        ),
        (
            NfUlogMessage::Other(NfDefaultMessage::new(0xfe, vec![])),
            0x04fe,
            NfUlogMessageType::Other(0xfe),
        ),
    ];
    for (message, raw, message_type) in ulog_msgs {
        assert_eq!(message.message_type(), message_type);
        let nf = NfMessage::new(nf_header(), message);
        assert_eq!(nf.message_type(), raw);
        assert_eq!(nf.subsystem(), NfSubsystem::Ulog);
    }

    let nft_msgs = [
        (
            NftablesMessage::NewTable(NfTableMessage::default()),
            0x0a00u16,
        ),
        (NftablesMessage::GetTable(NfTableMessage::default()), 0x0a01),
        (
            NftablesMessage::DeleteTable(NfTableMessage::default()),
            0x0a02,
        ),
        (NftablesMessage::NewChain(NfChainMessage::default()), 0x0a03),
        (NftablesMessage::GetChain(NfChainMessage::default()), 0x0a04),
        (
            NftablesMessage::DeleteChain(NfChainMessage::default()),
            0x0a05,
        ),
        (NftablesMessage::NewRule(NfRuleMessage::default()), 0x0a06),
        (NftablesMessage::GetRule(NfRuleMessage::default()), 0x0a07),
        (
            NftablesMessage::DeleteRule(NfRuleMessage::default()),
            0x0a08,
        ),
        (NftablesMessage::NewSet(NfSetMessage::default()), 0x0a09),
        (NftablesMessage::GetSet(NfSetMessage::default()), 0x0a0a),
        (NftablesMessage::DeleteSet(NfSetMessage::default()), 0x0a0b),
        (
            NftablesMessage::NewSetElement(NfSetElementMessage::default()),
            0x0a0c,
        ),
        (
            NftablesMessage::GetSetElement(NfSetElementMessage::default()),
            0x0a0d,
        ),
        (
            NftablesMessage::DeleteSetElement(NfSetElementMessage::default()),
            0x0a0e,
        ),
        (NftablesMessage::NewGen(NfGenMessage::default()), 0x0a0f),
        (NftablesMessage::GetGen(NfGenMessage::default()), 0x0a10),
        (NftablesMessage::Trace(NfTraceMessage::default()), 0x0a11),
        (
            NftablesMessage::NewObject(NfObjectMessage::default()),
            0x0a12,
        ),
        (
            NftablesMessage::GetObject(NfObjectMessage::default()),
            0x0a13,
        ),
        (
            NftablesMessage::DeleteObject(NfObjectMessage::default()),
            0x0a14,
        ),
        (
            NftablesMessage::GetObjectReset(NfObjectMessage::default()),
            0x0a15,
        ),
        (
            NftablesMessage::NewFlowTable(NfFlowTableMessage::default()),
            0x0a16,
        ),
        (
            NftablesMessage::GetFlowTable(NfFlowTableMessage::default()),
            0x0a17,
        ),
        (
            NftablesMessage::DeleteFlowTable(NfFlowTableMessage::default()),
            0x0a18,
        ),
        (
            NftablesMessage::GetRuleReset(NfRuleMessage::default()),
            0x0a19,
        ),
        (
            NftablesMessage::DestroyTable(NfTableMessage::default()),
            0x0a1a,
        ),
        (
            NftablesMessage::DestroyChain(NfChainMessage::default()),
            0x0a1b,
        ),
        (
            NftablesMessage::DestroyRule(NfRuleMessage::default()),
            0x0a1c,
        ),
        (NftablesMessage::DestroySet(NfSetMessage::default()), 0x0a1d),
        (
            NftablesMessage::DestroySetElement(NfSetElementMessage::default()),
            0x0a1e,
        ),
        (
            NftablesMessage::DestroyObject(NfObjectMessage::default()),
            0x0a1f,
        ),
        (
            NftablesMessage::DestroyFlowTable(NfFlowTableMessage::default()),
            0x0a20,
        ),
        (
            NftablesMessage::GetSetElementReset(NfSetElementMessage::default()),
            0x0a21,
        ),
        (
            NftablesMessage::Other(NfDefaultMessage::new(0xfe, vec![])),
            0x0afe,
        ),
    ];
    for (message, raw) in nft_msgs {
        assert_eq!(u8::from(message.message_type()), raw as u8);
        let nf = NfMessage::new(nf_header(), message);
        assert_eq!(nf.message_type(), raw);
        assert_eq!(nf.subsystem(), NfSubsystem::Nftables);
    }

    let unknown = NfMessage::new(
        nf_header(),
        NfMessageInner::Other(DefaultMessage::new(0x42fe, vec![0xaa])),
    );
    assert_eq!(unknown.subsystem(), NfSubsystem::Other(0x42));
    assert_eq!(unknown.message_type(), 0x42fe);

    let via_from = NfMessage::new(
        nf_header(),
        NfControlMessage::BatchBegin(vec![].into()),
    );
    assert_eq!(
        via_from.inner,
        NfMessageInner::Control(NfControlMessage::BatchBegin(vec![].into()))
    );
}

fn assert_nlmon_round_trip(raw: &[u8]) -> NfMessage {
    let parsed = NetlinkMessage::<NfMessage>::deserialize(raw).unwrap();
    let mut emitted = Vec::new();
    parsed.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);
    match parsed.payload {
        NetlinkPayload::InnerMessage(message) => message,
        payload => panic!("unexpected payload: {payload:?}"),
    }
}

#[test]
fn nlmon_captured_messages_round_trip() {
    // Captured on `dev` with `nlmon0` from an empty nfnetlink batch sent over
    // a real netlink socket with `NFNL_BATCH_GENID = 0x12345678`.
    let batch_begin: [u8; 28] = [
        0x1c, 0x00, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00, 0x34, 0x12, 0x00, 0x00,
        0x04, 0x07, 0x02, 0x00, 0x02, 0x00, 0x00, 0x0a, 0x08, 0x00, 0x01, 0x00,
        0x12, 0x34, 0x56, 0x78,
    ];
    let parsed = assert_nlmon_round_trip(&batch_begin);
    assert_eq!(parsed.header, NfHeader::new(NfProtoFamily::Ipv4, 0, 10));
    match parsed.inner {
        NfMessageInner::Control(NfControlMessage::BatchBegin(attributes)) => {
            assert_eq!(attributes, vec![NfBatchAttribute::GenId(0x12345678)]);
        }
        inner => panic!("unexpected control message: {inner:?}"),
    }

    // Captured on `dev` with `nlmon0` from `conntrack -L -z`,
    // `conntrack -S`, `conntrack -C`, `conntrack -L dying`, and
    // `conntrack -L unconfirmed`.
    let cpu_stats = vec![
        NfConntrackStatsCpuAttribute::Found(0),
        NfConntrackStatsCpuAttribute::Invalid(0),
        NfConntrackStatsCpuAttribute::Insert(2),
        NfConntrackStatsCpuAttribute::InsertFailed(0),
        NfConntrackStatsCpuAttribute::Drop(0),
        NfConntrackStatsCpuAttribute::EarlyDrop(0),
        NfConntrackStatsCpuAttribute::Error(0),
        NfConntrackStatsCpuAttribute::SearchRestart(0),
        NfConntrackStatsCpuAttribute::ClashResolve(0),
        NfConntrackStatsCpuAttribute::ChainTooLong(0),
    ];
    let global_stats = vec![
        NfConntrackStatsGlobalAttribute::Entries(0),
        NfConntrackStatsGlobalAttribute::MaxEntries(262_144),
    ];
    let conntrack_messages: [(&[u8], NfConntrackMessage); 5] = [
        (
            &[
                0x14, 0x00, 0x00, 0x00, 0x03, 0x01, 0x01, 0x03, 0x9c, 0x36,
                0x25, 0x6b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ],
            NfConntrackMessage::GetCounterZero(vec![].into()),
        ),
        (
            &[
                0x64, 0x00, 0x00, 0x00, 0x04, 0x01, 0x02, 0x00, 0x9c, 0x36,
                0x25, 0x6b, 0x82, 0x04, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x08, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00,
                0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x08, 0x00,
                0x00, 0x00, 0x00, 0x02, 0x08, 0x00, 0x09, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x08, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x08, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00,
                0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0d, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0e, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x08, 0x00, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00,
            ],
            NfConntrackMessage::GetStatsCpu(cpu_stats.into()),
        ),
        (
            &[
                0x24, 0x00, 0x00, 0x00, 0x05, 0x01, 0x02, 0x00, 0xaa, 0x36,
                0x25, 0x6b, 0xc2, 0x04, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00,
                0x02, 0x00, 0x00, 0x04, 0x00, 0x00,
            ],
            NfConntrackMessage::GetStats(global_stats.into()),
        ),
        (
            &[
                0x14, 0x00, 0x00, 0x00, 0x06, 0x01, 0x01, 0x03, 0x9c, 0x36,
                0x25, 0x6b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ],
            NfConntrackMessage::GetDying,
        ),
        (
            &[
                0x14, 0x00, 0x00, 0x00, 0x07, 0x01, 0x01, 0x03, 0x9c, 0x36,
                0x25, 0x6b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ],
            NfConntrackMessage::GetUnconfirmed,
        ),
    ];
    for (raw, expected) in conntrack_messages {
        let parsed = assert_nlmon_round_trip(raw);
        assert_eq!(parsed.subsystem(), NfSubsystem::Conntrack);
        assert_eq!(parsed.inner, NfMessageInner::Conntrack(expected));
    }

    // Captured on `dev` with nlmon from `conntrack -L` with documentation
    // ICMPv4 and ICMPv6 conntrack entries using source/destination addresses
    // from the test ranges.
    let conntrack_icmp4: [u8; 148] = [
        0x94, 0x00, 0x00, 0x00, 0x00, 0x01, 0x05, 0x06, 0xa1, 0x4b, 0x27, 0x6b,
        0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x01, 0x80,
        0x14, 0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 0x00, 0xc0, 0x00, 0x02, 0x65,
        0x08, 0x00, 0x02, 0x00, 0xc0, 0x00, 0x02, 0x66, 0x24, 0x00, 0x02, 0x80,
        0x05, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x06, 0x00,
        0x03, 0x00, 0x00, 0x00, 0x05, 0x00, 0x05, 0x00, 0x08, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x04, 0x00, 0x12, 0x34, 0x00, 0x00, 0x3c, 0x00, 0x02, 0x80,
        0x14, 0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 0x00, 0xc0, 0x00, 0x02, 0x66,
        0x08, 0x00, 0x02, 0x00, 0xc0, 0x00, 0x02, 0x65, 0x24, 0x00, 0x02, 0x80,
        0x05, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x06, 0x00,
        0x03, 0x00, 0x00, 0x00, 0x05, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x04, 0x00, 0x12, 0x34, 0x00, 0x00, 0x08, 0x00, 0x07, 0x00,
        0x00, 0x00, 0x00, 0x1e,
    ];
    let parsed = assert_nlmon_round_trip(&conntrack_icmp4);
    match parsed.inner {
        NfMessageInner::Conntrack(NfConntrackMessage::New(attributes)) => {
            assert!(attributes.contains(&NfConntrackAttribute::TupleOrig(
                vec![
                    NfTuple::Ip(
                        vec![
                            NfIpTuple::SourceAddress(IpAddr::V4(
                                Ipv4Addr::new(192, 0, 2, 101)
                            )),
                            NfIpTuple::DestinationAddress(IpAddr::V4(
                                Ipv4Addr::new(192, 0, 2, 102)
                            )),
                        ]
                        .into()
                    ),
                    NfTuple::Proto(
                        vec![
                            NfProtoTuple::Protocol(NfProtocol::Icmp),
                            NfProtoTuple::IcmpCode(3),
                            NfProtoTuple::IcmpType(8),
                            NfProtoTuple::IcmpId(0x1234),
                        ]
                        .into()
                    ),
                ]
                .into()
            )));
            assert!(attributes.contains(&NfConntrackAttribute::TupleReply(
                vec![
                    NfTuple::Ip(
                        vec![
                            NfIpTuple::SourceAddress(IpAddr::V4(
                                Ipv4Addr::new(192, 0, 2, 102)
                            )),
                            NfIpTuple::DestinationAddress(IpAddr::V4(
                                Ipv4Addr::new(192, 0, 2, 101)
                            )),
                        ]
                        .into()
                    ),
                    NfTuple::Proto(
                        vec![
                            NfProtoTuple::Protocol(NfProtocol::Icmp),
                            NfProtoTuple::IcmpCode(3),
                            NfProtoTuple::IcmpType(0),
                            NfProtoTuple::IcmpId(0x1234),
                        ]
                        .into()
                    ),
                ]
                .into()
            )));
        }
        inner => panic!("unexpected ICMPv4 conntrack message: {inner:?}"),
    }

    let conntrack_icmp6: [u8; 196] = [
        0xc4, 0x00, 0x00, 0x00, 0x00, 0x01, 0x05, 0x06, 0xaa, 0x4b, 0x27, 0x6b,
        0x00, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x54, 0x00, 0x01, 0x80,
        0x2c, 0x00, 0x01, 0x80, 0x14, 0x00, 0x03, 0x00, 0x20, 0x01, 0x0d, 0xb8,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01,
        0x14, 0x00, 0x04, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x24, 0x00, 0x02, 0x80,
        0x05, 0x00, 0x01, 0x00, 0x3a, 0x00, 0x00, 0x00, 0x05, 0x00, 0x09, 0x00,
        0x04, 0x00, 0x00, 0x00, 0x05, 0x00, 0x08, 0x00, 0x80, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x07, 0x00, 0xbe, 0xef, 0x00, 0x00, 0x54, 0x00, 0x02, 0x80,
        0x2c, 0x00, 0x01, 0x80, 0x14, 0x00, 0x03, 0x00, 0x20, 0x01, 0x0d, 0xb8,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02,
        0x14, 0x00, 0x04, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x24, 0x00, 0x02, 0x80,
        0x05, 0x00, 0x01, 0x00, 0x3a, 0x00, 0x00, 0x00, 0x05, 0x00, 0x09, 0x00,
        0x04, 0x00, 0x00, 0x00, 0x05, 0x00, 0x08, 0x00, 0x81, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x07, 0x00, 0xbe, 0xef, 0x00, 0x00, 0x08, 0x00, 0x07, 0x00,
        0x00, 0x00, 0x00, 0x1e,
    ];
    let parsed = assert_nlmon_round_trip(&conntrack_icmp6);
    match parsed.inner {
        NfMessageInner::Conntrack(NfConntrackMessage::New(attributes)) => {
            assert!(attributes.contains(&NfConntrackAttribute::TupleOrig(
                vec![
                    NfTuple::Ip(
                        vec![
                            NfIpTuple::SourceAddress(IpAddr::V6(
                                Ipv6Addr::new(
                                    0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x0101
                                )
                            )),
                            NfIpTuple::DestinationAddress(IpAddr::V6(
                                Ipv6Addr::new(
                                    0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x0102
                                )
                            )),
                        ]
                        .into()
                    ),
                    NfTuple::Proto(
                        vec![
                            NfProtoTuple::Protocol(NfProtocol::Icmpv6),
                            NfProtoTuple::Icmpv6Code(4),
                            NfProtoTuple::Icmpv6Type(128),
                            NfProtoTuple::Icmpv6Id(0xbeef),
                        ]
                        .into()
                    ),
                ]
                .into()
            )));
            assert!(attributes.contains(&NfConntrackAttribute::TupleReply(
                vec![
                    NfTuple::Ip(
                        vec![
                            NfIpTuple::SourceAddress(IpAddr::V6(
                                Ipv6Addr::new(
                                    0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x0102
                                )
                            )),
                            NfIpTuple::DestinationAddress(IpAddr::V6(
                                Ipv6Addr::new(
                                    0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x0101
                                )
                            )),
                        ]
                        .into()
                    ),
                    NfTuple::Proto(
                        vec![
                            NfProtoTuple::Protocol(NfProtocol::Icmpv6),
                            NfProtoTuple::Icmpv6Code(4),
                            NfProtoTuple::Icmpv6Type(129),
                            NfProtoTuple::Icmpv6Id(0xbeef),
                        ]
                        .into()
                    ),
                ]
                .into()
            )));
        }
        inner => panic!("unexpected ICMPv6 conntrack message: {inner:?}"),
    }

    // Captured on `dev` with nlmon from `conntrack -L` for documentation
    // IPv4 DCCP and SCTP conntrack entries. DCCP protocol support is legacy
    // and optional, but its wire attributes remain in the kernel UAPI.
    let conntrack_dccp: [u8; 156] = [
        0x9c, 0x00, 0x00, 0x00, 0x00, 0x01, 0x05, 0x06, 0xc4, 0x4b, 0x27, 0x6b,
        0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x34, 0x00, 0x01, 0x80,
        0x14, 0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 0x00, 0xc0, 0x00, 0x02, 0x79,
        0x08, 0x00, 0x02, 0x00, 0xc0, 0x00, 0x02, 0x7a, 0x1c, 0x00, 0x02, 0x80,
        0x05, 0x00, 0x01, 0x00, 0x21, 0x00, 0x00, 0x00, 0x06, 0x00, 0x02, 0x00,
        0x30, 0x39, 0x00, 0x00, 0x06, 0x00, 0x03, 0x00, 0xd4, 0x31, 0x00, 0x00,
        0x34, 0x00, 0x02, 0x80, 0x14, 0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 0x00,
        0xc0, 0x00, 0x02, 0x7a, 0x08, 0x00, 0x02, 0x00, 0xc0, 0x00, 0x02, 0x79,
        0x1c, 0x00, 0x02, 0x80, 0x05, 0x00, 0x01, 0x00, 0x21, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x02, 0x00, 0xd4, 0x31, 0x00, 0x00, 0x06, 0x00, 0x03, 0x00,
        0x30, 0x39, 0x00, 0x00, 0x08, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x1e,
        0x18, 0x00, 0x04, 0x80, 0x14, 0x00, 0x02, 0x80, 0x05, 0x00, 0x01, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let parsed = assert_nlmon_round_trip(&conntrack_dccp);
    match parsed.inner {
        NfMessageInner::Conntrack(NfConntrackMessage::New(attributes)) => {
            assert!(attributes.contains(&NfConntrackAttribute::ProtoInfo(
                vec![NfProtoInfo::Dccp(
                    vec![
                        NfProtoInfoDccp::State(NfDccpState::Request),
                        NfProtoInfoDccp::Role(NfDccpRole::Client),
                    ]
                    .into()
                )]
                .into()
            )));
        }
        inner => panic!("unexpected DCCP conntrack message: {inner:?}"),
    }

    let conntrack_sctp: [u8; 164] = [
        0xa4, 0x00, 0x00, 0x00, 0x00, 0x01, 0x05, 0x06, 0xb4, 0x4b, 0x27, 0x6b,
        0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x34, 0x00, 0x01, 0x80,
        0x14, 0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 0x00, 0xc0, 0x00, 0x02, 0x6f,
        0x08, 0x00, 0x02, 0x00, 0xc0, 0x00, 0x02, 0x70, 0x1c, 0x00, 0x02, 0x80,
        0x05, 0x00, 0x01, 0x00, 0x84, 0x00, 0x00, 0x00, 0x06, 0x00, 0x02, 0x00,
        0x30, 0x39, 0x00, 0x00, 0x06, 0x00, 0x03, 0x00, 0xd4, 0x31, 0x00, 0x00,
        0x34, 0x00, 0x02, 0x80, 0x14, 0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 0x00,
        0xc0, 0x00, 0x02, 0x70, 0x08, 0x00, 0x02, 0x00, 0xc0, 0x00, 0x02, 0x6f,
        0x1c, 0x00, 0x02, 0x80, 0x05, 0x00, 0x01, 0x00, 0x84, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x02, 0x00, 0xd4, 0x31, 0x00, 0x00, 0x06, 0x00, 0x03, 0x00,
        0x30, 0x39, 0x00, 0x00, 0x08, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x1e,
        0x20, 0x00, 0x04, 0x80, 0x1c, 0x00, 0x03, 0x80, 0x05, 0x00, 0x01, 0x00,
        0x04, 0x00, 0x00, 0x00, 0x08, 0x00, 0x02, 0x00, 0x78, 0x56, 0x34, 0x12,
        0x08, 0x00, 0x03, 0x00, 0x21, 0x43, 0x65, 0x87,
    ];
    let parsed = assert_nlmon_round_trip(&conntrack_sctp);
    match parsed.inner {
        NfMessageInner::Conntrack(NfConntrackMessage::New(attributes)) => {
            assert!(attributes.contains(&NfConntrackAttribute::ProtoInfo(
                vec![NfProtoInfo::Sctp(
                    vec![
                        NfProtoInfoSctp::State(NfSctpState::Established),
                        NfProtoInfoSctp::OriginalVerificationTag(0x7856_3412),
                        NfProtoInfoSctp::ReplyVerificationTag(0x2143_6587),
                    ]
                    .into()
                )]
                .into()
            )));
        }
        inner => panic!("unexpected SCTP conntrack message: {inner:?}"),
    }

    // Captured on `dev` with nlmon while libnetfilter_log bound NFLOG group 1
    // and sent NFULNL_CFG_CMD_BIND.
    let nflog_config: [u8; 28] = [
        0x1c, 0x00, 0x00, 0x00, 0x01, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x05, 0x00, 0x01, 0x00,
        0x01, 0x00, 0x00, 0x00,
    ];
    let parsed = assert_nlmon_round_trip(&nflog_config);
    assert_eq!(parsed.header, NfHeader::new(NfProtoFamily::Unspec, 0, 1));
    match parsed.inner {
        NfMessageInner::Ulog(NfUlogMessage::Config(nlas)) => {
            assert!(nlas.contains(&NfConfigNla::Cmd(NfConfigCmd::Bind)));
        }
        inner => panic!("unexpected NFLOG config message: {inner:?}"),
    }

    // Captured on `dev` with nlmon from:
    // nft add rule ip nfmon_test output icmp type echo-request \
    //     meta mark set 0x1234 log prefix "nfmon: " group 1
    // with NFLOG sequence flags enabled.
    let nflog_packet: [u8; 176] = [
        0xb0, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x01, 0x08, 0x00, 0x01, 0x00,
        0x08, 0x00, 0x03, 0x00, 0x0c, 0x00, 0x0a, 0x00, 0x6e, 0x66, 0x6d, 0x6f,
        0x6e, 0x3a, 0x20, 0x00, 0x08, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x08, 0x00, 0x02, 0x00, 0x00, 0x00, 0x12, 0x34, 0x08, 0x00, 0x0b, 0x00,
        0x00, 0x00, 0x03, 0xe8, 0x08, 0x00, 0x0e, 0x00, 0x00, 0x00, 0x03, 0xe8,
        0x08, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0d, 0x00,
        0x00, 0x00, 0x00, 0x01, 0x58, 0x00, 0x09, 0x00, 0x45, 0x00, 0x00, 0x54,
        0x91, 0xa1, 0x40, 0x00, 0x40, 0x01, 0xab, 0x05, 0x7f, 0x00, 0x00, 0x01,
        0x7f, 0x00, 0x00, 0x01, 0x08, 0x00, 0x67, 0xdc, 0x72, 0x87, 0x00, 0x01,
        0x9a, 0xd0, 0x24, 0x6b, 0x00, 0x00, 0x00, 0x00, 0x96, 0x8c, 0x09, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23,
        0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
    ];
    let parsed = assert_nlmon_round_trip(&nflog_packet);
    assert_eq!(parsed.header, NfHeader::new(NfProtoFamily::Ipv4, 0, 1));
    match parsed.inner {
        NfMessageInner::Ulog(NfUlogMessage::Packet(nlas)) => {
            assert!(nlas.contains(&NfPacketNla::PacketHdr(NfPacketHdr::new(
                EthernetProtocol::Ip,
                NfPacketHook::Inet(NfInetHookNumber::LocalOut),
            ))));
            assert!(nlas.contains(&NfPacketNla::Prefix(
                CString::new("nfmon: ").unwrap()
            )));
            assert!(nlas.contains(&NfPacketNla::IfIndexOutDev(1)));
            assert!(nlas.contains(&NfPacketNla::Mark(0x1234)));
            assert!(nlas.contains(&NfPacketNla::Uid(1000)));
            assert!(nlas.contains(&NfPacketNla::Gid(1000)));
            assert!(nlas.contains(&NfPacketNla::Seq(0)));
            assert!(nlas.contains(&NfPacketNla::SeqGlobal(1)));
            assert!(nlas.iter().any(
                |nla| matches!(nla, NfPacketNla::Payload(payload) if payload.len() == 84)
            ));
        }
        inner => panic!("unexpected NFLOG packet message: {inner:?}"),
    }

    // Captured on `dev` with `nlmon0` from a UDP packet in the `ct state new`
    // nftables chain while NFLOG conntrack attributes were enabled.
    let nflog_conntrack_packet: [u8; 248] = [
        0xf8, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x01, 0x08, 0x00, 0x01, 0x00,
        0x08, 0x00, 0x03, 0x00, 0x09, 0x00, 0x0a, 0x00, 0x63, 0x74, 0x3a, 0x20,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x02,
        0x08, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x03, 0xe8, 0x08, 0x00, 0x0e, 0x00,
        0x00, 0x00, 0x03, 0xe8, 0x8c, 0x00, 0x12, 0x80, 0x34, 0x00, 0x01, 0x80,
        0x14, 0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 0x00, 0xc0, 0xa8, 0x7a, 0x02,
        0x08, 0x00, 0x02, 0x00, 0x01, 0x01, 0x01, 0x01, 0x1c, 0x00, 0x02, 0x80,
        0x05, 0x00, 0x01, 0x00, 0x11, 0x00, 0x00, 0x00, 0x06, 0x00, 0x02, 0x00,
        0x30, 0x39, 0x00, 0x00, 0x06, 0x00, 0x03, 0x00, 0x14, 0xe9, 0x00, 0x00,
        0x34, 0x00, 0x02, 0x80, 0x14, 0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 0x00,
        0x01, 0x01, 0x01, 0x01, 0x08, 0x00, 0x02, 0x00, 0xc0, 0xa8, 0x7a, 0x02,
        0x1c, 0x00, 0x02, 0x80, 0x05, 0x00, 0x01, 0x00, 0x11, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x02, 0x00, 0x14, 0xe9, 0x00, 0x00, 0x06, 0x00, 0x03, 0x00,
        0x30, 0x39, 0x00, 0x00, 0x08, 0x00, 0x0c, 0x00, 0xcc, 0xdb, 0x71, 0xcb,
        0x08, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x07, 0x00,
        0x00, 0x00, 0x00, 0x1e, 0x08, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x13, 0x00, 0x00, 0x00, 0x00, 0x02, 0x21, 0x00, 0x09, 0x00,
        0x45, 0x00, 0x00, 0x1d, 0xc5, 0xff, 0x40, 0x00, 0x40, 0x11, 0x38, 0x24,
        0xc0, 0xa8, 0x7a, 0x02, 0x01, 0x01, 0x01, 0x01, 0x30, 0x39, 0x14, 0xe9,
        0x00, 0x09, 0x3c, 0xc7, 0x78, 0x00, 0x00, 0x00,
    ];
    let parsed = assert_nlmon_round_trip(&nflog_conntrack_packet);
    match parsed.inner {
        NfMessageInner::Ulog(NfUlogMessage::Packet(nlas)) => {
            assert!(nlas
                .contains(&NfPacketNla::ConntrackInfo(NfConntrackInfo::New)));
            assert!(nlas.iter().any(|nla| matches!(
                nla,
                NfPacketNla::Conntrack(attributes)
                    if attributes.contains(&NfConntrackAttribute::Status(
                        NfStatus::empty()
                    ))
                        && attributes.contains(
                            &NfConntrackAttribute::Timeout(30)
                        )
                        && attributes.contains(&NfConntrackAttribute::Mark(0))
            )));
        }
        inner => panic!("unexpected NFLOG conntrack packet: {inner:?}"),
    }

    // Captured on `dev` with `nlmon0` at the output hook of a loopback TCP
    // connection, where a reply-direction packet carries `NFULA_CT_INFO = 3`
    // and NFLOG conntrack attributes are enabled.
    let nflog_conntrack_reply: [u8; 300] = [
        0x2c, 0x01, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x07, 0x08, 0x00, 0x01, 0x00,
        0x08, 0x00, 0x03, 0x00, 0x0c, 0x00, 0x0a, 0x00, 0x72, 0x65, 0x70, 0x6c,
        0x79, 0x3a, 0x20, 0x00, 0x08, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x01,
        0xbc, 0x00, 0x12, 0x80, 0x34, 0x00, 0x01, 0x80, 0x14, 0x00, 0x01, 0x80,
        0x08, 0x00, 0x01, 0x00, 0x7f, 0x00, 0x00, 0x01, 0x08, 0x00, 0x02, 0x00,
        0x7f, 0x00, 0x00, 0x01, 0x1c, 0x00, 0x02, 0x80, 0x05, 0x00, 0x01, 0x00,
        0x06, 0x00, 0x00, 0x00, 0x06, 0x00, 0x02, 0x00, 0x9c, 0xc0, 0x00, 0x00,
        0x06, 0x00, 0x03, 0x00, 0xb2, 0x71, 0x00, 0x00, 0x34, 0x00, 0x02, 0x80,
        0x14, 0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 0x00, 0x7f, 0x00, 0x00, 0x01,
        0x08, 0x00, 0x02, 0x00, 0x7f, 0x00, 0x00, 0x01, 0x1c, 0x00, 0x02, 0x80,
        0x05, 0x00, 0x01, 0x00, 0x06, 0x00, 0x00, 0x00, 0x06, 0x00, 0x02, 0x00,
        0xb2, 0x71, 0x00, 0x00, 0x06, 0x00, 0x03, 0x00, 0x9c, 0xc0, 0x00, 0x00,
        0x08, 0x00, 0x0c, 0x00, 0x4b, 0x78, 0x14, 0xff, 0x08, 0x00, 0x03, 0x00,
        0x00, 0x00, 0x00, 0x0e, 0x08, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x78,
        0x30, 0x00, 0x04, 0x80, 0x2c, 0x00, 0x01, 0x80, 0x05, 0x00, 0x01, 0x00,
        0x07, 0x00, 0x00, 0x00, 0x05, 0x00, 0x02, 0x00, 0x0a, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x03, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x06, 0x00, 0x04, 0x00,
        0x27, 0x00, 0x00, 0x00, 0x06, 0x00, 0x05, 0x00, 0x33, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x13, 0x00,
        0x00, 0x00, 0x00, 0x03, 0x38, 0x00, 0x09, 0x00, 0x45, 0x00, 0x00, 0x34,
        0xde, 0x75, 0x40, 0x00, 0x40, 0x06, 0x5e, 0x4c, 0x7f, 0x00, 0x00, 0x01,
        0x7f, 0x00, 0x00, 0x01, 0xb2, 0x71, 0x9c, 0xc0, 0x30, 0xc0, 0x37, 0x6c,
        0xa1, 0xda, 0x3e, 0x90, 0x80, 0x10, 0x00, 0x40, 0xfe, 0x28, 0x00, 0x00,
        0x01, 0x01, 0x08, 0x0a, 0x31, 0x61, 0x36, 0xe8, 0x4e, 0xcb, 0x17, 0x87,
    ];
    let parsed = assert_nlmon_round_trip(&nflog_conntrack_reply);
    match parsed.inner {
        NfMessageInner::Ulog(NfUlogMessage::Packet(nlas)) => {
            assert!(nlas.contains(&NfPacketNla::ConntrackInfo(
                NfConntrackInfo::EstablishedReply
            )));
            assert!(nlas.iter().any(|nla| matches!(
                nla,
                NfPacketNla::Conntrack(attributes)
                    if attributes.contains(&NfConntrackAttribute::ProtoInfo(
                        vec![NfProtoInfo::Tcp(vec![
                            NfProtoInfoTcp::State(NfTcpState::TimeWait),
                            NfProtoInfoTcp::OriginalWindowScale(10),
                            NfProtoInfoTcp::ReplyWindowScale(10),
                            NfProtoInfoTcp::OriginalFlags(NfTcpFlags::new(
                                NfTcpFlag::WindowScale
                                    | NfTcpFlag::SackPermitted
                                    | NfTcpFlag::CloseInit
                                    | NfTcpFlag::MaxackSet,
                                NfTcpFlag::empty(),
                            )),
                            NfProtoInfoTcp::ReplyFlags(NfTcpFlags::new(
                                NfTcpFlag::WindowScale
                                    | NfTcpFlag::SackPermitted
                                    | NfTcpFlag::DataUnacknowledged
                                    | NfTcpFlag::MaxackSet,
                                NfTcpFlag::empty(),
                            )),
                        ].into())].into()
                    ))
            )));
        }
        inner => panic!("unexpected NFLOG reply packet: {inner:?}"),
    }

    // Captured on `dev` with `nlmon0` from a VLAN-tagged Ethernet frame
    // injected through a veth pair into a netdev ingress chain.
    let nflog_vlan_packet: [u8; 228] = [
        0xe4, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x01, 0x08, 0x00, 0x01, 0x00,
        0x08, 0x00, 0x00, 0x00, 0x09, 0x00, 0x0a, 0x00, 0x6c, 0x32, 0x3a, 0x20,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x0d,
        0x10, 0x00, 0x08, 0x00, 0x00, 0x06, 0x00, 0x00, 0x1a, 0x59, 0xad, 0xfa,
        0xdb, 0xa1, 0x00, 0x00, 0x06, 0x00, 0x0f, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x06, 0x00, 0x11, 0x00, 0x00, 0x0e, 0x00, 0x00, 0x12, 0x00, 0x10, 0x00,
        0x32, 0x65, 0x1f, 0xd9, 0xae, 0x02, 0x1a, 0x59, 0xad, 0xfa, 0xdb, 0xa1,
        0x08, 0x00, 0x00, 0x00, 0x14, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x6b, 0x25, 0x37, 0xd1, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x5f, 0x70,
        0x08, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0e, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x14, 0x80, 0x06, 0x00, 0x02, 0x00,
        0x00, 0x0a, 0x00, 0x00, 0x06, 0x00, 0x01, 0x00, 0x81, 0x00, 0x00, 0x00,
        0x12, 0x00, 0x15, 0x00, 0x32, 0x65, 0x1f, 0xd9, 0xae, 0x02, 0x1a, 0x59,
        0xad, 0xfa, 0xdb, 0xa1, 0x08, 0x00, 0x00, 0x00, 0x32, 0x00, 0x09, 0x00,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
        0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23,
        0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x00, 0x00,
    ];
    let parsed = assert_nlmon_round_trip(&nflog_vlan_packet);
    match parsed.inner {
        NfMessageInner::Ulog(NfUlogMessage::Packet(nlas)) => {
            assert!(nlas.contains(&NfPacketNla::PacketHdr(NfPacketHdr::new(
                EthernetProtocol::Ip,
                NfPacketHook::Dev(NfDevHookNumber::Ingress),
            ))));
            assert!(nlas.contains(&NfPacketNla::HwType(NfArpHwType::Ether)));
            assert!(nlas.contains(&NfPacketNla::Vlan(
                vec![
                    NfVlanAttribute::Tci(10),
                    NfVlanAttribute::Protocol(EthernetProtocol::E8021Q),
                ]
                .into()
            )));
            assert!(nlas.contains(&NfPacketNla::L2Header(vec![
                0x32, 0x65, 0x1f, 0xd9, 0xae, 0x02, 0x1a, 0x59, 0xad, 0xfa,
                0xdb, 0xa1, 0x08, 0x00,
            ])));
        }
        inner => panic!("unexpected NFLOG VLAN packet: {inner:?}"),
    }

    // Captured on `dev` with nlmon while creating, resetting, and destroying
    // nftables objects, rules, sets, elements, chains, and flowtables, and
    // from `nft monitor trace` with an nftrace rule.
    let nft_messages: [(&[u8], NftablesMessageType); 17] = [
        (
            &[
                0x58, 0x00, 0x00, 0x00, 0x12, 0x0a, 0x01, 0x04, 0x01, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
                0x0f, 0x00, 0x01, 0x00, 0x6e, 0x66, 0x6d, 0x6f, 0x6e, 0x5f,
                0x74, 0x65, 0x73, 0x74, 0x00, 0x00, 0x0e, 0x00, 0x02, 0x00,
                0x6d, 0x79, 0x63, 0x6f, 0x75, 0x6e, 0x74, 0x65, 0x72, 0x00,
                0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01,
                0x1c, 0x00, 0x04, 0x80, 0x0c, 0x00, 0x01, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x02, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ],
            NftablesMessageType::NewObject,
        ),
        (
            &[
                0x40, 0x00, 0x00, 0x00, 0x13, 0x0a, 0x05, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
                0x0f, 0x00, 0x01, 0x00, 0x6e, 0x66, 0x6d, 0x6f, 0x6e, 0x5f,
                0x74, 0x65, 0x73, 0x74, 0x00, 0x00, 0x0e, 0x00, 0x02, 0x00,
                0x6d, 0x79, 0x63, 0x6f, 0x75, 0x6e, 0x74, 0x65, 0x72, 0x00,
                0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01,
                0x04, 0x00, 0x04, 0x80,
            ],
            NftablesMessageType::GetObject,
        ),
        (
            &[
                0x40, 0x00, 0x00, 0x00, 0x14, 0x0a, 0x01, 0x00, 0x01, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
                0x0f, 0x00, 0x01, 0x00, 0x6e, 0x66, 0x6d, 0x6f, 0x6e, 0x5f,
                0x74, 0x65, 0x73, 0x74, 0x00, 0x00, 0x0e, 0x00, 0x02, 0x00,
                0x6d, 0x79, 0x63, 0x6f, 0x75, 0x6e, 0x74, 0x65, 0x72, 0x00,
                0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01,
                0x04, 0x00, 0x04, 0x80,
            ],
            NftablesMessageType::DeleteObject,
        ),
        (
            &[
                0x20, 0x00, 0x00, 0x00, 0x15, 0x0a, 0x01, 0x03, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x08, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01, 0x04, 0x00,
                0x04, 0x80,
            ],
            NftablesMessageType::GetObjectReset,
        ),
        (
            &[
                0x54, 0x00, 0x00, 0x00, 0x16, 0x0a, 0x01, 0x04, 0x01, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
                0x0f, 0x00, 0x01, 0x00, 0x6e, 0x66, 0x6d, 0x6f, 0x6e, 0x5f,
                0x74, 0x65, 0x73, 0x74, 0x00, 0x00, 0x07, 0x00, 0x02, 0x00,
                0x66, 0x74, 0x00, 0x00, 0x08, 0x00, 0x07, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x20, 0x00, 0x03, 0x80, 0x08, 0x00, 0x01, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x0c, 0x00, 0x03, 0x80, 0x07, 0x00, 0x01, 0x00,
                0x6c, 0x6f, 0x00, 0x00,
            ],
            NftablesMessageType::NewFlowTable,
        ),
        (
            &[
                0x2c, 0x00, 0x00, 0x00, 0x17, 0x0a, 0x05, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
                0x0f, 0x00, 0x01, 0x00, 0x6e, 0x66, 0x6d, 0x6f, 0x6e, 0x5f,
                0x74, 0x65, 0x73, 0x74, 0x00, 0x00, 0x07, 0x00, 0x02, 0x00,
                0x66, 0x74, 0x00, 0x00,
            ],
            NftablesMessageType::GetFlowTable,
        ),
        (
            &[
                0x2c, 0x00, 0x00, 0x00, 0x18, 0x0a, 0x01, 0x00, 0x01, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
                0x0f, 0x00, 0x01, 0x00, 0x6e, 0x66, 0x6d, 0x6f, 0x6e, 0x5f,
                0x74, 0x65, 0x73, 0x74, 0x00, 0x00, 0x07, 0x00, 0x02, 0x00,
                0x66, 0x74, 0x00, 0x00,
            ],
            NftablesMessageType::DeleteFlowTable,
        ),
        (
            &[
                0x24, 0x00, 0x00, 0x00, 0x19, 0x0a, 0x01, 0x03, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
                0x0f, 0x00, 0x01, 0x00, 0x6e, 0x6c, 0x6d, 0x6f, 0x6e, 0x5f,
                0x74, 0x6f, 0x64, 0x6f, 0x00, 0x00,
            ],
            NftablesMessageType::GetRuleReset,
        ),
        (
            &[
                0x24, 0x00, 0x00, 0x00, 0x1a, 0x0a, 0x01, 0x00, 0x01, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
                0x0f, 0x00, 0x01, 0x00, 0x6e, 0x6c, 0x6d, 0x6f, 0x6e, 0x5f,
                0x74, 0x6f, 0x64, 0x6f, 0x00, 0x00,
            ],
            NftablesMessageType::DestroyTable,
        ),
        (
            &[
                0x2c, 0x00, 0x00, 0x00, 0x1b, 0x0a, 0x01, 0x00, 0x01, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
                0x0f, 0x00, 0x01, 0x00, 0x6e, 0x6c, 0x6d, 0x6f, 0x6e, 0x5f,
                0x74, 0x6f, 0x64, 0x6f, 0x00, 0x00, 0x06, 0x00, 0x03, 0x00,
                0x63, 0x00, 0x00, 0x00,
            ],
            NftablesMessageType::DestroyChain,
        ),
        (
            &[
                0x38, 0x00, 0x00, 0x00, 0x1c, 0x0a, 0x01, 0x00, 0x01, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
                0x0f, 0x00, 0x01, 0x00, 0x6e, 0x6c, 0x6d, 0x6f, 0x6e, 0x5f,
                0x74, 0x6f, 0x64, 0x6f, 0x00, 0x00, 0x06, 0x00, 0x02, 0x00,
                0x63, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x03, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
            ],
            NftablesMessageType::DestroyRule,
        ),
        (
            &[
                0x2c, 0x00, 0x00, 0x00, 0x1d, 0x0a, 0x01, 0x00, 0x01, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
                0x0f, 0x00, 0x01, 0x00, 0x6e, 0x6c, 0x6d, 0x6f, 0x6e, 0x5f,
                0x74, 0x6f, 0x64, 0x6f, 0x00, 0x00, 0x06, 0x00, 0x02, 0x00,
                0x73, 0x00, 0x00, 0x00,
            ],
            NftablesMessageType::DestroySet,
        ),
        (
            &[
                0x40, 0x00, 0x00, 0x00, 0x1e, 0x0a, 0x01, 0x00, 0x01, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
                0x0f, 0x00, 0x01, 0x00, 0x6e, 0x6c, 0x6d, 0x6f, 0x6e, 0x5f,
                0x74, 0x6f, 0x64, 0x6f, 0x00, 0x00, 0x06, 0x00, 0x02, 0x00,
                0x73, 0x00, 0x00, 0x00, 0x14, 0x00, 0x03, 0x80, 0x10, 0x00,
                0x01, 0x80, 0x0c, 0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 0x00,
                0xc0, 0x00, 0x02, 0x01,
            ],
            NftablesMessageType::DestroySetElement,
        ),
        (
            &[
                0x38, 0x00, 0x00, 0x00, 0x1f, 0x0a, 0x01, 0x00, 0x01, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
                0x0f, 0x00, 0x01, 0x00, 0x6e, 0x6c, 0x6d, 0x6f, 0x6e, 0x5f,
                0x74, 0x6f, 0x64, 0x6f, 0x00, 0x00, 0x07, 0x00, 0x02, 0x00,
                0x63, 0x6f, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00,
                0x00, 0x01, 0x04, 0x00, 0x04, 0x80,
            ],
            NftablesMessageType::DestroyObject,
        ),
        (
            &[
                0x2c, 0x00, 0x00, 0x00, 0x20, 0x0a, 0x01, 0x00, 0x01, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
                0x0f, 0x00, 0x01, 0x00, 0x6e, 0x6c, 0x6d, 0x6f, 0x6e, 0x5f,
                0x74, 0x6f, 0x64, 0x6f, 0x00, 0x00, 0x07, 0x00, 0x02, 0x00,
                0x66, 0x74, 0x00, 0x00,
            ],
            NftablesMessageType::DestroyFlowTable,
        ),
        (
            &[
                0x40, 0x00, 0x00, 0x00, 0x21, 0x0a, 0x05, 0x00, 0x01, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
                0x06, 0x00, 0x02, 0x00, 0x73, 0x00, 0x00, 0x00, 0x0f, 0x00,
                0x01, 0x00, 0x6e, 0x6c, 0x6d, 0x6f, 0x6e, 0x5f, 0x74, 0x6f,
                0x64, 0x6f, 0x00, 0x00, 0x14, 0x00, 0x03, 0x80, 0x10, 0x00,
                0x01, 0x80, 0x0c, 0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 0x00,
                0xc0, 0x00, 0x02, 0x01,
            ],
            NftablesMessageType::GetSetElementReset,
        ),
        (
            &[
                0xa0, 0x00, 0x00, 0x00, 0x11, 0x0a, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
                0x08, 0x00, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x02, 0x08, 0x00,
                0x04, 0x00, 0x00, 0x00, 0x00, 0x03, 0x08, 0x00, 0x06, 0x00,
                0x6f, 0x3c, 0x01, 0xc3, 0x0b, 0x00, 0x02, 0x00, 0x6f, 0x75,
                0x74, 0x70, 0x75, 0x74, 0x00, 0x00, 0x0f, 0x00, 0x01, 0x00,
                0x6e, 0x66, 0x6d, 0x6f, 0x6e, 0x5f, 0x74, 0x65, 0x73, 0x74,
                0x00, 0x00, 0x0c, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x02, 0x0c, 0x00, 0x05, 0x00, 0x08, 0x00,
                0x01, 0x00, 0xff, 0xff, 0xff, 0xff, 0x08, 0x00, 0x0c, 0x00,
                0x00, 0x00, 0x00, 0x01, 0x06, 0x00, 0x0d, 0x00, 0x03, 0x04,
                0x00, 0x00, 0x18, 0x00, 0x08, 0x00, 0x45, 0x00, 0x00, 0x54,
                0x7b, 0xfa, 0x40, 0x00, 0x40, 0x01, 0xc0, 0xac, 0x7f, 0x00,
                0x00, 0x01, 0x7f, 0x00, 0x00, 0x01, 0x18, 0x00, 0x09, 0x00,
                0x08, 0x00, 0xfc, 0xf6, 0x72, 0x86, 0x00, 0x01, 0x52, 0xcf,
                0x24, 0x6b, 0x00, 0x00, 0x00, 0x00, 0x49, 0x74, 0x09, 0x00,
            ],
            NftablesMessageType::Trace,
        ),
    ];

    for (raw, expected_type) in nft_messages {
        let parsed = assert_nlmon_round_trip(raw);
        assert_eq!(parsed.subsystem(), NfSubsystem::Nftables);

        let expected = match expected_type {
            NftablesMessageType::NewFlowTable => {
                let mut message = NfFlowTableMessage::default();
                message.attributes = NfNlaList::with_raw_kinds(
                    vec![
                        NfFlowTableAttribute::Table("nfmon_test".to_string()),
                        NfFlowTableAttribute::Name("ft".to_string()),
                        NfFlowTableAttribute::Flags(NfFlowTableFlags::empty()),
                        NfFlowTableAttribute::Hook(
                            NfNlaList::with_raw_kinds(
                                vec![
                                    NfFlowTableHook::Number(
                                        NfDevHookNumber::Ingress,
                                    ),
                                    NfFlowTableHook::Priority(0),
                                    NfFlowTableHook::Devices(
                                        NfNlaList::with_raw_kinds(
                                            vec![NfDeviceAttribute::Name(
                                                "lo".to_string(),
                                            )],
                                            vec![1],
                                        )
                                        .unwrap(),
                                    ),
                                ],
                                vec![1, 2, 0x8003],
                            )
                            .unwrap(),
                        ),
                    ],
                    vec![1, 2, 7, 0x8003],
                )
                .unwrap();
                NftablesMessage::NewFlowTable(message)
            }
            NftablesMessageType::GetFlowTable => {
                let mut message = NfFlowTableMessage::default();
                message.attributes = vec![
                    NfFlowTableAttribute::Table("nfmon_test".to_string()),
                    NfFlowTableAttribute::Name("ft".to_string()),
                ]
                .into();
                NftablesMessage::GetFlowTable(message)
            }
            NftablesMessageType::DeleteFlowTable => {
                let mut message = NfFlowTableMessage::default();
                message.attributes = vec![
                    NfFlowTableAttribute::Table("nfmon_test".to_string()),
                    NfFlowTableAttribute::Name("ft".to_string()),
                ]
                .into();
                NftablesMessage::DeleteFlowTable(message)
            }
            NftablesMessageType::DestroyFlowTable => {
                let mut message = NfFlowTableMessage::default();
                message.attributes = vec![
                    NfFlowTableAttribute::Table("nlmon_todo".to_string()),
                    NfFlowTableAttribute::Name("ft".to_string()),
                ]
                .into();
                NftablesMessage::DestroyFlowTable(message)
            }
            NftablesMessageType::GetRuleReset => {
                let mut message = NfRuleMessage::default();
                message.attributes =
                    vec![NfRuleAttribute::Table("nlmon_todo".to_string())]
                        .into();
                NftablesMessage::GetRuleReset(message)
            }
            NftablesMessageType::DestroyTable => {
                let mut message = NfTableMessage::default();
                message.attributes =
                    vec![NfTableAttribute::Name("nlmon_todo".to_string())]
                        .into();
                NftablesMessage::DestroyTable(message)
            }
            NftablesMessageType::DestroyChain => {
                let mut message = NfChainMessage::default();
                message.attributes = vec![
                    NfChainAttribute::Table("nlmon_todo".to_string()),
                    NfChainAttribute::Name("c".to_string()),
                ]
                .into();
                NftablesMessage::DestroyChain(message)
            }
            NftablesMessageType::DestroyRule => {
                let mut message = NfRuleMessage::default();
                message.attributes = vec![
                    NfRuleAttribute::Table("nlmon_todo".to_string()),
                    NfRuleAttribute::Chain("c".to_string()),
                    NfRuleAttribute::Handle(1),
                ]
                .into();
                NftablesMessage::DestroyRule(message)
            }
            NftablesMessageType::DestroySet => {
                let mut message = NfSetMessage::default();
                message.attributes = vec![
                    NfSetAttribute::Table("nlmon_todo".to_string()),
                    NfSetAttribute::Name("s".to_string()),
                ]
                .into();
                NftablesMessage::DestroySet(message)
            }
            NftablesMessageType::DestroySetElement => {
                let mut message = NfSetElementMessage::default();
                message.attributes = NfNlaList::with_raw_kinds(
                    vec![
                        NfSetElementList::Table("nlmon_todo".to_string()),
                        NfSetElementList::Set("s".to_string()),
                        NfSetElementList::Elements(
                            NfNlaList::with_raw_kinds(
                                vec![NfListAttribute::Element {
                                    kind: 1,
                                    attributes: NfNlaList::with_raw_kinds(
                                        vec![NfSetElementAttribute::Key(
                                            NfDataAttribute::Value(vec![
                                                192, 0, 2, 1,
                                            ])
                                            .into(),
                                        )],
                                        vec![0x8001],
                                    )
                                    .unwrap(),
                                }],
                                vec![0x8001],
                            )
                            .unwrap(),
                        ),
                    ],
                    vec![1, 2, 0x8003],
                )
                .unwrap();
                NftablesMessage::DestroySetElement(message)
            }
            NftablesMessageType::GetSetElementReset => {
                let mut message = NfSetElementMessage::default();
                message.attributes = NfNlaList::with_raw_kinds(
                    vec![
                        NfSetElementList::Set("s".to_string()),
                        NfSetElementList::Table("nlmon_todo".to_string()),
                        NfSetElementList::Elements(
                            NfNlaList::with_raw_kinds(
                                vec![NfListAttribute::Element {
                                    kind: 1,
                                    attributes: NfNlaList::with_raw_kinds(
                                        vec![NfSetElementAttribute::Key(
                                            NfDataAttribute::Value(vec![
                                                192, 0, 2, 1,
                                            ])
                                            .into(),
                                        )],
                                        vec![0x8001],
                                    )
                                    .unwrap(),
                                }],
                                vec![0x8001],
                            )
                            .unwrap(),
                        ),
                    ],
                    vec![2, 1, 0x8003],
                )
                .unwrap();
                NftablesMessage::GetSetElementReset(message)
            }
            NftablesMessageType::NewObject => {
                let mut message = NfObjectMessage::default();
                message.attributes = NfNlaList::with_raw_kinds(
                    vec![
                        NfObjectAttribute::Table("nfmon_test".to_string()),
                        NfObjectAttribute::Name("mycounter".to_string()),
                        NfObjectAttribute::Type(NfObjectType::Counter),
                        NfObjectAttribute::Data(NfObjectData::Counter(
                            vec![
                                NfCounterAttribute::Bytes(0),
                                NfCounterAttribute::Packets(0),
                            ]
                            .into(),
                        )),
                    ],
                    vec![1, 2, 3, 0x8004],
                )
                .unwrap();
                NftablesMessage::NewObject(message)
            }
            NftablesMessageType::GetObject => {
                let mut message = NfObjectMessage::default();
                message.attributes = NfNlaList::with_raw_kinds(
                    vec![
                        NfObjectAttribute::Table("nfmon_test".to_string()),
                        NfObjectAttribute::Name("mycounter".to_string()),
                        NfObjectAttribute::Type(NfObjectType::Counter),
                        NfObjectAttribute::Data(NfObjectData::Counter(
                            vec![].into(),
                        )),
                    ],
                    vec![1, 2, 3, 0x8004],
                )
                .unwrap();
                NftablesMessage::GetObject(message)
            }
            NftablesMessageType::DeleteObject => {
                let mut message = NfObjectMessage::default();
                message.attributes = NfNlaList::with_raw_kinds(
                    vec![
                        NfObjectAttribute::Table("nfmon_test".to_string()),
                        NfObjectAttribute::Name("mycounter".to_string()),
                        NfObjectAttribute::Type(NfObjectType::Counter),
                        NfObjectAttribute::Data(NfObjectData::Counter(
                            vec![].into(),
                        )),
                    ],
                    vec![1, 2, 3, 0x8004],
                )
                .unwrap();
                NftablesMessage::DeleteObject(message)
            }
            NftablesMessageType::GetObjectReset => {
                let mut message = NfObjectMessage::default();
                message.attributes = NfNlaList::with_raw_kinds(
                    vec![
                        NfObjectAttribute::Type(NfObjectType::Counter),
                        NfObjectAttribute::Data(NfObjectData::Counter(
                            vec![].into(),
                        )),
                    ],
                    vec![3, 0x8004],
                )
                .unwrap();
                NftablesMessage::GetObjectReset(message)
            }
            NftablesMessageType::DestroyObject => {
                let mut message = NfObjectMessage::default();
                message.attributes = NfNlaList::with_raw_kinds(
                    vec![
                        NfObjectAttribute::Table("nlmon_todo".to_string()),
                        NfObjectAttribute::Name("co".to_string()),
                        NfObjectAttribute::Type(NfObjectType::Counter),
                        NfObjectAttribute::Data(NfObjectData::Counter(
                            vec![].into(),
                        )),
                    ],
                    vec![1, 2, 3, 0x8004],
                )
                .unwrap();
                NftablesMessage::DestroyObject(message)
            }
            NftablesMessageType::Trace => {
                let mut message = NfTraceMessage::default();
                message.attributes = NfNlaList::with_raw_kinds(
                    vec![
                        NfTraceAttribute::NfProto(2),
                        NfTraceAttribute::Type(NfTraceType::Rule),
                        NfTraceAttribute::Id(0x6f3c_01c3),
                        NfTraceAttribute::Chain("output".to_string()),
                        NfTraceAttribute::Table("nfmon_test".to_string()),
                        NfTraceAttribute::RuleHandle(2),
                        NfTraceAttribute::Verdict(
                            vec![NfVerdictAttribute::Code(NfVerdict::Continue)]
                                .into(),
                        ),
                        NfTraceAttribute::Oif(1),
                        NfTraceAttribute::OifType(772),
                        NfTraceAttribute::NetworkHeader(vec![
                            0x45, 0x00, 0x00, 0x54, 0x7b, 0xfa, 0x40, 0x00,
                            0x40, 0x01, 0xc0, 0xac, 0x7f, 0x00, 0x00, 0x01,
                            0x7f, 0x00, 0x00, 0x01,
                        ]),
                        NfTraceAttribute::TransportHeader(vec![
                            0x08, 0x00, 0xfc, 0xf6, 0x72, 0x86, 0x00, 0x01,
                            0x52, 0xcf, 0x24, 0x6b, 0x00, 0x00, 0x00, 0x00,
                            0x49, 0x74, 0x09, 0x00,
                        ]),
                    ],
                    vec![15, 4, 6, 2, 1, 3, 5, 12, 13, 8, 9],
                )
                .unwrap();
                NftablesMessage::Trace(message)
            }
            expected_type => NftablesMessage::Other(NfDefaultMessage::new(
                u8::from(expected_type),
                raw[20..].to_vec(),
            )),
        };
        assert_eq!(parsed.inner, NfMessageInner::Nftables(expected));
    }
}
