// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use crate::nftables::chain::NfDeviceAttribute;
use crate::nlas::validate_empty_payload;
use netlink_packet_core::{append_bytes, EncodeError};
use netlink_packet_core::{
    append_u32_be, parse_string, parse_u32_be, DecodeError, DefaultNla,
    Emitable, ErrorContext as _, Nla, NlaBuffer, NlasIterator, Parseable,
    ParseableParametrized, NLA_F_NESTED,
};

const NF_INET_PRE_ROUTING: u32 = 0;
const NF_INET_LOCAL_IN: u32 = 1;
const NF_INET_FORWARD: u32 = 2;
const NF_INET_LOCAL_OUT: u32 = 3;
const NF_INET_POST_ROUTING: u32 = 4;
const NF_INET_INGRESS: u32 = 5;

/// Netfilter IPv4/IPv6 hook number (`NF_INET_*`).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum NfInetHookNumber {
    /// Prerouting hook (`NF_INET_PRE_ROUTING`).
    PreRouting,
    /// Local input hook (`NF_INET_LOCAL_IN`).
    LocalIn,
    /// Forward hook (`NF_INET_FORWARD`).
    Forward,
    /// Local output hook (`NF_INET_LOCAL_OUT`).
    LocalOut,
    /// Postrouting hook (`NF_INET_POST_ROUTING`).
    PostRouting,
    /// Ingress hook (`NF_INET_INGRESS`).
    Ingress,
    /// Unknown or unsupported hook number.
    Other(u32),
}

impl From<NfInetHookNumber> for u32 {
    fn from(inet_nr: NfInetHookNumber) -> Self {
        match inet_nr {
            NfInetHookNumber::PreRouting => NF_INET_PRE_ROUTING,
            NfInetHookNumber::LocalIn => NF_INET_LOCAL_IN,
            NfInetHookNumber::Forward => NF_INET_FORWARD,
            NfInetHookNumber::LocalOut => NF_INET_LOCAL_OUT,
            NfInetHookNumber::PostRouting => NF_INET_POST_ROUTING,
            NfInetHookNumber::Ingress => NF_INET_INGRESS,
            NfInetHookNumber::Other(nr) => nr,
        }
    }
}

impl From<u32> for NfInetHookNumber {
    fn from(value: u32) -> Self {
        match value {
            NF_INET_PRE_ROUTING => NfInetHookNumber::PreRouting,
            NF_INET_LOCAL_IN => NfInetHookNumber::LocalIn,
            NF_INET_FORWARD => NfInetHookNumber::Forward,
            NF_INET_LOCAL_OUT => NfInetHookNumber::LocalOut,
            NF_INET_POST_ROUTING => NfInetHookNumber::PostRouting,
            NF_INET_INGRESS => NfInetHookNumber::Ingress,
            _ => NfInetHookNumber::Other(value),
        }
    }
}

const NF_NETDEV_INGRESS: u32 = 0;
const NF_NETDEV_EGRESS: u32 = 1;

/// Netdevice hook number (`NF_NETDEV_*`).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum NfDevHookNumber {
    /// Ingress hook (`NF_NETDEV_INGRESS`).
    Ingress,
    /// Egress hook (`NF_NETDEV_EGRESS`).
    Egress,
    /// Unknown or unsupported hook number.
    Other(u32),
}

impl From<NfDevHookNumber> for u32 {
    fn from(dev_nr: NfDevHookNumber) -> Self {
        match dev_nr {
            NfDevHookNumber::Ingress => NF_NETDEV_INGRESS,
            NfDevHookNumber::Egress => NF_NETDEV_EGRESS,
            NfDevHookNumber::Other(nr) => nr,
        }
    }
}

impl From<u32> for NfDevHookNumber {
    fn from(value: u32) -> Self {
        match value {
            NF_NETDEV_INGRESS => NfDevHookNumber::Ingress,
            NF_NETDEV_EGRESS => NfDevHookNumber::Egress,
            _ => NfDevHookNumber::Other(value),
        }
    }
}

const NF_BR_PRE_ROUTING: u32 = 0;
const NF_BR_LOCAL_IN: u32 = 1;
const NF_BR_FORWARD: u32 = 2;
const NF_BR_LOCAL_OUT: u32 = 3;
const NF_BR_POST_ROUTING: u32 = 4;
const NF_BR_BROUTING: u32 = 5;

/// Bridge family hook number (`NF_BR_*`).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum NfBridgeHookNumber {
    /// Prerouting hook (`NF_BR_PRE_ROUTING`).
    PreRouting,
    /// Local input hook (`NF_BR_LOCAL_IN`).
    LocalIn,
    /// Forward hook (`NF_BR_FORWARD`).
    Forward,
    /// Local output hook (`NF_BR_LOCAL_OUT`).
    LocalOut,
    /// Postrouting hook (`NF_BR_POST_ROUTING`).
    PostRouting,
    /// Bridged routing hook (`NF_BR_BROUTING`).
    Brouting,
    /// Unknown or unsupported hook number.
    Other(u32),
}

impl From<NfBridgeHookNumber> for u32 {
    fn from(hook_nr: NfBridgeHookNumber) -> Self {
        match hook_nr {
            NfBridgeHookNumber::PreRouting => NF_BR_PRE_ROUTING,
            NfBridgeHookNumber::LocalIn => NF_BR_LOCAL_IN,
            NfBridgeHookNumber::Forward => NF_BR_FORWARD,
            NfBridgeHookNumber::LocalOut => NF_BR_LOCAL_OUT,
            NfBridgeHookNumber::PostRouting => NF_BR_POST_ROUTING,
            NfBridgeHookNumber::Brouting => NF_BR_BROUTING,
            NfBridgeHookNumber::Other(nr) => nr,
        }
    }
}

impl From<u32> for NfBridgeHookNumber {
    fn from(value: u32) -> Self {
        match value {
            NF_BR_PRE_ROUTING => Self::PreRouting,
            NF_BR_LOCAL_IN => Self::LocalIn,
            NF_BR_FORWARD => Self::Forward,
            NF_BR_LOCAL_OUT => Self::LocalOut,
            NF_BR_POST_ROUTING => Self::PostRouting,
            NF_BR_BROUTING => Self::Brouting,
            _ => Self::Other(value),
        }
    }
}

const NF_ARP_IN: u32 = 0;
const NF_ARP_OUT: u32 = 1;
const NF_ARP_FORWARD: u32 = 2;

/// ARP family hook number (`NF_ARP_*`).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum NfArpHookNumber {
    /// Input hook (`NF_ARP_IN`).
    In,
    /// Output hook (`NF_ARP_OUT`).
    Out,
    /// Forward hook (`NF_ARP_FORWARD`).
    Forward,
    /// Unknown or unsupported hook number.
    Other(u32),
}

impl From<NfArpHookNumber> for u32 {
    fn from(hook_nr: NfArpHookNumber) -> Self {
        match hook_nr {
            NfArpHookNumber::In => NF_ARP_IN,
            NfArpHookNumber::Out => NF_ARP_OUT,
            NfArpHookNumber::Forward => NF_ARP_FORWARD,
            NfArpHookNumber::Other(nr) => nr,
        }
    }
}

impl From<u32> for NfArpHookNumber {
    fn from(value: u32) -> Self {
        match value {
            NF_ARP_IN => Self::In,
            NF_ARP_OUT => Self::Out,
            NF_ARP_FORWARD => Self::Forward,
            _ => Self::Other(value),
        }
    }
}

/// Chain hook number, interpreted for the chain family.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum NfHookNumber {
    /// Inet-family hook number.
    Inet(NfInetHookNumber),
    /// Netdevice-family hook number.
    Dev(NfDevHookNumber),
    /// Bridge-family hook number.
    Bridge(NfBridgeHookNumber),
    /// ARP-family hook number.
    Arp(NfArpHookNumber),
    /// Unknown or unsupported hook number.
    Other(u32),
}

impl From<NfInetHookNumber> for NfHookNumber {
    fn from(inet_nr: NfInetHookNumber) -> Self {
        Self::Inet(inet_nr)
    }
}

impl From<NfDevHookNumber> for NfHookNumber {
    fn from(dev_nr: NfDevHookNumber) -> Self {
        Self::Dev(dev_nr)
    }
}

impl From<NfBridgeHookNumber> for NfHookNumber {
    fn from(bridge_nr: NfBridgeHookNumber) -> Self {
        Self::Bridge(bridge_nr)
    }
}

impl From<NfArpHookNumber> for NfHookNumber {
    fn from(arp_nr: NfArpHookNumber) -> Self {
        Self::Arp(arp_nr)
    }
}

#[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub(crate) enum HookType {
    /// Interpret the hook number as `enum nf_inet_hooks`.
    #[default]
    Inet,
    /// Interpret the hook number as `enum nf_dev_hooks`.
    Dev,
    /// Interpret the hook number as bridge hook constants.
    Bridge,
    /// Interpret the hook number as `enum nf_arp_hooks`.
    Arp,
    /// Use netdev hooks for numbers 0 and 1 and inet hooks otherwise.
    InetOrDev,
    /// Infer the hook type from the presence of device attributes.
    Infer,
}

impl From<NfHookNumber> for u32 {
    fn from(hook_nr: NfHookNumber) -> Self {
        match hook_nr {
            NfHookNumber::Inet(inet_nr) => inet_nr.into(),
            NfHookNumber::Dev(dev_nr) => dev_nr.into(),
            NfHookNumber::Bridge(bridge_nr) => bridge_nr.into(),
            NfHookNumber::Arp(arp_nr) => arp_nr.into(),
            NfHookNumber::Other(nr) => nr,
        }
    }
}

const NFTA_HOOK_UNSPEC: u16 = 0;
const NFTA_HOOK_HOOKNUM: u16 = 1;
const NFTA_HOOK_PRIORITY: u16 = 2;
pub(crate) const NFTA_HOOK_DEV: u16 = 3;
pub(crate) const NFTA_HOOK_DEVS: u16 = 4;

/// Base chain hook specification attribute (`NFTA_HOOK_*`).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum NfHook {
    /// Unspecified attribute (`NFTA_HOOK_UNSPEC`).
    Unspecified,
    /// Hook number (`NFTA_HOOK_HOOKNUM`).
    Number(NfHookNumber),
    /// Hook priority (`NFTA_HOOK_PRIORITY`).
    Priority(i32),
    /// Single netdevice name (`NFTA_HOOK_DEV`).
    NetDeviceName(String),
    /// List of netdevice selectors (`NFTA_HOOK_DEVS`).
    NetDevices(Vec<NfDeviceAttribute>),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfHook {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_HOOK_UNSPEC,
            Self::Number(_) => NFTA_HOOK_HOOKNUM,
            Self::Priority(_) => NFTA_HOOK_PRIORITY,
            Self::NetDeviceName(_) => NFTA_HOOK_DEV,
            Self::NetDevices(_) => NFTA_HOOK_DEVS | NLA_F_NESTED,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Number(value) => append_u32_be(out, (*value).into()),
            Self::Priority(value) => append_u32_be(out, *value as u32),
            Self::NetDeviceName(string) => {
                append_bytes(out, string.as_bytes());
                out.push(0);
            }
            Self::NetDevices(attrs) => attrs.as_slice().emit_nested(out)?,
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }

    fn is_nested(&self) -> bool {
        matches!(self, Self::NetDevices(_)) || (self.kind() & NLA_F_NESTED) != 0
    }
}

impl<'a> ParseableParametrized<NlaBuffer<'a>, HookType> for NfHook {
    fn parse_with_param(
        buf: &NlaBuffer<'a>,
        hook_type: HookType,
    ) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_HOOK_UNSPEC => {
                validate_empty_payload(payload, "NFTA_HOOK_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_HOOK_HOOKNUM => {
                let nr = parse_u32_be(payload)
                    .context("invalid NFTA_HOOK_HOOKNUM value")?;

                match hook_type {
                    HookType::Inet | HookType::Infer => {
                        Self::Number(NfHookNumber::Inet(nr.into()))
                    }
                    HookType::Dev => Self::Number(NfHookNumber::Dev(nr.into())),
                    HookType::Bridge => {
                        Self::Number(NfHookNumber::Bridge(nr.into()))
                    }
                    HookType::Arp => Self::Number(NfHookNumber::Arp(nr.into())),
                    HookType::InetOrDev => {
                        if nr <= NF_NETDEV_EGRESS {
                            Self::Number(NfHookNumber::Dev(nr.into()))
                        } else {
                            Self::Number(NfHookNumber::Inet(nr.into()))
                        }
                    }
                }
            }
            NFTA_HOOK_PRIORITY => Self::Priority(
                parse_u32_be(payload)
                    .context("invalid NFTA_HOOK_PRIORITY value")?
                    as i32,
            ),
            NFTA_HOOK_DEV => Self::NetDeviceName(
                parse_string(payload).context("invalid NFTA_HOOK_DEV value")?,
            ),
            NFTA_HOOK_DEVS => {
                let mut attributes = vec![];
                for nla in NlasIterator::new(payload)? {
                    attributes.push(
                        NfDeviceAttribute::parse(&nla)
                            .context("invalid NFTA_HOOK_DEVS value")?,
                    );
                }
                Self::NetDevices(attributes)
            }
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unspecified_hook_attribute_requires_empty_payload() {
        let raw = [4, 0, 0, 0];
        let buf = NlaBuffer::new(&raw).unwrap();
        let parsed = NfHook::parse_with_param(&buf, HookType::Infer).unwrap();
        let mut emitted = Vec::new();
        parsed.emit(&mut emitted).unwrap();
        assert_eq!(emitted, raw);

        let raw = [8, 0, 0, 0, 0xaa, 0, 0, 0];
        let buf = NlaBuffer::new(&raw).unwrap();
        assert!(NfHook::parse_with_param(&buf, HookType::Infer)
            .unwrap_err()
            .is_invalid_length());
    }
}
