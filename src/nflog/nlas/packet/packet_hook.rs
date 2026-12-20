// SPDX-License-Identifier: MIT

use netlink_packet_core::{EncodeError, EncodeErrorKind};

use crate::nftables::{
    NfArpHookNumber, NfBridgeHookNumber, NfDevHookNumber, NfInetHookNumber,
};
use crate::NfProtoFamily;

/// Netfilter hook number in an NFLOG packet header.
///
/// Interpretation depends on `nfgenmsg.nfgen_family` from the NFLOG message.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfPacketHook {
    /// IPv4, IPv6, or inet hook number.
    Inet(NfInetHookNumber),
    /// Netdevice hook number.
    Dev(NfDevHookNumber),
    /// Bridge family hook number.
    Bridge(NfBridgeHookNumber),
    /// ARP family hook number.
    Arp(NfArpHookNumber),
    /// Unknown hook for this family.
    Other(u8),
}

impl NfPacketHook {
    /// Interpret a wire hook value using the packet family.
    pub fn from_family(value: u8, family: NfProtoFamily) -> Self {
        match family {
            NfProtoFamily::Inet | NfProtoFamily::Ipv4 | NfProtoFamily::Ipv6 => {
                Self::Inet((value as u32).into())
            }
            NfProtoFamily::NetDev => Self::Dev((value as u32).into()),
            NfProtoFamily::Bridge => Self::Bridge((value as u32).into()),
            NfProtoFamily::ARP => Self::Arp((value as u32).into()),
            NfProtoFamily::Unspec
            | NfProtoFamily::Decnet
            | NfProtoFamily::Other(_) => Self::Other(value),
        }
    }
}

impl From<NfInetHookNumber> for NfPacketHook {
    fn from(hook: NfInetHookNumber) -> Self {
        Self::Inet(hook)
    }
}

impl From<NfDevHookNumber> for NfPacketHook {
    fn from(hook: NfDevHookNumber) -> Self {
        Self::Dev(hook)
    }
}

impl From<NfBridgeHookNumber> for NfPacketHook {
    fn from(hook: NfBridgeHookNumber) -> Self {
        Self::Bridge(hook)
    }
}

impl From<NfArpHookNumber> for NfPacketHook {
    fn from(hook: NfArpHookNumber) -> Self {
        Self::Arp(hook)
    }
}

impl From<u8> for NfPacketHook {
    fn from(value: u8) -> Self {
        Self::Other(value)
    }
}

impl TryFrom<NfPacketHook> for u8 {
    type Error = EncodeError;

    fn try_from(hook: NfPacketHook) -> Result<Self, Self::Error> {
        let value = match hook {
            NfPacketHook::Inet(hook) => u32::from(hook),
            NfPacketHook::Dev(hook) => u32::from(hook),
            NfPacketHook::Bridge(hook) => u32::from(hook),
            NfPacketHook::Arp(hook) => u32::from(hook),
            NfPacketHook::Other(value) => return Ok(value),
        };
        u8::try_from(value).map_err(|_| {
            EncodeError::new(
                EncodeErrorKind::InvalidValue,
                format!("NFLOG hook number {value} does not fit in u8"),
            )
        })
    }
}
