// SPDX-License-Identifier: MIT

const NFT_OBJECT_UNSPEC: u32 = 0;
const NFT_OBJECT_COUNTER: u32 = 1;
const NFT_OBJECT_QUOTA: u32 = 2;
const NFT_OBJECT_CT_HELPER: u32 = 3;
const NFT_OBJECT_LIMIT: u32 = 4;
const NFT_OBJECT_CONNLIMIT: u32 = 5;
const NFT_OBJECT_TUNNEL: u32 = 6;
const NFT_OBJECT_CT_TIMEOUT: u32 = 7;
const NFT_OBJECT_SECMARK: u32 = 8;
const NFT_OBJECT_CT_EXPECT: u32 = 9;
const NFT_OBJECT_SYNPROXY: u32 = 10;

/// Stateful object type used by an nftables set (`NFT_OBJECT_*`).
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfObjectType {
    /// Unspecified object type (`NFT_OBJECT_UNSPEC`).
    Unspecified,
    /// Counter object (`NFT_OBJECT_COUNTER`).
    Counter,
    /// Quota object (`NFT_OBJECT_QUOTA`).
    Quota,
    /// Connection tracking helper object (`NFT_OBJECT_CT_HELPER`).
    CtHelper,
    /// Limit object (`NFT_OBJECT_LIMIT`).
    Limit,
    /// Connection limit object (`NFT_OBJECT_CONNLIMIT`).
    ConnLimit,
    /// Tunnel object (`NFT_OBJECT_TUNNEL`).
    Tunnel,
    /// Connection tracking timeout object (`NFT_OBJECT_CT_TIMEOUT`).
    CtTimeout,
    /// Security mark object (`NFT_OBJECT_SECMARK`).
    Secmark,
    /// Connection tracking expectation object (`NFT_OBJECT_CT_EXPECT`).
    CtExpect,
    /// SYN proxy object (`NFT_OBJECT_SYNPROXY`).
    Synproxy,
    /// Unknown or unsupported object type.
    Other(u32),
}

impl From<NfObjectType> for u32 {
    fn from(object_type: NfObjectType) -> Self {
        match object_type {
            NfObjectType::Unspecified => NFT_OBJECT_UNSPEC,
            NfObjectType::Counter => NFT_OBJECT_COUNTER,
            NfObjectType::Quota => NFT_OBJECT_QUOTA,
            NfObjectType::CtHelper => NFT_OBJECT_CT_HELPER,
            NfObjectType::Limit => NFT_OBJECT_LIMIT,
            NfObjectType::ConnLimit => NFT_OBJECT_CONNLIMIT,
            NfObjectType::Tunnel => NFT_OBJECT_TUNNEL,
            NfObjectType::CtTimeout => NFT_OBJECT_CT_TIMEOUT,
            NfObjectType::Secmark => NFT_OBJECT_SECMARK,
            NfObjectType::CtExpect => NFT_OBJECT_CT_EXPECT,
            NfObjectType::Synproxy => NFT_OBJECT_SYNPROXY,
            NfObjectType::Other(object_type) => object_type,
        }
    }
}

impl From<u32> for NfObjectType {
    fn from(object_type: u32) -> Self {
        match object_type {
            NFT_OBJECT_UNSPEC => Self::Unspecified,
            NFT_OBJECT_COUNTER => Self::Counter,
            NFT_OBJECT_QUOTA => Self::Quota,
            NFT_OBJECT_CT_HELPER => Self::CtHelper,
            NFT_OBJECT_LIMIT => Self::Limit,
            NFT_OBJECT_CONNLIMIT => Self::ConnLimit,
            NFT_OBJECT_TUNNEL => Self::Tunnel,
            NFT_OBJECT_CT_TIMEOUT => Self::CtTimeout,
            NFT_OBJECT_SECMARK => Self::Secmark,
            NFT_OBJECT_CT_EXPECT => Self::CtExpect,
            NFT_OBJECT_SYNPROXY => Self::Synproxy,
            object_type => Self::Other(object_type),
        }
    }
}
