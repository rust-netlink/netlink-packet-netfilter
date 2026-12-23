// SPDX-License-Identifier: MIT

const NFT_TRACETYPE_UNSPEC: u32 = 0;
const NFT_TRACETYPE_POLICY: u32 = 1;
const NFT_TRACETYPE_RETURN: u32 = 2;
const NFT_TRACETYPE_RULE: u32 = 3;

/// nftables trace event type (`NFT_TRACETYPE_*`).
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfTraceType {
    /// Unspecified trace type (`NFT_TRACETYPE_UNSPEC`).
    Unspecified,
    /// Policy decision (`NFT_TRACETYPE_POLICY`).
    Policy,
    /// Return from a chain (`NFT_TRACETYPE_RETURN`).
    Return,
    /// Rule evaluation (`NFT_TRACETYPE_RULE`).
    Rule,
    /// Unknown or unsupported trace type.
    Other(u32),
}

impl From<u32> for NfTraceType {
    fn from(value: u32) -> Self {
        match value {
            NFT_TRACETYPE_UNSPEC => Self::Unspecified,
            NFT_TRACETYPE_POLICY => Self::Policy,
            NFT_TRACETYPE_RETURN => Self::Return,
            NFT_TRACETYPE_RULE => Self::Rule,
            value => Self::Other(value),
        }
    }
}

impl From<NfTraceType> for u32 {
    fn from(value: NfTraceType) -> Self {
        match value {
            NfTraceType::Unspecified => NFT_TRACETYPE_UNSPEC,
            NfTraceType::Policy => NFT_TRACETYPE_POLICY,
            NfTraceType::Return => NFT_TRACETYPE_RETURN,
            NfTraceType::Rule => NFT_TRACETYPE_RULE,
            NfTraceType::Other(value) => value,
        }
    }
}
