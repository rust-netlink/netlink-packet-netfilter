// SPDX-License-Identifier: MIT

// Defined in Linux kernel: include/uapi/linux/netfilter/nf_tables.h
const NFT_SET_POL_PERFORMANCE: u32 = 0;
const NFT_SET_POL_MEMORY: u32 = 1;

/// Selection policy for an nftables set (`enum nft_set_policies`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfSetPolicy {
    /// Prefer high performance over low memory use
    /// (`NFT_SET_POL_PERFORMANCE`).
    Performance,
    /// Prefer low memory use over high performance (`NFT_SET_POL_MEMORY`).
    Memory,
    /// Unknown or unsupported set policy.
    Other(u32),
}

impl From<u32> for NfSetPolicy {
    fn from(policy: u32) -> Self {
        match policy {
            NFT_SET_POL_PERFORMANCE => Self::Performance,
            NFT_SET_POL_MEMORY => Self::Memory,
            policy => Self::Other(policy),
        }
    }
}

impl From<NfSetPolicy> for u32 {
    fn from(policy: NfSetPolicy) -> Self {
        match policy {
            NfSetPolicy::Performance => NFT_SET_POL_PERFORMANCE,
            NfSetPolicy::Memory => NFT_SET_POL_MEMORY,
            NfSetPolicy::Other(policy) => policy,
        }
    }
}
