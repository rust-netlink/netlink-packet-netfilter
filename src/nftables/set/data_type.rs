// SPDX-License-Identifier: MIT

const NFT_DATA_VERDICT: u32 = 0xffff_ff00;
const NFT_DATA_RESERVED_MASK: u32 = 0xffff_ff00;

/// nftables set key or data type (`enum nft_data_types`).
///
/// The kernel reserves values `0xffffff00..=0xffffffff`. Values outside that
/// reserved range are userspace-defined type IDs and are all equivalent to
/// `NFT_DATA_VALUE`. `Other` preserves reserved values that this crate does
/// not otherwise recognize.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfDataType {
    /// Userspace-defined value type ID (`NFT_DATA_VALUE` semantics).
    Value(u32),
    /// Verdict type (`NFT_DATA_VERDICT`).
    Verdict,
    /// Unknown reserved type.
    Other(u32),
}

impl From<NfDataType> for u32 {
    fn from(data_type: NfDataType) -> Self {
        match data_type {
            NfDataType::Value(value) => value,
            NfDataType::Verdict => NFT_DATA_VERDICT,
            NfDataType::Other(value) => value,
        }
    }
}

impl From<u32> for NfDataType {
    fn from(value: u32) -> Self {
        if value == NFT_DATA_VERDICT {
            Self::Verdict
        } else if value & NFT_DATA_RESERVED_MASK == NFT_DATA_RESERVED_MASK {
            Self::Other(value)
        } else {
            Self::Value(value)
        }
    }
}
