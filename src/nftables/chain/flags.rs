// SPDX-License-Identifier: MIT

use bitflags::bitflags;

const NFT_CHAIN_BASE: u32 = 0x01;
const NFT_CHAIN_HW_OFFLOAD: u32 = 0x02;
const NFT_CHAIN_BINDING: u32 = 0x04;

bitflags! {
    /// nftables chain flags (`NFT_CHAIN_*`).
    #[derive(Clone, Eq, PartialEq, Debug, Copy, Default)]
    #[non_exhaustive]
    pub struct NfChainFlags: u32 {
        /// Chain is a base chain (`NFT_CHAIN_BASE`).
        const Base = NFT_CHAIN_BASE;
        /// Chain supports hardware offload (`NFT_CHAIN_HW_OFFLOAD`).
        const HwOffload = NFT_CHAIN_HW_OFFLOAD;
        /// Chain is bound to a rule (`NFT_CHAIN_BINDING`).
        const Binding = NFT_CHAIN_BINDING;
        const _ = !0;
    }
}
