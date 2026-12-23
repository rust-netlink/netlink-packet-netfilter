// SPDX-License-Identifier: MIT

use bitflags::bitflags;

const NFT_FLOWTABLE_HW_OFFLOAD: u32 = 0x1;
const NFT_FLOWTABLE_COUNTER: u32 = 0x2;

bitflags! {
    /// nftables flow table flags (`NFT_FLOWTABLE_*`).
    #[derive(Clone, Eq, PartialEq, Debug, Copy, Default)]
    #[non_exhaustive]
    pub struct NfFlowTableFlags: u32 {
        /// Hardware offload is enabled (`NFT_FLOWTABLE_HW_OFFLOAD`).
        const HwOffload = NFT_FLOWTABLE_HW_OFFLOAD;
        /// Flow counters are enabled (`NFT_FLOWTABLE_COUNTER`).
        const Counter = NFT_FLOWTABLE_COUNTER;
        const _ = !0;
    }
}
