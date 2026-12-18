// SPDX-License-Identifier: MIT

use bitflags::bitflags;

// Conntrack status flags from uapi/linux/netfilter/nf_conntrack_common.h
const IPS_EXPECTED: u32 = 1;
const IPS_SEEN_REPLY: u32 = 1 << 1;
const IPS_ASSURED: u32 = 1 << 2;
const IPS_CONFIRMED: u32 = 1 << 3;
const IPS_SRC_NAT: u32 = 1 << 4;
const IPS_DST_NAT: u32 = 1 << 5;
const IPS_SEQ_ADJUST: u32 = 1 << 6;
const IPS_SRC_NAT_DONE: u32 = 1 << 7;
const IPS_DST_NAT_DONE: u32 = 1 << 8;
const IPS_DYING: u32 = 1 << 9;
const IPS_FIXED_TIMEOUT: u32 = 1 << 10;
const IPS_TEMPLATE: u32 = 1 << 11;
const IPS_UNTRACKED: u32 = 1 << 12;
const IPS_HELPER: u32 = 1 << 13;
const IPS_OFFLOAD: u32 = 1 << 14;

const IPS_NAT_MASK: u32 = IPS_SRC_NAT | IPS_DST_NAT;
const IPS_NAT_DONE_MASK: u32 = IPS_SRC_NAT_DONE | IPS_DST_NAT_DONE;

bitflags! {
    /// Connection tracking status flags (`IPS_*`).
    #[non_exhaustive]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct NfStatus: u32 {
        /// Connection is expected (`IPS_EXPECTED`).
        const Expected      = IPS_EXPECTED;
        /// Reply was seen (`IPS_SEEN_REPLY`).
        const SeenReply     = IPS_SEEN_REPLY;
        /// Connection is assured (`IPS_ASSURED`).
        const Assured       = IPS_ASSURED;
        /// Connection is confirmed (`IPS_CONFIRMED`).
        const Confirmed     = IPS_CONFIRMED;
        /// Source NAT is applied (`IPS_SRC_NAT`).
        const SrcNat        = IPS_SRC_NAT;
        /// Destination NAT is applied (`IPS_DST_NAT`).
        const DstNat        = IPS_DST_NAT;
        /// Sequence adjustment is active (`IPS_SEQ_ADJUST`).
        const SeqAdjust     = IPS_SEQ_ADJUST;
        /// Source NAT setup is complete (`IPS_SRC_NAT_DONE`).
        const SrcNatDone    = IPS_SRC_NAT_DONE;
        /// Destination NAT setup is complete (`IPS_DST_NAT_DONE`).
        const DstNatDone    = IPS_DST_NAT_DONE;
        /// Connection is dying and removed from lists (`IPS_DYING`).
        const Dying         = IPS_DYING;
        /// Connection has a fixed timeout (`IPS_FIXED_TIMEOUT`).
        const FixedTimeout  = IPS_FIXED_TIMEOUT;
        /// Connection is a template (`IPS_TEMPLATE`).
        const Template      = IPS_TEMPLATE;
        /// Connection is untracked (`IPS_UNTRACKED`).
        const Untracked     = IPS_UNTRACKED;
        /// Connection is handled by a helper (`IPS_HELPER`).
        const Helper        = IPS_HELPER;
        /// Connection is offloaded to a flow table (`IPS_OFFLOAD`).
        const Offload       = IPS_OFFLOAD;
        /// Mask of source and destination NAT flags.
        const NatMask       = IPS_NAT_MASK;
        /// Mask of source and destination NAT done flags.
        const NatDoneMask   = IPS_NAT_DONE_MASK;
        const _ = !0;
    }
}
