// SPDX-License-Identifier: MIT

//! nftables flow table messages and attributes.

mod attribute;
mod flags;
mod hook;
mod message;

pub use self::{
    attribute::NfFlowTableAttribute, flags::NfFlowTableFlags,
    hook::NfFlowTableHook, message::NfFlowTableMessage,
};

use crate::nftables::chain::NfDevHookNumber;

/// Netfilter hook number used by a flow table
/// (`NFTA_FLOWTABLE_HOOK_NUM`).
pub type NfFlowTableHookNumber = NfDevHookNumber;
