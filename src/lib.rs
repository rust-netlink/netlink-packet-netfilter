// SPDX-License-Identifier: MIT

// Work around a rustc nightly false positive in zerocopy-derived structs.
#![allow(uncommon_codepoints)]

mod default;
mod message;
pub(crate) mod nlas;

// test data are using hard coded little endian byte order, not for big-endian
#[cfg(all(test, not(target_endian = "big")))]
mod tests;

pub mod conntrack;
pub mod nflog;
pub mod nftables;
pub mod none;
pub use self::default::NfDefaultMessage;
pub use self::message::{
    NetfilterHeader, NetfilterMessage, NetfilterMessageInner,
    NetfilterProtoFamily, NetfilterSubsystem,
};
pub use netlink_packet_core::DefaultMessage;
