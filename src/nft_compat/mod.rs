// SPDX-License-Identifier: MIT

//! nftables compatibility subsystem (`NFNL_SUBSYS_NFT_COMPAT`) messages.

mod message;

pub use self::message::{
    NfNftCompatAttribute, NfNftCompatMessage, NfNftCompatMessageType,
    NfNftCompatType,
};
