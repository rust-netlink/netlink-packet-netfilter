// SPDX-License-Identifier: MIT

//! nfnetlink control (`NFNL_SUBSYS_NONE`) messages.
//!
//! Subsystem zero carries nfnetlink batch framing (`BatchBegin` and
//! `BatchEnd`) and any unknown control message types.

mod message;

pub use self::message::{
    NfBatchAttribute, NfControlMessage, NfControlMessageType,
};
