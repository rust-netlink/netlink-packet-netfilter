// SPDX-License-Identifier: MIT

//! Connection tracking timeout subsystem (`NFNL_SUBSYS_CTNETLINK_TIMEOUT`).

mod message;

pub use self::message::{
    NfConntrackTimeoutAttribute, NfConntrackTimeoutMessage,
    NfConntrackTimeoutMessageType,
};
