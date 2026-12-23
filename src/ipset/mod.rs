// SPDX-License-Identifier: MIT

//! ipset (`NFNL_SUBSYS_IPSET`) messages and attributes.
//!
//! The create-time and element attribute namespaces overlap numerically, so
//! create data and element data use distinct types.

mod message;

pub use self::message::{
    NfIpSetAddressAttribute, NfIpSetAttribute, NfIpSetCadtFlags,
    NfIpSetCommandFlags, NfIpSetCreateAttribute, NfIpSetCreateData,
    NfIpSetCreateMessageAttribute, NfIpSetData, NfIpSetElementAttribute,
    NfIpSetElementData, NfIpSetElementMessageAttribute, NfIpSetMessage,
    NfIpSetMessageType,
};
