// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use crate::nftables::{
    chain::NfChainMessage, flowtable::NfFlowTableMessage,
    object::NfObjectMessage, r#gen::NfGenMessage, rule::NfRuleMessage,
    set::NfSetMessage, set_element::NfSetElementMessage, table::NfTableMessage,
    trace::NfTraceMessage,
};
use crate::{NfDefaultMessage, NfNlaParseMode, NfProtoFamily};

use netlink_packet_core::EncodeError;
use netlink_packet_core::{
    DecodeError, Emitable, Parseable, ParseableParametrized,
};

/// nftables (`NFNL_SUBSYS_NFTABLES`) message payload.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum NftablesMessage {
    /// Create a new table (`NFT_MSG_NEWTABLE`).
    NewTable(NfTableMessage),
    /// Query a table (`NFT_MSG_GETTABLE`).
    GetTable(NfTableMessage),
    /// Delete a table (`NFT_MSG_DELTABLE`).
    DeleteTable(NfTableMessage),
    /// Create a new chain (`NFT_MSG_NEWCHAIN`).
    NewChain(NfChainMessage),
    /// Query a chain (`NFT_MSG_GETCHAIN`).
    GetChain(NfChainMessage),
    /// Delete a chain (`NFT_MSG_DELCHAIN`).
    DeleteChain(NfChainMessage),
    /// Create a new rule (`NFT_MSG_NEWRULE`).
    NewRule(NfRuleMessage),
    /// Query a rule (`NFT_MSG_GETRULE`).
    GetRule(NfRuleMessage),
    /// Delete a rule (`NFT_MSG_DELRULE`).
    DeleteRule(NfRuleMessage),
    /// Create a new set (`NFT_MSG_NEWSET`).
    NewSet(NfSetMessage),
    /// Query a set (`NFT_MSG_GETSET`).
    GetSet(NfSetMessage),
    /// Delete a set (`NFT_MSG_DELSET`).
    DeleteSet(NfSetMessage),
    /// Create or update set elements (`NFT_MSG_NEWSETELEM`).
    NewSetElement(NfSetElementMessage),
    /// Query set elements (`NFT_MSG_GETSETELEM`).
    GetSetElement(NfSetElementMessage),
    /// Delete set elements (`NFT_MSG_DELSETELEM`).
    DeleteSetElement(NfSetElementMessage),
    /// Announce a ruleset generation (`NFT_MSG_NEWGEN`).
    NewGen(NfGenMessage),
    /// Query the current ruleset generation (`NFT_MSG_GETGEN`).
    GetGen(NfGenMessage),
    /// Create a flow table (`NFT_MSG_NEWFLOWTABLE`).
    NewFlowTable(NfFlowTableMessage),
    /// Query a flow table (`NFT_MSG_GETFLOWTABLE`).
    GetFlowTable(NfFlowTableMessage),
    /// Delete a flow table (`NFT_MSG_DELFLOWTABLE`).
    DeleteFlowTable(NfFlowTableMessage),
    /// Destroy a flow table (`NFT_MSG_DESTROYFLOWTABLE`).
    DestroyFlowTable(NfFlowTableMessage),
    /// Query rules and reset stateful expressions (`NFT_MSG_GETRULE_RESET`).
    GetRuleReset(NfRuleMessage),
    /// Destroy a table (`NFT_MSG_DESTROYTABLE`).
    DestroyTable(NfTableMessage),
    /// Destroy a chain (`NFT_MSG_DESTROYCHAIN`).
    DestroyChain(NfChainMessage),
    /// Destroy a rule (`NFT_MSG_DESTROYRULE`).
    DestroyRule(NfRuleMessage),
    /// Destroy a set (`NFT_MSG_DESTROYSET`).
    DestroySet(NfSetMessage),
    /// Destroy set elements (`NFT_MSG_DESTROYSETELEM`).
    DestroySetElement(NfSetElementMessage),
    /// Query set elements and reset attached expressions
    /// (`NFT_MSG_GETSETELEM_RESET`).
    GetSetElementReset(NfSetElementMessage),
    /// Create a stateful object (`NFT_MSG_NEWOBJ`).
    NewObject(NfObjectMessage),
    /// Query a stateful object (`NFT_MSG_GETOBJ`).
    GetObject(NfObjectMessage),
    /// Delete a stateful object (`NFT_MSG_DELOBJ`).
    DeleteObject(NfObjectMessage),
    /// Query and reset a stateful object (`NFT_MSG_GETOBJ_RESET`).
    GetObjectReset(NfObjectMessage),
    /// Destroy a stateful object (`NFT_MSG_DESTROYOBJ`).
    DestroyObject(NfObjectMessage),
    /// Trace event message (`NFT_MSG_TRACE`).
    Trace(NfTraceMessage),
    /// An nftables message that is preserved as an opaque payload.
    ///
    /// Message types unknown to this crate are kept here. The
    /// subsystem-specific message type is available from
    /// [`NfDefaultMessage::message_type`].
    Other(NfDefaultMessage),
}

// Defined in Linux kernel: include/uapi/linux/netfilter/nf_tables.h
const NFT_MSG_NEWTABLE: u8 = 0;
const NFT_MSG_GETTABLE: u8 = 1;
const NFT_MSG_DELTABLE: u8 = 2;
const NFT_MSG_NEWCHAIN: u8 = 3;
const NFT_MSG_GETCHAIN: u8 = 4;
const NFT_MSG_DELCHAIN: u8 = 5;
const NFT_MSG_NEWRULE: u8 = 6;
const NFT_MSG_GETRULE: u8 = 7;
const NFT_MSG_DELRULE: u8 = 8;
const NFT_MSG_NEWSET: u8 = 9;
const NFT_MSG_GETSET: u8 = 10;
const NFT_MSG_DELSET: u8 = 11;
const NFT_MSG_NEWSETELEM: u8 = 12;
const NFT_MSG_GETSETELEM: u8 = 13;
const NFT_MSG_DELSETELEM: u8 = 14;
const NFT_MSG_NEWGEN: u8 = 15;
const NFT_MSG_GETGEN: u8 = 16;
const NFT_MSG_TRACE: u8 = 17;
const NFT_MSG_NEWOBJ: u8 = 18;
const NFT_MSG_GETOBJ: u8 = 19;
const NFT_MSG_DELOBJ: u8 = 20;
const NFT_MSG_GETOBJ_RESET: u8 = 21;
const NFT_MSG_NEWFLOWTABLE: u8 = 22;
const NFT_MSG_GETFLOWTABLE: u8 = 23;
const NFT_MSG_DELFLOWTABLE: u8 = 24;
const NFT_MSG_GETRULE_RESET: u8 = 25;
const NFT_MSG_DESTROYTABLE: u8 = 26;
const NFT_MSG_DESTROYCHAIN: u8 = 27;
const NFT_MSG_DESTROYRULE: u8 = 28;
const NFT_MSG_DESTROYSET: u8 = 29;
const NFT_MSG_DESTROYSETELEM: u8 = 30;
const NFT_MSG_DESTROYOBJ: u8 = 31;
const NFT_MSG_DESTROYFLOWTABLE: u8 = 32;
const NFT_MSG_GETSETELEM_RESET: u8 = 33;
//const NFT_MSG_MAX: u8 = 34;

/// nftables message type (`NFT_MSG_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NftablesMessageType {
    /// Create a new table (`NFT_MSG_NEWTABLE`).
    NewTable,
    /// Query a table (`NFT_MSG_GETTABLE`).
    GetTable,
    /// Delete a table (`NFT_MSG_DELTABLE`).
    DeleteTable,
    /// Create a new chain (`NFT_MSG_NEWCHAIN`).
    NewChain,
    /// Query a chain (`NFT_MSG_GETCHAIN`).
    GetChain,
    /// Delete a chain (`NFT_MSG_DELCHAIN`).
    DeleteChain,
    /// Create a new rule (`NFT_MSG_NEWRULE`).
    NewRule,
    /// Query a rule (`NFT_MSG_GETRULE`).
    GetRule,
    /// Delete a rule (`NFT_MSG_DELRULE`).
    DeleteRule,
    /// Create a new set (`NFT_MSG_NEWSET`).
    NewSet,
    /// Query a set (`NFT_MSG_GETSET`).
    GetSet,
    /// Delete a set (`NFT_MSG_DELSET`).
    DeleteSet,
    /// Create or update set elements (`NFT_MSG_NEWSETELEM`).
    NewSetElement,
    /// Query set elements (`NFT_MSG_GETSETELEM`).
    GetSetElement,
    /// Delete set elements (`NFT_MSG_DELSETELEM`).
    DeleteSetElement,
    /// Announce a ruleset generation (`NFT_MSG_NEWGEN`).
    NewGen,
    /// Query the current ruleset generation (`NFT_MSG_GETGEN`).
    GetGen,
    /// Trace event message (`NFT_MSG_TRACE`).
    Trace,
    /// Create a stateful object (`NFT_MSG_NEWOBJ`).
    NewObject,
    /// Query a stateful object (`NFT_MSG_GETOBJ`).
    GetObject,
    /// Delete a stateful object (`NFT_MSG_DELOBJ`).
    DeleteObject,
    /// Query and reset a stateful object (`NFT_MSG_GETOBJ_RESET`).
    GetObjectReset,
    /// Create a flow table (`NFT_MSG_NEWFLOWTABLE`).
    NewFlowTable,
    /// Query a flow table (`NFT_MSG_GETFLOWTABLE`).
    GetFlowTable,
    /// Delete a flow table (`NFT_MSG_DELFLOWTABLE`).
    DeleteFlowTable,
    /// Query rules and reset stateful expressions (`NFT_MSG_GETRULE_RESET`).
    GetRuleReset,
    /// Destroy a table (`NFT_MSG_DESTROYTABLE`).
    DestroyTable,
    /// Destroy a chain (`NFT_MSG_DESTROYCHAIN`).
    DestroyChain,
    /// Destroy a rule (`NFT_MSG_DESTROYRULE`).
    DestroyRule,
    /// Destroy a set (`NFT_MSG_DESTROYSET`).
    DestroySet,
    /// Destroy set elements (`NFT_MSG_DESTROYSETELEM`).
    DestroySetElement,
    /// Destroy a stateful object (`NFT_MSG_DESTROYOBJ`).
    DestroyObject,
    /// Destroy a flow table (`NFT_MSG_DESTROYFLOWTABLE`).
    DestroyFlowTable,
    /// Query set elements and reset attached expressions
    /// (`NFT_MSG_GETSETELEM_RESET`).
    GetSetElementReset,
    /// Unknown or unsupported message type.
    Other(u8),
}

impl From<u8> for NftablesMessageType {
    fn from(value: u8) -> Self {
        match value {
            NFT_MSG_NEWTABLE => Self::NewTable,
            NFT_MSG_GETTABLE => Self::GetTable,
            NFT_MSG_DELTABLE => Self::DeleteTable,
            NFT_MSG_NEWCHAIN => Self::NewChain,
            NFT_MSG_GETCHAIN => Self::GetChain,
            NFT_MSG_DELCHAIN => Self::DeleteChain,
            NFT_MSG_NEWRULE => Self::NewRule,
            NFT_MSG_GETRULE => Self::GetRule,
            NFT_MSG_DELRULE => Self::DeleteRule,
            NFT_MSG_NEWSET => Self::NewSet,
            NFT_MSG_GETSET => Self::GetSet,
            NFT_MSG_DELSET => Self::DeleteSet,
            NFT_MSG_NEWSETELEM => Self::NewSetElement,
            NFT_MSG_GETSETELEM => Self::GetSetElement,
            NFT_MSG_DELSETELEM => Self::DeleteSetElement,
            NFT_MSG_NEWGEN => Self::NewGen,
            NFT_MSG_GETGEN => Self::GetGen,
            NFT_MSG_TRACE => Self::Trace,
            NFT_MSG_NEWOBJ => Self::NewObject,
            NFT_MSG_GETOBJ => Self::GetObject,
            NFT_MSG_DELOBJ => Self::DeleteObject,
            NFT_MSG_GETOBJ_RESET => Self::GetObjectReset,
            NFT_MSG_NEWFLOWTABLE => Self::NewFlowTable,
            NFT_MSG_GETFLOWTABLE => Self::GetFlowTable,
            NFT_MSG_DELFLOWTABLE => Self::DeleteFlowTable,
            NFT_MSG_GETRULE_RESET => Self::GetRuleReset,
            NFT_MSG_DESTROYTABLE => Self::DestroyTable,
            NFT_MSG_DESTROYCHAIN => Self::DestroyChain,
            NFT_MSG_DESTROYRULE => Self::DestroyRule,
            NFT_MSG_DESTROYSET => Self::DestroySet,
            NFT_MSG_DESTROYSETELEM => Self::DestroySetElement,
            NFT_MSG_DESTROYOBJ => Self::DestroyObject,
            NFT_MSG_DESTROYFLOWTABLE => Self::DestroyFlowTable,
            NFT_MSG_GETSETELEM_RESET => Self::GetSetElementReset,
            v => Self::Other(v),
        }
    }
}

impl From<NftablesMessageType> for u8 {
    fn from(value: NftablesMessageType) -> Self {
        match value {
            NftablesMessageType::NewTable => NFT_MSG_NEWTABLE,
            NftablesMessageType::GetTable => NFT_MSG_GETTABLE,
            NftablesMessageType::DeleteTable => NFT_MSG_DELTABLE,
            NftablesMessageType::NewChain => NFT_MSG_NEWCHAIN,
            NftablesMessageType::GetChain => NFT_MSG_GETCHAIN,
            NftablesMessageType::DeleteChain => NFT_MSG_DELCHAIN,
            NftablesMessageType::NewRule => NFT_MSG_NEWRULE,
            NftablesMessageType::GetRule => NFT_MSG_GETRULE,
            NftablesMessageType::DeleteRule => NFT_MSG_DELRULE,
            NftablesMessageType::NewSet => NFT_MSG_NEWSET,
            NftablesMessageType::GetSet => NFT_MSG_GETSET,
            NftablesMessageType::DeleteSet => NFT_MSG_DELSET,
            NftablesMessageType::NewSetElement => NFT_MSG_NEWSETELEM,
            NftablesMessageType::GetSetElement => NFT_MSG_GETSETELEM,
            NftablesMessageType::DeleteSetElement => NFT_MSG_DELSETELEM,
            NftablesMessageType::NewGen => NFT_MSG_NEWGEN,
            NftablesMessageType::GetGen => NFT_MSG_GETGEN,
            NftablesMessageType::Trace => NFT_MSG_TRACE,
            NftablesMessageType::NewObject => NFT_MSG_NEWOBJ,
            NftablesMessageType::GetObject => NFT_MSG_GETOBJ,
            NftablesMessageType::DeleteObject => NFT_MSG_DELOBJ,
            NftablesMessageType::GetObjectReset => NFT_MSG_GETOBJ_RESET,
            NftablesMessageType::NewFlowTable => NFT_MSG_NEWFLOWTABLE,
            NftablesMessageType::GetFlowTable => NFT_MSG_GETFLOWTABLE,
            NftablesMessageType::DeleteFlowTable => NFT_MSG_DELFLOWTABLE,
            NftablesMessageType::GetRuleReset => NFT_MSG_GETRULE_RESET,
            NftablesMessageType::DestroyTable => NFT_MSG_DESTROYTABLE,
            NftablesMessageType::DestroyChain => NFT_MSG_DESTROYCHAIN,
            NftablesMessageType::DestroyRule => NFT_MSG_DESTROYRULE,
            NftablesMessageType::DestroySet => NFT_MSG_DESTROYSET,
            NftablesMessageType::DestroySetElement => NFT_MSG_DESTROYSETELEM,
            NftablesMessageType::DestroyObject => NFT_MSG_DESTROYOBJ,
            NftablesMessageType::DestroyFlowTable => NFT_MSG_DESTROYFLOWTABLE,
            NftablesMessageType::GetSetElementReset => NFT_MSG_GETSETELEM_RESET,
            NftablesMessageType::Other(v) => v,
        }
    }
}

impl NftablesMessage {
    /// Return the nftables message type.
    pub fn message_type(&self) -> NftablesMessageType {
        match self {
            Self::NewTable(_) => NftablesMessageType::NewTable,
            Self::GetTable(_) => NftablesMessageType::GetTable,
            Self::DeleteTable(_) => NftablesMessageType::DeleteTable,
            Self::NewChain(_) => NftablesMessageType::NewChain,
            Self::GetChain(_) => NftablesMessageType::GetChain,
            Self::DeleteChain(_) => NftablesMessageType::DeleteChain,
            Self::NewRule(_) => NftablesMessageType::NewRule,
            Self::GetRule(_) => NftablesMessageType::GetRule,
            Self::DeleteRule(_) => NftablesMessageType::DeleteRule,
            Self::NewSet(_) => NftablesMessageType::NewSet,
            Self::GetSet(_) => NftablesMessageType::GetSet,
            Self::DeleteSet(_) => NftablesMessageType::DeleteSet,
            Self::NewSetElement(_) => NftablesMessageType::NewSetElement,
            Self::GetSetElement(_) => NftablesMessageType::GetSetElement,
            Self::DeleteSetElement(_) => NftablesMessageType::DeleteSetElement,
            Self::NewGen(_) => NftablesMessageType::NewGen,
            Self::GetGen(_) => NftablesMessageType::GetGen,
            Self::NewFlowTable(_) => NftablesMessageType::NewFlowTable,
            Self::GetFlowTable(_) => NftablesMessageType::GetFlowTable,
            Self::DeleteFlowTable(_) => NftablesMessageType::DeleteFlowTable,
            Self::DestroyFlowTable(_) => NftablesMessageType::DestroyFlowTable,
            Self::GetRuleReset(_) => NftablesMessageType::GetRuleReset,
            Self::DestroyTable(_) => NftablesMessageType::DestroyTable,
            Self::DestroyChain(_) => NftablesMessageType::DestroyChain,
            Self::DestroyRule(_) => NftablesMessageType::DestroyRule,
            Self::DestroySet(_) => NftablesMessageType::DestroySet,
            Self::DestroySetElement(_) => {
                NftablesMessageType::DestroySetElement
            }
            Self::GetSetElementReset(_) => {
                NftablesMessageType::GetSetElementReset
            }
            Self::NewObject(_) => NftablesMessageType::NewObject,
            Self::GetObject(_) => NftablesMessageType::GetObject,
            Self::DeleteObject(_) => NftablesMessageType::DeleteObject,
            Self::GetObjectReset(_) => NftablesMessageType::GetObjectReset,
            Self::DestroyObject(_) => NftablesMessageType::DestroyObject,
            Self::Trace(_) => NftablesMessageType::Trace,
            Self::Other(message) => message.message_type().into(),
        }
    }
}

impl Emitable for NftablesMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            NftablesMessage::NewTable(NfTableMessage { attributes }) => {
                attributes.emit_nested(out)?
            }
            NftablesMessage::GetTable(NfTableMessage { attributes }) => {
                attributes.emit_nested(out)?
            }
            NftablesMessage::DeleteTable(NfTableMessage { attributes }) => {
                attributes.emit_nested(out)?
            }
            NftablesMessage::NewChain(NfChainMessage { attributes }) => {
                attributes.emit_nested(out)?
            }
            NftablesMessage::GetChain(NfChainMessage { attributes }) => {
                attributes.emit_nested(out)?
            }
            NftablesMessage::DeleteChain(NfChainMessage { attributes }) => {
                attributes.emit_nested(out)?
            }
            NftablesMessage::NewRule(NfRuleMessage { attributes }) => {
                attributes.emit_nested(out)?
            }
            NftablesMessage::GetRule(NfRuleMessage { attributes }) => {
                attributes.emit_nested(out)?
            }
            NftablesMessage::DeleteRule(NfRuleMessage { attributes }) => {
                attributes.emit_nested(out)?
            }
            NftablesMessage::NewSet(NfSetMessage { attributes }) => {
                attributes.emit_nested(out)?
            }
            NftablesMessage::GetSet(NfSetMessage { attributes }) => {
                attributes.emit_nested(out)?
            }
            NftablesMessage::DeleteSet(NfSetMessage { attributes }) => {
                attributes.emit_nested(out)?
            }
            NftablesMessage::NewSetElement(NfSetElementMessage {
                attributes,
            }) => attributes.emit_nested(out)?,
            NftablesMessage::GetSetElement(NfSetElementMessage {
                attributes,
            }) => attributes.emit_nested(out)?,
            NftablesMessage::DeleteSetElement(NfSetElementMessage {
                attributes,
            }) => attributes.emit_nested(out)?,
            NftablesMessage::NewGen(NfGenMessage { attributes }) => {
                attributes.emit_nested(out)?
            }
            NftablesMessage::GetGen(NfGenMessage { attributes }) => {
                attributes.emit_nested(out)?
            }
            NftablesMessage::NewFlowTable(NfFlowTableMessage {
                attributes,
            }) => attributes.emit_nested(out)?,
            NftablesMessage::GetFlowTable(NfFlowTableMessage {
                attributes,
            }) => attributes.emit_nested(out)?,
            NftablesMessage::DeleteFlowTable(NfFlowTableMessage {
                attributes,
            }) => attributes.emit_nested(out)?,
            NftablesMessage::DestroyFlowTable(NfFlowTableMessage {
                attributes,
            }) => attributes.emit_nested(out)?,
            NftablesMessage::GetRuleReset(NfRuleMessage { attributes }) => {
                attributes.emit_nested(out)?
            }
            NftablesMessage::DestroyTable(NfTableMessage { attributes }) => {
                attributes.emit_nested(out)?
            }
            NftablesMessage::DestroyChain(NfChainMessage { attributes }) => {
                attributes.emit_nested(out)?
            }
            NftablesMessage::DestroyRule(NfRuleMessage { attributes }) => {
                attributes.emit_nested(out)?
            }
            NftablesMessage::DestroySet(NfSetMessage { attributes }) => {
                attributes.emit_nested(out)?
            }
            NftablesMessage::DestroySetElement(NfSetElementMessage {
                attributes,
            }) => attributes.emit_nested(out)?,
            NftablesMessage::GetSetElementReset(NfSetElementMessage {
                attributes,
            }) => attributes.emit_nested(out)?,
            NftablesMessage::NewObject(NfObjectMessage { attributes }) => {
                attributes.emit_nested(out)?
            }
            NftablesMessage::GetObject(NfObjectMessage { attributes }) => {
                attributes.emit_nested(out)?
            }
            NftablesMessage::DeleteObject(NfObjectMessage { attributes }) => {
                attributes.emit_nested(out)?
            }
            NftablesMessage::GetObjectReset(NfObjectMessage { attributes }) => {
                attributes.emit_nested(out)?
            }
            NftablesMessage::DestroyObject(NfObjectMessage { attributes }) => {
                attributes.emit_nested(out)?
            }
            NftablesMessage::Trace(NfTraceMessage { attributes }) => {
                attributes.emit_nested(out)?
            }
            NftablesMessage::Other(message) => message.emit_nested(out)?,
        };
        Ok(())
    }
}

impl NftablesMessage {
    /// Parse an nftables message using the `nfgenmsg` protocol family.
    ///
    /// Chain hook numbers are family-dependent. Call
    /// [`ParseableParametrized::parse_with_param`] only when the family is
    /// unavailable; ambiguous hook numbers are then preserved as
    /// [`crate::nftables::NfHookNumber::Other`].
    /// This uses legacy `NLA_F_NESTED` parsing and accepts both the kernel
    /// dump and userspace request conventions. Use
    /// [`NftablesMessage::parse_with_family_strict`] to require the kernel
    /// dump convention used by constructors in this crate.
    pub fn parse_with_family(
        buf: &[u8],
        message_type: u8,
        family: NfProtoFamily,
    ) -> Result<Self, DecodeError> {
        Ok(match NftablesMessageType::from(message_type) {
            NftablesMessageType::NewTable => {
                Self::NewTable(NfTableMessage::parse(buf)?)
            }
            NftablesMessageType::GetTable => {
                Self::GetTable(NfTableMessage::parse(buf)?)
            }
            NftablesMessageType::DeleteTable => {
                Self::DeleteTable(NfTableMessage::parse(buf)?)
            }

            NftablesMessageType::NewChain => {
                Self::NewChain(NfChainMessage::parse_with_family(buf, family)?)
            }
            NftablesMessageType::GetChain => {
                Self::GetChain(NfChainMessage::parse_with_family(buf, family)?)
            }
            NftablesMessageType::DeleteChain => Self::DeleteChain(
                NfChainMessage::parse_with_family(buf, family)?,
            ),

            NftablesMessageType::NewRule => {
                Self::NewRule(NfRuleMessage::parse(buf)?)
            }
            NftablesMessageType::GetRule => {
                Self::GetRule(NfRuleMessage::parse(buf)?)
            }
            NftablesMessageType::DeleteRule => {
                Self::DeleteRule(NfRuleMessage::parse(buf)?)
            }

            NftablesMessageType::NewSet => {
                Self::NewSet(NfSetMessage::parse(buf)?)
            }
            NftablesMessageType::GetSet => {
                Self::GetSet(NfSetMessage::parse(buf)?)
            }
            NftablesMessageType::DeleteSet => {
                Self::DeleteSet(NfSetMessage::parse(buf)?)
            }

            NftablesMessageType::NewSetElement => {
                Self::NewSetElement(NfSetElementMessage::parse(buf)?)
            }
            NftablesMessageType::GetSetElement => {
                Self::GetSetElement(NfSetElementMessage::parse(buf)?)
            }
            NftablesMessageType::DeleteSetElement => {
                Self::DeleteSetElement(NfSetElementMessage::parse(buf)?)
            }

            NftablesMessageType::NewGen => {
                Self::NewGen(NfGenMessage::parse(buf)?)
            }
            NftablesMessageType::GetGen => {
                Self::GetGen(NfGenMessage::parse(buf)?)
            }

            NftablesMessageType::NewFlowTable => {
                Self::NewFlowTable(NfFlowTableMessage::parse(buf)?)
            }
            NftablesMessageType::GetFlowTable => {
                Self::GetFlowTable(NfFlowTableMessage::parse(buf)?)
            }
            NftablesMessageType::DeleteFlowTable => {
                Self::DeleteFlowTable(NfFlowTableMessage::parse(buf)?)
            }
            NftablesMessageType::DestroyFlowTable => {
                Self::DestroyFlowTable(NfFlowTableMessage::parse(buf)?)
            }

            NftablesMessageType::GetRuleReset => {
                Self::GetRuleReset(NfRuleMessage::parse(buf)?)
            }
            NftablesMessageType::DestroyTable => {
                Self::DestroyTable(NfTableMessage::parse(buf)?)
            }
            NftablesMessageType::DestroyChain => Self::DestroyChain(
                NfChainMessage::parse_with_family(buf, family)?,
            ),
            NftablesMessageType::DestroyRule => {
                Self::DestroyRule(NfRuleMessage::parse(buf)?)
            }
            NftablesMessageType::DestroySet => {
                Self::DestroySet(NfSetMessage::parse(buf)?)
            }
            NftablesMessageType::DestroySetElement => {
                Self::DestroySetElement(NfSetElementMessage::parse(buf)?)
            }
            NftablesMessageType::GetSetElementReset => {
                Self::GetSetElementReset(NfSetElementMessage::parse(buf)?)
            }

            NftablesMessageType::NewObject => {
                Self::NewObject(NfObjectMessage::parse(buf)?)
            }
            NftablesMessageType::GetObject => {
                Self::GetObject(NfObjectMessage::parse(buf)?)
            }
            NftablesMessageType::DeleteObject => {
                Self::DeleteObject(NfObjectMessage::parse(buf)?)
            }
            NftablesMessageType::GetObjectReset => {
                Self::GetObjectReset(NfObjectMessage::parse(buf)?)
            }
            NftablesMessageType::DestroyObject => {
                Self::DestroyObject(NfObjectMessage::parse(buf)?)
            }

            NftablesMessageType::Trace => {
                Self::Trace(NfTraceMessage::parse(buf)?)
            }
            NftablesMessageType::Other(_) => NftablesMessage::Other(
                NfDefaultMessage::new(message_type, buf.to_vec()),
            ),
        })
    }

    /// Parse an nftables message using an explicit `NLA_F_NESTED` mode.
    pub fn parse_with_family_mode(
        buf: &[u8],
        message_type: u8,
        family: NfProtoFamily,
        mode: NfNlaParseMode,
    ) -> Result<Self, DecodeError> {
        let message = Self::parse_with_family(buf, message_type, family)?;
        message.validate_nested_mode(mode)?;
        Ok(message)
    }

    /// Parse an nftables message in strict `NLA_F_NESTED` mode.
    pub fn parse_with_family_strict(
        buf: &[u8],
        message_type: u8,
        family: NfProtoFamily,
    ) -> Result<Self, DecodeError> {
        Self::parse_with_family_mode(
            buf,
            message_type,
            family,
            NfNlaParseMode::Strict,
        )
    }

    /// Parse an nftables message in legacy `NLA_F_NESTED` mode.
    pub fn parse_with_family_legacy(
        buf: &[u8],
        message_type: u8,
        family: NfProtoFamily,
    ) -> Result<Self, DecodeError> {
        Self::parse_with_family_mode(
            buf,
            message_type,
            family,
            NfNlaParseMode::Legacy,
        )
    }

    /// Validate the top-level attribute flags using an explicit
    /// `NLA_F_NESTED` mode.
    pub fn validate_nested_mode(
        &self,
        mode: NfNlaParseMode,
    ) -> Result<(), DecodeError> {
        match self {
            Self::NewTable(message)
            | Self::GetTable(message)
            | Self::DeleteTable(message)
            | Self::DestroyTable(message) => {
                message.attributes.validate_mode(mode)
            }
            Self::NewChain(message)
            | Self::GetChain(message)
            | Self::DeleteChain(message)
            | Self::DestroyChain(message) => {
                message.attributes.validate_mode(mode)
            }
            Self::NewRule(message)
            | Self::GetRule(message)
            | Self::DeleteRule(message)
            | Self::GetRuleReset(message)
            | Self::DestroyRule(message) => {
                message.attributes.validate_mode(mode)
            }
            Self::NewSet(message)
            | Self::GetSet(message)
            | Self::DeleteSet(message)
            | Self::DestroySet(message) => {
                message.attributes.validate_mode(mode)
            }
            Self::NewSetElement(message)
            | Self::GetSetElement(message)
            | Self::DeleteSetElement(message)
            | Self::GetSetElementReset(message)
            | Self::DestroySetElement(message) => {
                message.attributes.validate_mode(mode)
            }
            Self::NewGen(message) | Self::GetGen(message) => {
                message.attributes.validate_mode(mode)
            }
            Self::NewFlowTable(message)
            | Self::GetFlowTable(message)
            | Self::DeleteFlowTable(message)
            | Self::DestroyFlowTable(message) => {
                message.attributes.validate_mode(mode)
            }
            Self::NewObject(message)
            | Self::GetObject(message)
            | Self::DeleteObject(message)
            | Self::GetObjectReset(message)
            | Self::DestroyObject(message) => {
                message.attributes.validate_mode(mode)
            }
            Self::Trace(message) => message.attributes.validate_mode(mode),
            Self::Other(_) => Ok(()),
        }
    }
}

impl ParseableParametrized<[u8], u8> for NftablesMessage {
    fn parse_with_param(
        buf: &[u8],
        message_type: u8,
    ) -> Result<Self, DecodeError> {
        Self::parse_with_family(buf, message_type, NfProtoFamily::Unspec)
    }
}
