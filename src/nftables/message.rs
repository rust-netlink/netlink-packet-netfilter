// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use crate::nftables::{
    chain::NfChainMessage, r#gen::NfGenMessage, rule::NfRuleMessage,
    set::NfSetMessage, set_element::NfSetElementMessage, table::NfTableMessage,
};
use crate::nlas::default_nlas;
use crate::NfDefaultMessage;

use netlink_packet_core::EncodeError;
use netlink_packet_core::{
    DecodeError, DefaultNla, Emitable, ErrorContext as _, Parseable,
    ParseableParametrized,
};

/// nftables (`NFNL_SUBSYS_NFTABLES`) message payload.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum NfTablesMessage {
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
    /// Trace event message (`NFT_MSG_TRACE`), preserved as raw attributes.
    Trace(Vec<DefaultNla>),
    /// Create a stateful object (`NFT_MSG_NEWOBJ`), preserved as raw
    /// attributes.
    NewObject(Vec<DefaultNla>),
    /// Query a stateful object (`NFT_MSG_GETOBJ`), preserved as raw
    /// attributes.
    GetObject(Vec<DefaultNla>),
    /// Delete a stateful object (`NFT_MSG_DELOBJ`), preserved as raw
    /// attributes.
    DeleteObject(Vec<DefaultNla>),
    /// Create a flow table (`NFT_MSG_NEWFLOWTABLE`), preserved as raw
    /// attributes.
    NewFlowTable(Vec<DefaultNla>),
    /// Query a flow table (`NFT_MSG_GETFLOWTABLE`), preserved as raw
    /// attributes.
    GetFlowTable(Vec<DefaultNla>),
    /// Delete a flow table (`NFT_MSG_DELFLOWTABLE`), preserved as raw
    /// attributes.
    DeleteFlowTable(Vec<DefaultNla>),
    /// An nftables message whose type is unknown to this crate.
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
//const NFT_MSG_GETOBJ_RESET: u8 = 21;
const NFT_MSG_NEWFLOWTABLE: u8 = 22;
const NFT_MSG_GETFLOWTABLE: u8 = 23;
const NFT_MSG_DELFLOWTABLE: u8 = 24;
//const NFT_MSG_GETRULE_RESET: u8 = 25;
//const NFT_MSG_DESTROYTABLE: u8 = 26;
//const NFT_MSG_DESTROYCHAIN: u8 = 27;
//const NFT_MSG_DESTROYRULE: u8 = 28;
//const NFT_MSG_DESTROYSET: u8 = 29;
//const NFT_MSG_DESTROYSETELEM: u8 = 30;
//const NFT_MSG_DESTROYOBJ: u8 = 31;
//const NFT_MSG_DESTROYFLOWTABLE: u8 = 32;
//const NFT_MSG_GETSETELEM_RESET: u8 = 33;
//const NFT_MSG_MAX: u8 = 34;

/// nftables message type (`NFT_MSG_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfTablesMessageType {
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
    /// Create a flow table (`NFT_MSG_NEWFLOWTABLE`).
    NewFlowTable,
    /// Query a flow table (`NFT_MSG_GETFLOWTABLE`).
    GetFlowTable,
    /// Delete a flow table (`NFT_MSG_DELFLOWTABLE`).
    DeleteFlowTable,
    /// Unknown or unsupported message type.
    Other(u8),
}

impl From<u8> for NfTablesMessageType {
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
            NFT_MSG_NEWFLOWTABLE => Self::NewFlowTable,
            NFT_MSG_GETFLOWTABLE => Self::GetFlowTable,
            NFT_MSG_DELFLOWTABLE => Self::DeleteFlowTable,
            v => Self::Other(v),
        }
    }
}

impl From<NfTablesMessageType> for u8 {
    fn from(value: NfTablesMessageType) -> Self {
        match value {
            NfTablesMessageType::NewTable => NFT_MSG_NEWTABLE,
            NfTablesMessageType::GetTable => NFT_MSG_GETTABLE,
            NfTablesMessageType::DeleteTable => NFT_MSG_DELTABLE,
            NfTablesMessageType::NewChain => NFT_MSG_NEWCHAIN,
            NfTablesMessageType::GetChain => NFT_MSG_GETCHAIN,
            NfTablesMessageType::DeleteChain => NFT_MSG_DELCHAIN,
            NfTablesMessageType::NewRule => NFT_MSG_NEWRULE,
            NfTablesMessageType::GetRule => NFT_MSG_GETRULE,
            NfTablesMessageType::DeleteRule => NFT_MSG_DELRULE,
            NfTablesMessageType::NewSet => NFT_MSG_NEWSET,
            NfTablesMessageType::GetSet => NFT_MSG_GETSET,
            NfTablesMessageType::DeleteSet => NFT_MSG_DELSET,
            NfTablesMessageType::NewSetElement => NFT_MSG_NEWSETELEM,
            NfTablesMessageType::GetSetElement => NFT_MSG_GETSETELEM,
            NfTablesMessageType::DeleteSetElement => NFT_MSG_DELSETELEM,
            NfTablesMessageType::NewGen => NFT_MSG_NEWGEN,
            NfTablesMessageType::GetGen => NFT_MSG_GETGEN,
            NfTablesMessageType::Trace => NFT_MSG_TRACE,
            NfTablesMessageType::NewObject => NFT_MSG_NEWOBJ,
            NfTablesMessageType::GetObject => NFT_MSG_GETOBJ,
            NfTablesMessageType::DeleteObject => NFT_MSG_DELOBJ,
            NfTablesMessageType::NewFlowTable => NFT_MSG_NEWFLOWTABLE,
            NfTablesMessageType::GetFlowTable => NFT_MSG_GETFLOWTABLE,
            NfTablesMessageType::DeleteFlowTable => NFT_MSG_DELFLOWTABLE,
            NfTablesMessageType::Other(v) => v,
        }
    }
}

impl NfTablesMessage {
    /// Return the nftables message type.
    pub fn message_type(&self) -> NfTablesMessageType {
        match self {
            Self::NewTable(_) => NfTablesMessageType::NewTable,
            Self::GetTable(_) => NfTablesMessageType::GetTable,
            Self::DeleteTable(_) => NfTablesMessageType::DeleteTable,
            Self::NewChain(_) => NfTablesMessageType::NewChain,
            Self::GetChain(_) => NfTablesMessageType::GetChain,
            Self::DeleteChain(_) => NfTablesMessageType::DeleteChain,
            Self::NewRule(_) => NfTablesMessageType::NewRule,
            Self::GetRule(_) => NfTablesMessageType::GetRule,
            Self::DeleteRule(_) => NfTablesMessageType::DeleteRule,
            Self::NewSet(_) => NfTablesMessageType::NewSet,
            Self::GetSet(_) => NfTablesMessageType::GetSet,
            Self::DeleteSet(_) => NfTablesMessageType::DeleteSet,
            Self::NewSetElement(_) => NfTablesMessageType::NewSetElement,
            Self::GetSetElement(_) => NfTablesMessageType::GetSetElement,
            Self::DeleteSetElement(_) => NfTablesMessageType::DeleteSetElement,
            Self::NewGen(_) => NfTablesMessageType::NewGen,
            Self::GetGen(_) => NfTablesMessageType::GetGen,
            Self::Trace(_) => NfTablesMessageType::Trace,
            Self::NewObject(_) => NfTablesMessageType::NewObject,
            Self::GetObject(_) => NfTablesMessageType::GetObject,
            Self::DeleteObject(_) => NfTablesMessageType::DeleteObject,
            Self::NewFlowTable(_) => NfTablesMessageType::NewFlowTable,
            Self::GetFlowTable(_) => NfTablesMessageType::GetFlowTable,
            Self::DeleteFlowTable(_) => NfTablesMessageType::DeleteFlowTable,
            Self::Other(message) => message.message_type().into(),
        }
    }
}

impl Emitable for NfTablesMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            NfTablesMessage::NewTable(NfTableMessage { attributes }) => {
                attributes.as_slice().emit_nested(out)?
            }
            NfTablesMessage::GetTable(NfTableMessage { attributes }) => {
                attributes.as_slice().emit_nested(out)?
            }
            NfTablesMessage::DeleteTable(NfTableMessage { attributes }) => {
                attributes.as_slice().emit_nested(out)?
            }
            NfTablesMessage::NewChain(NfChainMessage { attributes }) => {
                attributes.as_slice().emit_nested(out)?
            }
            NfTablesMessage::GetChain(NfChainMessage { attributes }) => {
                attributes.as_slice().emit_nested(out)?
            }
            NfTablesMessage::DeleteChain(NfChainMessage { attributes }) => {
                attributes.as_slice().emit_nested(out)?
            }
            NfTablesMessage::NewRule(NfRuleMessage { attributes }) => {
                attributes.as_slice().emit_nested(out)?
            }
            NfTablesMessage::GetRule(NfRuleMessage { attributes }) => {
                attributes.as_slice().emit_nested(out)?
            }
            NfTablesMessage::DeleteRule(NfRuleMessage { attributes }) => {
                attributes.as_slice().emit_nested(out)?
            }
            NfTablesMessage::NewSet(NfSetMessage { attributes }) => {
                attributes.as_slice().emit_nested(out)?
            }
            NfTablesMessage::GetSet(NfSetMessage { attributes }) => {
                attributes.as_slice().emit_nested(out)?
            }
            NfTablesMessage::DeleteSet(NfSetMessage { attributes }) => {
                attributes.as_slice().emit_nested(out)?
            }
            NfTablesMessage::NewSetElement(NfSetElementMessage {
                attributes,
            }) => attributes.as_slice().emit_nested(out)?,
            NfTablesMessage::GetSetElement(NfSetElementMessage {
                attributes,
            }) => attributes.as_slice().emit_nested(out)?,
            NfTablesMessage::DeleteSetElement(NfSetElementMessage {
                attributes,
            }) => attributes.as_slice().emit_nested(out)?,
            NfTablesMessage::NewGen(NfGenMessage { attributes }) => {
                attributes.as_slice().emit_nested(out)?
            }
            NfTablesMessage::GetGen(NfGenMessage { attributes }) => {
                attributes.as_slice().emit_nested(out)?
            }
            NfTablesMessage::Trace(attributes) => {
                attributes.as_slice().emit_nested(out)?
            }
            NfTablesMessage::NewObject(attributes) => {
                attributes.as_slice().emit_nested(out)?
            }
            NfTablesMessage::GetObject(attributes) => {
                attributes.as_slice().emit_nested(out)?
            }
            NfTablesMessage::DeleteObject(attributes) => {
                attributes.as_slice().emit_nested(out)?
            }
            NfTablesMessage::NewFlowTable(attributes) => {
                attributes.as_slice().emit_nested(out)?
            }
            NfTablesMessage::GetFlowTable(attributes) => {
                attributes.as_slice().emit_nested(out)?
            }
            NfTablesMessage::DeleteFlowTable(attributes) => {
                attributes.as_slice().emit_nested(out)?
            }
            NfTablesMessage::Other(message) => message.emit_nested(out)?,
        };
        Ok(())
    }
}

impl ParseableParametrized<[u8], u8> for NfTablesMessage {
    fn parse_with_param(
        buf: &[u8],
        message_type: u8,
    ) -> Result<Self, DecodeError> {
        Ok(match NfTablesMessageType::from(message_type) {
            NfTablesMessageType::NewTable => {
                Self::NewTable(NfTableMessage::parse(buf)?)
            }
            NfTablesMessageType::GetTable => {
                Self::GetTable(NfTableMessage::parse(buf)?)
            }
            NfTablesMessageType::DeleteTable => {
                Self::DeleteTable(NfTableMessage::parse(buf)?)
            }

            NfTablesMessageType::NewChain => {
                Self::NewChain(NfChainMessage::parse(buf)?)
            }
            NfTablesMessageType::GetChain => {
                Self::GetChain(NfChainMessage::parse(buf)?)
            }
            NfTablesMessageType::DeleteChain => {
                Self::DeleteChain(NfChainMessage::parse(buf)?)
            }

            NfTablesMessageType::NewRule => {
                Self::NewRule(NfRuleMessage::parse(buf)?)
            }
            NfTablesMessageType::GetRule => {
                Self::GetRule(NfRuleMessage::parse(buf)?)
            }
            NfTablesMessageType::DeleteRule => {
                Self::DeleteRule(NfRuleMessage::parse(buf)?)
            }

            NfTablesMessageType::NewSet => {
                Self::NewSet(NfSetMessage::parse(buf)?)
            }
            NfTablesMessageType::GetSet => {
                Self::GetSet(NfSetMessage::parse(buf)?)
            }
            NfTablesMessageType::DeleteSet => {
                Self::DeleteSet(NfSetMessage::parse(buf)?)
            }

            NfTablesMessageType::NewSetElement => {
                Self::NewSetElement(NfSetElementMessage::parse(buf)?)
            }
            NfTablesMessageType::GetSetElement => {
                Self::GetSetElement(NfSetElementMessage::parse(buf)?)
            }
            NfTablesMessageType::DeleteSetElement => {
                Self::DeleteSetElement(NfSetElementMessage::parse(buf)?)
            }

            NfTablesMessageType::NewGen => {
                Self::NewGen(NfGenMessage::parse(buf)?)
            }
            NfTablesMessageType::GetGen => {
                Self::GetGen(NfGenMessage::parse(buf)?)
            }

            NfTablesMessageType::Trace => NfTablesMessage::Trace(
                default_nlas(buf)
                    .context("failed to parse trace message nla")?,
            ),

            NfTablesMessageType::NewObject => NfTablesMessage::NewObject(
                default_nlas(buf)
                    .context("failed to parse object message nla")?,
            ),
            NfTablesMessageType::GetObject => NfTablesMessage::GetObject(
                default_nlas(buf)
                    .context("failed to parse object message nla")?,
            ),
            NfTablesMessageType::DeleteObject => NfTablesMessage::DeleteObject(
                default_nlas(buf)
                    .context("failed to parse trace object message nla")?,
            ),

            NfTablesMessageType::NewFlowTable => NfTablesMessage::NewFlowTable(
                default_nlas(buf)
                    .context("failed to parse trace flow table message nla")?,
            ),
            NfTablesMessageType::GetFlowTable => NfTablesMessage::GetFlowTable(
                default_nlas(buf)
                    .context("failed to parse trace flow table message nla")?,
            ),
            NfTablesMessageType::DeleteFlowTable => {
                NfTablesMessage::DeleteFlowTable(
                    default_nlas(buf).context(
                        "failed to parse trace flow table message nla",
                    )?,
                )
            }

            NfTablesMessageType::Other(message_type) => NfTablesMessage::Other(
                NfDefaultMessage::new(message_type, buf.to_vec()),
            ),
        })
    }
}
