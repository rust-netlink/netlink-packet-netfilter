// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    DecodeError, DefaultNla, EmitWriter, Emitable, EncodeError, Parseable,
};

use crate::nftables::attributes::NfCounterAttribute;
use crate::nftables::NfObjectType;
use crate::NfNlaList;

/// Payload of the `NFTA_OBJ_DATA` attribute.
///
/// nftables uses a different nested attribute layout for every stateful
/// object type. Counter data is decoded; other object-specific data is
/// preserved as a typed raw attribute list.
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfObjectData {
    /// Stateful counter data (`NFT_OBJECT_COUNTER`).
    Counter(NfNlaList<NfCounterAttribute>),
    /// Object data for a type this crate does not decode.
    Unknown(NfNlaList<DefaultNla>),
}

impl NfObjectData {
    pub(crate) fn parse(
        payload: &[u8],
        object_type: Option<NfObjectType>,
    ) -> Result<Self, DecodeError> {
        Ok(match object_type {
            Some(NfObjectType::Counter) => {
                Self::Counter(NfNlaList::parse(payload)?)
            }
            _ => Self::Unknown(NfNlaList::parse(payload)?),
        })
    }
}

impl Emitable for NfObjectData {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Counter(attributes) => attributes.emit_nested(out),
            Self::Unknown(attributes) => attributes.emit_nested(out),
        }
    }
}
