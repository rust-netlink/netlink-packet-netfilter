// SPDX-License-Identifier: MIT

use netlink_packet_core::{DecodeError, ErrorContext as _, Parseable};

use crate::nftables::object::{NfObjectAttribute, NfObjectData};
use crate::nftables::NfObjectType;
use crate::nlas::parse_nf_nla_list_with;
use crate::NfNlaList;

/// Stateful object message attributes for `NFT_MSG_NEWOBJ`,
/// `NFT_MSG_GETOBJ`, `NFT_MSG_DELOBJ`, `NFT_MSG_GETOBJ_RESET`, and
/// `NFT_MSG_DESTROYOBJ`.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct NfObjectMessage {
    /// Stateful object attributes.
    pub attributes: NfNlaList<NfObjectAttribute>,
}

impl NfObjectMessage {
    /// Return the parsed `NFTA_OBJ_TYPE`, if present.
    pub fn object_type(&self) -> Option<NfObjectType> {
        self.attributes
            .iter()
            .find_map(|attribute| match attribute {
                NfObjectAttribute::Type(object_type) => Some(*object_type),
                _ => None,
            })
    }

    /// Return the parsed `NFTA_OBJ_DATA`, if present.
    pub fn data(&self) -> Option<&NfObjectData> {
        self.attributes
            .iter()
            .find_map(|attribute| match attribute {
                NfObjectAttribute::Data(data) => Some(data),
                _ => None,
            })
    }
}

impl Parseable<[u8]> for NfObjectMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let mut object_type = None;
        let attributes = parse_nf_nla_list_with(buf, |nla| {
            let attribute =
                NfObjectAttribute::parse_with_object_type(&nla, object_type)
                    .context("invalid stateful object attribute")?;
            if let NfObjectAttribute::Type(parsed_type) = &attribute {
                object_type = Some(*parsed_type);
            }
            Ok(attribute)
        })
        .context("failed to parse stateful object message nla")?;
        Ok(Self { attributes })
    }
}
