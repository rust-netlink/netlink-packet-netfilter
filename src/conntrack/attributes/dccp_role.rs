// SPDX-License-Identifier: MIT

const CT_DCCP_ROLE_CLIENT: u8 = 0;
const CT_DCCP_ROLE_SERVER: u8 = 1;

/// DCCP connection tracking role (`CT_DCCP_ROLE_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfDccpRole {
    /// Client role (`CT_DCCP_ROLE_CLIENT`).
    Client,
    /// Server role (`CT_DCCP_ROLE_SERVER`).
    Server,
    /// Unknown or unsupported DCCP connection tracking role.
    Other(u8),
}

impl From<u8> for NfDccpRole {
    fn from(value: u8) -> Self {
        match value {
            CT_DCCP_ROLE_CLIENT => Self::Client,
            CT_DCCP_ROLE_SERVER => Self::Server,
            value => Self::Other(value),
        }
    }
}

impl From<NfDccpRole> for u8 {
    fn from(value: NfDccpRole) -> Self {
        match value {
            NfDccpRole::Client => CT_DCCP_ROLE_CLIENT,
            NfDccpRole::Server => CT_DCCP_ROLE_SERVER,
            NfDccpRole::Other(value) => value,
        }
    }
}
