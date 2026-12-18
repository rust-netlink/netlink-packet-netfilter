// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::EncodeError;
use netlink_packet_core::Nla;

const NFULA_CFG_CMD: u16 = libc::NFULA_CFG_CMD as u16;
const NFULNL_CFG_CMD_NONE: u8 = libc::NFULNL_CFG_CMD_NONE as u8;
const NFULNL_CFG_CMD_BIND: u8 = libc::NFULNL_CFG_CMD_BIND as u8;
const NFULNL_CFG_CMD_UNBIND: u8 = libc::NFULNL_CFG_CMD_UNBIND as u8;
const NFULNL_CFG_CMD_PF_BIND: u8 = libc::NFULNL_CFG_CMD_PF_BIND as u8;
const NFULNL_CFG_CMD_PF_UNBIND: u8 = libc::NFULNL_CFG_CMD_PF_UNBIND as u8;

/// NFLOG configuration command (`NFULNL_CFG_CMD_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfConfigCmd {
    /// No command (`NFULNL_CFG_CMD_NONE`).
    None,
    /// Bind to an NFLOG group (`NFULNL_CFG_CMD_BIND`).
    Bind,
    /// Unbind from an NFLOG group (`NFULNL_CFG_CMD_UNBIND`).
    Unbind,
    /// Bind a protocol family to the NFLOG logger (`NFULNL_CFG_CMD_PF_BIND`).
    PfBind,
    /// Unbind a protocol family (`NFULNL_CFG_CMD_PF_UNBIND`).
    PfUnbind,
    /// Unknown or unsupported command.
    Other(u8),
}

impl From<NfConfigCmd> for u8 {
    fn from(cmd: NfConfigCmd) -> Self {
        match cmd {
            NfConfigCmd::None => NFULNL_CFG_CMD_NONE,
            NfConfigCmd::Bind => NFULNL_CFG_CMD_BIND,
            NfConfigCmd::Unbind => NFULNL_CFG_CMD_UNBIND,
            NfConfigCmd::PfBind => NFULNL_CFG_CMD_PF_BIND,
            NfConfigCmd::PfUnbind => NFULNL_CFG_CMD_PF_UNBIND,
            NfConfigCmd::Other(cmd) => cmd,
        }
    }
}

impl From<u8> for NfConfigCmd {
    fn from(cmd: u8) -> Self {
        match cmd {
            NFULNL_CFG_CMD_NONE => NfConfigCmd::None,
            NFULNL_CFG_CMD_BIND => NfConfigCmd::Bind,
            NFULNL_CFG_CMD_UNBIND => NfConfigCmd::Unbind,
            NFULNL_CFG_CMD_PF_BIND => NfConfigCmd::PfBind,
            NFULNL_CFG_CMD_PF_UNBIND => NfConfigCmd::PfUnbind,
            cmd => NfConfigCmd::Other(cmd),
        }
    }
}

impl Nla for NfConfigCmd {
    fn kind(&self) -> u16 {
        NFULA_CFG_CMD
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        out.push((*self).into());
        Ok(())
    }
}
