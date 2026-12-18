// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use bitflags::bitflags;
use netlink_packet_core::EncodeError;
use netlink_packet_core::{append_u16_be, Nla};

const NFULA_CFG_FLAGS: u16 = libc::NFULA_CFG_FLAGS as u16;

bitflags! {
    #[derive(Clone, Debug, Copy, PartialEq, Eq)]
    #[non_exhaustive]
    pub struct NfConfigFlags: u16 {
        const SEQ = libc:: NFULNL_CFG_F_SEQ as u16;
        const SEQ_GLOBAL = libc:: NFULNL_CFG_F_SEQ_GLOBAL as u16;
        const CONNTRACK = libc:: NFULNL_CFG_F_CONNTRACK as u16;
    }
}

impl Nla for NfConfigFlags {
    fn kind(&self) -> u16 {
        NFULA_CFG_FLAGS
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u16_be(out, self.bits());
        Ok(())
    }
}
