// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    NetlinkHeader, NetlinkMessage, NetlinkPayload, NLM_F_ACK, NLM_F_REQUEST,
};

use crate::{message::NfProtoFamily, NfHeader, NfMessage};

use super::{NfConfigNla, NfULogMessage};

const NFNETLINK_V0: u8 = libc::NFNETLINK_V0 as u8;

/// Build an NFLOG configuration request (`NFULNL_MSG_CONFIG`) for the given
/// protocol family, group number, and attributes.
pub fn config_request(
    family: NfProtoFamily,
    group_num: u16,
    nlas: Vec<NfConfigNla>,
) -> NetlinkMessage<NfMessage> {
    let mut hdr = NetlinkHeader::default();
    hdr.flags = NLM_F_REQUEST | NLM_F_ACK;
    NetlinkMessage::new(
        hdr,
        NetlinkPayload::from(NfMessage::new(
            NfHeader::new(family, NFNETLINK_V0, group_num),
            NfULogMessage::Config(nlas),
        )),
    )
}
