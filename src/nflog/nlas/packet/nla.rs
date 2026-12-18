// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use std::ffi::{CStr, CString};

use derive_more::{From, IsVariant};
use netlink_packet_core::{
    append_u16_be, append_u32_be, parse_u16_be, parse_u32_be, DecodeError,
    DefaultNla, ErrorContext, Nla, NlaBuffer, Parseable,
};

use crate::nflog::nlas::packet::{
    hw_addr::NfHwAddr, packet_hdr::NfPacketHdr, timestamp::NfTimeStamp,
};
use netlink_packet_core::{append_bytes, EncodeError};

const NFULA_GID: u16 = libc::NFULA_GID as u16;
const NFULA_HWADDR: u16 = libc::NFULA_HWADDR as u16;
const NFULA_HWHEADER: u16 = libc::NFULA_HWHEADER as u16;
const NFULA_HWLEN: u16 = libc::NFULA_HWLEN as u16;
const NFULA_HWTYPE: u16 = libc::NFULA_HWTYPE as u16;
const NFULA_IFINDEX_INDEV: u16 = libc::NFULA_IFINDEX_INDEV as u16;
const NFULA_IFINDEX_OUTDEV: u16 = libc::NFULA_IFINDEX_OUTDEV as u16;
const NFULA_IFINDEX_PHYSINDEV: u16 = libc::NFULA_IFINDEX_PHYSINDEV as u16;
const NFULA_IFINDEX_PHYSOUTDEV: u16 = libc::NFULA_IFINDEX_PHYSOUTDEV as u16;
const NFULA_MARK: u16 = libc::NFULA_MARK as u16;
const NFULA_PACKET_HDR: u16 = libc::NFULA_PACKET_HDR as u16;
const NFULA_PAYLOAD: u16 = libc::NFULA_PAYLOAD as u16;
const NFULA_PREFIX: u16 = libc::NFULA_PREFIX as u16;
const NFULA_SEQ: u16 = libc::NFULA_SEQ as u16;
const NFULA_SEQ_GLOBAL: u16 = libc::NFULA_SEQ_GLOBAL as u16;
const NFULA_TIMESTAMP: u16 = libc::NFULA_TIMESTAMP as u16;
const NFULA_UID: u16 = libc::NFULA_UID as u16;

#[derive(Clone, Debug, PartialEq, Eq, From, IsVariant)]
#[non_exhaustive]
pub enum NfPacketNla {
    #[from]
    PacketHdr(NfPacketHdr),
    Mark(u32),
    #[from]
    Timestamp(NfTimeStamp),
    IfIndexInDev(u32),
    IfIndexOutDev(u32),
    IfIndexPhysInDev(u32),
    IfIndexPhysOutDev(u32),
    #[from]
    HwAddr(NfHwAddr),
    Payload(Vec<u8>),
    Prefix(CString),
    Uid(u32),
    Seq(u32),
    SeqGlobal(u32),
    Gid(u32),
    HwType(u16),
    HwHeader(Vec<u8>),
    HwHeaderLen(u16),
    #[from]
    Other(DefaultNla),
}

impl Nla for NfPacketNla {
    fn kind(&self) -> u16 {
        match self {
            NfPacketNla::PacketHdr(attr) => attr.kind(),
            NfPacketNla::Mark(_) => NFULA_MARK,
            NfPacketNla::Timestamp(attr) => attr.kind(),
            NfPacketNla::IfIndexInDev(_) => NFULA_IFINDEX_INDEV,
            NfPacketNla::IfIndexOutDev(_) => NFULA_IFINDEX_OUTDEV,
            NfPacketNla::IfIndexPhysInDev(_) => NFULA_IFINDEX_PHYSINDEV,
            NfPacketNla::IfIndexPhysOutDev(_) => NFULA_IFINDEX_PHYSOUTDEV,
            NfPacketNla::HwAddr(attr) => attr.kind(),
            NfPacketNla::Payload(_) => NFULA_PAYLOAD,
            NfPacketNla::Prefix(_) => NFULA_PREFIX,
            NfPacketNla::Uid(_) => NFULA_UID,
            NfPacketNla::Seq(_) => NFULA_SEQ,
            NfPacketNla::SeqGlobal(_) => NFULA_SEQ_GLOBAL,
            NfPacketNla::Gid(_) => NFULA_GID,
            NfPacketNla::HwType(_) => NFULA_HWTYPE,
            NfPacketNla::HwHeader(_) => NFULA_HWHEADER,
            NfPacketNla::HwHeaderLen(_) => NFULA_HWLEN,
            NfPacketNla::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            NfPacketNla::PacketHdr(attr) => return attr.emit_value(out),
            NfPacketNla::Mark(value) => {
                append_u32_be(out, *value);
            }
            NfPacketNla::Timestamp(attr) => return attr.emit_value(out),
            NfPacketNla::IfIndexInDev(value) => {
                append_u32_be(out, *value);
            }
            NfPacketNla::IfIndexOutDev(value) => {
                append_u32_be(out, *value);
            }
            NfPacketNla::IfIndexPhysInDev(value) => {
                append_u32_be(out, *value);
            }
            NfPacketNla::IfIndexPhysOutDev(value) => {
                append_u32_be(out, *value);
            }
            NfPacketNla::HwAddr(attr) => return attr.emit_value(out),
            NfPacketNla::Payload(vec) => append_bytes(out, vec),
            NfPacketNla::Prefix(cstring) => {
                append_bytes(out, cstring.as_bytes_with_nul())
            }
            NfPacketNla::Uid(value) => {
                append_u32_be(out, *value);
            }
            NfPacketNla::Seq(value) => {
                append_u32_be(out, *value);
            }
            NfPacketNla::SeqGlobal(value) => {
                append_u32_be(out, *value);
            }
            NfPacketNla::Gid(value) => {
                append_u32_be(out, *value);
            }
            NfPacketNla::HwType(value) => {
                append_u16_be(out, *value);
            }
            NfPacketNla::HwHeader(vec) => append_bytes(out, vec),
            NfPacketNla::HwHeaderLen(value) => {
                append_u16_be(out, *value);
            }
            NfPacketNla::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'buffer> Parseable<NlaBuffer<'buffer>> for NfPacketNla {
    fn parse(buf: &NlaBuffer<'buffer>) -> Result<Self, DecodeError> {
        let kind = buf.kind_bare();
        let payload = buf.value();
        let nla = match kind {
            NFULA_PACKET_HDR => NfPacketHdr::parse(payload)
                .context("invalid NFULA_PACKET_HDR value")?
                .into(),

            NFULA_MARK => NfPacketNla::Mark(
                parse_u32_be(payload).context("invalid NFULA_MARK value")?,
            ),
            NFULA_TIMESTAMP => NfPacketNla::Timestamp(
                NfTimeStamp::parse(payload)
                    .context("invalid NFULA_TIMESTAMP value")?,
            ),
            NFULA_IFINDEX_INDEV => NfPacketNla::IfIndexInDev(
                parse_u32_be(payload)
                    .context("invalid NFULA_IFINDEX_INDEV value")?,
            ),
            NFULA_IFINDEX_OUTDEV => NfPacketNla::IfIndexOutDev(
                parse_u32_be(payload)
                    .context("invalid NFULA_IFINDEX_OUTDEV value")?,
            ),
            NFULA_IFINDEX_PHYSINDEV => NfPacketNla::IfIndexPhysInDev(
                parse_u32_be(payload)
                    .context("invalid NFULA_IFINDEX_PHYSINDEV value")?,
            ),
            NFULA_IFINDEX_PHYSOUTDEV => NfPacketNla::IfIndexPhysOutDev(
                parse_u32_be(payload)
                    .context("invalid NFULA_IFINDEX_PHYSOUTDEV value")?,
            ),
            NFULA_HWADDR => NfPacketNla::HwAddr(
                NfHwAddr::parse(payload)
                    .context("invalid NFULA_HWADDR value")?,
            ),
            NFULA_PAYLOAD => NfPacketNla::Payload(payload.to_vec()),
            NFULA_PREFIX => NfPacketNla::Prefix(
                CStr::from_bytes_with_nul(payload)
                    .map_err(|e| DecodeError::from(e.to_string()))
                    .context("invalid NFULA_PREFIX value")?
                    .to_owned(),
            ),
            NFULA_UID => NfPacketNla::Uid(
                parse_u32_be(payload).context("invalid NFULA_UID value")?,
            ),
            NFULA_SEQ => NfPacketNla::Seq(
                parse_u32_be(payload).context("invalid NFULA_SEQ value")?,
            ),
            NFULA_SEQ_GLOBAL => NfPacketNla::SeqGlobal(
                parse_u32_be(payload)
                    .context("invalid NFULA_SEQ_GLOBAL value")?,
            ),
            NFULA_GID => NfPacketNla::Gid(
                parse_u32_be(payload).context("invalid NFULA_GID value")?,
            ),
            NFULA_HWTYPE => NfPacketNla::HwType(
                parse_u16_be(payload).context("invalid NFULA_HWTYPE value")?,
            ),
            NFULA_HWHEADER => NfPacketNla::HwHeader(payload.to_vec()),
            NFULA_HWLEN => NfPacketNla::HwHeaderLen(
                parse_u16_be(payload).context("invalid NFULA_HWLEN value")?,
            ),

            _ => NfPacketNla::Other(DefaultNla::parse(buf)?),
        };
        Ok(nla)
    }
}
