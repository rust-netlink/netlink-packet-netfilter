// SPDX-License-Identifier: MIT

// Work around a rustc nightly false positive in zerocopy-derived structs.
#![allow(uncommon_codepoints)]

//! Netfilter netlink packet types.
//!
//! This crate provides packet and attribute types for the Linux netfilter
//! netlink protocol (`nfnetlink`). It implements the payload traits from
//! [`netlink_packet_core`] so netfilter messages can be emitted and parsed
//! with [`netlink_packet_core::NetlinkMessage`].
//!
//! # Module layout
//!
//! - `acct`: netfilter accounting subsystem (`NFNL_SUBSYS_ACCT`) messages and
//!   attributes.
//! - `conntrack`: connection tracking subsystem (`NFNL_SUBSYS_CTNETLINK`)
//!   messages and attributes.
//! - `conntrack_expectation`: connection tracking expectations
//!   (`NFNL_SUBSYS_CTNETLINK_EXP`).
//! - `conntrack_helper`: connection tracking helpers (`NFNL_SUBSYS_CTHELPER`).
//! - `conntrack_timeout`: connection tracking timeout policies
//!   (`NFNL_SUBSYS_CTNETLINK_TIMEOUT`).
//! - `hook`: netfilter hook inspection (`NFNL_SUBSYS_HOOK`).
//! - `ipset`: ipset subsystem (`NFNL_SUBSYS_IPSET`) commands, sets, and
//!   elements.
//! - `nflog`: NFLOG packet logging subsystem (`NFNL_SUBSYS_ULOG`) configuration
//!   and logged packet messages.
//! - `nftables`: nftables subsystem (`NFNL_SUBSYS_NFTABLES`) tables, chains,
//!   rules, sets, set elements, generations, and expressions.
//! - `nft_compat`: nftables compatibility subsystem (`NFNL_SUBSYS_NFT_COMPAT`)
//!   queries for xtables matches and targets.
//! - `osf`: OS fingerprint subsystem (`NFNL_SUBSYS_OSF`) fingerprint messages.
//! - `queue`: netfilter queue subsystem (`NFNL_SUBSYS_QUEUE`) packet, verdict,
//!   and configuration messages.
//! - `control`: nfnetlink control messages (`NFNL_SUBSYS_NONE`), including
//!   batch begin and batch end.
//!
//! # Feature flags
//!
//! Every typed subsystem has a Cargo feature of the same name. All of them are
//! enabled by default through the `all` feature:
//!
//! - `acct`: netfilter accounting messages.
//! - `control`: nfnetlink control and batch framing messages.
//! - `conntrack`: connection tracking messages.
//! - `conntrack-expectation`: connection tracking expectation messages.
//! - `conntrack-helper`: connection tracking helper messages.
//! - `conntrack-timeout`: connection tracking timeout policy messages.
//! - `hook`: netfilter hook inspection messages.
//! - `nflog`: NFLOG configuration and packet messages.
//! - `nftables`: nftables messages.
//! - `nft-compat`: nftables compatibility requests.
//! - `ipset`: ipset commands, sets, and elements.
//! - `osf`: OS fingerprint messages.
//! - `queue`: netfilter queue packet, verdict, and configuration messages.
//!
//! Disabling a subsystem removes its module, [`NfMessageInner`] variants, and
//! parsing code. Messages from that subsystem are preserved as opaque
//! [`NfMessageInner::Other`] payloads. The `conntrack-expectation` feature
//! enables `conntrack` for tuple types. `nflog` enables `conntrack` and
//! `nftables` because NFLOG packet attributes reuse conntrack attributes and
//! nftables hook-number types. `queue` enables `conntrack` and
//! `conntrack-expectation` because queued packets embed conntrack and
//! expectation attributes.
//!
//! # Netfilter header
//!
//! Every netfilter netlink payload starts with an `nfgenmsg` header
//! represented by [`NfHeader`]. It contains the protocol family
//! ([`NfProtoFamily`]), a version byte, and a 16-bit `res_id`. The `res_id`
//! field is stored in host byte order in Rust and encoded in network byte
//! order on the wire. For control and NFLOG messages it carries the subsystem
//! or NFLOG group number.
//!
//! # Subsystem and message type encoding
//!
//! The 16-bit netlink message type is split into an 8-bit subsystem ID and an
//! 8-bit subsystem-specific message type:
//!
//! ```text
//! (subsystem << 8) | subsystem_message_type
//! ```
//!
//! [`NfMessage::message_type`] returns this combined value and
//! [`NfMessage::subsystem`] returns the corresponding [`NfSubsystem`].
//! [`NfSubsystem`] recognizes all current kernel subsystem IDs:
//!
//! - `Control` (0), `Conntrack` (1), `ConntrackExpectation` (2), `Queue` (3)
//! - `Ulog` (4), `Osf` (5), `IpSet` (6), `Acct` (7)
//! - `ConntrackTimeout` (8), `ConntrackHelper` (9), `Nftables` (10)
//! - `NftCompat` (11), and `Hook` (12)
//!
//! Every subsystem ID recognized by [`NfSubsystem`] has a typed message
//! module. [`NfSubsystem::Other`] preserves IDs unknown to this crate.
//!
//! # Unknown messages and attributes
//!
//! Unknown netfilter messages are preserved without interpreting their
//! payload:
//!
//! - A message from an unknown subsystem is stored as [`NfMessageInner::Other`]
//!   with the core [`DefaultMessage`] type. Its message type is the combined
//!   16-bit value and its payload is the raw bytes after the 4-byte netfilter
//!   header.
//! - A message with an unknown type inside a typed subsystem is stored in that
//!   subsystem's `Other` variant as [`NfDefaultMessage`], which holds the 8-bit
//!   message type and the raw payload.
//! - Unknown attributes are stored as `Other(DefaultNla)` and preserve their
//!   attribute kind, flag bits (including `NLA_F_NESTED`), and payload.
//!
//! Opaque message payloads are emitted unchanged, so arbitrary bytes and
//! non-canonical NLA padding survive parse/emit round trips.
//!
//! # Typed attributes and byte-exact round trips
//!
//! Typed attribute lists use [`NfNlaList`], which stores the raw 16-bit NLA
//! type word for every value. Parsing a captured message retains the exact
//! presence or absence of flags such as `NLA_F_NESTED`; emitting the parsed
//! message writes those type words back unchanged. A parse/emit round trip of
//! an unmodified captured message is therefore byte-exact for both typed and
//! opaque messages.
//!
//! Constructing an [`NfNlaList`] from a `Vec` derives the canonical type word
//! from each value. Newly constructed nftables nested attributes follow the
//! kernel dump convention and are created without `NLA_F_NESTED`. Geneve
//! tunnel options are the exception because the kernel parses them with
//! `nla_parse_nested()`, which requires the flag. Use
//! [`NfNla`] when wrapping one attribute and the raw type word must be
//! controlled explicitly. Nested nftables expression and set element data
//! attributes store their inner `NfDataAttribute` in `NfNla` for the same
//! reason: kernel replies may omit `NLA_F_NESTED` on the inner
//! `NFTA_DATA_VERDICT` wrapper.
//!
//! [`NfNlaList`] provides explicit [`NfNlaParseMode::Strict`] and
//! [`NfNlaParseMode::Legacy`] parsing modes. Strict mode requires the raw
//! `NLA_F_NESTED` flag to match the canonical constructor form; legacy mode
//! accepts both the kernel dump and userspace request conventions.
//! [`NftablesMessage::parse_with_family_strict`] applies strict mode to the
//! top-level nftables attribute list. The default `parse` methods remain
//! legacy because some kernel replies still set `NLA_F_NESTED`.
//!
//!
//! # Example
//!
//! Build, emit, and parse an nftables `NFT_MSG_GETGEN` request:
//!
//! ```rust
//! # fn main() {
//! # #[cfg(feature = "nftables")]
//! # {
//! use netlink_packet_core::{
//!     Emitable, NetlinkHeader, NetlinkMessage, NetlinkPayload,
//!     NLM_F_REQUEST,
//! };
//! use netlink_packet_netfilter::{
//!     nftables::{NfGenMessage, NftablesMessage},
//!     NfHeader, NfMessage, NfProtoFamily,
//! };
//!
//! let nf = NfMessage::new(
//!     NfHeader::new(NfProtoFamily::Unspec, 0, 0),
//!     NftablesMessage::GetGen(NfGenMessage::default()),
//! );
//! let message = NetlinkMessage::new(
//!     NetlinkHeader::new(NLM_F_REQUEST, 1, 0),
//!     NetlinkPayload::from(nf.clone()),
//! );
//!
//! let mut buffer = Vec::new();
//! message.emit(&mut buffer).unwrap();
//! let parsed = NetlinkMessage::<NfMessage>::deserialize(&buffer).unwrap();
//! assert_eq!(parsed.header.message_type, 0x0a10);
//! assert_eq!(parsed.payload, NetlinkPayload::from(nf));
//! # }
//! # }
//! ```
//!
//! An unknown subsystem message keeps its raw payload bytes:
//!
//! ```rust
//! use netlink_packet_core::ParseableParametrized;
//! use netlink_packet_netfilter::{NfMessage, NfMessageInner, NfSubsystem};
//!
//! let payload = [0xde, 0xad, 0xbe, 0xef];
//! let message_type =
//!     (u8::from(NfSubsystem::Other(0x42)) as u16) << 8 | 0xfe;
//! let mut raw = vec![2, 0, 0, 0]; // nfgenmsg: IPv4, version 0, res_id 0
//! raw.extend_from_slice(&payload);
//! let message = NfMessage::parse_with_param(&raw, message_type).unwrap();
//! assert!(matches!(
//!     message.inner,
//!     NfMessageInner::Other(ref inner) if inner.payload() == &payload[..]
//! ));
//! ```

mod default;
mod message;
pub(crate) mod nlas;
mod typed_nla;

// test data are using hard coded little endian byte order, not for big-endian
#[cfg(all(test, feature = "all", not(target_endian = "big")))]
mod tests;

#[cfg(feature = "acct")]
pub mod acct;
#[cfg(feature = "conntrack")]
pub mod conntrack;
#[cfg(feature = "conntrack-expectation")]
pub mod conntrack_expectation;
#[cfg(feature = "conntrack-helper")]
pub mod conntrack_helper;
#[cfg(feature = "conntrack-timeout")]
pub mod conntrack_timeout;
#[cfg(feature = "control")]
pub mod control;
#[cfg(feature = "hook")]
pub mod hook;
#[cfg(feature = "ipset")]
pub mod ipset;
#[cfg(feature = "nflog")]
pub mod nflog;
#[cfg(feature = "nft-compat")]
pub mod nft_compat;
#[cfg(feature = "nftables")]
pub mod nftables;
#[cfg(feature = "osf")]
pub mod osf;
#[cfg(feature = "queue")]
pub mod queue;
pub use self::default::NfDefaultMessage;
pub use self::message::{
    NfHeader, NfMessage, NfMessageInner, NfProtoFamily, NfSubsystem,
};
pub use self::typed_nla::{NfNla, NfNlaList, NfNlaParseMode};
pub use netlink_packet_core::{DefaultMessage, EthernetProtocol};
