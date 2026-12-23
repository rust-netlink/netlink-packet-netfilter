// SPDX-License-Identifier: MIT

const SCTP_CONNTRACK_NONE: u8 = 0;
const SCTP_CONNTRACK_CLOSED: u8 = 1;
const SCTP_CONNTRACK_COOKIE_WAIT: u8 = 2;
const SCTP_CONNTRACK_COOKIE_ECHOED: u8 = 3;
const SCTP_CONNTRACK_ESTABLISHED: u8 = 4;
const SCTP_CONNTRACK_SHUTDOWN_SENT: u8 = 5;
const SCTP_CONNTRACK_SHUTDOWN_RECD: u8 = 6;
const SCTP_CONNTRACK_SHUTDOWN_ACK_SENT: u8 = 7;
const SCTP_CONNTRACK_HEARTBEAT_SENT: u8 = 8;
const SCTP_CONNTRACK_HEARTBEAT_ACKED: u8 = 9;

/// SCTP connection tracking state (`SCTP_CONNTRACK_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfSctpState {
    /// No state (`SCTP_CONNTRACK_NONE`).
    None,
    /// Closed state (`SCTP_CONNTRACK_CLOSED`).
    Closed,
    /// Cookie-wait state (`SCTP_CONNTRACK_COOKIE_WAIT`).
    CookieWait,
    /// Cookie-echoed state (`SCTP_CONNTRACK_COOKIE_ECHOED`).
    CookieEchoed,
    /// Established state (`SCTP_CONNTRACK_ESTABLISHED`).
    Established,
    /// Shutdown-sent state (`SCTP_CONNTRACK_SHUTDOWN_SENT`).
    ShutdownSent,
    /// Shutdown-received state (`SCTP_CONNTRACK_SHUTDOWN_RECD`).
    ShutdownRecd,
    /// Shutdown-ack-sent state (`SCTP_CONNTRACK_SHUTDOWN_ACK_SENT`).
    ShutdownAckSent,
    /// Heartbeat-sent state (`SCTP_CONNTRACK_HEARTBEAT_SENT`).
    HeartbeatSent,
    /// Obsolete heartbeat-acked state (`SCTP_CONNTRACK_HEARTBEAT_ACKED`).
    HeartbeatAcked,
    /// Unknown or unsupported SCTP connection tracking state.
    Other(u8),
}

impl From<u8> for NfSctpState {
    fn from(value: u8) -> Self {
        match value {
            SCTP_CONNTRACK_NONE => Self::None,
            SCTP_CONNTRACK_CLOSED => Self::Closed,
            SCTP_CONNTRACK_COOKIE_WAIT => Self::CookieWait,
            SCTP_CONNTRACK_COOKIE_ECHOED => Self::CookieEchoed,
            SCTP_CONNTRACK_ESTABLISHED => Self::Established,
            SCTP_CONNTRACK_SHUTDOWN_SENT => Self::ShutdownSent,
            SCTP_CONNTRACK_SHUTDOWN_RECD => Self::ShutdownRecd,
            SCTP_CONNTRACK_SHUTDOWN_ACK_SENT => Self::ShutdownAckSent,
            SCTP_CONNTRACK_HEARTBEAT_SENT => Self::HeartbeatSent,
            SCTP_CONNTRACK_HEARTBEAT_ACKED => Self::HeartbeatAcked,
            value => Self::Other(value),
        }
    }
}

impl From<NfSctpState> for u8 {
    fn from(value: NfSctpState) -> Self {
        match value {
            NfSctpState::None => SCTP_CONNTRACK_NONE,
            NfSctpState::Closed => SCTP_CONNTRACK_CLOSED,
            NfSctpState::CookieWait => SCTP_CONNTRACK_COOKIE_WAIT,
            NfSctpState::CookieEchoed => SCTP_CONNTRACK_COOKIE_ECHOED,
            NfSctpState::Established => SCTP_CONNTRACK_ESTABLISHED,
            NfSctpState::ShutdownSent => SCTP_CONNTRACK_SHUTDOWN_SENT,
            NfSctpState::ShutdownRecd => SCTP_CONNTRACK_SHUTDOWN_RECD,
            NfSctpState::ShutdownAckSent => SCTP_CONNTRACK_SHUTDOWN_ACK_SENT,
            NfSctpState::HeartbeatSent => SCTP_CONNTRACK_HEARTBEAT_SENT,
            NfSctpState::HeartbeatAcked => SCTP_CONNTRACK_HEARTBEAT_ACKED,
            NfSctpState::Other(value) => value,
        }
    }
}
