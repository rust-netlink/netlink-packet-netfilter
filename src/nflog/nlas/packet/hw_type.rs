// SPDX-License-Identifier: MIT

const ARPHRD_NETROM: u16 = 0;
const ARPHRD_ETHER: u16 = 1;
const ARPHRD_EETHER: u16 = 2;
const ARPHRD_AX25: u16 = 3;
const ARPHRD_PRONET: u16 = 4;
const ARPHRD_CHAOS: u16 = 5;
const ARPHRD_IEEE802: u16 = 6;
const ARPHRD_ARCNET: u16 = 7;
const ARPHRD_APPLETLK: u16 = 8;
const ARPHRD_DLCI: u16 = 15;
const ARPHRD_ATM: u16 = 19;
const ARPHRD_METRICOM: u16 = 23;
const ARPHRD_IEEE1394: u16 = 24;
const ARPHRD_EUI64: u16 = 27;
const ARPHRD_INFINIBAND: u16 = 32;
const ARPHRD_SLIP: u16 = 256;
const ARPHRD_CSLIP: u16 = 257;
const ARPHRD_SLIP6: u16 = 258;
const ARPHRD_CSLIP6: u16 = 259;
const ARPHRD_RSRVD: u16 = 260;
const ARPHRD_ADAPT: u16 = 264;
const ARPHRD_ROSE: u16 = 270;
const ARPHRD_X25: u16 = 271;
const ARPHRD_HWX25: u16 = 272;
const ARPHRD_CAN: u16 = 280;
const ARPHRD_MCTP: u16 = 290;
const ARPHRD_PPP: u16 = 512;
const ARPHRD_CISCO: u16 = 513;
const ARPHRD_LAPB: u16 = 516;
const ARPHRD_DDCMP: u16 = 517;
const ARPHRD_RAWHDLC: u16 = 518;
const ARPHRD_RAWIP: u16 = 519;
const ARPHRD_TUNNEL: u16 = 768;
const ARPHRD_TUNNEL6: u16 = 769;
const ARPHRD_FRAD: u16 = 770;
const ARPHRD_SKIP: u16 = 771;
const ARPHRD_LOOPBACK: u16 = 772;
const ARPHRD_LOCALTLK: u16 = 773;
const ARPHRD_FDDI: u16 = 774;
const ARPHRD_BIF: u16 = 775;
const ARPHRD_SIT: u16 = 776;
const ARPHRD_IPDDP: u16 = 777;
const ARPHRD_IPGRE: u16 = 778;
const ARPHRD_PIMREG: u16 = 779;
const ARPHRD_HIPPI: u16 = 780;
const ARPHRD_ASH: u16 = 781;
const ARPHRD_ECONET: u16 = 782;
const ARPHRD_IRDA: u16 = 783;
const ARPHRD_FCPP: u16 = 784;
const ARPHRD_FCAL: u16 = 785;
const ARPHRD_FCPL: u16 = 786;
const ARPHRD_FCFABRIC: u16 = 787;
const ARPHRD_IEEE802_TR: u16 = 800;
const ARPHRD_IEEE80211: u16 = 801;
const ARPHRD_IEEE80211_PRISM: u16 = 802;
const ARPHRD_IEEE80211_RADIOTAP: u16 = 803;
const ARPHRD_IEEE802154: u16 = 804;
const ARPHRD_IEEE802154_MONITOR: u16 = 805;
const ARPHRD_PHONET: u16 = 820;
const ARPHRD_PHONET_PIPE: u16 = 821;
const ARPHRD_CAIF: u16 = 822;
const ARPHRD_IP6GRE: u16 = 823;
const ARPHRD_NETLINK: u16 = 824;
const ARPHRD_6LOWPAN: u16 = 825;
const ARPHRD_VSOCKMON: u16 = 826;
const ARPHRD_NONE: u16 = 0xfffe;
const ARPHRD_VOID: u16 = 0xffff;

/// ARP hardware type (`ARPHRD_*`) carried by `NFULA_HWTYPE`.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfArpHwType {
    /// NET/ROM pseudo (`ARPHRD_NETROM`).
    Netrom,
    /// Ethernet (`ARPHRD_ETHER`).
    Ether,
    /// Experimental Ethernet (`ARPHRD_EETHER`).
    Eether,
    /// AX.25 (`ARPHRD_AX25`).
    Ax25,
    /// PROnet token ring (`ARPHRD_PRONET`).
    Pronet,
    /// Chaosnet (`ARPHRD_CHAOS`).
    Chaos,
    /// IEEE 802.2 (`ARPHRD_IEEE802`).
    Ieee802,
    /// ARCnet (`ARPHRD_ARCNET`).
    Arcnet,
    /// AppleTalk (`ARPHRD_APPLETLK`).
    AppleTalk,
    /// Frame Relay DLCI (`ARPHRD_DLCI`).
    Dlci,
    /// ATM (`ARPHRD_ATM`).
    Atm,
    /// Metricom STRIP (`ARPHRD_METRICOM`).
    Metricom,
    /// IEEE 1394 (`ARPHRD_IEEE1394`).
    Ieee1394,
    /// EUI-64 (`ARPHRD_EUI64`).
    Eui64,
    /// InfiniBand (`ARPHRD_INFINIBAND`).
    Infiniband,
    /// SLIP (`ARPHRD_SLIP`).
    Slip,
    /// CSLIP (`ARPHRD_CSLIP`).
    CSlip,
    /// SLIP6 (`ARPHRD_SLIP6`).
    Slip6,
    /// CSLIP6 (`ARPHRD_CSLIP6`).
    CSlip6,
    /// Reserved (`ARPHRD_RSRVD`).
    Rsrvd,
    /// Adapt (`ARPHRD_ADAPT`).
    Adapt,
    /// ROSE (`ARPHRD_ROSE`).
    Rose,
    /// X.25 (`ARPHRD_X25`).
    X25,
    /// X.25 in firmware (`ARPHRD_HWX25`).
    HwX25,
    /// Controller Area Network (`ARPHRD_CAN`).
    Can,
    /// MCTP (`ARPHRD_MCTP`).
    Mctp,
    /// PPP (`ARPHRD_PPP`).
    Ppp,
    /// Cisco HDLC (`ARPHRD_CISCO`, also `ARPHRD_HDLC`).
    Cisco,
    /// LAPB (`ARPHRD_LAPB`).
    Lapb,
    /// DDCMP (`ARPHRD_DDCMP`).
    Ddcmp,
    /// Raw HDLC (`ARPHRD_RAWHDLC`).
    RawHdlc,
    /// Raw IP (`ARPHRD_RAWIP`).
    RawIp,
    /// IPIP tunnel (`ARPHRD_TUNNEL`).
    Tunnel,
    /// IP6IP6 tunnel (`ARPHRD_TUNNEL6`).
    Tunnel6,
    /// Frame Relay Access Device (`ARPHRD_FRAD`).
    Frad,
    /// SKIP vif (`ARPHRD_SKIP`).
    Skip,
    /// Loopback device (`ARPHRD_LOOPBACK`).
    Loopback,
    /// Localtalk device (`ARPHRD_LOCALTLK`).
    Localtalk,
    /// Fiber Distributed Data Interface (`ARPHRD_FDDI`).
    Fddi,
    /// AP1000 BIF (`ARPHRD_BIF`).
    Bif,
    /// IPv6-in-IPv4 (`ARPHRD_SIT`).
    Sit,
    /// IP over DDP tunnel (`ARPHRD_IPDDP`).
    IpDdp,
    /// GRE over IP (`ARPHRD_IPGRE`).
    IpGre,
    /// PIMSM register interface (`ARPHRD_PIMREG`).
    PimReg,
    /// High Performance Parallel Interface (`ARPHRD_HIPPI`).
    Hippi,
    /// Nexus 64Mbps Ash (`ARPHRD_ASH`).
    Ash,
    /// Acorn Econet (`ARPHRD_ECONET`).
    Econet,
    /// Linux-IrDA (`ARPHRD_IRDA`).
    Irda,
    /// Point-to-point Fibre Channel (`ARPHRD_FCPP`).
    FcPp,
    /// Fibre Channel arbitrated loop (`ARPHRD_FCAL`).
    FcAl,
    /// Fibre Channel public loop (`ARPHRD_FCPL`).
    FcPl,
    /// Fibre Channel fabric (`ARPHRD_FCFABRIC`).
    FcFabric,
    /// IEEE 802.5 token ring (`ARPHRD_IEEE802_TR`).
    Ieee802Tr,
    /// IEEE 802.11 (`ARPHRD_IEEE80211`).
    Ieee80211,
    /// IEEE 802.11 with Prism header (`ARPHRD_IEEE80211_PRISM`).
    Ieee80211Prism,
    /// IEEE 802.11 with radiotap header (`ARPHRD_IEEE80211_RADIOTAP`).
    Ieee80211Radiotap,
    /// IEEE 802.15.4 (`ARPHRD_IEEE802154`).
    Ieee802154,
    /// IEEE 802.15.4 monitor (`ARPHRD_IEEE802154_MONITOR`).
    Ieee802154Monitor,
    /// PhoNet (`ARPHRD_PHONET`).
    Phonet,
    /// PhoNet pipe header (`ARPHRD_PHONET_PIPE`).
    PhonetPipe,
    /// CAIF (`ARPHRD_CAIF`).
    Caif,
    /// GRE over IPv6 (`ARPHRD_IP6GRE`).
    Ip6Gre,
    /// Netlink header (`ARPHRD_NETLINK`).
    Netlink,
    /// IPv6 over LoWPAN (`ARPHRD_6LOWPAN`).
    SixLowPan,
    /// AF_VSOCK monitor header (`ARPHRD_VSOCKMON`).
    VsockMon,
    /// Zero-length header (`ARPHRD_NONE`).
    None,
    /// Unknown hardware type (`ARPHRD_VOID`).
    Void,
    /// Unknown or unsupported hardware type.
    Other(u16),
}

impl From<NfArpHwType> for u16 {
    fn from(hw_type: NfArpHwType) -> Self {
        match hw_type {
            NfArpHwType::Netrom => ARPHRD_NETROM,
            NfArpHwType::Ether => ARPHRD_ETHER,
            NfArpHwType::Eether => ARPHRD_EETHER,
            NfArpHwType::Ax25 => ARPHRD_AX25,
            NfArpHwType::Pronet => ARPHRD_PRONET,
            NfArpHwType::Chaos => ARPHRD_CHAOS,
            NfArpHwType::Ieee802 => ARPHRD_IEEE802,
            NfArpHwType::Arcnet => ARPHRD_ARCNET,
            NfArpHwType::AppleTalk => ARPHRD_APPLETLK,
            NfArpHwType::Dlci => ARPHRD_DLCI,
            NfArpHwType::Atm => ARPHRD_ATM,
            NfArpHwType::Metricom => ARPHRD_METRICOM,
            NfArpHwType::Ieee1394 => ARPHRD_IEEE1394,
            NfArpHwType::Eui64 => ARPHRD_EUI64,
            NfArpHwType::Infiniband => ARPHRD_INFINIBAND,
            NfArpHwType::Slip => ARPHRD_SLIP,
            NfArpHwType::CSlip => ARPHRD_CSLIP,
            NfArpHwType::Slip6 => ARPHRD_SLIP6,
            NfArpHwType::CSlip6 => ARPHRD_CSLIP6,
            NfArpHwType::Rsrvd => ARPHRD_RSRVD,
            NfArpHwType::Adapt => ARPHRD_ADAPT,
            NfArpHwType::Rose => ARPHRD_ROSE,
            NfArpHwType::X25 => ARPHRD_X25,
            NfArpHwType::HwX25 => ARPHRD_HWX25,
            NfArpHwType::Can => ARPHRD_CAN,
            NfArpHwType::Mctp => ARPHRD_MCTP,
            NfArpHwType::Ppp => ARPHRD_PPP,
            NfArpHwType::Cisco => ARPHRD_CISCO,
            NfArpHwType::Lapb => ARPHRD_LAPB,
            NfArpHwType::Ddcmp => ARPHRD_DDCMP,
            NfArpHwType::RawHdlc => ARPHRD_RAWHDLC,
            NfArpHwType::RawIp => ARPHRD_RAWIP,
            NfArpHwType::Tunnel => ARPHRD_TUNNEL,
            NfArpHwType::Tunnel6 => ARPHRD_TUNNEL6,
            NfArpHwType::Frad => ARPHRD_FRAD,
            NfArpHwType::Skip => ARPHRD_SKIP,
            NfArpHwType::Loopback => ARPHRD_LOOPBACK,
            NfArpHwType::Localtalk => ARPHRD_LOCALTLK,
            NfArpHwType::Fddi => ARPHRD_FDDI,
            NfArpHwType::Bif => ARPHRD_BIF,
            NfArpHwType::Sit => ARPHRD_SIT,
            NfArpHwType::IpDdp => ARPHRD_IPDDP,
            NfArpHwType::IpGre => ARPHRD_IPGRE,
            NfArpHwType::PimReg => ARPHRD_PIMREG,
            NfArpHwType::Hippi => ARPHRD_HIPPI,
            NfArpHwType::Ash => ARPHRD_ASH,
            NfArpHwType::Econet => ARPHRD_ECONET,
            NfArpHwType::Irda => ARPHRD_IRDA,
            NfArpHwType::FcPp => ARPHRD_FCPP,
            NfArpHwType::FcAl => ARPHRD_FCAL,
            NfArpHwType::FcPl => ARPHRD_FCPL,
            NfArpHwType::FcFabric => ARPHRD_FCFABRIC,
            NfArpHwType::Ieee802Tr => ARPHRD_IEEE802_TR,
            NfArpHwType::Ieee80211 => ARPHRD_IEEE80211,
            NfArpHwType::Ieee80211Prism => ARPHRD_IEEE80211_PRISM,
            NfArpHwType::Ieee80211Radiotap => ARPHRD_IEEE80211_RADIOTAP,
            NfArpHwType::Ieee802154 => ARPHRD_IEEE802154,
            NfArpHwType::Ieee802154Monitor => ARPHRD_IEEE802154_MONITOR,
            NfArpHwType::Phonet => ARPHRD_PHONET,
            NfArpHwType::PhonetPipe => ARPHRD_PHONET_PIPE,
            NfArpHwType::Caif => ARPHRD_CAIF,
            NfArpHwType::Ip6Gre => ARPHRD_IP6GRE,
            NfArpHwType::Netlink => ARPHRD_NETLINK,
            NfArpHwType::SixLowPan => ARPHRD_6LOWPAN,
            NfArpHwType::VsockMon => ARPHRD_VSOCKMON,
            NfArpHwType::None => ARPHRD_NONE,
            NfArpHwType::Void => ARPHRD_VOID,
            NfArpHwType::Other(hw_type) => hw_type,
        }
    }
}

impl From<u16> for NfArpHwType {
    fn from(hw_type: u16) -> Self {
        match hw_type {
            ARPHRD_NETROM => Self::Netrom,
            ARPHRD_ETHER => Self::Ether,
            ARPHRD_EETHER => Self::Eether,
            ARPHRD_AX25 => Self::Ax25,
            ARPHRD_PRONET => Self::Pronet,
            ARPHRD_CHAOS => Self::Chaos,
            ARPHRD_IEEE802 => Self::Ieee802,
            ARPHRD_ARCNET => Self::Arcnet,
            ARPHRD_APPLETLK => Self::AppleTalk,
            ARPHRD_DLCI => Self::Dlci,
            ARPHRD_ATM => Self::Atm,
            ARPHRD_METRICOM => Self::Metricom,
            ARPHRD_IEEE1394 => Self::Ieee1394,
            ARPHRD_EUI64 => Self::Eui64,
            ARPHRD_INFINIBAND => Self::Infiniband,
            ARPHRD_SLIP => Self::Slip,
            ARPHRD_CSLIP => Self::CSlip,
            ARPHRD_SLIP6 => Self::Slip6,
            ARPHRD_CSLIP6 => Self::CSlip6,
            ARPHRD_RSRVD => Self::Rsrvd,
            ARPHRD_ADAPT => Self::Adapt,
            ARPHRD_ROSE => Self::Rose,
            ARPHRD_X25 => Self::X25,
            ARPHRD_HWX25 => Self::HwX25,
            ARPHRD_CAN => Self::Can,
            ARPHRD_MCTP => Self::Mctp,
            ARPHRD_PPP => Self::Ppp,
            ARPHRD_CISCO => Self::Cisco,
            ARPHRD_LAPB => Self::Lapb,
            ARPHRD_DDCMP => Self::Ddcmp,
            ARPHRD_RAWHDLC => Self::RawHdlc,
            ARPHRD_RAWIP => Self::RawIp,
            ARPHRD_TUNNEL => Self::Tunnel,
            ARPHRD_TUNNEL6 => Self::Tunnel6,
            ARPHRD_FRAD => Self::Frad,
            ARPHRD_SKIP => Self::Skip,
            ARPHRD_LOOPBACK => Self::Loopback,
            ARPHRD_LOCALTLK => Self::Localtalk,
            ARPHRD_FDDI => Self::Fddi,
            ARPHRD_BIF => Self::Bif,
            ARPHRD_SIT => Self::Sit,
            ARPHRD_IPDDP => Self::IpDdp,
            ARPHRD_IPGRE => Self::IpGre,
            ARPHRD_PIMREG => Self::PimReg,
            ARPHRD_HIPPI => Self::Hippi,
            ARPHRD_ASH => Self::Ash,
            ARPHRD_ECONET => Self::Econet,
            ARPHRD_IRDA => Self::Irda,
            ARPHRD_FCPP => Self::FcPp,
            ARPHRD_FCAL => Self::FcAl,
            ARPHRD_FCPL => Self::FcPl,
            ARPHRD_FCFABRIC => Self::FcFabric,
            ARPHRD_IEEE802_TR => Self::Ieee802Tr,
            ARPHRD_IEEE80211 => Self::Ieee80211,
            ARPHRD_IEEE80211_PRISM => Self::Ieee80211Prism,
            ARPHRD_IEEE80211_RADIOTAP => Self::Ieee80211Radiotap,
            ARPHRD_IEEE802154 => Self::Ieee802154,
            ARPHRD_IEEE802154_MONITOR => Self::Ieee802154Monitor,
            ARPHRD_PHONET => Self::Phonet,
            ARPHRD_PHONET_PIPE => Self::PhonetPipe,
            ARPHRD_CAIF => Self::Caif,
            ARPHRD_IP6GRE => Self::Ip6Gre,
            ARPHRD_NETLINK => Self::Netlink,
            ARPHRD_6LOWPAN => Self::SixLowPan,
            ARPHRD_VSOCKMON => Self::VsockMon,
            ARPHRD_NONE => Self::None,
            ARPHRD_VOID => Self::Void,
            hw_type => Self::Other(hw_type),
        }
    }
}
