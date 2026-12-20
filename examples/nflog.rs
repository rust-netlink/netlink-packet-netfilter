// SPDX-License-Identifier: MIT

//! Configure NFLOG and print logged packet addresses.
// To run this example:
//   1) create a iptables/nft rules that send packet with group 1, for example:
//      sudo iptables -A INPUT -j NFLOG --nflog-group 1
//   2) build the example: cargo build --example nflog
//   3) run it as root: sudo ../target/debug/examples/nflog

use std::time::Duration;

use libc::NETLINK_NETFILTER;
use netlink_packet_core::{parse_ip, Emitable, NetlinkMessage, NetlinkPayload};
use netlink_packet_netfilter::{
    nflog::{
        config_request, NfConfigCmd, NfConfigFlags, NfConfigMode, NfPacketNla,
        NfTimeout, NfUlogMessage,
    },
    NfMessage, NfMessageInner, NfProtoFamily,
};
use netlink_sys::Socket;

fn get_packet_nlas(message: &NetlinkMessage<NfMessage>) -> &[NfPacketNla] {
    if let NetlinkPayload::InnerMessage(NfMessage {
        inner: NfMessageInner::Ulog(NfUlogMessage::Packet(nlas)),
        ..
    }) = &message.payload
    {
        nlas
    } else {
        &[]
    }
}

fn main() {
    let mut receive_buffer = vec![0; 4096];

    // First, we bind the socket
    let socket = Socket::new(NETLINK_NETFILTER as isize).unwrap();
    socket.bind_auto().unwrap();

    // Then we issue the PfBind command
    let packet = config_request(
        NfProtoFamily::Ipv4,
        0,
        vec![NfConfigCmd::PfBind.into()].into(),
    );
    let mut buf = Vec::new();
    packet.emit(&mut buf).unwrap();
    println!(">>> {:?}", packet);
    socket.send(&buf[..], 0).unwrap();

    // And check there is no error
    let size = socket.recv(&mut receive_buffer[..], 0).unwrap();
    let bytes = &receive_buffer[..size];
    let rx_packet = <NetlinkMessage<NfMessage>>::deserialize(bytes).unwrap();
    println!("<<< {:?}", rx_packet);
    assert!(matches!(rx_packet.payload, NetlinkPayload::Error(_)));
    if let NetlinkPayload::Error(e) = rx_packet.payload {
        assert_eq!(e.code, 0);
    }

    // After that we issue a Bind command, to start receiving packets. We can
    // also set various parameters at the same time
    let timeout: NfTimeout =
        NfTimeout::try_from(Duration::from_millis(100)).unwrap();
    let packet = config_request(
        NfProtoFamily::Ipv4,
        1,
        vec![
            NfConfigCmd::Bind.into(),
            NfConfigFlags::SeqGlobal.into(),
            NfConfigMode::PACKET_MAX.into(),
            timeout.into(),
        ]
        .into(),
    );
    let mut buf = Vec::new();
    packet.emit(&mut buf).unwrap();
    println!(">>> {:?}", packet);
    socket.send(&buf[..], 0).unwrap();

    let size = socket.recv(&mut receive_buffer[..], 0).unwrap();
    let bytes = &receive_buffer[..size];
    let rx_packet = <NetlinkMessage<NfMessage>>::deserialize(bytes).unwrap();
    println!("<<< {:?}", rx_packet);
    assert!(matches!(rx_packet.payload, NetlinkPayload::Error(_)));
    if let NetlinkPayload::Error(e) = rx_packet.payload {
        assert_eq!(e.code, 0);
    }

    // And now we can receive the packets
    loop {
        match socket.recv(&mut receive_buffer[..], 0) {
            Ok(size) => {
                let mut offset = 0;
                loop {
                    let bytes = &receive_buffer[offset..];

                    let rx_packet =
                        <NetlinkMessage<NfMessage>>::deserialize(bytes)
                            .unwrap();

                    for nla in get_packet_nlas(&rx_packet) {
                        if let NfPacketNla::Payload(payload) = nla {
                            let src = parse_ip(&payload[12..16]).unwrap();
                            let dst = parse_ip(&payload[16..20]).unwrap();
                            println!("Packet from {} to {}", src, dst);
                            break;
                        }
                    }

                    offset += rx_packet.header.length as usize;
                    if offset == size || rx_packet.header.length == 0 {
                        break;
                    }
                }
            }
            Err(e) => {
                println!("error while receiving packets: {:?}", e);
                break;
            }
        }
    }
}
