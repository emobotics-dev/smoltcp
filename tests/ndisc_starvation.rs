//! IPv6 counterpart of `arp_starvation`: a TCP connect to an on-link address that never answers
//! neighbor solicitation must not stop a UDP datagram to another on-link neighbor.
//!
//! Seen on an embedded station: its OCPP connect to an unreachable link-local CSMS kept the
//! neighbor cache silenced, so the control-pilot datagrams to the vehicle, a neighbor known only
//! from multicast it had received, were never resolved and never sent.
use std::collections::VecDeque;

use smoltcp::iface::{Config, Interface, SocketSet, SocketStorage};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant;
use smoltcp::wire::{
    EthernetAddress, EthernetFrame, EthernetProtocol, Icmpv6Packet, Icmpv6Repr, IpCidr, IpProtocol,
    Ipv6Address, Ipv6Packet, Ipv6Repr, NdiscNeighborFlags, NdiscRepr,
};

const ME: Ipv6Address = Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x39);
const SILENT_NEIGHBOR: Ipv6Address = Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
const PEER: Ipv6Address = Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);
const MY_MAC: EthernetAddress = EthernetAddress([2, 0, 0, 0, 0, 0x39]);
const PEER_MAC: EthernetAddress = EthernetAddress([2, 0, 0, 0, 0, 2]);

#[derive(Default)]
struct Wire {
    inbound: VecDeque<Vec<u8>>,
    outbound: Vec<Vec<u8>>,
}

struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut Vec<Vec<u8>>);

impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut frame = vec![0; len];
        let result = f(&mut frame);
        self.0.push(frame);
        result
    }
}

impl Device for Wire {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;

    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
        let frame = self.inbound.pop_front()?;
        Some((Rx(frame), Tx(&mut self.outbound)))
    }

    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        Some(Tx(&mut self.outbound))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = 1514;
        caps
    }
}

/// The peer's answer to a solicitation of its address.
fn peer_neighbor_advert() -> Vec<u8> {
    let icmp = Icmpv6Repr::Ndisc(NdiscRepr::NeighborAdvert {
        flags: NdiscNeighborFlags::SOLICITED,
        target_addr: PEER,
        lladdr: Some(PEER_MAC.into()),
    });
    let ip = Ipv6Repr {
        src_addr: PEER,
        dst_addr: ME,
        next_header: IpProtocol::Icmpv6,
        payload_len: icmp.buffer_len(),
        hop_limit: 255,
    };
    let mut frame = vec![0; 14 + ip.buffer_len() + icmp.buffer_len()];
    let mut ethernet = EthernetFrame::new_unchecked(&mut frame);
    ethernet.set_dst_addr(MY_MAC);
    ethernet.set_src_addr(PEER_MAC);
    ethernet.set_ethertype(EthernetProtocol::Ipv6);
    let mut packet = Ipv6Packet::new_unchecked(ethernet.payload_mut());
    ip.emit(&mut packet);
    icmp.emit(
        &PEER,
        &ME,
        &mut Icmpv6Packet::new_unchecked(packet.payload_mut()),
        &ChecksumCapabilities::default(),
    );
    frame
}

/// A connect to the silent neighbor starts at 1 s and keeps retrying; a datagram to the peer is
/// queued at `send_ms`. The silent neighbor answers no solicitation, the peer answers each one.
/// Returns when the datagram left, in ms.
fn datagram_sent_ms(send_ms: i64) -> Option<i64> {
    let mut wire = Wire::default();
    let mut iface = Interface::new(Config::new(MY_MAC.into()), &mut wire, Instant::ZERO);
    iface.update_ip_addrs(|addrs| addrs.push(IpCidr::new(ME.into(), 64)).unwrap());
    let mut storage: [SocketStorage; 2] = Default::default();
    let mut sockets = SocketSet::new(&mut storage[..]);
    let connect = sockets.add(tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; 1024]),
        tcp::SocketBuffer::new(vec![0; 1024]),
    ));
    let mut datagrams = udp::Socket::new(
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 256]),
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 256]),
    );
    datagrams.bind(61851).unwrap();
    let datagrams = sockets.add(datagrams);

    for ms in 0..send_ms + 30_000 {
        if ms == 1_000 {
            sockets
                .get_mut::<tcp::Socket>(connect)
                .connect(iface.context(), (SILENT_NEIGHBOR, 8180), 49152)
                .unwrap();
        }
        if ms == send_ms {
            sockets
                .get_mut::<udp::Socket>(datagrams)
                .send_slice(b"beacon", (PEER, 61851))
                .unwrap();
        }
        iface.poll(Instant::from_millis(ms), &mut wire, &mut sockets);
        for frame in std::mem::take(&mut wire.outbound) {
            let ethernet = EthernetFrame::new_checked(&frame[..]).unwrap();
            if ethernet.ethertype() != EthernetProtocol::Ipv6 {
                continue;
            }
            let packet = Ipv6Packet::new_checked(ethernet.payload()).unwrap();
            match packet.next_header() {
                IpProtocol::Icmpv6 => {
                    let icmp = Icmpv6Repr::parse(
                        &packet.src_addr(),
                        &packet.dst_addr(),
                        &Icmpv6Packet::new_checked(packet.payload()).unwrap(),
                        &ChecksumCapabilities::default(),
                    );
                    if let Ok(Icmpv6Repr::Ndisc(NdiscRepr::NeighborSolicit {
                        target_addr: PEER,
                        ..
                    })) = icmp
                    {
                        wire.inbound.push_back(peer_neighbor_advert());
                    }
                }
                IpProtocol::Udp if packet.dst_addr() == PEER => return Some(ms),
                _ => {}
            }
        }
    }
    None
}

#[test]
fn a_silent_neighbor_does_not_starve_another_neighbor() {
    for send_ms in [5_000, 5_250, 5_500, 5_999, 60_000] {
        let sent = datagram_sent_ms(send_ms);
        assert!(
            sent.is_some_and(|ms| ms - send_ms <= 2_000),
            "datagram queued at {send_ms} ms: sent at {sent:?} ms, want within 2 s"
        );
    }
}
