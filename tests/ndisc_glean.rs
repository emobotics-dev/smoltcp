//! A neighbor that just sent us a datagram from its link-local address need not be solicited
//! before we answer it: the frame carried its link-layer address.
//!
//! Seen on an embedded station over Wi-Fi: a vehicle's multicast SDP request reached the station,
//! the station's Neighbor Solicitation for the vehicle was lost (multicast over Wi-Fi is neither
//! acknowledged nor retried), and the answer waited a full retransmit interval.
use std::collections::VecDeque;

use smoltcp::{
    iface::{Config, Interface, SocketSet, SocketStorage},
    phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::udp,
    time::Instant,
    wire::{
        EthernetAddress, EthernetFrame, EthernetProtocol, Icmpv6Packet, Icmpv6Repr, IpCidr,
        IpProtocol, Ipv6Address, Ipv6Packet, Ipv6Repr, NdiscNeighborFlags, NdiscRepr, UdpPacket,
        UdpRepr,
    },
};

const ME: Ipv6Address = Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x39);
const VEHICLE: Ipv6Address = Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);
const ALL_NODES: Ipv6Address = Ipv6Address::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
const MY_MAC: EthernetAddress = EthernetAddress([2, 0, 0, 0, 0, 0x39]);
const VEHICLE_MAC: EthernetAddress = EthernetAddress([2, 0, 0, 0, 0, 2]);
const OTHER_MAC: EthernetAddress = EthernetAddress([2, 0, 0, 0, 0, 0x66]);
const SDP: u16 = 15118;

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

/// `payload` from `src`/`src_mac` to `dst` on the SDP port, in an Ethernet frame.
fn datagram(
    src: Ipv6Address,
    src_mac: EthernetAddress,
    dst: Ipv6Address,
    dst_mac: EthernetAddress,
) -> Vec<u8> {
    let payload = b"sdp request";
    let udp = UdpRepr {
        src_port: SDP,
        dst_port: SDP,
    };
    let ip = Ipv6Repr {
        src_addr: src,
        dst_addr: dst,
        next_header: IpProtocol::Udp,
        payload_len: udp.header_len() + payload.len(),
        hop_limit: 255,
    };
    let mut frame = vec![0; 14 + ip.buffer_len() + udp.header_len() + payload.len()];
    let mut ethernet = EthernetFrame::new_unchecked(&mut frame);
    ethernet.set_dst_addr(dst_mac);
    ethernet.set_src_addr(src_mac);
    ethernet.set_ethertype(EthernetProtocol::Ipv6);
    let mut packet = Ipv6Packet::new_unchecked(ethernet.payload_mut());
    ip.emit(&mut packet);
    udp.emit(
        &mut UdpPacket::new_unchecked(packet.payload_mut()),
        &src.into(),
        &dst.into(),
        payload.len(),
        |buf| buf.copy_from_slice(payload),
        &ChecksumCapabilities::default(),
    );
    frame
}

/// The vehicle's answer to a solicitation, from `mac`.
fn advert(mac: EthernetAddress) -> Vec<u8> {
    let icmp = Icmpv6Repr::Ndisc(NdiscRepr::NeighborAdvert {
        flags: NdiscNeighborFlags::SOLICITED | NdiscNeighborFlags::OVERRIDE,
        target_addr: VEHICLE,
        lladdr: Some(mac.into()),
    });
    let ip = Ipv6Repr {
        src_addr: VEHICLE,
        dst_addr: ME,
        next_header: IpProtocol::Icmpv6,
        payload_len: icmp.buffer_len(),
        hop_limit: 255,
    };
    let mut frame = vec![0; 14 + ip.buffer_len() + icmp.buffer_len()];
    let mut ethernet = EthernetFrame::new_unchecked(&mut frame);
    ethernet.set_dst_addr(MY_MAC);
    ethernet.set_src_addr(mac);
    ethernet.set_ethertype(EthernetProtocol::Ipv6);
    let mut packet = Ipv6Packet::new_unchecked(ethernet.payload_mut());
    ip.emit(&mut packet);
    icmp.emit(
        &VEHICLE,
        &ME,
        &mut Icmpv6Packet::new_unchecked(packet.payload_mut()),
        &ChecksumCapabilities::default(),
    );
    frame
}

/// What left the interface for the vehicle: (Neighbor Solicitations, the reply's destination MAC).
struct Sent {
    solicitations: usize,
    reply_to: Option<EthernetAddress>,
}

/// Deliver `inbound` at 0 ms, answer the vehicle on the SDP socket at once, and poll 3 s; the
/// vehicle answers no solicitation.
fn reply(inbound: Vec<Vec<u8>>) -> Sent {
    let mut wire = Wire {
        inbound: inbound.into(),
        ..Default::default()
    };
    let mut iface = Interface::new(Config::new(MY_MAC.into()), &mut wire, Instant::ZERO);
    iface.update_ip_addrs(|addrs| addrs.push(IpCidr::new(ME.into(), 64)).unwrap());
    let mut storage: [SocketStorage; 1] = Default::default();
    let mut sockets = SocketSet::new(&mut storage[..]);
    let mut sdp = udp::Socket::new(
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 256]),
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 256]),
    );
    sdp.bind(SDP).unwrap();
    let sdp = sockets.add(sdp);
    let mut sent = Sent {
        solicitations: 0,
        reply_to: None,
    };
    let mut answered = false;
    for ms in 0..3_000 {
        iface.poll(Instant::from_millis(ms), &mut wire, &mut sockets);
        let socket = sockets.get_mut::<udp::Socket>(sdp);
        if !answered && socket.can_recv() {
            socket.recv().unwrap();
            socket.send_slice(b"sdp response", (VEHICLE, SDP)).unwrap();
            answered = true;
            iface.poll(Instant::from_millis(ms), &mut wire, &mut sockets);
        }
        for frame in std::mem::take(&mut wire.outbound) {
            let ethernet = EthernetFrame::new_checked(&frame[..]).unwrap();
            let packet = Ipv6Packet::new_checked(ethernet.payload()).unwrap();
            match packet.next_header() {
                IpProtocol::Icmpv6 => sent.solicitations += 1,
                IpProtocol::Udp if packet.dst_addr() == VEHICLE => {
                    sent.reply_to = Some(ethernet.dst_addr())
                }
                _ => {}
            }
        }
        if sent.reply_to.is_some() {
            break;
        }
    }
    sent
}

#[test]
fn a_multicast_from_a_link_local_neighbor_is_answered_without_soliciting_it() {
    let sent = reply(vec![datagram(
        VEHICLE,
        VEHICLE_MAC,
        ALL_NODES,
        EthernetAddress([0x33, 0x33, 0, 0, 0, 1]),
    )]);
    assert_eq!(
        sent.reply_to,
        Some(VEHICLE_MAC),
        "the reply must go out to the sender's MAC"
    );
    assert_eq!(
        sent.solicitations, 0,
        "nothing to solicit: the request carried the vehicle's MAC"
    );
}

#[test]
fn a_datagram_does_not_replace_a_neighbor_already_known() {
    // Known first from its advertisement; a later datagram claims another MAC for the address.
    let sent = reply(vec![
        advert(VEHICLE_MAC),
        datagram(VEHICLE, OTHER_MAC, ME, MY_MAC),
    ]);
    assert_eq!(
        sent.reply_to,
        Some(VEHICLE_MAC),
        "a received datagram must not overwrite a neighbor"
    );
}
