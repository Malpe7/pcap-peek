use std::net::{IpAddr, Ipv4Addr};

use etherparse::{Ipv6ExtensionSlice, LaxNetSlice, LaxSlicedPacket, TransportSlice};

/// Owned packet details extracted before the reader advances its buffer.
pub(crate) struct PacketInfo<'a> {
    pub(crate) link_protocol: Option<&'static str>,
    pub(crate) network_protocol: Option<&'static str>,
    pub(crate) transport_protocol: Option<&'static str>,
    pub(crate) service_protocol: Option<&'static str>,
    pub(crate) source_ip: Option<IpAddr>,
    pub(crate) destination_ip: Option<IpAddr>,
    pub(crate) source_port: Option<u16>,
    pub(crate) destination_port: Option<u16>,
    pub(crate) syn: bool,
    pub(crate) fin: bool,
    pub(crate) rst: bool,
    pub(crate) initial_syn_seq: Option<u32>,
    pub(crate) tcp_segment: Option<TcpSegment>,
    pub(crate) payload: Option<&'a [u8]>,
    pub(crate) fragment: Option<FragmentInfo>,
    pub(crate) arp_sender_mac: Option<[u8; 6]>,
    pub(crate) vlan_ids: [Option<u16>; 3],
    pub(crate) icmp_unreachable: bool,
    pub(crate) icmp_fragmentation_needed: bool,
    pub(crate) icmpv6_neighbor_solicitation: bool,
    pub(crate) icmpv6_neighbor_advertisement: bool,
    pub(crate) malformed: bool,
    pub(crate) truncated: bool,
}

#[derive(Clone, Copy)]
pub(crate) struct FragmentInfo {
    pub(crate) source_ip: IpAddr,
    pub(crate) destination_ip: IpAddr,
    pub(crate) identification: u32,
    pub(crate) protocol: u8,
    pub(crate) offset: u16,
    pub(crate) more_fragments: bool,
}

#[derive(Clone, Copy)]
pub(crate) struct TcpSegment {
    pub(crate) source_ip: IpAddr,
    pub(crate) destination_ip: IpAddr,
    pub(crate) source_port: u16,
    pub(crate) destination_port: u16,
    pub(crate) sequence_number: u32,
    pub(crate) acknowledgment_number: u32,
    pub(crate) payload_len: u32,
    pub(crate) syn: bool,
    pub(crate) ack: bool,
    pub(crate) fin: bool,
    pub(crate) rst: bool,
    pub(crate) window_size: u16,
}

impl<'a> PacketInfo<'a> {
    fn new(link_protocol: &'static str) -> Self {
        Self {
            link_protocol: Some(link_protocol),
            network_protocol: None,
            transport_protocol: None,
            service_protocol: None,
            source_ip: None,
            destination_ip: None,
            source_port: None,
            destination_port: None,
            syn: false,
            fin: false,
            rst: false,
            initial_syn_seq: None,
            tcp_segment: None,
            payload: None,
            fragment: None,
            arp_sender_mac: None,
            vlan_ids: [None; 3],
            icmp_unreachable: false,
            icmp_fragmentation_needed: false,
            icmpv6_neighbor_solicitation: false,
            icmpv6_neighbor_advertisement: false,
            malformed: false,
            truncated: false,
        }
    }
}

/// Parse known link types laxly; unsupported link types still contribute to global totals.
pub(crate) fn parse_packet(frame: &[u8], linktype: i32) -> PacketInfo<'_> {
    let mut packet_info = PacketInfo::new(linktype_name(linktype));
    let parsed = match linktype {
        1 => LaxSlicedPacket::from_ethernet(frame).ok(),
        101 | 228 | 229 => LaxSlicedPacket::from_ip(frame).ok(),
        _ => return packet_info,
    };
    let Some(parsed) = parsed else {
        packet_info.malformed = true;
        packet_info.truncated = match linktype {
            1 => frame.len() < 14,
            101 | 228 | 229 => frame.len() < 20,
            _ => false,
        };
        return packet_info;
    };

    for (slot, vlan_id) in packet_info.vlan_ids.iter_mut().zip(parsed.vlan_ids()) {
        *slot = Some(vlan_id.value());
    }

    packet_info.malformed = parsed.stop_err.is_some();
    if let Some(network) = parsed.net.as_ref() {
        match network {
            LaxNetSlice::Ipv4(ipv4) => {
                packet_info.network_protocol = Some("IPv4");
                packet_info.source_ip = Some(IpAddr::V4(ipv4.header().source_addr()));
                packet_info.destination_ip = Some(IpAddr::V4(ipv4.header().destination_addr()));
                packet_info.truncated = ipv4.payload().incomplete;
                let offset = ipv4.header().fragments_offset().value();
                let more_fragments = ipv4.header().more_fragments();
                if (offset > 0 || more_fragments)
                    && let (Some(source_ip), Some(destination_ip)) =
                        (packet_info.source_ip, packet_info.destination_ip)
                {
                    packet_info.fragment = Some(FragmentInfo {
                        source_ip,
                        destination_ip,
                        identification: u32::from(ipv4.header().identification()),
                        protocol: ipv4.header().protocol().0,
                        offset,
                        more_fragments,
                    });
                }
            }
            LaxNetSlice::Ipv6(ipv6) => {
                packet_info.network_protocol = Some("IPv6");
                packet_info.source_ip = Some(IpAddr::V6(ipv6.header().source_addr()));
                packet_info.destination_ip = Some(IpAddr::V6(ipv6.header().destination_addr()));
                packet_info.truncated = ipv6.payload().incomplete;
                if ipv6.is_payload_fragmented() {
                    for extension in ipv6.extensions().clone() {
                        if let Ipv6ExtensionSlice::Fragment(fragment) = extension {
                            let offset = fragment.fragment_offset().value();
                            let more_fragments = fragment.more_fragments();
                            if (offset > 0 || more_fragments)
                                && let (Some(source_ip), Some(destination_ip)) =
                                    (packet_info.source_ip, packet_info.destination_ip)
                            {
                                packet_info.fragment = Some(FragmentInfo {
                                    source_ip,
                                    destination_ip,
                                    identification: fragment.identification(),
                                    protocol: ipv6.payload().ip_number.0,
                                    offset,
                                    more_fragments,
                                });
                            }
                            break;
                        }
                    }
                }
            }
            LaxNetSlice::Arp(arp) => {
                packet_info.network_protocol = Some("ARP");
                packet_info.source_ip = ipv4_from_arp(arp.sender_protocol_addr());
                packet_info.destination_ip = ipv4_from_arp(arp.target_protocol_addr());
                packet_info.arp_sender_mac = arp.sender_hw_addr().try_into().ok();
            }
        }
    }

    if packet_info.truncated {
        packet_info.malformed = true;
    }

    if let Some(transport) = parsed.transport.as_ref() {
        match transport {
            TransportSlice::Tcp(tcp) => {
                packet_info.transport_protocol = Some("TCP");
                packet_info.source_port = Some(tcp.source_port());
                packet_info.destination_port = Some(tcp.destination_port());
                packet_info.syn = tcp.syn();
                packet_info.fin = tcp.fin();
                packet_info.rst = tcp.rst();
                packet_info.payload = Some(tcp.payload());
                if tcp.syn() && !tcp.ack() {
                    packet_info.initial_syn_seq = Some(tcp.sequence_number());
                }
                if let (Some(source_ip), Some(destination_ip)) =
                    (packet_info.source_ip, packet_info.destination_ip)
                {
                    packet_info.tcp_segment = Some(TcpSegment {
                        source_ip,
                        destination_ip,
                        source_port: tcp.source_port(),
                        destination_port: tcp.destination_port(),
                        sequence_number: tcp.sequence_number(),
                        acknowledgment_number: tcp.acknowledgment_number(),
                        payload_len: u32::try_from(tcp.payload().len()).unwrap_or(u32::MAX),
                        syn: tcp.syn(),
                        ack: tcp.ack(),
                        fin: tcp.fin(),
                        rst: tcp.rst(),
                        window_size: tcp.window_size(),
                    });
                }
            }
            TransportSlice::Udp(udp) => {
                packet_info.transport_protocol = Some("UDP");
                packet_info.source_port = Some(udp.source_port());
                packet_info.destination_port = Some(udp.destination_port());
                packet_info.payload = Some(udp.payload());
            }
            TransportSlice::Icmpv4(icmp) => {
                packet_info.transport_protocol = Some("ICMP");
                if let etherparse::Icmpv4Type::DestinationUnreachable(kind) =
                    icmp.header().icmp_type
                {
                    if matches!(
                        kind,
                        etherparse::icmpv4::DestUnreachableHeader::FragmentationNeeded { .. }
                    ) {
                        packet_info.icmp_fragmentation_needed = true;
                    } else {
                        packet_info.icmp_unreachable = true;
                    }
                }
            }
            TransportSlice::Icmpv6(icmp) => {
                packet_info.transport_protocol = Some("ICMPv6");
                match icmp.header().icmp_type {
                    etherparse::Icmpv6Type::DestinationUnreachable(_) => {
                        packet_info.icmp_unreachable = true;
                    }
                    etherparse::Icmpv6Type::PacketTooBig { .. } => {
                        packet_info.icmp_fragmentation_needed = true;
                    }
                    etherparse::Icmpv6Type::NeighborSolicitation => {
                        packet_info.icmpv6_neighbor_solicitation = true;
                    }
                    etherparse::Icmpv6Type::NeighborAdvertisement(_) => {
                        packet_info.icmpv6_neighbor_advertisement = true;
                    }
                    _ => {}
                }
            }
            TransportSlice::Igmp(_) => {
                packet_info.transport_protocol = Some("IGMP");
            }
        }
    }

    let service_port = packet_info
        .source_port
        .into_iter()
        .chain(packet_info.destination_port)
        .find(|port| matches!(port, 53 | 67 | 68 | 80 | 443 | 8000 | 8080 | 8443));
    packet_info.service_protocol = service_port.map(|port| match port {
        53 => "DNS",
        67 | 68 => "DHCP",
        80 | 8000 | 8080 => "HTTP",
        443 | 8443 => "TLS",
        _ => "Unknown",
    });

    packet_info
}

fn ipv4_from_arp(address: &[u8]) -> Option<IpAddr> {
    let bytes: [u8; 4] = address.try_into().ok()?;
    Some(IpAddr::V4(Ipv4Addr::from(bytes)))
}

pub(crate) fn linktype_name(linktype: i32) -> &'static str {
    match linktype {
        1 => "Ethernet",
        101 | 228 | 229 => "Raw IP",
        113 => "Linux SLL",
        276 => "Linux SLL2",
        _ => "Unknown linktype",
    }
}

pub(crate) fn linktype_description(linktype: i32) -> String {
    match linktype {
        1 | 101 | 113 | 228 | 229 | 276 => linktype_name(linktype).to_owned(),
        _ => format!("Unknown ({linktype})"),
    }
}
