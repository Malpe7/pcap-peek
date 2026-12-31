use std::fs;
use std::io::{self, Write};
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use etherparse::{
    ArpHardwareId, ArpOperation, ArpPacket, EtherType, Icmpv4Type, Icmpv6Type, IpHeaders,
    Ipv6Extensions, Ipv6Header, Ipv6RawExtHeader, PacketBuilder, SingleVlanHeader, VlanHeader,
    icmpv4::DestUnreachableHeader, icmpv6::NeighborAdvertisementHeader, ip_number,
};
use pcap_peek::{AnalysisModule, AnalysisOptions, analyze};

static NEXT_CAPTURE_ID: AtomicU64 = AtomicU64::new(0);

struct TempCapture {
    path: PathBuf,
}

impl TempCapture {
    fn new(bytes: &[u8]) -> io::Result<Self> {
        Self::new_named(bytes, "pcap-peek-test")
    }

    fn new_named(bytes: &[u8], name: &str) -> io::Result<Self> {
        let id = NEXT_CAPTURE_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("{name}-{}-{id}.pcap", std::process::id()));
        fs::write(&path, bytes)?;
        Ok(Self { path })
    }
}

impl Drop for TempCapture {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn ethernet_tcp_frame(
    source_ip: [u8; 4],
    destination_ip: [u8; 4],
    source_port: u16,
    destination_port: u16,
) -> Vec<u8> {
    ethernet_tcp_segment_frame(
        source_ip,
        destination_ip,
        source_port,
        destination_port,
        123,
        4096,
        &[],
        TcpFlags::default(),
    )
}

#[derive(Clone, Copy, Default)]
struct TcpFlags {
    syn: bool,
    ack: Option<u32>,
    fin: bool,
    rst: bool,
}

#[allow(clippy::too_many_arguments)]
fn ethernet_tcp_segment_frame(
    source_ip: [u8; 4],
    destination_ip: [u8; 4],
    source_port: u16,
    destination_port: u16,
    sequence_number: u32,
    window_size: u16,
    payload: &[u8],
    flags: TcpFlags,
) -> Vec<u8> {
    let builder = PacketBuilder::ethernet2([0, 1, 2, 3, 4, 5], [6, 7, 8, 9, 10, 11])
        .ipv4(source_ip, destination_ip, 64)
        .tcp(source_port, destination_port, sequence_number, window_size);
    let mut builder = builder;
    if flags.syn {
        builder = builder.syn();
    }
    if let Some(acknowledgment_number) = flags.ack {
        builder = builder.ack(acknowledgment_number);
    }
    if flags.fin {
        builder = builder.fin();
    }
    if flags.rst {
        builder = builder.rst();
    }
    let mut frame = Vec::with_capacity(builder.size(payload.len()));
    builder
        .write(&mut frame, payload)
        .expect("synthetic TCP packet should serialize");
    frame
}

fn ethernet_udp_frame(
    source_ip: [u8; 4],
    destination_ip: [u8; 4],
    source_port: u16,
    destination_port: u16,
) -> Vec<u8> {
    ethernet_udp_payload_frame(
        source_ip,
        destination_ip,
        source_port,
        destination_port,
        b"dns",
    )
}

fn ethernet_udp_payload_frame(
    source_ip: [u8; 4],
    destination_ip: [u8; 4],
    source_port: u16,
    destination_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let builder = PacketBuilder::ethernet2([0, 1, 2, 3, 4, 5], [6, 7, 8, 9, 10, 11])
        .ipv4(source_ip, destination_ip, 64)
        .udp(source_port, destination_port);
    let mut frame = Vec::with_capacity(builder.size(payload.len()));
    builder
        .write(&mut frame, payload)
        .expect("synthetic UDP packet should serialize");
    frame
}

fn dhcp_payload(options: &[u8]) -> Vec<u8> {
    let mut payload = vec![0; 236];
    payload.extend_from_slice(&[99, 130, 83, 99]);
    payload.extend_from_slice(options);
    payload
}

fn dns_question_payload(labels: &[&[u8]], is_nxdomain: bool) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&0x1234u16.to_be_bytes());
    payload.extend_from_slice(&(if is_nxdomain { 0x8183u16 } else { 0x0100u16 }).to_be_bytes());
    payload.extend_from_slice(&1u16.to_be_bytes());
    payload.extend_from_slice(&0u16.to_be_bytes());
    payload.extend_from_slice(&0u16.to_be_bytes());
    payload.extend_from_slice(&0u16.to_be_bytes());
    for label in labels {
        payload.push(u8::try_from(label.len()).expect("synthetic DNS label fits in one byte"));
        payload.extend_from_slice(label);
    }
    payload.push(0);
    payload.extend_from_slice(&1u16.to_be_bytes());
    payload.extend_from_slice(&1u16.to_be_bytes());
    payload
}

fn ethernet_arp_frame(sender_mac: [u8; 6], sender_ip: [u8; 4]) -> Vec<u8> {
    let arp = ArpPacket::new(
        ArpHardwareId::ETHERNET,
        EtherType::IPV4,
        ArpOperation::REQUEST,
        &sender_mac,
        &sender_ip,
        &[0; 6],
        &[192, 0, 2, 1],
    )
    .expect("synthetic ARP addresses should be valid");
    let builder = PacketBuilder::ethernet2(sender_mac, [0xff; 6]).arp(arp);
    let mut frame = Vec::with_capacity(builder.size());
    builder
        .write(&mut frame)
        .expect("synthetic ARP packet should serialize");
    frame
}

fn ethernet_icmpv4_frame(icmp_type: Icmpv4Type) -> Vec<u8> {
    let builder = PacketBuilder::ethernet2([0, 1, 2, 3, 4, 5], [6, 7, 8, 9, 10, 11])
        .ipv4([192, 0, 2, 29], [198, 51, 100, 29], 64)
        .icmpv4(icmp_type);
    let mut frame = Vec::with_capacity(builder.size(0));
    builder
        .write(&mut frame, &[])
        .expect("synthetic ICMP packet should serialize");
    frame
}

fn ethernet_icmpv6_frame(icmp_type: Icmpv6Type, payload: &[u8]) -> Vec<u8> {
    let builder = PacketBuilder::ethernet2([0, 1, 2, 3, 4, 5], [6, 7, 8, 9, 10, 11])
        .ipv6(
            [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            64,
        )
        .icmpv6(icmp_type);
    let mut frame = Vec::with_capacity(builder.size(payload.len()));
    builder
        .write(&mut frame, payload)
        .expect("synthetic ICMPv6 packet should serialize");
    frame
}

fn ethernet_vlan_udp_frame(vlan_id: u16) -> Vec<u8> {
    let vlan = SingleVlanHeader {
        pcp: 0
            .try_into()
            .expect("synthetic VLAN priority should be valid"),
        drop_eligible_indicator: false,
        vlan_id: vlan_id
            .try_into()
            .expect("synthetic VLAN identifier should be valid"),
        ether_type: 0.into(),
    };
    let builder = PacketBuilder::ethernet2([0, 1, 2, 3, 4, 5], [6, 7, 8, 9, 10, 11])
        .vlan(VlanHeader::Single(vlan))
        .ipv4([192, 0, 2, 30], [198, 51, 100, 30], 64)
        .udp(53_004, 53_005);
    let mut frame = Vec::with_capacity(builder.size(1));
    builder
        .write(&mut frame, &[0])
        .expect("synthetic VLAN packet should serialize");
    frame
}

fn ethernet_stacked_vlan_udp_frame() -> Vec<u8> {
    let builder = PacketBuilder::ethernet2([0, 1, 2, 3, 4, 5], [6, 7, 8, 9, 10, 11])
        .double_vlan(
            100.try_into()
                .expect("synthetic outer VLAN identifier should be valid"),
            200.try_into()
                .expect("synthetic inner VLAN identifier should be valid"),
        )
        .ipv4([192, 0, 2, 40], [198, 51, 100, 40], 64)
        .udp(53_040, 53_041);
    let mut frame = Vec::with_capacity(builder.size(1));
    builder
        .write(&mut frame, &[0])
        .expect("synthetic stacked VLAN packet should serialize");
    frame
}

fn ethernet_ipv6_extension_udp_frame() -> Vec<u8> {
    let extensions = Ipv6Extensions {
        hop_by_hop_options: Some(
            Ipv6RawExtHeader::new_raw(ip_number::IPV6_DEST_OPTIONS, &[0; 6])
                .expect("synthetic hop-by-hop options should be valid"),
        ),
        destination_options: Some(
            Ipv6RawExtHeader::new_raw(ip_number::UDP, &[0; 6])
                .expect("synthetic destination options should be valid"),
        ),
        ..Ipv6Extensions::default()
    };
    let headers = IpHeaders::Ipv6(
        Ipv6Header {
            hop_limit: 64,
            source: [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            destination: [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            ..Ipv6Header::default()
        },
        extensions,
    );
    let builder = PacketBuilder::ethernet2([0, 1, 2, 3, 4, 5], [6, 7, 8, 9, 10, 11])
        .ip(headers)
        .udp(53_042, 53_043);
    let mut frame = Vec::with_capacity(builder.size(1));
    builder
        .write(&mut frame, &[0])
        .expect("synthetic IPv6 extension packet should serialize");
    frame
}

fn set_ipv4_fragment_fields(frame: &mut [u8], total_len: u16, offset: u16, more: bool) {
    frame
        .get_mut(16..18)
        .expect("synthetic IPv4 total-length field should exist")
        .copy_from_slice(&total_len.to_be_bytes());
    let flags_offset = offset | if more { 0x2000 } else { 0 };
    frame
        .get_mut(20..22)
        .expect("synthetic IPv4 fragment field should exist")
        .copy_from_slice(&flags_offset.to_be_bytes());
}

fn pcap_header(output: &mut Vec<u8>) {
    output.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
    output.extend_from_slice(&2u16.to_le_bytes());
    output.extend_from_slice(&4u16.to_le_bytes());
    output.extend_from_slice(&0i32.to_le_bytes());
    output.extend_from_slice(&0u32.to_le_bytes());
    output.extend_from_slice(&65_535u32.to_le_bytes());
    output.extend_from_slice(&1i32.to_le_bytes());
}

fn append_pcap_record(output: &mut Vec<u8>, frame: &[u8], timestamp_seconds: u32) {
    append_pcap_record_at(output, frame, timestamp_seconds, 0);
}

fn append_pcap_record_at(
    output: &mut Vec<u8>,
    frame: &[u8],
    timestamp_seconds: u32,
    timestamp_microseconds: u32,
) {
    let length = u32::try_from(frame.len()).expect("synthetic frame length fits in u32");
    output.extend_from_slice(&timestamp_seconds.to_le_bytes());
    output.extend_from_slice(&timestamp_microseconds.to_le_bytes());
    output.extend_from_slice(&length.to_le_bytes());
    output.extend_from_slice(&length.to_le_bytes());
    output.extend_from_slice(frame);
}

fn clean_pcap() -> Vec<u8> {
    let mut capture = Vec::new();
    pcap_header(&mut capture);
    let forward = ethernet_tcp_frame([192, 0, 2, 1], [198, 51, 100, 8], 50_000, 443);
    let reverse = ethernet_tcp_frame([198, 51, 100, 8], [192, 0, 2, 1], 443, 50_000);
    let dns = ethernet_udp_frame([192, 0, 2, 1], [198, 51, 100, 53], 53_000, 53);
    append_pcap_record(&mut capture, &forward, 1);
    append_pcap_record(&mut capture, &reverse, 2);
    append_pcap_record(&mut capture, &dns, 3);
    capture
}

fn append_u16_le(output: &mut Vec<u8>, value: u16) {
    output.extend_from_slice(&value.to_le_bytes());
}

fn append_u32_le(output: &mut Vec<u8>, value: u32) {
    output.extend_from_slice(&value.to_le_bytes());
}

fn pcapng_block(block_type: u32, body: &[u8], output: &mut Vec<u8>) {
    let total_len = u32::try_from(body.len() + 12).expect("synthetic block length fits in u32");
    append_u32_le(output, block_type);
    append_u32_le(output, total_len);
    output.extend_from_slice(body);
    append_u32_le(output, total_len);
}

fn clean_pcapng(frame: &[u8]) -> Vec<u8> {
    let mut capture = Vec::new();

    let mut section = Vec::new();
    append_u32_le(&mut section, 0x1a2b_3c4d);
    append_u16_le(&mut section, 1);
    append_u16_le(&mut section, 0);
    section.extend_from_slice(&(-1i64).to_le_bytes());
    pcapng_block(0x0a0d_0d0a, &section, &mut capture);

    let mut interface = Vec::new();
    append_u16_le(&mut interface, 1);
    append_u16_le(&mut interface, 0);
    append_u32_le(&mut interface, 65_535);
    pcapng_block(1, &interface, &mut capture);

    let padded_len = frame.len().saturating_add(3) & !3;
    let block_len = 32usize.saturating_add(padded_len);
    let mut enhanced_packet = Vec::with_capacity(block_len.saturating_sub(12));
    append_u32_le(&mut enhanced_packet, 0);
    append_u32_le(&mut enhanced_packet, 0);
    append_u32_le(&mut enhanced_packet, 1_000_000);
    append_u32_le(
        &mut enhanced_packet,
        u32::try_from(frame.len()).expect("synthetic frame length fits in u32"),
    );
    append_u32_le(
        &mut enhanced_packet,
        u32::try_from(frame.len()).expect("synthetic frame length fits in u32"),
    );
    enhanced_packet.extend_from_slice(frame);
    enhanced_packet.resize(20 + padded_len, 0);
    pcapng_block(6, &enhanced_packet, &mut capture);
    capture
}

#[test]
fn analyzes_ipv4_tcp_udp_and_json_schema() {
    let capture = TempCapture::new(&clean_pcap()).expect("temporary capture should be created");
    let report = analyze(&capture.path, &AnalysisOptions::default())
        .expect("synthetic capture should analyze");

    assert_eq!(report.file.format, "pcap");
    assert_eq!(report.file.interfaces, 1);
    assert_eq!(report.file.linktypes, vec!["Ethernet"]);
    assert_eq!(report.summary.total_packets, 3);
    assert_eq!(report.summary.malformed_packets, 0);
    assert_eq!(report.summary.duration_secs, 2.0);
    assert_eq!(report.summary.packets_per_sec, 1.5);
    assert_eq!(report.udp.packets, 1);
    assert_eq!(report.udp.fragmented_packets, 0);
    assert_eq!(report.udp.fragment_ratio_percent, 0.0);
    assert!(report.protocols.iter().any(|protocol| {
        protocol.layer == "L4" && protocol.name == "TCP" && protocol.packets == 2
    }));
    assert!(report.protocols.iter().any(|protocol| {
        protocol.layer == "L4" && protocol.name == "UDP" && protocol.packets == 1
    }));

    let tcp_flow = report
        .top_flows
        .iter()
        .find(|flow| flow.protocol == "TCP")
        .expect("TCP flow should be present");
    assert_eq!(tcp_flow.packets, 2);
    assert_eq!(tcp_flow.endpoint_a, "192.0.2.1:50000");
    assert_eq!(tcp_flow.endpoint_b, "198.51.100.8:443");

    assert!(report.protocols.iter().any(|protocol| {
        protocol.layer == "L7" && protocol.name == "DNS" && protocol.packets == 1
    }));
    let json = serde_json::to_value(&report).expect("report should serialize");
    assert_eq!(
        json.get("schema_version")
            .and_then(serde_json::Value::as_str),
        Some("1.0")
    );
    assert!(json.get("dhcp").is_none());
}

#[test]
fn dhcp_option_12_counts_sanitized_hostnames_and_skips_truncated_options() {
    let hostname = b"host\x1b[31mname";
    let mut valid_options = vec![12, u8::try_from(hostname.len()).expect("hostname is short")];
    valid_options.extend_from_slice(hostname);
    valid_options.push(255);
    let valid = ethernet_udp_payload_frame(
        [192, 0, 2, 20],
        [198, 51, 100, 20],
        68,
        67,
        &dhcp_payload(&valid_options),
    );
    let truncated = ethernet_udp_payload_frame(
        [192, 0, 2, 21],
        [198, 51, 100, 21],
        68,
        67,
        &dhcp_payload(&[12, 8, b'o', b'k']),
    );
    let mut bytes = Vec::new();
    pcap_header(&mut bytes);
    append_pcap_record(&mut bytes, &valid, 1);
    append_pcap_record(&mut bytes, &truncated, 2);

    let capture = TempCapture::new(&bytes).expect("temporary DHCP capture should be created");
    let report = analyze(&capture.path, &AnalysisOptions::default())
        .expect("synthetic DHCP capture should analyze");

    assert_eq!(report.summary.total_packets, 2);
    assert!(report.protocols.iter().any(|protocol| {
        protocol.layer == "L7" && protocol.name == "DHCP" && protocol.packets == 2
    }));
    let dhcp = report
        .dhcp
        .as_ref()
        .expect("DHCP summary should be present");
    assert_eq!(dhcp.packets, 2);
    assert_eq!(dhcp.hostnames.len(), 1);
    assert_eq!(dhcp.hostnames[0].hostname, "hostname");
    assert_eq!(dhcp.hostnames[0].packets, 1);
    assert!(
        !pcap_peek::render::table::render(&report, false, false).contains("\u{1b}[31m"),
        "rendered output must not contain packet-supplied ANSI escapes"
    );

    let json = serde_json::to_value(&report).expect("report should serialize");
    assert_eq!(
        json.pointer("/dhcp/hostnames/0/hostname")
            .and_then(serde_json::Value::as_str),
        Some("hostname")
    );
}

#[test]
fn reads_pcapng_interface_and_enhanced_packet_blocks() {
    let frame = ethernet_udp_frame([192, 0, 2, 4], [198, 51, 100, 7], 53_001, 53);
    let capture = TempCapture::new(&clean_pcapng(&frame))
        .expect("temporary PCAPNG capture should be created");
    let report = analyze(&capture.path, &AnalysisOptions::default())
        .expect("synthetic PCAPNG capture should analyze");

    assert_eq!(report.file.format, "pcapng");
    assert_eq!(report.file.interfaces, 1);
    assert_eq!(report.file.linktypes, vec!["Ethernet"]);
    assert_eq!(report.summary.total_packets, 1);
    assert_eq!(report.summary.malformed_packets, 0);
}

#[test]
fn empty_and_corrupt_files_return_errors_without_panicking() {
    for bytes in [&[][..], &[0, 1, 2, 3, 4, 5][..]] {
        let capture = TempCapture::new(bytes).expect("temporary capture should be created");
        assert!(analyze(&capture.path, &AnalysisOptions::default()).is_err());
    }
}

#[test]
fn truncated_record_is_counted_as_malformed_and_truncated() {
    let mut bytes = Vec::new();
    pcap_header(&mut bytes);
    let frame = ethernet_tcp_frame([192, 0, 2, 2], [198, 51, 100, 9], 40_000, 443);
    let length = u32::try_from(frame.len()).expect("synthetic frame length fits in u32");
    bytes.extend_from_slice(&1u32.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&length.to_le_bytes());
    bytes.extend_from_slice(&length.to_le_bytes());
    bytes.extend(frame.iter().take(12));
    let capture = TempCapture::new(&bytes).expect("temporary capture should be created");
    let report = analyze(&capture.path, &AnalysisOptions::default())
        .expect("truncated record should produce a report");

    assert_eq!(report.summary.malformed_packets, 1);
    assert_eq!(report.summary.truncated_packets, 1);
}

#[test]
fn max_flows_saturation_is_reported() {
    let capture = TempCapture::new(&clean_pcap()).expect("temporary capture should be created");
    let options = AnalysisOptions {
        top: 10,
        max_flows: 1,
        ..AnalysisOptions::default()
    };
    let report = analyze(&capture.path, &options).expect("synthetic capture should analyze");

    assert_eq!(report.top_flows.len(), 1);
    assert!(report.limits_hit.iter().any(|limit| limit == "max_flows"));
}

#[test]
fn tcp_sequence_wraparound_is_not_misclassified() {
    let mut bytes = Vec::new();
    pcap_header(&mut bytes);
    let first = ethernet_tcp_segment_frame(
        [192, 0, 2, 10],
        [198, 51, 100, 10],
        40_000,
        443,
        u32::MAX - 5,
        4096,
        b"12345678",
        TcpFlags::default(),
    );
    let next = ethernet_tcp_segment_frame(
        [192, 0, 2, 10],
        [198, 51, 100, 10],
        40_000,
        443,
        2,
        4096,
        b"next",
        TcpFlags::default(),
    );
    append_pcap_record(&mut bytes, &first, 1);
    append_pcap_record(&mut bytes, &next, 2);

    let capture = TempCapture::new(&bytes).expect("temporary capture should be created");
    let report = analyze(&capture.path, &AnalysisOptions::default())
        .expect("capture with wrapped sequence should analyze");
    assert!(
        !report
            .findings
            .iter()
            .any(|finding| matches!(finding.id.as_str(), "TCP_RETRANS" | "TCP_OUT_OF_ORDER"))
    );
}

#[test]
fn tcp_sequence_history_saturation_is_reported() {
    let mut bytes = Vec::new();
    pcap_header(&mut bytes);
    for index in 0..65u32 {
        let frame = ethernet_tcp_segment_frame(
            [192, 0, 2, 15],
            [198, 51, 100, 15],
            40_015,
            443,
            index * 5,
            4096,
            b"abcde",
            TcpFlags::default(),
        );
        append_pcap_record(&mut bytes, &frame, index + 1);
    }

    let capture = TempCapture::new(&bytes).expect("temporary capture should be created");
    let report = analyze(&capture.path, &AnalysisOptions::default())
        .expect("capture with long TCP history should analyze");
    assert!(
        report
            .limits_hit
            .iter()
            .any(|limit| limit == "max_tcp_seq_spans")
    );
}

#[test]
fn tcp_retransmission_and_out_of_order_are_distinguished() {
    let mut bytes = Vec::new();
    pcap_header(&mut bytes);
    let mut frames = vec![
        ethernet_tcp_segment_frame(
            [192, 0, 2, 11],
            [198, 51, 100, 11],
            40_001,
            443,
            100,
            4096,
            b"abcdefghij",
            TcpFlags::default(),
        ),
        ethernet_tcp_segment_frame(
            [192, 0, 2, 11],
            [198, 51, 100, 11],
            40_001,
            443,
            110,
            4096,
            b"klmnopqrst",
            TcpFlags::default(),
        ),
        ethernet_tcp_segment_frame(
            [192, 0, 2, 11],
            [198, 51, 100, 11],
            40_001,
            443,
            100,
            4096,
            b"abcdefghij",
            TcpFlags::default(),
        ),
    ];
    for sequence_number in [90, 80, 70, 60, 50] {
        frames.push(ethernet_tcp_segment_frame(
            [192, 0, 2, 11],
            [198, 51, 100, 11],
            40_001,
            443,
            sequence_number,
            4096,
            b"abcde",
            TcpFlags::default(),
        ));
    }
    for (index, frame) in frames.iter().enumerate() {
        append_pcap_record(&mut bytes, frame, 1 + index as u32);
    }

    let capture = TempCapture::new(&bytes).expect("temporary capture should be created");
    let report = analyze(&capture.path, &AnalysisOptions::default())
        .expect("capture with retransmission and reordering should analyze");
    let retransmission = report
        .findings
        .iter()
        .find(|finding| finding.id == "TCP_RETRANS")
        .expect("retransmission should be detected");
    let out_of_order = report
        .findings
        .iter()
        .find(|finding| finding.id == "TCP_OUT_OF_ORDER")
        .expect("out-of-order segments should be detected");
    assert!(retransmission.heuristic);
    assert!(out_of_order.heuristic);
    assert_eq!(retransmission.total_evidence_count, 1);
    assert_eq!(out_of_order.total_evidence_count, 5);
}

#[test]
fn unanswered_syn_scan_is_high_has_capped_evidence_and_strict_exits_one() {
    let mut bytes = Vec::new();
    pcap_header(&mut bytes);
    for destination_port in 1_000..1_026 {
        let frame = ethernet_tcp_segment_frame(
            [192, 0, 2, 12],
            [198, 51, 100, 12],
            50_000,
            destination_port,
            0x1234_0000 + u32::from(destination_port),
            4096,
            &[],
            TcpFlags {
                syn: true,
                ..TcpFlags::default()
            },
        );
        append_pcap_record(&mut bytes, &frame, 1);
    }
    let capture = TempCapture::new_named(&bytes, "pcap peek")
        .expect("temporary capture with spaces should be created");
    let options = AnalysisOptions {
        tcp_isn: true,
        ..AnalysisOptions::default()
    };
    let report = analyze(&capture.path, &options).expect("SYN scan should analyze");
    let finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "TCP_SYN_SCAN")
        .expect("unanswered SYN scan should be detected");
    assert_eq!(finding.severity.to_string(), "HIGH");
    assert!(finding.heuristic);
    assert_eq!(finding.evidence_frames.len(), 20);
    assert_eq!(finding.total_evidence_count, 26);
    assert!(
        finding
            .tshark_cmd
            .contains(&format!("tshark -r '{}' -Y '", capture.path.display()))
    );
    assert!(
        report
            .top_flows
            .iter()
            .all(|flow| flow.initial_syn_seq.is_some())
    );
    assert!(
        report
            .limits_hit
            .iter()
            .any(|limit| limit == "max_scan_targets")
    );
    assert!(
        report
            .limits_hit
            .iter()
            .any(|limit| limit == "max_evidence_frames")
    );

    let output = Command::new(env!("CARGO_BIN_EXE_pcap-peek"))
        .arg(&capture.path)
        .args([
            "--strict",
            "--format",
            "json",
            "--only",
            "tcp",
            "--filter-ip",
            "192.0.2.12",
            "--tcp-isn",
        ])
        .output()
        .expect("pcap-peek binary should run");
    assert_eq!(output.status.code(), Some(1));
    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("CLI should print valid JSON");
    assert_eq!(json["findings"][0]["id"].as_str(), Some("TCP_SYN_SCAN"));

    let markdown = Command::new(env!("CARGO_BIN_EXE_pcap-peek"))
        .arg(&capture.path)
        .args(["--format", "md", "--show-filters"])
        .output()
        .expect("pcap-peek markdown renderer should run");
    assert_eq!(markdown.status.code(), Some(0));
    let markdown = String::from_utf8_lossy(&markdown.stdout);
    assert!(markdown.contains("## Findings"));
    assert!(markdown.contains("Wireshark:"));
    assert!(markdown.contains("tshark:"));
}

#[test]
fn tcp_duplicate_ack_zero_window_rst_burst_and_handshake_rtt() {
    let mut bytes = Vec::new();
    pcap_header(&mut bytes);
    let client = [192, 0, 2, 13];
    let server = [198, 51, 100, 13];
    let handshake = [
        (
            ethernet_tcp_segment_frame(
                client,
                server,
                50_001,
                443,
                100,
                4096,
                &[],
                TcpFlags {
                    syn: true,
                    ..TcpFlags::default()
                },
            ),
            0,
        ),
        (
            ethernet_tcp_segment_frame(
                server,
                client,
                443,
                50_001,
                300,
                4096,
                &[],
                TcpFlags {
                    syn: true,
                    ack: Some(101),
                    ..TcpFlags::default()
                },
            ),
            100_000,
        ),
        (
            ethernet_tcp_segment_frame(
                client,
                server,
                50_001,
                443,
                101,
                4096,
                &[],
                TcpFlags {
                    ack: Some(301),
                    ..TcpFlags::default()
                },
            ),
            120_000,
        ),
    ];
    for (frame, timestamp) in handshake {
        append_pcap_record_at(&mut bytes, &frame, 1, timestamp);
    }

    for timestamp in [130_000, 140_000, 150_000, 160_000] {
        let frame = ethernet_tcp_segment_frame(
            client,
            server,
            50_001,
            443,
            101,
            0,
            &[],
            TcpFlags {
                ack: Some(301),
                ..TcpFlags::default()
            },
        );
        append_pcap_record_at(&mut bytes, &frame, 1, timestamp);
    }
    for _ in 0..10 {
        let frame = ethernet_tcp_segment_frame(
            [203, 0, 113, 13],
            [203, 0, 113, 14],
            50_002,
            80,
            0,
            4096,
            &[],
            TcpFlags {
                rst: true,
                ..TcpFlags::default()
            },
        );
        append_pcap_record(&mut bytes, &frame, 2);
    }

    let capture = TempCapture::new(&bytes).expect("temporary capture should be created");
    let report = analyze(&capture.path, &AnalysisOptions::default())
        .expect("TCP health capture should analyze");
    for id in ["TCP_DUP_ACK", "TCP_ZERO_WINDOW", "TCP_RST_BURST"] {
        assert!(
            report.findings.iter().any(|finding| finding.id == id),
            "{id} finding should be present"
        );
    }
    let flow = report
        .top_flows
        .iter()
        .find(|flow| flow.endpoint_a.contains("192.0.2.13"))
        .expect("handshake flow should be present");
    assert!(
        flow.handshake_rtt_ms
            .is_some_and(|rtt| (rtt - 100.0).abs() < 0.001)
    );
}

#[test]
fn only_and_filter_ip_restrict_packets_before_analysis() {
    let capture = TempCapture::new(&clean_pcap()).expect("temporary capture should be created");
    let options = AnalysisOptions {
        only: Some(vec![AnalysisModule::Tcp]),
        filter_ip: Some("198.51.100.8".parse::<IpAddr>().expect("valid test IP")),
        ..AnalysisOptions::default()
    };
    let report = analyze(&capture.path, &options).expect("filtered capture should analyze");
    assert_eq!(report.summary.total_packets, 2);
    assert!(
        report
            .protocols
            .iter()
            .all(|protocol| protocol.name != "DNS")
    );
}

#[test]
fn dns_entropy_is_detected_but_reverse_dns_is_excluded() {
    let encoded = b"q7x3k9m2p5v8c1z6n4b0w3";
    let mut bytes = Vec::new();
    pcap_header(&mut bytes);
    for frame_index in 0..5 {
        let payload = dns_question_payload(&[encoded, b"example", b"test"], false);
        let frame = ethernet_udp_payload_frame(
            [192, 0, 2, 20],
            [198, 51, 100, 53],
            50_000 + frame_index,
            53,
            &payload,
        );
        append_pcap_record(&mut bytes, &frame, 1 + u32::from(frame_index));
    }

    let capture = TempCapture::new(&bytes).expect("temporary DNS capture should be created");
    let report = analyze(&capture.path, &AnalysisOptions::default())
        .expect("DNS entropy capture should analyze");
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.id == "DNS_HIGH_ENTROPY")
    );
    let udp_only = analyze(
        &capture.path,
        &AnalysisOptions {
            only: Some(vec![AnalysisModule::Udp]),
            ..AnalysisOptions::default()
        },
    )
    .expect("UDP-only analysis should succeed");
    assert!(
        !udp_only
            .findings
            .iter()
            .any(|finding| finding.id == "DNS_HIGH_ENTROPY")
    );

    let mut reverse_bytes = Vec::new();
    pcap_header(&mut reverse_bytes);
    for frame_index in 0..5 {
        let payload = dns_question_payload(&[encoded, b"in-addr", b"arpa"], false);
        let frame = ethernet_udp_payload_frame(
            [192, 0, 2, 21],
            [198, 51, 100, 53],
            51_000 + frame_index,
            53,
            &payload,
        );
        append_pcap_record(&mut reverse_bytes, &frame, 1 + u32::from(frame_index));
    }
    let capture =
        TempCapture::new(&reverse_bytes).expect("temporary reverse DNS capture should be created");
    let report = analyze(&capture.path, &AnalysisOptions::default())
        .expect("reverse DNS capture should analyze");
    assert!(
        !report
            .findings
            .iter()
            .any(|finding| finding.id == "DNS_HIGH_ENTROPY")
    );
}

#[test]
fn arp_conflicts_are_detected_and_dns_labels_are_sanitized() {
    let mut arp_bytes = Vec::new();
    pcap_header(&mut arp_bytes);
    for (index, mac) in [[0, 1, 2, 3, 4, 5], [0, 1, 2, 3, 4, 6]]
        .into_iter()
        .enumerate()
    {
        append_pcap_record(
            &mut arp_bytes,
            &ethernet_arp_frame(mac, [192, 0, 2, 22]),
            1 + index as u32,
        );
    }
    let capture = TempCapture::new(&arp_bytes).expect("temporary ARP capture should be created");
    let report = analyze(&capture.path, &AnalysisOptions::default())
        .expect("ARP conflict capture should analyze");
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.id == "ARP_CONFLICT")
    );

    let injected_label = b"q7x3k9m2p5v8c1z\x1b[31m4b0w3";
    let mut dns_bytes = Vec::new();
    pcap_header(&mut dns_bytes);
    for frame_index in 0..5 {
        let payload = dns_question_payload(&[injected_label, b"example", b"test"], false);
        let frame = ethernet_udp_payload_frame(
            [192, 0, 2, 23],
            [198, 51, 100, 53],
            52_000 + frame_index,
            53,
            &payload,
        );
        append_pcap_record(&mut dns_bytes, &frame, 1 + u32::from(frame_index));
    }
    let capture =
        TempCapture::new(&dns_bytes).expect("temporary injected DNS capture should be created");
    let report = analyze(&capture.path, &AnalysisOptions::default())
        .expect("injected DNS capture should analyze");
    let finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "DNS_HIGH_ENTROPY")
        .expect("high-entropy DNS label should be detected");
    assert!(!finding.summary.contains('\u{1b}'));
    assert!(!finding.summary.contains("[31m"));
}

fn tls10_client_hello() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x01]);
    body.extend_from_slice(&[0; 32]);
    body.push(0);
    body.extend_from_slice(&[0, 2, 0, 0x2f]);
    body.extend_from_slice(&[1, 0]);
    body.extend_from_slice(&[0, 0]);

    let body_len = u32::try_from(body.len()).expect("synthetic TLS body length fits");
    let mut handshake = vec![
        1,
        u8::try_from((body_len >> 16) & 0xff).expect("TLS length byte fits"),
        u8::try_from((body_len >> 8) & 0xff).expect("TLS length byte fits"),
        u8::try_from(body_len & 0xff).expect("TLS length byte fits"),
    ];
    handshake.extend_from_slice(&body);

    let record_len = u16::try_from(handshake.len()).expect("synthetic TLS record length fits");
    let mut record = vec![22, 3, 1];
    record.extend_from_slice(&record_len.to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

#[test]
fn tls10_client_hello_emits_legacy_warning() {
    let mut bytes = Vec::new();
    pcap_header(&mut bytes);
    let frame = ethernet_tcp_segment_frame(
        [192, 0, 2, 24],
        [198, 51, 100, 24],
        52_001,
        443,
        1,
        4096,
        &tls10_client_hello(),
        TcpFlags::default(),
    );
    append_pcap_record(&mut bytes, &frame, 1);
    let capture = TempCapture::new(&bytes).expect("temporary TLS capture should be created");
    let report = analyze(&capture.path, &AnalysisOptions::default())
        .expect("TLS ClientHello capture should analyze");
    let finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "TLS_LEGACY_VERSION")
        .expect("TLS 1.0 ClientHello should be reported");
    assert!(finding.summary.contains("TLS 1.0"));
}

#[test]
fn http_secrets_are_redacted_by_default_and_revealed_only_opt_in() {
    let mut bytes = Vec::new();
    pcap_header(&mut bytes);
    let request = b"GET /private HTTP/1.1\r\nHost: example.test\r\nAuthorization: Basic dGVzdDp0ZXN0\r\nCookie: session=synthetic-cookie\r\n\r\n";
    let response = b"HTTP/1.1 200 OK\r\nSet-Cookie: token=synthetic-response-cookie\r\n\r\n";
    append_pcap_record(
        &mut bytes,
        &ethernet_tcp_segment_frame(
            [192, 0, 2, 25],
            [198, 51, 100, 25],
            52_002,
            80,
            1,
            4096,
            request,
            TcpFlags::default(),
        ),
        1,
    );
    append_pcap_record(
        &mut bytes,
        &ethernet_tcp_segment_frame(
            [198, 51, 100, 25],
            [192, 0, 2, 25],
            80,
            52_002,
            1,
            4096,
            response,
            TcpFlags::default(),
        ),
        2,
    );
    let capture = TempCapture::new(&bytes).expect("temporary HTTP capture should be created");

    let redacted =
        analyze(&capture.path, &AnalysisOptions::default()).expect("HTTP capture should analyze");
    let redacted_json = serde_json::to_string(&redacted).expect("report should serialize");
    assert!(redacted_json.contains("Basic ********"));
    assert!(redacted_json.contains("Cookie: ********"));
    assert!(redacted_json.contains("Set-Cookie: ********"));
    assert!(!redacted_json.contains("dGVzdDp0ZXN0"));
    assert!(!redacted_json.contains("synthetic-cookie"));
    assert!(!redacted_json.contains("synthetic-response-cookie"));

    let revealed = analyze(
        &capture.path,
        &AnalysisOptions {
            reveal_secrets: true,
            ..AnalysisOptions::default()
        },
    )
    .expect("HTTP capture with reveal enabled should analyze");
    let revealed_json = serde_json::to_string(&revealed).expect("report should serialize");
    assert!(revealed_json.contains("Basic dGVzdDp0ZXN0"));
    assert!(revealed_json.contains("session=synthetic-cookie"));
    assert!(revealed_json.contains("token=synthetic-response-cookie"));
}

#[test]
fn http_path_ansi_sequences_are_removed_from_findings() {
    let mut bytes = Vec::new();
    pcap_header(&mut bytes);
    let request =
        b"GET /safe\x1b[31mred HTTP/1.1\r\nHost: example.test\r\nCookie: session=value\r\n\r\n";
    let frame = ethernet_tcp_segment_frame(
        [192, 0, 2, 26],
        [198, 51, 100, 26],
        52_003,
        80,
        1,
        4096,
        request,
        TcpFlags::default(),
    );
    append_pcap_record(&mut bytes, &frame, 1);
    let capture = TempCapture::new(&bytes).expect("temporary HTTP capture should be created");
    let report = analyze(&capture.path, &AnalysisOptions::default())
        .expect("injected HTTP capture should analyze");
    let finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "HTTP_COOKIE_CLEARTEXT")
        .expect("cookie finding should be emitted");
    assert!(!finding.summary.contains('\u{1b}'));
    assert!(!finding.summary.contains("[31m"));
    assert!(finding.summary.contains("/safered"));
}

#[test]
fn udp_counter_gaps_are_opt_in_and_count_missing_values() {
    let mut bytes = Vec::new();
    pcap_header(&mut bytes);
    for (index, counter) in [10u16, 11, 14].into_iter().enumerate() {
        let payload = counter.to_be_bytes();
        let frame = ethernet_udp_payload_frame(
            [192, 0, 2, 27],
            [198, 51, 100, 27],
            53_000,
            53_001,
            &payload,
        );
        append_pcap_record(&mut bytes, &frame, 1 + index as u32);
    }
    let capture = TempCapture::new(&bytes).expect("temporary UDP capture should be created");

    let disabled =
        analyze(&capture.path, &AnalysisOptions::default()).expect("UDP capture should analyze");
    assert!(
        !disabled
            .findings
            .iter()
            .any(|finding| finding.id == "UDP_SEQ_GAP")
    );

    let enabled = analyze(
        &capture.path,
        &AnalysisOptions {
            udp_gaps: true,
            ..AnalysisOptions::default()
        },
    )
    .expect("UDP gap capture should analyze");
    let finding = enabled
        .findings
        .iter()
        .find(|finding| finding.id == "UDP_SEQ_GAP")
        .expect("opt-in UDP gap finding should be emitted");
    assert!(finding.summary.contains("2 missing value(s)"));
    assert!(finding.heuristic);
}

#[test]
fn udp_fragment_ratio_counts_ipv4_fragment_records() {
    let payload = [0u8; 16];
    let original = ethernet_udp_payload_frame(
        [192, 0, 2, 28],
        [198, 51, 100, 28],
        53_002,
        53_003,
        &payload,
    );
    let mut first_fragment = original
        .get(..50)
        .expect("first fragment contains Ethernet, IPv4, UDP, and eight payload bytes")
        .to_vec();
    set_ipv4_fragment_fields(&mut first_fragment, 36, 0, true);

    let mut final_fragment = original
        .get(..42)
        .expect("final fragment contains Ethernet and IPv4 headers")
        .to_vec();
    final_fragment.extend_from_slice(
        original
            .get(50..)
            .expect("remaining payload bytes should exist"),
    );
    set_ipv4_fragment_fields(&mut final_fragment, 28, 2, false);

    let mut bytes = Vec::new();
    pcap_header(&mut bytes);
    append_pcap_record(&mut bytes, &first_fragment, 1);
    append_pcap_record(&mut bytes, &final_fragment, 2);
    let capture = TempCapture::new(&bytes).expect("temporary fragmented capture should be created");
    let report = analyze(&capture.path, &AnalysisOptions::default())
        .expect("fragmented UDP capture should analyze");

    assert_eq!(report.udp.packets, 2);
    assert_eq!(report.udp.fragmented_packets, 2);
    assert_eq!(report.udp.fragment_ratio_percent, 100.0);
    assert!(
        !report
            .findings
            .iter()
            .any(|finding| finding.id == "UDP_FRAG_INCOMPLETE")
    );
}

#[test]
fn icmp_unreachable_and_fragmentation_needed_counters_are_reported() {
    let mut bytes = Vec::new();
    pcap_header(&mut bytes);
    append_pcap_record(
        &mut bytes,
        &ethernet_icmpv4_frame(Icmpv4Type::DestinationUnreachable(
            DestUnreachableHeader::Host,
        )),
        1,
    );
    append_pcap_record(
        &mut bytes,
        &ethernet_icmpv4_frame(Icmpv4Type::DestinationUnreachable(
            DestUnreachableHeader::FragmentationNeeded { next_hop_mtu: 1400 },
        )),
        2,
    );
    let capture = TempCapture::new(&bytes).expect("temporary ICMP capture should be created");
    let report =
        analyze(&capture.path, &AnalysisOptions::default()).expect("ICMP capture should analyze");

    assert_eq!(report.icmp.destination_unreachable, 1);
    assert_eq!(report.icmp.fragmentation_needed, 1);
}

#[test]
fn icmpv6_neighbor_discovery_counters_skip_truncated_messages() {
    let target = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3];
    let solicitation = ethernet_icmpv6_frame(Icmpv6Type::NeighborSolicitation, &target);
    let advertisement = ethernet_icmpv6_frame(
        Icmpv6Type::NeighborAdvertisement(NeighborAdvertisementHeader {
            router: false,
            solicited: true,
            r#override: true,
        }),
        &target,
    );
    let truncated = solicitation
        .get(..55)
        .expect("synthetic truncated frame should retain Ethernet, IPv6, and one ICMPv6 byte");

    let mut bytes = Vec::new();
    pcap_header(&mut bytes);
    append_pcap_record(&mut bytes, &solicitation, 1);
    append_pcap_record(&mut bytes, &advertisement, 2);
    append_pcap_record(&mut bytes, truncated, 3);
    let capture = TempCapture::new(&bytes).expect("temporary ICMPv6 capture should be created");
    let report = analyze(&capture.path, &AnalysisOptions::default())
        .expect("ICMPv6 capture with a truncated frame should analyze");

    assert_eq!(report.icmp.icmpv6_neighbor_solicitation, 1);
    assert_eq!(report.icmp.icmpv6_neighbor_advertisement, 1);
    assert_eq!(report.summary.malformed_packets, 1);
    assert_eq!(report.summary.truncated_packets, 1);
}

#[test]
fn vlan_ids_are_included_in_protocol_counts() {
    let mut bytes = Vec::new();
    pcap_header(&mut bytes);
    append_pcap_record(&mut bytes, &ethernet_vlan_udp_frame(123), 1);
    let capture = TempCapture::new(&bytes).expect("temporary VLAN capture should be created");
    let report =
        analyze(&capture.path, &AnalysisOptions::default()).expect("VLAN capture should analyze");

    assert!(
        report
            .protocols
            .iter()
            .any(|protocol| protocol.layer == "L2" && protocol.name == "VLAN 123")
    );
}

#[test]
fn stacked_vlan_and_ipv6_extensions_parse_and_truncated_headers_are_counted() {
    let stacked_vlan = ethernet_stacked_vlan_udp_frame();
    let ipv6_extensions = ethernet_ipv6_extension_udp_frame();
    let truncated_vlan = stacked_vlan
        .get(..16)
        .expect("synthetic truncated VLAN frame should contain part of its second tag");
    let truncated_ipv6 = ipv6_extensions
        .get(..58)
        .expect("synthetic truncated IPv6 frame should contain part of its extension header");

    let mut bytes = Vec::new();
    pcap_header(&mut bytes);
    append_pcap_record(&mut bytes, &stacked_vlan, 1);
    append_pcap_record(&mut bytes, &ipv6_extensions, 2);
    append_pcap_record(&mut bytes, truncated_vlan, 3);
    append_pcap_record(&mut bytes, truncated_ipv6, 4);
    let capture =
        TempCapture::new(&bytes).expect("temporary encapsulation capture should be created");
    let report = analyze(&capture.path, &AnalysisOptions::default())
        .expect("encapsulation capture with truncated headers should analyze");

    assert_eq!(report.summary.total_packets, 4);
    assert_eq!(report.summary.malformed_packets, 2);
    assert_eq!(report.summary.truncated_packets, 1);
    assert!(
        report
            .protocols
            .iter()
            .any(|protocol| protocol.layer == "L2" && protocol.name == "VLAN 100")
    );
    assert!(
        report
            .protocols
            .iter()
            .any(|protocol| protocol.layer == "L2" && protocol.name == "VLAN 200")
    );
    assert!(
        report
            .protocols
            .iter()
            .any(|protocol| protocol.layer == "L4"
                && protocol.name == "UDP"
                && protocol.packets == 2)
    );
}

#[test]
fn stdin_capture_is_analyzed_by_the_streaming_reader() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_pcap-peek"))
        .args(["-", "--format", "json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("pcap-peek process should start");
    child
        .stdin
        .take()
        .expect("stdin pipe should be available")
        .write_all(&clean_pcap())
        .expect("capture bytes should be written to stdin");
    let output = child
        .wait_with_output()
        .expect("pcap-peek process should finish");

    assert_eq!(output.status.code(), Some(0));
    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("stdin report should be JSON");
    assert_eq!(json["summary"]["total_packets"].as_u64(), Some(3));
    assert_eq!(json["file"]["path"].as_str(), Some("-"));
}

#[test]
fn diff_reports_counter_deltas_and_new_or_resolved_findings() {
    let mut baseline_bytes = Vec::new();
    pcap_header(&mut baseline_bytes);
    let baseline_dns = dns_question_payload(&[b"ordinary", b"example", b"test"], false);
    let baseline_frame = ethernet_udp_payload_frame(
        [192, 0, 2, 31],
        [198, 51, 100, 53],
        53_100,
        53,
        &baseline_dns,
    );
    append_pcap_record(&mut baseline_bytes, &baseline_frame, 1);
    let baseline = TempCapture::new(&baseline_bytes).expect("baseline capture should be created");

    let mut incident_bytes = Vec::new();
    pcap_header(&mut incident_bytes);
    let high_entropy = b"q7x3k9m2p5v8c1z6n4b0w3";
    for frame_index in 0..5 {
        let payload = dns_question_payload(&[high_entropy, b"example", b"test"], false);
        let frame = ethernet_udp_payload_frame(
            [192, 0, 2, 32],
            [198, 51, 100, 53],
            53_200 + frame_index,
            53,
            &payload,
        );
        append_pcap_record(&mut incident_bytes, &frame, 1 + u32::from(frame_index));
    }
    let incident = TempCapture::new(&incident_bytes).expect("incident capture should be created");

    let output = Command::new(env!("CARGO_BIN_EXE_pcap-peek"))
        .args(["diff"])
        .arg(&baseline.path)
        .arg(&incident.path)
        .args(["--format", "json"])
        .output()
        .expect("diff subcommand should run");
    assert_eq!(output.status.code(), Some(0));
    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("diff output should be JSON");
    assert_eq!(json["summary"]["packets"].as_i64(), Some(4));
    assert_eq!(
        json["new_findings"][0]["id"].as_str(),
        Some("DNS_HIGH_ENTROPY")
    );

    let resolved = Command::new(env!("CARGO_BIN_EXE_pcap-peek"))
        .arg("diff")
        .arg(&incident.path)
        .arg(&baseline.path)
        .args(["--format", "json"])
        .output()
        .expect("reverse diff should run");
    assert_eq!(resolved.status.code(), Some(0));
    let json: serde_json::Value =
        serde_json::from_slice(&resolved.stdout).expect("reverse diff should be JSON");
    assert_eq!(
        json["resolved_findings"][0]["id"].as_str(),
        Some("DNS_HIGH_ENTROPY")
    );
}

#[test]
fn flow_subcommand_prints_a_single_flow_and_completions_are_generated() {
    let capture = TempCapture::new(&clean_pcap()).expect("temporary capture should be created");
    let output = Command::new(env!("CARGO_BIN_EXE_pcap-peek"))
        .arg("flow")
        .arg("1")
        .arg(&capture.path)
        .output()
        .expect("flow subcommand should run");
    assert_eq!(output.status.code(), Some(0));
    let flow: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("flow details should be JSON");
    assert_eq!(flow["id"].as_u64(), Some(1));
    assert_eq!(flow["protocol"].as_str(), Some("TCP"));

    let output = Command::new(env!("CARGO_BIN_EXE_pcap-peek"))
        .args(["completions", "bash"])
        .output()
        .expect("completions subcommand should run");
    assert_eq!(output.status.code(), Some(0));
    let completions = String::from_utf8_lossy(&output.stdout);
    assert!(completions.contains("pcap-peek"));
    assert!(completions.contains("diff"));
}

#[test]
fn parser_handles_truncated_slices_and_deterministic_corrupt_frames() {
    let mut bytes = Vec::new();
    pcap_header(&mut bytes);
    let valid = ethernet_udp_frame([192, 0, 2, 33], [198, 51, 100, 33], 4000, 4001);
    for length in 0..valid.len() {
        let truncated = valid
            .get(..length)
            .expect("slice endpoint should be within the synthetic frame");
        append_pcap_record(&mut bytes, truncated, 1);
    }

    let mut random_state = 0x9e37_79b9_7f4a_7c15u64;
    for frame_index in 0..256u32 {
        let length = usize::try_from(frame_index % 193).expect("frame length fits usize");
        let mut frame = Vec::with_capacity(length);
        for _ in 0..length {
            random_state ^= random_state << 13;
            random_state ^= random_state >> 7;
            random_state ^= random_state << 17;
            frame.push((random_state >> 24) as u8);
        }
        append_pcap_record(&mut bytes, &frame, frame_index + 2);
    }

    let capture = TempCapture::new(&bytes).expect("temporary robustness capture should be created");
    let report = analyze(&capture.path, &AnalysisOptions::default())
        .expect("corrupt packet records should not panic or abort analysis");
    assert_eq!(
        report.summary.total_packets,
        u64::try_from(valid.len() + 256).expect("synthetic packet count fits u64")
    );
    assert!(report.summary.malformed_packets > 0);
}
