use std::collections::HashMap;
use std::net::IpAddr;

use crate::analysis::icmp::IcmpAnalyzer;
use crate::analysis::l2::L2Analyzer;
use crate::analysis::l7::dhcp::DhcpAnalyzer;
use crate::analysis::l7::dns::DnsAnalyzer;
use crate::analysis::l7::http::HttpAnalyzer;
use crate::analysis::l7::tls::TlsAnalyzer;
use crate::analysis::tcp::TcpAnalyzer;
use crate::analysis::udp::UdpAnalyzer;
use crate::findings::{FileInfo, FindingCollector, Flow, ProtocolStat, Report, Summary, Talker};
use crate::reader::CaptureMetadata;
use crate::reader::packet::PacketInfo;

const MAX_TALKERS: usize = 200_000;

/// Analyzer modules selectable with `--only`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AnalysisModule {
    /// TCP sequence, health, and scan analysis.
    Tcp,
    /// UDP counters.
    Udp,
    /// Port-based DNS summary.
    Dns,
    /// Port-based HTTP summary.
    Http,
    /// Port-based TLS summary.
    Tls,
    /// ARP counters.
    Arp,
    /// ICMP and ICMPv6 counters.
    Icmp,
}

/// Tunable bounds and output limits for one analysis.
#[derive(Clone, Debug)]
pub struct AnalysisOptions {
    /// Maximum top-talker and top-flow rows to include.
    pub top: usize,
    /// Maximum bidirectional flows to track.
    pub max_flows: usize,
    /// Optional set of protocol modules to include.
    pub only: Option<Vec<AnalysisModule>>,
    /// Include packets whose source or destination matches this IP address.
    pub filter_ip: Option<IpAddr>,
    /// Include raw initial TCP SYN sequence numbers in flow rows.
    pub tcp_isn: bool,
    /// Enable heuristic UDP payload counter gap detection.
    pub udp_gaps: bool,
    /// Show captured HTTP authorization and cookie values in findings.
    pub reveal_secrets: bool,
}

impl Default for AnalysisOptions {
    fn default() -> Self {
        Self {
            top: 10,
            max_flows: 200_000,
            only: None,
            filter_ip: None,
            tcp_isn: false,
            udp_gaps: false,
            reveal_secrets: false,
        }
    }
}

#[derive(Clone, Debug, Default)]
struct Counter {
    packets: u64,
    bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
struct Endpoint {
    ip: IpAddr,
    port: u16,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct FlowKey {
    endpoint_a: Endpoint,
    endpoint_b: Endpoint,
    protocol: &'static str,
}

#[derive(Clone, Debug, Default)]
struct FlowCounter {
    packets: u64,
    bytes: u64,
    syn_count: u64,
    fin_count: u64,
    rst_count: u64,
    initial_syn_seq: Option<u32>,
}

/// Bounded aggregate state for one capture.
pub(crate) struct Stats {
    max_flows: usize,
    total_packets: u64,
    malformed_packets: u64,
    truncated_packets: u64,
    total_bytes: u64,
    first_timestamp: Option<f64>,
    last_timestamp: Option<f64>,
    protocols: HashMap<(String, String), Counter>,
    talkers: HashMap<IpAddr, Counter>,
    flows: HashMap<FlowKey, FlowCounter>,
    limits_hit: Vec<String>,
    tcp: TcpAnalyzer,
    udp: UdpAnalyzer,
    l2: L2Analyzer,
    icmp: IcmpAnalyzer,
    dns: DnsAnalyzer,
    dhcp: DhcpAnalyzer,
    tls: TlsAnalyzer,
    http: HttpAnalyzer,
    only: Option<Vec<AnalysisModule>>,
    filter_ip: Option<IpAddr>,
    tcp_isn: bool,
    udp_gaps: bool,
}

impl Stats {
    pub(crate) fn new(options: &AnalysisOptions) -> Self {
        Self {
            max_flows: options.max_flows,
            total_packets: 0,
            malformed_packets: 0,
            truncated_packets: 0,
            total_bytes: 0,
            first_timestamp: None,
            last_timestamp: None,
            protocols: HashMap::new(),
            talkers: HashMap::new(),
            flows: HashMap::new(),
            limits_hit: Vec::new(),
            tcp: TcpAnalyzer::new(options.max_flows),
            udp: UdpAnalyzer::new(options.max_flows),
            l2: L2Analyzer::new(),
            icmp: IcmpAnalyzer::new(),
            dns: DnsAnalyzer::new(),
            dhcp: DhcpAnalyzer::default(),
            tls: TlsAnalyzer::new(options.max_flows),
            http: HttpAnalyzer::new(options.reveal_secrets),
            only: options.only.clone(),
            filter_ip: options.filter_ip,
            tcp_isn: options.tcp_isn,
            udp_gaps: options.udp_gaps,
        }
    }

    pub(crate) fn record_malformed(&mut self, truncated: bool) {
        self.malformed_packets = self.malformed_packets.saturating_add(1);
        if truncated {
            self.truncated_packets = self.truncated_packets.saturating_add(1);
        }
    }

    pub(crate) fn record_limit(&mut self, name: &str) {
        if !self.limits_hit.iter().any(|limit| limit == name) {
            self.limits_hit.push(name.to_owned());
        }
    }

    pub(crate) fn ingest(
        &mut self,
        packet: PacketInfo<'_>,
        captured_bytes: usize,
        timestamp: Option<f64>,
        malformed: bool,
        truncated: bool,
        frame_number: u64,
    ) {
        if !self.includes_packet(&packet) {
            return;
        }

        let bytes = u64::try_from(captured_bytes).unwrap_or(u64::MAX);
        if self.module_enabled(AnalysisModule::Udp) {
            self.udp.observe(&packet, frame_number, self.udp_gaps);
            self.dhcp.observe(&packet);
        }
        if self.module_enabled(AnalysisModule::Arp) {
            self.l2.observe(&packet, bytes, frame_number);
        }
        if self.module_enabled(AnalysisModule::Icmp) {
            self.icmp.observe(&packet, frame_number);
        }
        if self.module_enabled(AnalysisModule::Dns) {
            self.dns.observe(&packet, frame_number);
        }
        if self.module_enabled(AnalysisModule::Tls) {
            self.tls.observe(&packet, frame_number);
        }
        if self.module_enabled(AnalysisModule::Http) {
            self.http.observe(&packet, frame_number);
        }

        if self.module_enabled(AnalysisModule::Tcp)
            && let Some(segment) = packet.tcp_segment
        {
            self.tcp.observe(segment, frame_number, timestamp);
        }

        self.total_packets = self.total_packets.saturating_add(1);
        self.total_bytes = self
            .total_bytes
            .saturating_add(u64::try_from(captured_bytes).unwrap_or(u64::MAX));

        if malformed || packet.malformed {
            self.malformed_packets = self.malformed_packets.saturating_add(1);
        }
        if truncated || packet.truncated {
            self.truncated_packets = self.truncated_packets.saturating_add(1);
        }

        if let Some(timestamp) = timestamp.filter(|value| value.is_finite()) {
            self.first_timestamp = Some(
                self.first_timestamp
                    .map_or(timestamp, |current| current.min(timestamp)),
            );
            self.last_timestamp = Some(
                self.last_timestamp
                    .map_or(timestamp, |current| current.max(timestamp)),
            );
        }

        if let Some(protocol) = packet.link_protocol {
            self.add_protocol(protocol, "L2", bytes);
        }
        if let Some(protocol) = packet.network_protocol {
            self.add_protocol(protocol, "L3", bytes);
        }
        if let Some(protocol) = packet.transport_protocol {
            self.add_protocol(protocol, "L4", bytes);
        }
        if let Some(protocol) = packet.service_protocol {
            self.add_protocol(protocol, "L7", bytes);
        }

        if let Some(source) = packet.source_ip {
            self.add_talker(source, bytes);
        }
        if let Some(destination) = packet.destination_ip
            && Some(destination) != packet.source_ip
        {
            self.add_talker(destination, bytes);
        }

        if let (Some(source_ip), Some(destination_ip), Some(source_port), Some(destination_port)) = (
            packet.source_ip,
            packet.destination_ip,
            packet.source_port,
            packet.destination_port,
        ) && let Some(protocol) = packet.transport_protocol
            && matches!(protocol, "TCP" | "UDP")
        {
            self.add_flow(
                Endpoint {
                    ip: source_ip,
                    port: source_port,
                },
                Endpoint {
                    ip: destination_ip,
                    port: destination_port,
                },
                protocol,
                bytes,
                packet.syn,
                packet.fin,
                packet.rst,
                if self.tcp_isn {
                    packet.initial_syn_seq
                } else {
                    None
                },
            );
        }
    }

    fn includes_packet(&self, packet: &PacketInfo) -> bool {
        if self.filter_ip.is_some_and(|filter| {
            packet.source_ip != Some(filter) && packet.destination_ip != Some(filter)
        }) {
            return false;
        }

        let Some(modules) = &self.only else {
            return true;
        };
        modules.iter().any(|module| match module {
            AnalysisModule::Tcp => packet.transport_protocol == Some("TCP"),
            AnalysisModule::Udp => {
                packet.transport_protocol == Some("UDP")
                    || packet
                        .fragment
                        .is_some_and(|fragment| fragment.protocol == 17)
            }
            AnalysisModule::Dns => packet.service_protocol == Some("DNS"),
            AnalysisModule::Http => packet.service_protocol == Some("HTTP"),
            AnalysisModule::Tls => packet.service_protocol == Some("TLS"),
            AnalysisModule::Arp => packet.network_protocol == Some("ARP"),
            AnalysisModule::Icmp => {
                matches!(packet.transport_protocol, Some("ICMP" | "ICMPv6"))
            }
        })
    }

    fn module_enabled(&self, module: AnalysisModule) -> bool {
        self.only
            .as_ref()
            .is_none_or(|modules| modules.contains(&module))
    }

    fn add_protocol(&mut self, name: &'static str, layer: &'static str, bytes: u64) {
        let counter = self
            .protocols
            .entry((layer.to_owned(), name.to_owned()))
            .or_default();
        counter.packets = counter.packets.saturating_add(1);
        counter.bytes = counter.bytes.saturating_add(bytes);
    }

    fn add_talker(&mut self, ip: IpAddr, bytes: u64) {
        if let Some(counter) = self.talkers.get_mut(&ip) {
            counter.packets = counter.packets.saturating_add(1);
            counter.bytes = counter.bytes.saturating_add(bytes);
            return;
        }

        if self.talkers.len() >= MAX_TALKERS {
            self.record_limit("max_talkers");
            return;
        }

        self.talkers.insert(ip, Counter { packets: 1, bytes });
    }

    #[allow(clippy::too_many_arguments)]
    fn add_flow(
        &mut self,
        source: Endpoint,
        destination: Endpoint,
        protocol: &'static str,
        bytes: u64,
        syn: bool,
        fin: bool,
        rst: bool,
        initial_syn_seq: Option<u32>,
    ) {
        let (endpoint_a, endpoint_b) = if source <= destination {
            (source, destination)
        } else {
            (destination, source)
        };
        let key = FlowKey {
            endpoint_a,
            endpoint_b,
            protocol,
        };

        if !self.flows.contains_key(&key) && self.flows.len() >= self.max_flows {
            self.record_limit("max_flows");
            return;
        }

        let counter = self.flows.entry(key).or_default();
        counter.packets = counter.packets.saturating_add(1);
        counter.bytes = counter.bytes.saturating_add(bytes);
        if syn {
            counter.syn_count = counter.syn_count.saturating_add(1);
        }
        if fin {
            counter.fin_count = counter.fin_count.saturating_add(1);
        }
        if rst {
            counter.rst_count = counter.rst_count.saturating_add(1);
        }
        if counter.initial_syn_seq.is_none() {
            counter.initial_syn_seq = initial_syn_seq;
        }
    }

    pub(crate) fn into_report(
        mut self,
        metadata: CaptureMetadata,
        path: String,
        top: usize,
    ) -> Report {
        let mut findings = FindingCollector::default();
        self.tcp.add_findings(&path, &mut findings);
        self.udp.add_findings(&path, self.udp_gaps, &mut findings);
        self.l2.add_findings(&path, &mut findings);
        self.icmp.add_findings(&path, &mut findings);
        self.dns.add_findings(&path, &mut findings);
        self.tls.add_findings(&path, &mut findings);
        self.http.add_findings(&path, &mut findings);

        for limit in self.tcp.take_limits_hit() {
            self.record_limit(&limit);
        }
        for limit in self.udp.take_limits_hit() {
            self.record_limit(&limit);
        }
        for limit in self.l2.take_limits_hit() {
            self.record_limit(&limit);
        }
        for limit in self.dns.take_limits_hit() {
            self.record_limit(&limit);
        }
        for limit in self.dhcp.take_limits_hit() {
            self.record_limit(&limit);
        }
        for limit in self.tls.take_limits_hit() {
            self.record_limit(&limit);
        }
        for limit in self.http.take_limits_hit() {
            self.record_limit(&limit);
        }
        let (findings, findings_limited, evidence_limited) = findings.into_sorted_findings();
        if findings_limited {
            self.record_limit("max_findings");
        }
        if evidence_limited {
            self.record_limit("max_evidence_frames");
        }

        let icmp_stats = self.icmp.stats();
        let udp_stats = self.udp.stats();
        let dhcp_stats = self.dhcp.stats();
        let vlan_counters = self.l2.vlan_counters();
        let tcp = self.tcp;
        let tls = self.tls;

        let duration_secs = match (self.first_timestamp, self.last_timestamp) {
            (Some(first), Some(last)) => (last - first).max(0.0),
            _ => 0.0,
        };
        let total_packets = self.total_packets;
        let total_bytes = self.total_bytes;

        let mut protocols = self
            .protocols
            .into_iter()
            .map(|((layer, name), counter)| ProtocolStat {
                name,
                layer,
                packets: counter.packets,
                bytes: counter.bytes,
                percent_packets: if total_packets == 0 {
                    0.0
                } else {
                    counter.packets as f64 * 100.0 / total_packets as f64
                },
            })
            .collect::<Vec<_>>();
        protocols.sort_by(|left, right| {
            left.layer
                .cmp(&right.layer)
                .then_with(|| left.name.cmp(&right.name))
        });
        for (vlan_id, packets, bytes) in vlan_counters {
            protocols.push(ProtocolStat {
                name: format!("VLAN {vlan_id}"),
                layer: "L2".to_owned(),
                packets,
                bytes,
                percent_packets: if total_packets == 0 {
                    0.0
                } else {
                    packets as f64 * 100.0 / total_packets as f64
                },
            });
        }
        protocols.sort_by(|left, right| {
            left.layer
                .cmp(&right.layer)
                .then_with(|| left.name.cmp(&right.name))
        });

        let mut top_talkers = self
            .talkers
            .into_iter()
            .map(|(ip, counter)| Talker {
                ip: ip.to_string(),
                packets: counter.packets,
                bytes: counter.bytes,
            })
            .collect::<Vec<_>>();
        top_talkers.sort_by(|left, right| {
            right
                .packets
                .cmp(&left.packets)
                .then_with(|| left.ip.cmp(&right.ip))
        });
        top_talkers.truncate(top);

        let mut top_flows = self
            .flows
            .into_iter()
            .map(|(key, counter)| {
                let handshake_rtt_ms = if key.protocol == "TCP" {
                    tcp.handshake_rtt_ms(
                        (key.endpoint_a.ip, key.endpoint_a.port),
                        (key.endpoint_b.ip, key.endpoint_b.port),
                    )
                } else {
                    None
                };
                Flow {
                    id: 0,
                    endpoint_a: endpoint_string(key.endpoint_a),
                    endpoint_b: endpoint_string(key.endpoint_b),
                    protocol: key.protocol.to_owned(),
                    packets: counter.packets,
                    bytes: counter.bytes,
                    syn_count: counter.syn_count,
                    fin_count: counter.fin_count,
                    rst_count: counter.rst_count,
                    initial_syn_seq: counter.initial_syn_seq,
                    handshake_rtt_ms,
                    tls_sni: if key.protocol == "TCP" {
                        tls.sni_for_flow(
                            (key.endpoint_a.ip, key.endpoint_a.port),
                            (key.endpoint_b.ip, key.endpoint_b.port),
                        )
                    } else {
                        None
                    },
                }
            })
            .collect::<Vec<_>>();
        top_flows.sort_by(|left, right| {
            right.packets.cmp(&left.packets).then_with(|| {
                left.endpoint_a
                    .cmp(&right.endpoint_a)
                    .then_with(|| left.endpoint_b.cmp(&right.endpoint_b))
                    .then_with(|| left.protocol.cmp(&right.protocol))
            })
        });
        top_flows.truncate(top);
        for (index, flow) in top_flows.iter_mut().enumerate() {
            flow.id = u64::try_from(index).unwrap_or(u64::MAX).saturating_add(1);
        }

        self.limits_hit.sort();
        let avg_packet_bytes = if total_packets == 0 {
            0.0
        } else {
            total_bytes as f64 / total_packets as f64
        };
        let packets_per_sec = if duration_secs > 0.0 {
            total_packets as f64 / duration_secs
        } else {
            0.0
        };
        let megabits_per_sec = if duration_secs > 0.0 {
            total_bytes as f64 * 8.0 / duration_secs / 1_000_000.0
        } else {
            0.0
        };

        Report {
            schema_version: "1.0".to_owned(),
            file: FileInfo {
                path,
                format: metadata.format,
                interfaces: metadata.interfaces,
                linktypes: metadata.linktypes,
            },
            summary: Summary {
                total_packets,
                malformed_packets: self.malformed_packets,
                truncated_packets: self.truncated_packets,
                duration_secs,
                total_bytes,
                avg_packet_bytes,
                packets_per_sec,
                megabits_per_sec,
            },
            icmp: icmp_stats,
            udp: udp_stats,
            dhcp: dhcp_stats,
            protocols,
            top_talkers,
            top_flows,
            findings,
            limits_hit: self.limits_hit,
        }
    }
}

fn endpoint_string(endpoint: Endpoint) -> String {
    match endpoint.ip {
        IpAddr::V4(ip) => format!("{ip}:{}", endpoint.port),
        IpAddr::V6(ip) => format!("[{ip}]:{}", endpoint.port),
    }
}
