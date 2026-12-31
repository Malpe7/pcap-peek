use std::net::IpAddr;

use serde::Serialize;

const MAX_DISPLAY_CHARS: usize = 256;

/// File metadata included in every report.
#[derive(Clone, Debug, Serialize)]
pub struct FileInfo {
    /// Input path.
    pub path: String,
    /// Capture container format.
    pub format: String,
    /// Number of interfaces described by the capture.
    pub interfaces: u32,
    /// Distinct link-layer types present in the capture.
    pub linktypes: Vec<String>,
}

/// Aggregate capture counters and derived rates.
#[derive(Clone, Debug, Serialize)]
pub struct Summary {
    /// Number of packet records read.
    pub total_packets: u64,
    /// Number of malformed packet records or frames.
    pub malformed_packets: u64,
    /// Number of packet records or frames known to be truncated.
    pub truncated_packets: u64,
    /// Difference between the first and last valid packet timestamps.
    pub duration_secs: f64,
    /// Sum of captured packet bytes.
    pub total_bytes: u64,
    /// Mean captured packet size.
    pub avg_packet_bytes: f64,
    /// Captured packets per second.
    pub packets_per_sec: f64,
    /// Captured megabits per second.
    pub megabits_per_sec: f64,
}

/// Per-protocol packet and byte totals.
#[derive(Clone, Debug, Serialize)]
pub struct ProtocolStat {
    /// Protocol display name.
    pub name: String,
    /// Protocol layer (`L2`, `L3`, `L4`, or `L7`).
    pub layer: String,
    /// Number of packets containing this protocol.
    pub packets: u64,
    /// Captured bytes in packets containing this protocol.
    pub bytes: u64,
    /// Percentage of all packet records containing this protocol.
    pub percent_packets: f64,
}

/// Traffic totals for one IP address.
#[derive(Clone, Debug, Serialize)]
pub struct Talker {
    /// IP address.
    pub ip: String,
    /// Packets sent or received by this address.
    pub packets: u64,
    /// Captured bytes attributed to this address.
    pub bytes: u64,
}

/// Aggregated bidirectional transport flow.
#[derive(Clone, Debug, Serialize)]
pub struct Flow {
    /// Stable one-based row identifier within the report.
    pub id: u64,
    /// Canonical first endpoint.
    pub endpoint_a: String,
    /// Canonical second endpoint.
    pub endpoint_b: String,
    /// Transport protocol name.
    pub protocol: String,
    /// Number of packets in both directions.
    pub packets: u64,
    /// Captured bytes in both directions.
    pub bytes: u64,
    /// TCP SYN packet count.
    pub syn_count: u64,
    /// TCP FIN packet count.
    pub fin_count: u64,
    /// TCP RST packet count.
    pub rst_count: u64,
    /// Initial SYN sequence number when observed.
    pub initial_syn_seq: Option<u32>,
    /// Approximate SYN-to-SYN-ACK round-trip time in milliseconds.
    pub handshake_rtt_ms: Option<f64>,
    /// Sanitized TLS Server Name Indication observed on this flow.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_sni: Option<String>,
}

/// Aggregate ICMP reachability, path-MTU, and IPv6 Neighbor Discovery counters.
#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct IcmpStats {
    /// ICMP destination-unreachable messages excluding fragmentation-needed messages.
    pub destination_unreachable: u64,
    /// ICMP fragmentation-needed or Packet Too Big messages observed.
    pub fragmentation_needed: u64,
    /// ICMPv6 Neighbor Solicitation messages observed.
    #[serde(skip_serializing_if = "is_zero_counter")]
    pub icmpv6_neighbor_solicitation: u64,
    /// ICMPv6 Neighbor Advertisement messages observed.
    #[serde(skip_serializing_if = "is_zero_counter")]
    pub icmpv6_neighbor_advertisement: u64,
}

impl IcmpStats {
    fn is_zero(&self) -> bool {
        self.destination_unreachable == 0
            && self.fragmentation_needed == 0
            && self.icmpv6_neighbor_solicitation == 0
            && self.icmpv6_neighbor_advertisement == 0
    }
}

fn is_zero_counter(value: &u64) -> bool {
    *value == 0
}

/// UDP traffic and IP fragmentation ratio counters.
#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct UdpStats {
    /// UDP packets, including noninitial fragments identified by their IP protocol.
    pub packets: u64,
    /// UDP packets marked as IP fragments.
    pub fragmented_packets: u64,
    /// Percentage of UDP packets that were fragmented.
    pub fragment_ratio_percent: f64,
}

impl UdpStats {
    fn is_zero(&self) -> bool {
        self.packets == 0 && self.fragmented_packets == 0
    }
}

/// DHCPv4 packet and Option 12 hostname counters.
#[derive(Clone, Debug, Serialize)]
pub struct DhcpStats {
    /// UDP packets identified as DHCPv4 by ports 67 and 68.
    pub packets: u64,
    /// Sanitized hostnames and the number of Option 12 occurrences.
    pub hostnames: Vec<DhcpHostnameCount>,
}

/// Count for one sanitized DHCPv4 hostname.
#[derive(Clone, Debug, Serialize)]
pub struct DhcpHostnameCount {
    /// Sanitized hostname from DHCPv4 Option 12.
    pub hostname: String,
    /// Number of packets containing this hostname option.
    pub packets: u64,
}

/// Finding severity in ascending sort order.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    /// Informational observation.
    Info,
    /// Low-impact observation.
    Low,
    /// Medium-impact observation.
    Medium,
    /// High-priority observation.
    High,
}

impl std::fmt::Display for Severity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let value = match self {
            Self::Info => "INFO",
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
        };
        formatter.write_str(value)
    }
}

/// Finding shape for heuristic analysis results.
#[derive(Clone, Debug, Serialize)]
pub struct Finding {
    /// Stable finding identifier.
    pub id: String,
    /// Finding severity.
    pub severity: Severity,
    /// Finding category.
    pub category: String,
    /// Sanitized single-line finding description.
    pub summary: String,
    /// Bounded frame numbers supporting the finding.
    pub evidence_frames: Vec<u64>,
    /// Total evidence count, including evidence not retained.
    pub total_evidence_count: u64,
    /// Wireshark display filter pivot.
    pub wireshark_filter: String,
    /// Safely quoted `tshark` command hint; never executed.
    pub tshark_cmd: String,
    /// Whether the detection is heuristic.
    pub heuristic: bool,
}

impl Finding {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        id: &str,
        severity: Severity,
        category: &str,
        summary: &str,
        filter: String,
        path: &str,
        evidence: EvidenceFrames,
        heuristic: bool,
    ) -> Self {
        Self {
            id: id.to_owned(),
            severity,
            category: category.to_owned(),
            summary: sanitize_display(summary),
            evidence_frames: evidence.frames,
            total_evidence_count: evidence.total_count,
            wireshark_filter: filter.clone(),
            tshark_cmd: build_tshark_cmd(path, &filter),
            heuristic,
        }
    }
}

/// Bounded packet evidence for one finding.
#[derive(Clone, Debug, Default)]
pub(crate) struct EvidenceFrames {
    pub(crate) frames: Vec<u64>,
    pub(crate) total_count: u64,
}

impl EvidenceFrames {
    pub(crate) fn record(&mut self, frame: u64) {
        self.total_count = self.total_count.saturating_add(1);
        if self.frames.len() < 20 {
            self.frames.push(frame);
        }
    }

    pub(crate) fn merge(&mut self, other: &Self) {
        for frame in &other.frames {
            if self.frames.len() >= 20 {
                break;
            }
            self.frames.push(*frame);
        }
        self.total_count = self.total_count.saturating_add(other.total_count);
    }
}

pub(crate) const MAX_FINDINGS: usize = 50_000;

#[derive(Default)]
pub(crate) struct FindingCollector {
    by_severity: [Vec<Finding>; 4],
    len: usize,
    findings_limited: bool,
    evidence_limited: bool,
}

impl FindingCollector {
    pub(crate) fn push(&mut self, finding: Finding) {
        self.evidence_limited |= finding.total_evidence_count
            > u64::try_from(finding.evidence_frames.len()).unwrap_or(u64::MAX);
        let severity_index = match finding.severity {
            Severity::Info => 0,
            Severity::Low => 1,
            Severity::Medium => 2,
            Severity::High => 3,
        };
        if self.len < MAX_FINDINGS {
            self.by_severity[severity_index].push(finding);
            self.len += 1;
            return;
        }

        self.findings_limited = true;
        if let Some(lowest) = self.by_severity[..severity_index]
            .iter_mut()
            .find(|bucket| !bucket.is_empty())
        {
            lowest.pop();
            self.by_severity[severity_index].push(finding);
        }
    }

    pub(crate) fn into_sorted_findings(self) -> (Vec<Finding>, bool, bool) {
        let mut buckets = self.by_severity;
        for bucket in &mut buckets {
            bucket.sort_by(|left, right| {
                left.id
                    .cmp(&right.id)
                    .then_with(|| left.summary.cmp(&right.summary))
            });
        }
        (
            buckets.into_iter().rev().flatten().collect(),
            self.findings_limited,
            self.evidence_limited,
        )
    }
}

/// Build a shell-quoted `tshark` hint without executing it.
pub fn build_tshark_cmd(path: &str, filter: &str) -> String {
    format!("tshark -r {} -Y {}", shell_quote(path), shell_quote(filter))
}

pub(crate) fn source_ip_filter(ip: IpAddr, expression: &str) -> String {
    let field = if ip.is_ipv4() { "ip.src" } else { "ipv6.src" };
    format!("{field} == {ip} && {expression}")
}

pub(crate) fn tcp_flow_filter(
    source_ip: IpAddr,
    source_port: u16,
    destination_ip: IpAddr,
    destination_port: u16,
    expression: &str,
) -> String {
    let source_field = if source_ip.is_ipv4() {
        "ip.src"
    } else {
        "ipv6.src"
    };
    let destination_field = if destination_ip.is_ipv4() {
        "ip.dst"
    } else {
        "ipv6.dst"
    };
    format!(
        "{expression} && (({source_field} == {source_ip} && tcp.srcport == {source_port} && \
         {destination_field} == {destination_ip} && tcp.dstport == {destination_port}) || \
         ({source_field} == {destination_ip} && tcp.srcport == {destination_port} && \
         {destination_field} == {source_ip} && tcp.dstport == {source_port}))"
    )
}

pub(crate) fn udp_flow_filter(
    source_ip: IpAddr,
    source_port: u16,
    destination_ip: IpAddr,
    destination_port: u16,
    expression: &str,
) -> String {
    let source_field = if source_ip.is_ipv4() {
        "ip.src"
    } else {
        "ipv6.src"
    };
    let destination_field = if destination_ip.is_ipv4() {
        "ip.dst"
    } else {
        "ipv6.dst"
    };
    format!(
        "{expression} && (({source_field} == {source_ip} && udp.srcport == {source_port} && \
         {destination_field} == {destination_ip} && udp.dstport == {destination_port}) || \
         ({source_field} == {destination_ip} && udp.srcport == {destination_port} && \
         {destination_field} == {source_ip} && udp.dstport == {source_port}))"
    )
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// Complete JSON-compatible report using schema version 1.0.
#[derive(Clone, Debug, Serialize)]
pub struct Report {
    /// Locked JSON schema version.
    pub schema_version: String,
    /// Capture file metadata.
    pub file: FileInfo,
    /// Summary counters and rates.
    pub summary: Summary,
    /// ICMP path and reachability counters.
    #[serde(skip_serializing_if = "IcmpStats::is_zero")]
    pub icmp: IcmpStats,
    /// UDP packet and IP fragmentation counters.
    #[serde(skip_serializing_if = "UdpStats::is_zero")]
    pub udp: UdpStats,
    /// DHCPv4 Option 12 hostname summary; omitted when no DHCPv4 packets are observed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dhcp: Option<DhcpStats>,
    /// Protocol counters.
    pub protocols: Vec<ProtocolStat>,
    /// Highest-volume IP addresses.
    pub top_talkers: Vec<Talker>,
    /// Highest-volume bidirectional flows.
    pub top_flows: Vec<Flow>,
    /// Findings emitted by the enabled analyzers.
    pub findings: Vec<Finding>,
    /// Resource caps reached during analysis.
    pub limits_hit: Vec<String>,
}

/// Remove terminal controls and cap untrusted display text at 256 characters.
pub fn sanitize_display(input: &str) -> String {
    let mut chars = input.chars().peekable();
    let mut output = String::new();
    let mut count = 0usize;
    let mut pending_space = false;

    while let Some(character) = chars.next() {
        if character == '\u{1b}' || character == '\u{009b}' {
            let introducer = if character == '\u{1b}' {
                chars.next()
            } else {
                Some('[')
            };
            match introducer {
                Some('[') => {
                    for sequence_character in chars.by_ref() {
                        if ('\u{0040}'..='\u{007e}').contains(&sequence_character) {
                            break;
                        }
                    }
                }
                Some(']') | Some('P') | Some('^') | Some('_') => {
                    let mut previous_escape = false;
                    for sequence_character in chars.by_ref() {
                        if sequence_character == '\u{0007}'
                            || (previous_escape && sequence_character == '\\')
                        {
                            break;
                        }
                        previous_escape = sequence_character == '\u{1b}';
                    }
                }
                _ => {}
            }
            continue;
        }

        if character.is_control() {
            if matches!(character, '\t' | '\r' | '\n') && !output.is_empty() {
                pending_space = true;
            }
            continue;
        }

        if character.is_whitespace() {
            if !output.is_empty() {
                pending_space = true;
            }
            continue;
        }

        if pending_space {
            if count >= MAX_DISPLAY_CHARS - 3 {
                output.push_str("...");
                break;
            }
            output.push(' ');
            count += 1;
            pending_space = false;
        }

        if count >= MAX_DISPLAY_CHARS - 3 {
            output.push_str("...");
            break;
        }
        output.push(character);
        count += 1;
    }

    output
}

#[cfg(test)]
mod tests {
    use super::{Severity, build_tshark_cmd, sanitize_display};

    #[test]
    fn strips_ansi_and_collapses_control_whitespace() {
        assert_eq!(
            sanitize_display("host\u{1b}[31mred\u{1b}[0m\tname"),
            "hostred name"
        );
    }

    #[test]
    fn truncates_long_display_strings() {
        let value = sanitize_display(&"a".repeat(300));
        assert_eq!(value.len(), 256);
        assert!(value.ends_with("..."));
    }

    #[test]
    fn quotes_paths_for_tshark_hints() {
        assert_eq!(
            build_tshark_cmd("/tmp/my capture.pcap", "tcp.flags.syn == 1"),
            "tshark -r '/tmp/my capture.pcap' -Y 'tcp.flags.syn == 1'"
        );
        assert_eq!(
            build_tshark_cmd("/tmp/capture's.pcap", "tcp"),
            "tshark -r '/tmp/capture'\\''s.pcap' -Y 'tcp'"
        );
    }

    #[test]
    fn severity_order_is_high_to_info() {
        assert!(Severity::High > Severity::Medium);
        assert!(Severity::Medium > Severity::Low);
        assert!(Severity::Low > Severity::Info);
    }
}
