use comfy_table::{Cell, Color, Table};

use crate::Report;

/// Render a concise human-readable report.
pub fn render(report: &Report, color: bool, show_filters: bool) -> String {
    let mut output = format!(
        "pcap-peek | {} | {} packet(s), {} malformed, {} truncated\n",
        report.file.format,
        report.summary.total_packets,
        report.summary.malformed_packets,
        report.summary.truncated_packets
    );
    output.push_str(&format!("File: {}\n", report.file.path));
    output.push_str(&format!(
        "Duration: {:.6}s | Bytes: {} | Avg: {:.2} B/packet | Rate: {:.2} pps, {:.3} Mbps\n",
        report.summary.duration_secs,
        report.summary.total_bytes,
        report.summary.avg_packet_bytes,
        report.summary.packets_per_sec,
        report.summary.megabits_per_sec
    ));
    output.push_str(&format!(
        "UDP: {} packet(s), {} fragmented ({:.2}%) | ICMP unreachable: {}, fragmentation-needed: {}\n",
        report.udp.packets,
        report.udp.fragmented_packets,
        report.udp.fragment_ratio_percent,
        report.icmp.destination_unreachable,
        report.icmp.fragmentation_needed
    ));
    output.push_str(&format!(
        "Interfaces: {} | Linktypes: {}\n",
        report.file.interfaces,
        if report.file.linktypes.is_empty() {
            "none".to_owned()
        } else {
            report.file.linktypes.join(", ")
        }
    ));

    let mut protocols = Table::new();
    let header = if color {
        vec![
            Cell::new("Layer").fg(Color::Green),
            Cell::new("Protocol").fg(Color::Green),
            Cell::new("Packets").fg(Color::Green),
            Cell::new("Bytes").fg(Color::Green),
            Cell::new("% packets").fg(Color::Green),
        ]
    } else {
        vec![
            Cell::new("Layer"),
            Cell::new("Protocol"),
            Cell::new("Packets"),
            Cell::new("Bytes"),
            Cell::new("% packets"),
        ]
    };
    protocols.set_header(header);
    for protocol in &report.protocols {
        protocols.add_row(vec![
            Cell::new(&protocol.layer),
            Cell::new(&protocol.name),
            Cell::new(protocol.packets),
            Cell::new(protocol.bytes),
            Cell::new(format!("{:.2}", protocol.percent_packets)),
        ]);
    }
    output.push_str("\nProtocols:\n");
    output.push_str(&protocols.to_string());

    if let Some(dhcp) = &report.dhcp {
        output.push_str(&format!("\n\nDHCPv4: {} packet(s)\n", dhcp.packets));
        let mut hostnames = Table::new();
        hostnames.set_header(vec!["Hostname", "Packets"]);
        for hostname in &dhcp.hostnames {
            hostnames.add_row(vec![
                hostname.hostname.clone(),
                hostname.packets.to_string(),
            ]);
        }
        output.push_str(&hostnames.to_string());
    }

    output.push_str("\n\nTop talkers:\n");
    let mut talkers = Table::new();
    talkers.set_header(vec!["IP", "Packets", "Bytes"]);
    for talker in &report.top_talkers {
        talkers.add_row(vec![
            talker.ip.clone(),
            talker.packets.to_string(),
            talker.bytes.to_string(),
        ]);
    }
    output.push_str(&talkers.to_string());

    output.push_str("\n\nTop flows:\n");
    let mut flows = Table::new();
    flows.set_header(vec![
        "Protocol",
        "Endpoint A",
        "Endpoint B",
        "Packets",
        "Bytes",
        "SYN",
        "FIN",
        "RST",
        "SYN ISN",
        "Handshake RTT",
        "TLS SNI",
    ]);
    for flow in &report.top_flows {
        flows.add_row(vec![
            flow.protocol.clone(),
            flow.endpoint_a.clone(),
            flow.endpoint_b.clone(),
            flow.packets.to_string(),
            flow.bytes.to_string(),
            flow.syn_count.to_string(),
            flow.fin_count.to_string(),
            flow.rst_count.to_string(),
            flow.initial_syn_seq
                .map_or_else(|| "n/a".to_owned(), |seq| seq.to_string()),
            flow.handshake_rtt_ms
                .map_or_else(|| "n/a".to_owned(), |rtt| format!("{rtt:.3} ms")),
            flow.tls_sni.clone().unwrap_or_else(|| "n/a".to_owned()),
        ]);
    }
    output.push_str(&flows.to_string());

    if report.findings.is_empty() {
        output.push_str("\n\nFindings: none\n");
    } else {
        output.push_str("\n\nFindings:\n");
        for finding in &report.findings {
            output.push_str(&format!(
                "{} {}: {}\n",
                finding.severity, finding.id, finding.summary
            ));
            if show_filters {
                output.push_str(&format!("  Wireshark: {}\n", finding.wireshark_filter));
                output.push_str(&format!("  tshark: {}\n", finding.tshark_cmd));
            }
        }
    }
    if !report.limits_hit.is_empty() {
        output.push_str(&format!(
            "\n\nLimits reached: {}\n",
            report.limits_hit.join(", ")
        ));
    }
    output
}
