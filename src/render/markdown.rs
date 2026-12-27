use crate::Report;

/// Render a Markdown report, optionally showing filter pivots.
pub fn render(report: &Report, show_filters: bool) -> String {
    let mut output = format!(
        "# pcap-peek report: {}\n\n",
        markdown_escape(&report.file.path)
    );
    output.push_str(&format!(
        "**Format:** {}  \n**Interfaces:** {}  \n**Linktypes:** {}  \n**Packets:** {}  \n**Malformed:** {}  \n**Truncated:** {}  \n**Duration:** {:.6}s  \n**Bytes:** {}  \n**Average packet:** {:.2} B  \n**Rate:** {:.2} pps, {:.3} Mbps  \n**UDP fragmentation:** {} / {} ({:.2}%)  \n**ICMP unreachable:** {}  \n**ICMP fragmentation-needed:** {}\n",
        markdown_escape(&report.file.format),
        report.file.interfaces,
        markdown_escape(&report.file.linktypes.join(", ")),
        report.summary.total_packets,
        report.summary.malformed_packets,
        report.summary.truncated_packets,
        report.summary.duration_secs,
        report.summary.total_bytes,
        report.summary.avg_packet_bytes,
        report.summary.packets_per_sec,
        report.summary.megabits_per_sec
        , report.udp.fragmented_packets
        , report.udp.packets
        , report.udp.fragment_ratio_percent
        , report.icmp.destination_unreachable
        , report.icmp.fragmentation_needed
    ));

    output.push_str("\n## Protocols\n\n| Layer | Protocol | Packets | Bytes | % packets |\n| --- | --- | ---: | ---: | ---: |\n");
    for protocol in &report.protocols {
        output.push_str(&format!(
            "| {} | {} | {} | {} | {:.2} |\n",
            markdown_escape(&protocol.layer),
            markdown_escape(&protocol.name),
            protocol.packets,
            protocol.bytes,
            protocol.percent_packets
        ));
    }

    if let Some(dhcp) = &report.dhcp {
        output.push_str(&format!(
            "\n## DHCPv4\n\n{} packet(s) identified.\n\n| Hostname | Packets |\n| --- | ---: |\n",
            dhcp.packets
        ));
        for hostname in &dhcp.hostnames {
            output.push_str(&format!(
                "| {} | {} |\n",
                markdown_escape(&hostname.hostname),
                hostname.packets
            ));
        }
    }

    output.push_str("\n## Top talkers\n\n| IP | Packets | Bytes |\n| --- | ---: | ---: |\n");
    for talker in &report.top_talkers {
        output.push_str(&format!(
            "| {} | {} | {} |\n",
            markdown_escape(&talker.ip),
            talker.packets,
            talker.bytes
        ));
    }

    output.push_str("\n## Top flows\n\n| Protocol | Endpoint A | Endpoint B | Packets | Bytes | SYN | FIN | RST | Initial SYN seq | Handshake RTT | TLS SNI |\n| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |\n");
    for flow in &report.top_flows {
        output.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
            markdown_escape(&flow.protocol),
            markdown_escape(&flow.endpoint_a),
            markdown_escape(&flow.endpoint_b),
            flow.packets,
            flow.bytes,
            flow.syn_count,
            flow.fin_count,
            flow.rst_count,
            flow.initial_syn_seq
                .map_or_else(|| "n/a".to_owned(), |seq| seq.to_string()),
            flow.handshake_rtt_ms
                .map_or_else(|| "n/a".to_owned(), |rtt| format!("{rtt:.3} ms")),
            markdown_escape(flow.tls_sni.as_deref().unwrap_or("n/a")),
        ));
    }

    output.push_str("\n## Findings\n\n");
    if report.findings.is_empty() {
        output.push_str("No findings.\n");
    }
    for finding in &report.findings {
        output.push_str(&format!(
            "- **{} — {}:** {} (heuristic: {})\n",
            finding.severity,
            markdown_escape(&finding.id),
            markdown_escape(&finding.summary),
            finding.heuristic
        ));
        if show_filters {
            output.push_str(&format!(
                "  - Wireshark: `{}`\n  - tshark: `{}`\n",
                markdown_code(&finding.wireshark_filter),
                markdown_code(&finding.tshark_cmd)
            ));
        }
    }

    if !report.limits_hit.is_empty() {
        output.push_str(&format!(
            "\n## Limits reached\n\n{}\n",
            report
                .limits_hit
                .iter()
                .map(|limit| format!("- `{}`", markdown_code(limit)))
                .collect::<Vec<_>>()
                .join("\n")
        ));
    }
    output
}

fn markdown_escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn markdown_code(value: &str) -> String {
    value.replace('`', "\\`")
}
