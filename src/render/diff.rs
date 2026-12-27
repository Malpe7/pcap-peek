use crate::DiffReport;

/// Render a concise text diff between two analyzed captures.
pub fn render_table(report: &DiffReport) -> String {
    let mut output = format!(
        "pcap-peek diff | {} -> {}\n\
         Packets: {:+} | Bytes: {:+} | Malformed: {:+} | Truncated: {:+} | Duration: {:+.6}s | Findings: {:+}\n",
        report.baseline,
        report.incident,
        report.summary.packets,
        report.summary.bytes,
        report.summary.malformed_packets,
        report.summary.truncated_packets,
        report.summary.duration_secs,
        report.summary.findings
    );
    append_finding_section(&mut output, "New findings", &report.new_findings);
    append_finding_section(&mut output, "Resolved findings", &report.resolved_findings);
    output
}

/// Render the capture diff as Markdown.
pub fn render_markdown(report: &DiffReport) -> String {
    let mut output = format!(
        "# Capture diff\n\n**Baseline:** {}  \n**Incident:** {}\n\n\
         | Metric | Delta |\n| --- | ---: |\n\
         | Packets | {:+} |\n| Bytes | {:+} |\n| Malformed | {:+} |\n\
         | Truncated | {:+} |\n| Duration (s) | {:+.6} |\n| Findings | {:+} |\n",
        markdown_escape(&report.baseline),
        markdown_escape(&report.incident),
        report.summary.packets,
        report.summary.bytes,
        report.summary.malformed_packets,
        report.summary.truncated_packets,
        report.summary.duration_secs,
        report.summary.findings
    );
    append_markdown_findings(&mut output, "New findings", &report.new_findings);
    append_markdown_findings(&mut output, "Resolved findings", &report.resolved_findings);
    output
}

fn append_finding_section(output: &mut String, title: &str, findings: &[crate::Finding]) {
    output.push_str(&format!("\n{title} ({}):\n", findings.len()));
    if findings.is_empty() {
        output.push_str("  None\n");
        return;
    }
    for finding in findings {
        output.push_str(&format!(
            "  {} {}: {}\n",
            finding.severity, finding.id, finding.summary
        ));
    }
}

fn append_markdown_findings(output: &mut String, title: &str, findings: &[crate::Finding]) {
    output.push_str(&format!("\n## {title}\n\n"));
    if findings.is_empty() {
        output.push_str("None.\n");
        return;
    }
    for finding in findings {
        output.push_str(&format!(
            "- **{} — {}:** {}\n",
            finding.severity,
            markdown_escape(&finding.id),
            markdown_escape(&finding.summary)
        ));
    }
}

fn markdown_escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}
