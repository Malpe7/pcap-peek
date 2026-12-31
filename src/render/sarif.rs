use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::Error;
use crate::findings::{Finding, Report, Severity, sanitize_display};

/// Render a report as deterministic SARIF 2.1.0.
pub fn render(report: &Report) -> Result<String, Error> {
    let mut rules = BTreeMap::new();
    for finding in &report.findings {
        let id = sanitize_display(&finding.id);
        rules
            .entry(id)
            .or_insert_with(|| severity_level(finding.severity));
    }

    let rules = rules
        .iter()
        .map(|(id, level)| {
            json!({
                "id": id,
                "shortDescription": { "text": id },
                "defaultConfiguration": { "level": level }
            })
        })
        .collect::<Vec<_>>();

    let mut findings = report.findings.iter().collect::<Vec<_>>();
    findings.sort_by(|left, right| {
        left.id
            .cmp(&right.id)
            .then_with(|| left.summary.cmp(&right.summary))
            .then_with(|| left.evidence_frames.cmp(&right.evidence_frames))
            .then_with(|| left.severity.cmp(&right.severity))
    });

    let results = findings
        .into_iter()
        .map(|finding| sarif_result(finding, &report.file.path))
        .collect::<Vec<_>>();

    let document = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "pcap-peek",
                    "version": env!("CARGO_PKG_VERSION"),
                    "rules": rules
                }
            },
            "results": results
        }]
    });
    serde_json::to_string_pretty(&document).map_err(Error::from)
}

fn sarif_result(finding: &Finding, file_path: &str) -> Value {
    json!({
        "ruleId": sanitize_display(&finding.id),
        "level": severity_level(finding.severity),
        "message": { "text": sanitize_display(&finding.summary) },
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {
                    "uri": encode_uri_reference(&sanitize_display(file_path))
                }
            }
        }],
        "properties": {
            "category": sanitize_display(&finding.category),
            "heuristic": finding.heuristic,
            "evidenceFrames": finding.evidence_frames,
            "totalEvidenceCount": finding.total_evidence_count,
            "wiresharkFilter": sanitize_display(&finding.wireshark_filter)
        }
    })
}

fn severity_level(severity: Severity) -> &'static str {
    match severity {
        Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

fn encode_uri_reference(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b':' | b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::findings::{FileInfo, IcmpStats, Summary, UdpStats};

    fn report(findings: Vec<Finding>) -> Report {
        Report {
            schema_version: "1.0".to_owned(),
            file: FileInfo {
                path: "capture.pcapng".to_owned(),
                format: "pcapng".to_owned(),
                interfaces: 1,
                linktypes: vec!["Ethernet".to_owned()],
            },
            summary: Summary {
                total_packets: 0,
                malformed_packets: 0,
                truncated_packets: 0,
                duration_secs: 0.0,
                total_bytes: 0,
                avg_packet_bytes: 0.0,
                packets_per_sec: 0.0,
                megabits_per_sec: 0.0,
            },
            icmp: IcmpStats::default(),
            udp: UdpStats::default(),
            dhcp: None,
            protocols: Vec::new(),
            top_talkers: Vec::new(),
            top_flows: Vec::new(),
            findings,
            limits_hit: Vec::new(),
        }
    }

    fn finding() -> Finding {
        Finding {
            id: "TEST_FINDING".to_owned(),
            severity: Severity::High,
            category: "l3".to_owned(),
            summary: "Test finding".to_owned(),
            evidence_frames: vec![7],
            total_evidence_count: 1,
            wireshark_filter: "ip.src == 192.0.2.1".to_owned(),
            tshark_cmd: String::new(),
            heuristic: true,
        }
    }

    #[test]
    fn render_emits_valid_empty_findings_document() {
        let output = render(&report(Vec::new())).expect("empty SARIF report should render");
        let document: Value =
            serde_json::from_str(&output).expect("SARIF document should be valid JSON");

        assert_eq!(document["version"], "2.1.0");
        assert_eq!(document["runs"][0]["tool"]["driver"]["name"], "pcap-peek");
        assert_eq!(document["runs"][0]["tool"]["driver"]["rules"], json!([]));
        assert_eq!(document["runs"][0]["results"], json!([]));
    }

    #[test]
    fn render_emits_matching_sarif_rule_and_result() {
        let output = render(&report(vec![finding()])).expect("SARIF report should render");
        let document: Value =
            serde_json::from_str(&output).expect("SARIF document should be valid JSON");

        assert_eq!(
            document["runs"][0]["tool"]["driver"]["rules"][0]["id"],
            "TEST_FINDING"
        );
        assert_eq!(document["runs"][0]["results"][0]["ruleId"], "TEST_FINDING");
        assert_eq!(document["runs"][0]["results"][0]["level"], "error");
    }

    #[test]
    fn sarif_result_sanitizes_untrusted_text_and_encodes_uri() {
        let finding = Finding {
            id: "TEST_FINDING".to_owned(),
            severity: Severity::High,
            category: "l3\u{1b}[31m".to_owned(),
            summary: "bad\u{1b}[31m message\u{1b}[0m".to_owned(),
            evidence_frames: vec![7],
            total_evidence_count: 1,
            wireshark_filter: "ip.src == 192.0.2.1\u{1b}[0m".to_owned(),
            tshark_cmd: String::new(),
            heuristic: true,
        };
        let result = sarif_result(&finding, "capture file\u{1b}[0m.pcapng");

        assert_eq!(result["message"]["text"], "bad message");
        assert_eq!(
            result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "capture%20file.pcapng"
        );
        assert_eq!(result["properties"]["category"], "l3");
        assert_eq!(
            result["properties"]["wiresharkFilter"],
            "ip.src == 192.0.2.1"
        );
    }
}
