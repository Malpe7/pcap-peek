use crate::findings::{
    EvidenceFrames, Finding, FindingCollector, Severity, sanitize_display, tcp_flow_filter,
};
use crate::reader::packet::PacketInfo;

const MAX_HTTP_HEADER_BYTES: usize = 16_384;
const MAX_HTTP_HEADER_LINES: usize = 100;
const MAX_HTTP_FINDINGS: usize = 50_000;

struct HttpFinding {
    id: &'static str,
    severity: Severity,
    summary: String,
    filter: String,
    evidence: EvidenceFrames,
}

struct ParsedHeaders<'a> {
    request_target: Option<String>,
    lines: Vec<&'a [u8]>,
    line_limit_hit: bool,
}

/// Bounded packet-local HTTP header scanning and secret redaction.
pub(crate) struct HttpAnalyzer {
    reveal_secrets: bool,
    findings: Vec<HttpFinding>,
    limits_hit: Vec<String>,
}

impl HttpAnalyzer {
    pub(crate) fn new(reveal_secrets: bool) -> Self {
        Self {
            reveal_secrets,
            findings: Vec::new(),
            limits_hit: Vec::new(),
        }
    }

    pub(crate) fn observe(&mut self, packet: &PacketInfo<'_>, frame: u64) {
        if packet.transport_protocol != Some("TCP") || packet.service_protocol != Some("HTTP") {
            return;
        }
        let (
            Some(source_ip),
            Some(destination_ip),
            Some(source_port),
            Some(destination_port),
            Some(payload),
        ) = (
            packet.source_ip,
            packet.destination_ip,
            packet.source_port,
            packet.destination_port,
            packet.payload,
        )
        else {
            return;
        };
        let scan_len = payload.len().min(MAX_HTTP_HEADER_BYTES);
        let Some(bounded) = payload.get(..scan_len) else {
            return;
        };
        let Some(headers) = parse_header_lines(bounded) else {
            return;
        };
        if payload.len() > MAX_HTTP_HEADER_BYTES {
            self.record_limit("max_http_header_bytes");
        }
        if headers.line_limit_hit {
            self.record_limit("max_http_header_lines");
        }
        let mut host = String::new();

        for line in &headers.lines {
            let Some(colon) = line.iter().position(|byte| *byte == b':') else {
                continue;
            };
            let Some(name_bytes) = line.get(..colon) else {
                continue;
            };
            let Some(value_bytes) = line.get(colon.saturating_add(1)..) else {
                continue;
            };
            if name_bytes.eq_ignore_ascii_case(b"host") {
                host = sanitize_display(String::from_utf8_lossy(value_bytes).trim());
                break;
            }
        }

        for line in headers.lines.iter().take(MAX_HTTP_HEADER_LINES) {
            let Some(colon) = line.iter().position(|byte| *byte == b':') else {
                continue;
            };
            let Some(name_bytes) = line.get(..colon) else {
                continue;
            };
            let Some(value_bytes) = line.get(colon.saturating_add(1)..) else {
                continue;
            };
            let name = String::from_utf8_lossy(name_bytes);
            let value = String::from_utf8_lossy(value_bytes).trim().to_owned();
            if name.eq_ignore_ascii_case("host") {
                continue;
            }
            let (finding_id, severity, shown_value) = if name.eq_ignore_ascii_case("authorization")
            {
                (
                    "HTTP_BASIC_AUTH",
                    Severity::Low,
                    self.display_authorization(&value),
                )
            } else if name.eq_ignore_ascii_case("cookie") || name.eq_ignore_ascii_case("set-cookie")
            {
                (
                    "HTTP_COOKIE_CLEARTEXT",
                    Severity::Info,
                    if self.reveal_secrets {
                        sanitize_display(&value)
                    } else {
                        "********".to_owned()
                    },
                )
            } else {
                continue;
            };
            let safe_name = sanitize_display(&name);
            let safe_path = headers
                .request_target
                .as_deref()
                .map(sanitize_display)
                .unwrap_or_else(|| "HTTP response".to_owned());
            let location = if host.is_empty() {
                safe_path
            } else {
                format!("{}{}", host, safe_path)
            };
            let filter = tcp_flow_filter(
                source_ip,
                source_port,
                destination_ip,
                destination_port,
                "http",
            );
            let evidence = {
                let mut evidence = EvidenceFrames::default();
                evidence.record(frame);
                evidence
            };
            if self.findings.len() >= MAX_HTTP_FINDINGS {
                self.record_limit("max_findings");
                continue;
            }
            self.findings.push(HttpFinding {
                id: finding_id,
                severity,
                summary: format!(
                    "Plaintext {safe_name} header observed at {location}: {safe_name}: {shown_value}."
                ),
                filter,
                evidence,
            });
        }
    }

    pub(crate) fn add_findings(&self, path: &str, findings: &mut FindingCollector) {
        for finding in &self.findings {
            findings.push(Finding::new(
                finding.id,
                finding.severity,
                "http",
                &finding.summary,
                finding.filter.clone(),
                path,
                finding.evidence.clone(),
                true,
            ));
        }
    }

    fn display_authorization(&self, value: &str) -> String {
        if self.reveal_secrets {
            return sanitize_display(value);
        }
        value
            .split_once(' ')
            .map(|(scheme, _)| format!("{} ********", sanitize_display(scheme)))
            .unwrap_or_else(|| "********".to_owned())
    }

    pub(crate) fn take_limits_hit(&mut self) -> Vec<String> {
        std::mem::take(&mut self.limits_hit)
    }

    fn record_limit(&mut self, name: &str) {
        if !self.limits_hit.iter().any(|limit| limit == name) {
            self.limits_hit.push(name.to_owned());
        }
    }
}

fn parse_header_lines(bytes: &[u8]) -> Option<ParsedHeaders<'_>> {
    let header_end = bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap_or(bytes.len());
    let header = bytes.get(..header_end)?;
    let mut lines = header.split(|byte| *byte == b'\n');
    let first_line = lines.next()?;
    let request_line = first_line.strip_suffix(b"\r").unwrap_or(first_line);
    let request_line = String::from_utf8_lossy(request_line).into_owned();
    let mut fields = request_line.split_ascii_whitespace();
    let first_field = fields.next()?;
    let request_target = if matches!(
        first_field,
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS" | "CONNECT"
    ) {
        Some(fields.next().unwrap_or("/").to_owned())
    } else if first_field.starts_with("HTTP/1.") {
        None
    } else {
        return None;
    };
    let mut header_lines = Vec::new();
    let mut line_limit_hit = false;
    for line in lines {
        if header_lines.len() >= MAX_HTTP_HEADER_LINES {
            line_limit_hit = true;
            break;
        }
        header_lines.push(line.strip_suffix(b"\r").unwrap_or(line));
    }
    Some(ParsedHeaders {
        request_target,
        lines: header_lines,
        line_limit_hit,
    })
}
