use std::collections::{HashMap, HashSet};

use simple_dns::{Packet, PacketFlag, RCODE};

use crate::findings::{EvidenceFrames, Finding, FindingCollector, Severity, sanitize_display};
use crate::reader::packet::PacketInfo;

const MAX_DNS_PACKET_BYTES: usize = 4096;
const MAX_DNS_DOMAINS: usize = 50_000;
const MAX_DNS_QUESTIONS_PER_PACKET: usize = 128;
const MIN_NXDOMAIN_QUERIES: u64 = 10;
const NXDOMAIN_THRESHOLD: u64 = 20;
const NXDOMAIN_RATIO_PERCENT: u64 = 30;
const ENTROPY_LABEL_MIN_LEN: usize = 20;
const ENTROPY_QUERY_THRESHOLD: u64 = 5;
const ENTROPY_THRESHOLD: f64 = 3.8;

#[derive(Default)]
struct EntropyCandidate {
    queries: u64,
    evidence: EvidenceFrames,
}

/// Bounded DNS query, NXDOMAIN, and high-entropy label analysis.
pub(crate) struct DnsAnalyzer {
    domains: HashSet<String>,
    entropy_candidates: HashMap<String, EntropyCandidate>,
    queries: u64,
    nxdomain_responses: u64,
    nxdomain_evidence: EvidenceFrames,
    limits_hit: Vec<String>,
}

impl DnsAnalyzer {
    pub(crate) fn new() -> Self {
        Self {
            domains: HashSet::new(),
            entropy_candidates: HashMap::new(),
            queries: 0,
            nxdomain_responses: 0,
            nxdomain_evidence: EvidenceFrames::default(),
            limits_hit: Vec::new(),
        }
    }

    pub(crate) fn observe(&mut self, packet_info: &PacketInfo<'_>, frame: u64) {
        if packet_info.service_protocol != Some("DNS") {
            return;
        }
        let Some(payload) = packet_info.payload else {
            return;
        };
        let Some(message) = dns_message_payload(payload, packet_info.transport_protocol) else {
            return;
        };
        if message.len() > MAX_DNS_PACKET_BYTES {
            self.record_limit("max_dns_packet_bytes");
            return;
        }
        let Ok(packet) = Packet::parse(message) else {
            return;
        };
        let is_response = packet.has_flags(PacketFlag::RESPONSE);
        if is_response && packet.rcode() == RCODE::NameError {
            self.nxdomain_responses = self.nxdomain_responses.saturating_add(1);
            self.nxdomain_evidence.record(frame);
        }

        for question in packet.questions.iter().take(MAX_DNS_QUESTIONS_PER_PACKET) {
            if is_response {
                continue;
            }
            self.queries = self.queries.saturating_add(1);
            self.observe_question(&question.qname, frame);
        }
        if packet.questions.len() > MAX_DNS_QUESTIONS_PER_PACKET {
            self.record_limit("max_dns_questions_per_packet");
        }
    }

    fn observe_question(&mut self, name: &simple_dns::Name<'_>, frame: u64) {
        let display_name = sanitize_display(&name.to_string());
        if !self.domains.contains(&display_name) {
            if self.domains.len() >= MAX_DNS_DOMAINS {
                self.record_limit("max_dns_domains");
                return;
            }
            self.domains.insert(display_name);
        }

        let labels = name.get_labels();
        if is_reverse_dns(labels) {
            return;
        }
        for label in labels.iter().take(labels.len().saturating_sub(2)) {
            let raw = label.as_ref();
            if raw.len() < ENTROPY_LABEL_MIN_LEN || !raw.is_ascii() {
                continue;
            }
            let normalized = raw.iter().map(u8::to_ascii_lowercase).collect::<Vec<_>>();
            if shannon_entropy(&normalized) < ENTROPY_THRESHOLD {
                continue;
            }
            let label_key = sanitize_display(&String::from_utf8_lossy(&normalized));
            if !self.entropy_candidates.contains_key(&label_key)
                && self.entropy_candidates.len() >= MAX_DNS_DOMAINS
            {
                self.record_limit("max_dns_domains");
                continue;
            }
            let candidate = self.entropy_candidates.entry(label_key).or_default();
            candidate.queries = candidate.queries.saturating_add(1);
            candidate.evidence.record(frame);
        }
    }

    pub(crate) fn add_findings(&self, path: &str, findings: &mut FindingCollector) {
        if self.nxdomain_responses >= NXDOMAIN_THRESHOLD
            || (self.queries >= MIN_NXDOMAIN_QUERIES
                && self.nxdomain_responses.saturating_mul(100)
                    >= self.queries.saturating_mul(NXDOMAIN_RATIO_PERCENT))
        {
            findings.push(Finding::new(
                "DNS_NXDOMAIN_SPIKE",
                Severity::Medium,
                "dns",
                &format!(
                    "{} NXDOMAIN response(s) across {} observed DNS query(ies).",
                    self.nxdomain_responses, self.queries
                ),
                "dns.flags.rcode == 3".to_owned(),
                path,
                self.nxdomain_evidence.clone(),
                true,
            ));
        }

        for (label, candidate) in &self.entropy_candidates {
            if candidate.queries < ENTROPY_QUERY_THRESHOLD {
                continue;
            }
            findings.push(Finding::new(
                "DNS_HIGH_ENTROPY",
                Severity::Medium,
                "dns",
                &format!(
                    "High-entropy DNS label '{label}' appeared in {} query(ies).",
                    candidate.queries
                ),
                "dns.qry.name".to_owned(),
                path,
                candidate.evidence.clone(),
                true,
            ));
        }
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

fn dns_message_payload<'a>(payload: &'a [u8], transport: Option<&str>) -> Option<&'a [u8]> {
    if transport != Some("TCP") {
        return Some(payload);
    }
    let length_prefix = payload.get(..2)?;
    let length = usize::from(u16::from_be_bytes([
        *length_prefix.first()?,
        *length_prefix.get(1)?,
    ]));
    payload.get(2..2usize.checked_add(length)?)
}

fn is_reverse_dns(labels: &[simple_dns::Label<'_>]) -> bool {
    let Some(suffix) = labels.get(labels.len().saturating_sub(2)..) else {
        return false;
    };
    suffix.len() == 2
        && (suffix[0].as_ref().eq_ignore_ascii_case(b"in-addr")
            && suffix[1].as_ref().eq_ignore_ascii_case(b"arpa")
            || suffix[0].as_ref().eq_ignore_ascii_case(b"ip6")
                && suffix[1].as_ref().eq_ignore_ascii_case(b"arpa"))
}

fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 128];
    for byte in bytes {
        if let Some(count) = counts.get_mut(usize::from(*byte)) {
            *count = count.saturating_add(1);
        }
    }
    let length = bytes.len() as f64;
    counts
        .iter()
        .filter(|count| **count > 0)
        .map(|count| {
            let probability = f64::from(*count) / length;
            -probability * probability.log2()
        })
        .sum()
}
