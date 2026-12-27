use std::collections::HashMap;
use std::net::IpAddr;

use tls_parser::{
    TlsExtension, TlsMessage, TlsMessageHandshake, parse_tls_client_hello_extensions,
    parse_tls_plaintext,
};

use crate::findings::{
    EvidenceFrames, Finding, FindingCollector, Severity, sanitize_display, tcp_flow_filter,
};
use crate::reader::packet::PacketInfo;

const MAX_TLS_BYTES_PER_PACKET: usize = 18_432;
const MAX_TLS_RECORDS_PER_PACKET: usize = 8;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
struct Endpoint {
    ip: IpAddr,
    port: u16,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct TlsFlowKey {
    endpoint_a: Endpoint,
    endpoint_b: Endpoint,
}

impl TlsFlowKey {
    fn new(source: Endpoint, destination: Endpoint) -> Self {
        let (endpoint_a, endpoint_b) = if source <= destination {
            (source, destination)
        } else {
            (destination, source)
        };
        Self {
            endpoint_a,
            endpoint_b,
        }
    }

    fn filter(&self, expression: &str) -> String {
        tcp_flow_filter(
            self.endpoint_a.ip,
            self.endpoint_a.port,
            self.endpoint_b.ip,
            self.endpoint_b.port,
            expression,
        )
    }
}

struct TlsFlowState {
    client: Endpoint,
    server_hello_seen: bool,
    sni: Option<String>,
    legacy_version: Option<u16>,
    evidence: EvidenceFrames,
}

/// Bounded TLS ClientHello, SNI, legacy-version, and handshake analysis.
pub(crate) struct TlsAnalyzer {
    max_flows: usize,
    flows: HashMap<TlsFlowKey, TlsFlowState>,
    limits_hit: Vec<String>,
}

impl TlsAnalyzer {
    pub(crate) fn new(max_flows: usize) -> Self {
        Self {
            max_flows,
            flows: HashMap::new(),
            limits_hit: Vec::new(),
        }
    }

    pub(crate) fn observe(&mut self, packet: &PacketInfo<'_>, frame: u64) {
        if packet.transport_protocol != Some("TCP") {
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
        if !matches!(
            (source_port, destination_port),
            (443 | 8443, _) | (_, 443 | 8443)
        ) {
            return;
        }

        let source = Endpoint {
            ip: source_ip,
            port: source_port,
        };
        let destination = Endpoint {
            ip: destination_ip,
            port: destination_port,
        };
        let key = TlsFlowKey::new(source, destination);
        let Some(mut remaining) = payload.get(..payload.len().min(MAX_TLS_BYTES_PER_PACKET)) else {
            return;
        };
        for _ in 0..MAX_TLS_RECORDS_PER_PACKET {
            let before = remaining.len();
            let Ok((rest, record)) = parse_tls_plaintext(remaining) else {
                break;
            };
            if rest.len() >= before {
                break;
            }
            for message in record.msg {
                match message {
                    TlsMessage::Handshake(TlsMessageHandshake::ClientHello(client_hello)) => {
                        self.observe_client_hello(
                            key,
                            source,
                            frame,
                            client_hello.version.0,
                            client_hello.ext,
                        );
                    }
                    TlsMessage::Handshake(TlsMessageHandshake::ServerHello(_))
                    | TlsMessage::Handshake(TlsMessageHandshake::ServerHelloV13Draft18(_)) => {
                        if let Some(state) = self.flows.get_mut(&key)
                            && source != state.client
                        {
                            state.server_hello_seen = true;
                            state.evidence.record(frame);
                        }
                    }
                    _ => {}
                }
            }
            remaining = rest;
        }
    }

    fn observe_client_hello(
        &mut self,
        key: TlsFlowKey,
        client: Endpoint,
        frame: u64,
        version: u16,
        extensions: Option<&[u8]>,
    ) {
        if !self.flows.contains_key(&key) && self.flows.len() >= self.max_flows {
            self.record_limit("max_flows");
            return;
        }
        let sni = extensions
            .and_then(parse_sni)
            .map(|name| sanitize_display(&name));
        let state = self.flows.entry(key).or_insert_with(|| TlsFlowState {
            client,
            server_hello_seen: false,
            sni: None,
            legacy_version: None,
            evidence: EvidenceFrames::default(),
        });
        if state.client != client {
            state.client = client;
            state.server_hello_seen = false;
            state.sni = None;
            state.legacy_version = None;
            state.evidence = EvidenceFrames::default();
        }
        if state.sni.is_none() {
            state.sni = sni;
        }
        if matches!(version, 0x0301 | 0x0302) {
            state.legacy_version = Some(version);
        }
        state.evidence.record(frame);
    }

    pub(crate) fn sni_for_flow(
        &self,
        endpoint_a: (IpAddr, u16),
        endpoint_b: (IpAddr, u16),
    ) -> Option<String> {
        let key = TlsFlowKey::new(
            Endpoint {
                ip: endpoint_a.0,
                port: endpoint_a.1,
            },
            Endpoint {
                ip: endpoint_b.0,
                port: endpoint_b.1,
            },
        );
        self.flows.get(&key).and_then(|state| state.sni.clone())
    }

    pub(crate) fn add_findings(&self, path: &str, findings: &mut FindingCollector) {
        let mut incomplete = EvidenceFrames::default();
        let mut incomplete_count = 0u64;
        for (key, state) in &self.flows {
            if let Some(version) = state.legacy_version {
                let version_name = if version == 0x0301 {
                    "TLS 1.0"
                } else {
                    "TLS 1.1"
                };
                let sni = state
                    .sni
                    .as_deref()
                    .map(|name| format!(" for {name}"))
                    .unwrap_or_default();
                findings.push(Finding::new(
                    "TLS_LEGACY_VERSION",
                    Severity::Low,
                    "tls",
                    &format!("ClientHello{sni} advertises {version_name}."),
                    key.filter(&format!(
                        "tls.handshake.type == 1 && tls.handshake.version == 0x{version:04x}"
                    )),
                    path,
                    state.evidence.clone(),
                    false,
                ));
            }
            if !state.server_hello_seen {
                incomplete_count = incomplete_count.saturating_add(1);
                incomplete.merge(&state.evidence);
            }
        }
        if incomplete_count > 0 {
            findings.push(Finding::new(
                "TLS_INCOMPLETE_HS",
                Severity::Info,
                "tls",
                &format!(
                    "{} TLS ClientHello(s) had no matching ServerHello in the capture.",
                    incomplete_count
                ),
                "tls.handshake.type == 1".to_owned(),
                path,
                incomplete,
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

fn parse_sni(extensions: &[u8]) -> Option<String> {
    let (_, parsed) = parse_tls_client_hello_extensions(extensions).ok()?;
    for extension in parsed {
        if let TlsExtension::SNI(names) = extension
            && let Some((server_name_type, hostname)) = names.first()
            && server_name_type.0 == 0
        {
            return Some(String::from_utf8_lossy(hostname).into_owned());
        }
    }
    None
}
