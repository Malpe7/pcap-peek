use std::collections::HashMap;
use std::net::IpAddr;

use crate::findings::{
    EvidenceFrames, Finding, FindingCollector, Severity, UdpStats, udp_flow_filter,
};
use crate::reader::packet::{FragmentInfo, PacketInfo};

const ASYMMETRIC_MIN_PACKETS: u64 = 200;
const MAX_FRAGMENT_GROUPS: usize = 20_000;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
struct Endpoint {
    ip: IpAddr,
    port: u16,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct UdpFlowKey {
    endpoint_a: Endpoint,
    endpoint_b: Endpoint,
}

impl UdpFlowKey {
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
        udp_flow_filter(
            self.endpoint_a.ip,
            self.endpoint_a.port,
            self.endpoint_b.ip,
            self.endpoint_b.port,
            expression,
        )
    }
}

#[derive(Default)]
struct UdpDirection {
    packets: u64,
    frames: EvidenceFrames,
    last_counter: Option<u16>,
    missing_counters: u64,
    gap_frames: EvidenceFrames,
}

#[derive(Default)]
struct UdpFlowState {
    directions: [UdpDirection; 2],
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct FragmentKey {
    source_ip: IpAddr,
    destination_ip: IpAddr,
    identification: u32,
    protocol: u8,
}

impl From<FragmentInfo> for FragmentKey {
    fn from(fragment: FragmentInfo) -> Self {
        Self {
            source_ip: fragment.source_ip,
            destination_ip: fragment.destination_ip,
            identification: fragment.identification,
            protocol: fragment.protocol,
        }
    }
}

#[derive(Default)]
struct FragmentState {
    first_fragment_seen: bool,
    final_fragment_seen: bool,
    evidence: EvidenceFrames,
}

/// Bounded UDP flow, gap, and IP fragment tracking.
pub(crate) struct UdpAnalyzer {
    max_flows: usize,
    flows: HashMap<UdpFlowKey, UdpFlowState>,
    fragments: HashMap<FragmentKey, FragmentState>,
    limits_hit: Vec<String>,
    stats: UdpStats,
}

impl UdpAnalyzer {
    pub(crate) fn new(max_flows: usize) -> Self {
        Self {
            max_flows,
            flows: HashMap::new(),
            fragments: HashMap::new(),
            limits_hit: Vec::new(),
            stats: UdpStats::default(),
        }
    }

    pub(crate) fn observe(&mut self, packet: &PacketInfo<'_>, frame: u64, udp_gaps: bool) {
        let is_udp_fragment = packet
            .fragment
            .is_some_and(|fragment| fragment.protocol == 17);
        if packet.transport_protocol == Some("UDP") || is_udp_fragment {
            self.stats.packets = self.stats.packets.saturating_add(1);
            if packet
                .fragment
                .is_some_and(|fragment| fragment.protocol == 17)
            {
                self.stats.fragmented_packets = self.stats.fragmented_packets.saturating_add(1);
            }
        }
        self.stats.fragment_ratio_percent = if self.stats.packets == 0 {
            0.0
        } else {
            self.stats.fragmented_packets as f64 * 100.0 / self.stats.packets as f64
        };

        if let Some(fragment) = packet.fragment.filter(|fragment| fragment.protocol == 17) {
            self.observe_fragment(fragment, frame);
        }

        if packet.transport_protocol != Some("UDP") {
            return;
        }
        let (Some(source_ip), Some(destination_ip), Some(source_port), Some(destination_port)) = (
            packet.source_ip,
            packet.destination_ip,
            packet.source_port,
            packet.destination_port,
        ) else {
            return;
        };
        let source = Endpoint {
            ip: source_ip,
            port: source_port,
        };
        let destination = Endpoint {
            ip: destination_ip,
            port: destination_port,
        };
        let key = UdpFlowKey::new(source, destination);
        if !self.flows.contains_key(&key) && self.flows.len() >= self.max_flows {
            self.record_limit("max_flows");
            return;
        }
        let direction_index = usize::from(source != key.endpoint_a);
        let direction = &mut self.flows.entry(key).or_default().directions[direction_index];
        direction.packets = direction.packets.saturating_add(1);
        direction.frames.record(frame);

        if !udp_gaps {
            return;
        }
        let Some(payload) = packet.payload.and_then(|payload| payload.get(..2)) else {
            return;
        };
        let (Some(first), Some(second)) = (payload.first().copied(), payload.get(1).copied())
        else {
            return;
        };
        let current = u16::from_be_bytes([first, second]);
        if let Some(previous) = direction.last_counter {
            let distance = current.wrapping_sub(previous);
            if distance > 1 && distance < (u16::MAX / 2) {
                direction.missing_counters = direction
                    .missing_counters
                    .saturating_add(u64::from(distance - 1));
                direction.gap_frames.record(frame);
            }
        }
        direction.last_counter = Some(current);
    }

    fn observe_fragment(&mut self, fragment: FragmentInfo, frame: u64) {
        let key = FragmentKey::from(fragment);
        if !self.fragments.contains_key(&key) && self.fragments.len() >= MAX_FRAGMENT_GROUPS {
            self.record_limit("max_frag_groups");
            return;
        }
        let state = self.fragments.entry(key).or_default();
        state.first_fragment_seen |= fragment.offset == 0;
        state.final_fragment_seen |= !fragment.more_fragments;
        state.evidence.record(frame);
    }

    pub(crate) fn add_findings(&self, path: &str, udp_gaps: bool, findings: &mut FindingCollector) {
        for (key, state) in &self.flows {
            let [first, second] = &state.directions;
            let (dominant, reverse) = if first.packets >= second.packets {
                (first, second)
            } else {
                (second, first)
            };
            if dominant.packets >= ASYMMETRIC_MIN_PACKETS
                && reverse.packets.saturating_mul(20) <= dominant.packets
            {
                findings.push(Finding::new(
                    "UDP_ASYMMETRIC_FLOOD",
                    Severity::Medium,
                    "udp",
                    &format!(
                        "Unidirectional UDP burst: {} packet(s) in the dominant direction and {} in reverse.",
                        dominant.packets, reverse.packets
                    ),
                    key.filter("udp"),
                    path,
                    dominant.frames.clone(),
                    true,
                ));
            }

            if udp_gaps {
                for direction in &state.directions {
                    if direction.missing_counters == 0 {
                        continue;
                    }
                    findings.push(Finding::new(
                        "UDP_SEQ_GAP",
                        Severity::Low,
                        "udp",
                        &format!(
                            "UDP payload counter sequence has {} missing value(s).",
                            direction.missing_counters
                        ),
                        key.filter("udp"),
                        path,
                        direction.gap_frames.clone(),
                        true,
                    ));
                }
            }
        }

        for (key, state) in &self.fragments {
            if state.first_fragment_seen && state.final_fragment_seen {
                continue;
            }
            let filter = fragment_filter(*key);
            findings.push(Finding::new(
                "UDP_FRAG_INCOMPLETE",
                Severity::Low,
                "udp",
                &format!(
                    "UDP fragment group {} -> {} (ID {}) is missing its {} fragment.",
                    key.source_ip,
                    key.destination_ip,
                    key.identification,
                    if state.first_fragment_seen {
                        "final"
                    } else {
                        "initial"
                    }
                ),
                filter,
                path,
                state.evidence.clone(),
                true,
            ));
        }
    }

    pub(crate) fn take_limits_hit(&mut self) -> Vec<String> {
        std::mem::take(&mut self.limits_hit)
    }

    pub(crate) fn stats(&self) -> UdpStats {
        self.stats
    }

    fn record_limit(&mut self, name: &str) {
        if !self.limits_hit.iter().any(|limit| limit == name) {
            self.limits_hit.push(name.to_owned());
        }
    }
}

fn fragment_filter(key: FragmentKey) -> String {
    match (key.source_ip, key.destination_ip) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => format!(
            "ip.src == {source} && ip.dst == {destination} && ip.id == {} && ip.proto == 17",
            key.identification
        ),
        (IpAddr::V6(source), IpAddr::V6(destination)) => format!(
            "ipv6.src == {source} && ipv6.dst == {destination} && ipv6.fraghdr.identification == {}",
            key.identification
        ),
        _ => "udp".to_owned(),
    }
}
