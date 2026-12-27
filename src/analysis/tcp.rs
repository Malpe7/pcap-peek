use std::cmp::Ordering;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;

use crate::findings::{
    EvidenceFrames, Finding, FindingCollector, Severity, source_ip_filter, tcp_flow_filter,
};
use crate::reader::packet::TcpSegment;

const MAX_TCP_HOSTS: usize = 50_000;
const MAX_RECENT_SPANS: usize = 64;
const MAX_SCAN_TARGETS: usize = 25;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
struct Endpoint {
    ip: IpAddr,
    port: u16,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct TcpFlowKey {
    endpoint_a: Endpoint,
    endpoint_b: Endpoint,
}

impl TcpFlowKey {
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

    fn description(&self) -> String {
        format!(
            "{}:{} ↔ {}:{}",
            self.endpoint_a.ip, self.endpoint_a.port, self.endpoint_b.ip, self.endpoint_b.port
        )
    }
}

#[derive(Clone, Copy)]
struct SequenceSpan {
    start: u32,
    length: u32,
}

#[derive(Default)]
struct DirectionState {
    expected_next: Option<u32>,
    recent_spans: VecDeque<SequenceSpan>,
    tcp_segments: u64,
    retransmissions: EvidenceFrames,
    out_of_order: EvidenceFrames,
    last_ack: Option<u32>,
    duplicate_ack_streak: u64,
    duplicate_ack_streak_frames: Vec<u64>,
    duplicate_acks: EvidenceFrames,
    zero_window_count: u64,
    zero_windows: EvidenceFrames,
}

impl DirectionState {
    fn observe(&mut self, segment: TcpSegment, frame: u64) -> bool {
        self.tcp_segments = self.tcp_segments.saturating_add(1);

        if segment.ack && segment.payload_len == 0 && !segment.syn && !segment.rst {
            if self.last_ack == Some(segment.acknowledgment_number) {
                self.duplicate_ack_streak = self.duplicate_ack_streak.saturating_add(1);
                if self.duplicate_ack_streak <= 3 {
                    if self.duplicate_ack_streak_frames.len() < 3 {
                        self.duplicate_ack_streak_frames.push(frame);
                    }
                    if self.duplicate_ack_streak == 3 {
                        for duplicate_frame in &self.duplicate_ack_streak_frames {
                            self.duplicate_acks.record(*duplicate_frame);
                        }
                    }
                } else {
                    self.duplicate_acks.record(frame);
                }
            } else {
                self.duplicate_ack_streak = 0;
                self.duplicate_ack_streak_frames.clear();
                self.last_ack = Some(segment.acknowledgment_number);
            }
        } else if segment.ack {
            self.duplicate_ack_streak = 0;
            self.duplicate_ack_streak_frames.clear();
            self.last_ack = Some(segment.acknowledgment_number);
        }

        if segment.ack && segment.window_size == 0 && !segment.fin && !segment.rst {
            self.zero_window_count = self.zero_window_count.saturating_add(1);
            self.zero_windows.record(frame);
        }

        let sequence_length = segment
            .payload_len
            .saturating_add(u32::from(segment.syn))
            .saturating_add(u32::from(segment.fin));
        if sequence_length == 0 {
            return false;
        }

        let has_overlap = self
            .recent_spans
            .iter()
            .any(|span| spans_overlap(segment.sequence_number, sequence_length, *span));
        let is_before_expected = self
            .expected_next
            .is_some_and(|expected| seq_cmp(segment.sequence_number, expected) == Ordering::Less);

        if has_overlap {
            self.retransmissions.record(frame);
        } else if is_before_expected {
            self.out_of_order.record(frame);
        }

        let sequence_end = segment.sequence_number.wrapping_add(sequence_length);
        if self
            .expected_next
            .is_none_or(|expected| seq_cmp(sequence_end, expected) == Ordering::Greater)
        {
            self.expected_next = Some(sequence_end);
        }

        let saturated = self.recent_spans.len() == MAX_RECENT_SPANS;
        if saturated {
            self.recent_spans.pop_front();
        }
        self.recent_spans.push_back(SequenceSpan {
            start: segment.sequence_number,
            length: sequence_length,
        });
        saturated
    }
}

#[derive(Clone, Copy)]
struct SynProbe {
    initiator: Endpoint,
    target: Endpoint,
    sequence_number: u32,
    frame: u64,
    timestamp: Option<f64>,
    syn_ack_sequence: Option<u32>,
    syn_ack_timestamp: Option<f64>,
    answered: bool,
}

#[derive(Default)]
struct TcpFlowState {
    directions: [DirectionState; 2],
    syn_probe: Option<SynProbe>,
    handshake_rtt_ms: Option<f64>,
}

#[derive(Default)]
struct HostCounter {
    evidence: EvidenceFrames,
}

#[derive(Default)]
struct ScanAccumulator {
    targets: HashSet<Endpoint>,
    evidence: EvidenceFrames,
}

/// Bounded TCP state, indexed by canonical bidirectional flow.
pub(crate) struct TcpAnalyzer {
    max_flows: usize,
    flows: HashMap<TcpFlowKey, TcpFlowState>,
    resets_by_source: HashMap<IpAddr, HostCounter>,
    limits_hit: Vec<String>,
}

impl TcpAnalyzer {
    pub(crate) fn new(max_flows: usize) -> Self {
        Self {
            max_flows,
            flows: HashMap::new(),
            resets_by_source: HashMap::new(),
            limits_hit: Vec::new(),
        }
    }

    pub(crate) fn observe(&mut self, segment: TcpSegment, frame: u64, timestamp: Option<f64>) {
        let source = Endpoint {
            ip: segment.source_ip,
            port: segment.source_port,
        };
        let destination = Endpoint {
            ip: segment.destination_ip,
            port: segment.destination_port,
        };
        let key = TcpFlowKey::new(source, destination);
        let direction_index = usize::from(source != key.endpoint_a);

        if segment.rst {
            self.record_reset(segment.source_ip, frame);
        }

        if !self.flows.contains_key(&key) && self.flows.len() >= self.max_flows {
            self.record_limit("max_flows");
            return;
        }

        let state = self.flows.entry(key).or_default();
        if segment.syn
            && !segment.ack
            && state.syn_probe.is_some_and(|probe| {
                probe.answered
                    || probe.initiator != source
                    || probe.sequence_number != segment.sequence_number
            })
        {
            state.directions = std::array::from_fn(|_| DirectionState::default());
            state.handshake_rtt_ms = None;
        }
        let spans_limited = state.directions[direction_index].observe(segment, frame);

        if segment.syn && !segment.ack {
            let replace_probe = state.syn_probe.is_none_or(|probe| {
                probe.answered
                    || probe.initiator != source
                    || probe.sequence_number != segment.sequence_number
            });
            if replace_probe {
                state.syn_probe = Some(SynProbe {
                    initiator: source,
                    target: destination,
                    sequence_number: segment.sequence_number,
                    frame,
                    timestamp,
                    syn_ack_sequence: None,
                    syn_ack_timestamp: None,
                    answered: false,
                });
            }
        } else if segment.syn && segment.ack {
            if let Some(probe) = state.syn_probe.as_mut()
                && source == probe.target
                && destination == probe.initiator
                && segment.acknowledgment_number == probe.sequence_number.wrapping_add(1)
            {
                probe.answered = true;
                probe.syn_ack_sequence = Some(segment.sequence_number);
                probe.syn_ack_timestamp = timestamp;
            }
        } else if segment.ack
            && let Some(probe) = state.syn_probe.as_mut()
            && source == probe.initiator
            && probe
                .syn_ack_sequence
                .is_some_and(|sequence| segment.acknowledgment_number == sequence.wrapping_add(1))
            && let (Some(syn_time), Some(syn_ack_time)) = (probe.timestamp, probe.syn_ack_timestamp)
        {
            let rtt_seconds = syn_ack_time - syn_time;
            if rtt_seconds.is_finite() && rtt_seconds >= 0.0 {
                state.handshake_rtt_ms = Some(rtt_seconds * 1_000.0);
            }
        }
        if spans_limited {
            self.record_limit("max_tcp_seq_spans");
        }
    }

    fn record_reset(&mut self, source: IpAddr, frame: u64) {
        if let Some(counter) = self.resets_by_source.get_mut(&source) {
            counter.evidence.record(frame);
            return;
        }
        if self.resets_by_source.len() >= MAX_TCP_HOSTS {
            self.record_limit("max_tcp_hosts");
            return;
        }
        let mut counter = HostCounter::default();
        counter.evidence.record(frame);
        self.resets_by_source.insert(source, counter);
    }

    fn record_limit(&mut self, name: &str) {
        if !self.limits_hit.iter().any(|limit| limit == name) {
            self.limits_hit.push(name.to_owned());
        }
    }

    pub(crate) fn handshake_rtt_ms(
        &self,
        endpoint_a: (IpAddr, u16),
        endpoint_b: (IpAddr, u16),
    ) -> Option<f64> {
        let key = TcpFlowKey::new(
            Endpoint {
                ip: endpoint_a.0,
                port: endpoint_a.1,
            },
            Endpoint {
                ip: endpoint_b.0,
                port: endpoint_b.1,
            },
        );
        self.flows
            .get(&key)
            .and_then(|state| state.handshake_rtt_ms)
    }

    pub(crate) fn take_limits_hit(&mut self) -> Vec<String> {
        std::mem::take(&mut self.limits_hit)
    }

    pub(crate) fn add_findings(&mut self, path: &str, findings: &mut FindingCollector) {
        let mut unanswered_by_source = HashMap::<IpAddr, ScanAccumulator>::new();
        let mut hosts_limited = false;
        let mut scan_targets_limited = false;

        for (key, state) in &self.flows {
            if let Some(probe) = state.syn_probe
                && !probe.answered
            {
                if !unanswered_by_source.contains_key(&probe.initiator.ip)
                    && unanswered_by_source.len() >= MAX_TCP_HOSTS
                {
                    hosts_limited = true;
                } else {
                    let accumulator = unanswered_by_source.entry(probe.initiator.ip).or_default();
                    let target = probe.target;
                    accumulator.evidence.record(probe.frame);
                    if !accumulator.targets.contains(&target) {
                        if accumulator.targets.len() < MAX_SCAN_TARGETS {
                            accumulator.targets.insert(target);
                        } else {
                            scan_targets_limited = true;
                        }
                    }
                }
            }

            let filter = key.filter("tcp.analysis.retransmission");
            let mut retransmissions = EvidenceFrames::default();
            let mut out_of_order = EvidenceFrames::default();
            let mut duplicate_acks = EvidenceFrames::default();
            let mut zero_windows = EvidenceFrames::default();
            let mut segment_count = 0u64;
            let mut zero_window_count = 0u64;
            for direction in &state.directions {
                retransmissions.merge(&direction.retransmissions);
                out_of_order.merge(&direction.out_of_order);
                duplicate_acks.merge(&direction.duplicate_acks);
                zero_windows.merge(&direction.zero_windows);
                segment_count = segment_count.saturating_add(direction.tcp_segments);
                zero_window_count = zero_window_count.saturating_add(direction.zero_window_count);
            }

            if retransmissions.total_count > 0 {
                let high_volume = retransmissions.total_count >= 10
                    && segment_count > 0
                    && retransmissions.total_count as f64 / segment_count as f64 >= 0.15;
                let severity = if high_volume {
                    Severity::High
                } else {
                    Severity::Medium
                };
                findings.push(Finding::new(
                    "TCP_RETRANS",
                    severity,
                    "tcp",
                    &format!(
                        "{} retransmission(s) observed in {}; capture reordering is heuristic.",
                        retransmissions.total_count,
                        key.description()
                    ),
                    filter,
                    path,
                    retransmissions,
                    true,
                ));
            }

            if out_of_order.total_count >= 5 {
                findings.push(Finding::new(
                        "TCP_OUT_OF_ORDER",
                        Severity::Low,
                        "tcp",
                        &format!(
                            "{} out-of-order segment(s) observed in {}; capture reordering is heuristic.",
                            out_of_order.total_count,
                            key.description()
                        ),
                        key.filter("tcp.analysis.out_of_order"),
                        path,
                        out_of_order,
                        true,
                    ));
            }

            if duplicate_acks.total_count >= 3 {
                findings.push(Finding::new(
                    "TCP_DUP_ACK",
                    Severity::Low,
                    "tcp",
                    &format!(
                        "{} duplicate ACK(s) observed in {}.",
                        duplicate_acks.total_count,
                        key.description()
                    ),
                    key.filter("tcp.analysis.duplicate_ack"),
                    path,
                    duplicate_acks,
                    true,
                ));
            }

            if zero_window_count >= 2 {
                findings.push(Finding::new(
                    "TCP_ZERO_WINDOW",
                    Severity::Medium,
                    "tcp",
                    &format!(
                        "{} zero-window advertisement(s) observed in {}.",
                        zero_window_count,
                        key.description()
                    ),
                    key.filter("tcp.window_size_value == 0"),
                    path,
                    zero_windows,
                    true,
                ));
            }
        }

        for (source, accumulator) in unanswered_by_source {
            if accumulator.targets.len() >= MAX_SCAN_TARGETS {
                findings.push(Finding::new(
                        "TCP_SYN_SCAN",
                        Severity::High,
                        "tcp",
                        &format!(
                            "Source {source} sent unanswered SYN probes to at least {} distinct endpoints.",
                            accumulator.targets.len()
                        ),
                        source_ip_filter(source, "tcp.flags.syn == 1 && tcp.flags.ack == 0"),
                        path,
                        accumulator.evidence,
                        true,
                    ));
            }
        }

        for (source, counter) in &self.resets_by_source {
            if counter.evidence.total_count >= 10 {
                findings.push(Finding::new(
                    "TCP_RST_BURST",
                    Severity::Medium,
                    "tcp",
                    &format!(
                        "Source {source} sent {} TCP RST packet(s).",
                        counter.evidence.total_count
                    ),
                    source_ip_filter(*source, "tcp.flags.reset == 1"),
                    path,
                    counter.evidence.clone(),
                    true,
                ));
            }
        }

        if hosts_limited {
            self.record_limit("max_tcp_hosts");
        }
        if scan_targets_limited {
            self.record_limit("max_scan_targets");
        }
    }
}

/// Compare TCP sequence numbers within the signed half of the 32-bit sequence space.
pub(crate) fn seq_cmp(left: u32, right: u32) -> Ordering {
    (left.wrapping_sub(right) as i32).cmp(&0)
}

fn spans_overlap(start: u32, length: u32, other: SequenceSpan) -> bool {
    if length == 0 || other.length == 0 {
        return false;
    }
    let relative_start = i64::from(start.wrapping_sub(other.start) as i32);
    let relative_end = relative_start.saturating_add(i64::from(length));
    relative_start < i64::from(other.length) && relative_end > 0
}
