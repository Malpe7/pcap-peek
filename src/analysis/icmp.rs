use crate::findings::{EvidenceFrames, Finding, FindingCollector, IcmpStats, Severity};
use crate::reader::packet::PacketInfo;

const ICMP_FINDING_THRESHOLD: u64 = 10;

/// ICMP reachability, path-MTU, and IPv6 Neighbor Discovery counters.
pub(crate) struct IcmpAnalyzer {
    stats: IcmpStats,
    unreachable_evidence: EvidenceFrames,
    fragmentation_evidence: EvidenceFrames,
}

impl IcmpAnalyzer {
    pub(crate) fn new() -> Self {
        Self {
            stats: IcmpStats::default(),
            unreachable_evidence: EvidenceFrames::default(),
            fragmentation_evidence: EvidenceFrames::default(),
        }
    }

    pub(crate) fn observe(&mut self, packet: &PacketInfo<'_>, frame: u64) {
        if packet.icmp_unreachable {
            self.stats.destination_unreachable =
                self.stats.destination_unreachable.saturating_add(1);
            self.unreachable_evidence.record(frame);
        }
        if packet.icmp_fragmentation_needed {
            self.stats.fragmentation_needed = self.stats.fragmentation_needed.saturating_add(1);
            self.fragmentation_evidence.record(frame);
        }
        if packet.icmpv6_neighbor_solicitation {
            self.stats.icmpv6_neighbor_solicitation = self
                .stats
                .icmpv6_neighbor_solicitation
                .saturating_add(1);
        }
        if packet.icmpv6_neighbor_advertisement {
            self.stats.icmpv6_neighbor_advertisement = self
                .stats
                .icmpv6_neighbor_advertisement
                .saturating_add(1);
        }
    }

    pub(crate) fn stats(&self) -> IcmpStats {
        self.stats
    }

    pub(crate) fn add_findings(&self, path: &str, findings: &mut FindingCollector) {
        let total = self
            .stats
            .destination_unreachable
            .saturating_add(self.stats.fragmentation_needed);
        if total < ICMP_FINDING_THRESHOLD {
            return;
        }
        let mut evidence = self.unreachable_evidence.clone();
        evidence.merge(&self.fragmentation_evidence);
        findings.push(Finding::new(
            "ICMP_MTU_OR_UNREACH",
            Severity::Low,
            "l3",
            &format!(
                "{} destination-unreachable and {} fragmentation-needed/packet-too-big message(s) observed.",
                self.stats.destination_unreachable, self.stats.fragmentation_needed
            ),
            "icmp.type == 3 || icmpv6.type == 1 || icmpv6.type == 2".to_owned(),
            path,
            evidence,
            true,
        ));
    }
}
