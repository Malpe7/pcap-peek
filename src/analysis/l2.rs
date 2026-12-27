use std::collections::HashMap;
use std::net::IpAddr;

use crate::findings::{EvidenceFrames, Finding, FindingCollector, Severity, sanitize_display};
use crate::reader::packet::PacketInfo;

const MAX_ARP_IPS: usize = 50_000;
const MAX_MACS_PER_IP: usize = 8;

#[derive(Default)]
struct ArpClaim {
    macs: Vec<[u8; 6]>,
    evidence: EvidenceFrames,
}

#[derive(Default)]
struct VlanCounter {
    packets: u64,
    bytes: u64,
}

/// Bounded ARP claim and VLAN-tag tracking.
pub(crate) struct L2Analyzer {
    arp_claims: HashMap<IpAddr, ArpClaim>,
    vlans: HashMap<u16, VlanCounter>,
    limits_hit: Vec<String>,
}

impl L2Analyzer {
    pub(crate) fn new() -> Self {
        Self {
            arp_claims: HashMap::new(),
            vlans: HashMap::new(),
            limits_hit: Vec::new(),
        }
    }

    pub(crate) fn observe(&mut self, packet: &PacketInfo<'_>, bytes: u64, frame: u64) {
        for vlan_id in packet.vlan_ids.iter().flatten() {
            let counter = self.vlans.entry(*vlan_id).or_default();
            counter.packets = counter.packets.saturating_add(1);
            counter.bytes = counter.bytes.saturating_add(bytes);
        }

        if packet.network_protocol != Some("ARP") {
            return;
        }
        let (Some(IpAddr::V4(sender_ip)), Some(sender_mac)) =
            (packet.source_ip, packet.arp_sender_mac)
        else {
            return;
        };
        if sender_ip.is_unspecified() || sender_mac == [u8::MAX; 6] {
            return;
        }

        if !self.arp_claims.contains_key(&IpAddr::V4(sender_ip))
            && self.arp_claims.len() >= MAX_ARP_IPS
        {
            self.record_limit("max_arp_entries");
            return;
        }
        let claim = self.arp_claims.entry(IpAddr::V4(sender_ip)).or_default();
        claim.evidence.record(frame);
        if claim.macs.contains(&sender_mac) {
            return;
        }
        if claim.macs.len() >= MAX_MACS_PER_IP {
            self.record_limit("max_arp_macs_per_ip");
            return;
        }
        claim.macs.push(sender_mac);
    }

    pub(crate) fn vlan_counters(&self) -> Vec<(u16, u64, u64)> {
        let mut counters = self
            .vlans
            .iter()
            .map(|(id, counter)| (*id, counter.packets, counter.bytes))
            .collect::<Vec<_>>();
        counters.sort_by_key(|(id, _, _)| *id);
        counters
    }

    pub(crate) fn add_findings(&self, path: &str, findings: &mut FindingCollector) {
        for (ip, claim) in &self.arp_claims {
            if claim.macs.len() < 2 {
                continue;
            }
            let macs = claim
                .macs
                .iter()
                .map(|mac| {
                    sanitize_display(&format!(
                        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
                    ))
                })
                .collect::<Vec<_>>()
                .join(", ");
            let filter = match ip {
                IpAddr::V4(address) => format!("arp.src.proto_ipv4 == {address}"),
                IpAddr::V6(_) => continue,
            };
            findings.push(Finding::new(
                "ARP_CONFLICT",
                Severity::High,
                "l2",
                &format!("IPv4 address {ip} was claimed by multiple MAC addresses: {macs}."),
                filter,
                path,
                claim.evidence.clone(),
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
