use std::collections::HashMap;

use crate::findings::{DhcpHostnameCount, DhcpStats, sanitize_display};
use crate::reader::packet::PacketInfo;

const MAX_DHCP_HOSTS: usize = 10_000;

/// Bounded DHCPv4 Option 12 hostname counters.
#[derive(Default)]
pub(crate) struct DhcpAnalyzer {
    packets: u64,
    hostnames: HashMap<String, u64>,
    limits_hit: Vec<String>,
}

impl DhcpAnalyzer {
    pub(crate) fn observe(&mut self, packet: &PacketInfo<'_>) {
        if packet.service_protocol != Some("DHCP") {
            return;
        }

        self.packets = self.packets.saturating_add(1);
        let Some(payload) = packet.payload else {
            return;
        };
        let Some(hostname) = dhcp_hostname_option(payload) else {
            return;
        };
        let hostname = sanitize_display(&String::from_utf8_lossy(hostname));
        if hostname.is_empty() {
            return;
        }

        if let Some(count) = self.hostnames.get_mut(&hostname) {
            *count = count.saturating_add(1);
            return;
        }
        if self.hostnames.len() >= MAX_DHCP_HOSTS {
            self.record_limit("max_dhcp_hosts");
            return;
        }
        self.hostnames.insert(hostname, 1);
    }

    pub(crate) fn stats(&self) -> Option<DhcpStats> {
        if self.packets == 0 {
            return None;
        }
        let mut hostnames = self
            .hostnames
            .iter()
            .map(|(hostname, packets)| DhcpHostnameCount {
                hostname: hostname.clone(),
                packets: *packets,
            })
            .collect::<Vec<_>>();
        hostnames.sort_by(|left, right| {
            right
                .packets
                .cmp(&left.packets)
                .then_with(|| left.hostname.cmp(&right.hostname))
        });
        Some(DhcpStats {
            packets: self.packets,
            hostnames,
        })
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

fn dhcp_hostname_option(payload: &[u8]) -> Option<&[u8]> {
    const BOOTP_OPTIONS_OFFSET: usize = 240;
    const MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];

    if payload.get(236..BOOTP_OPTIONS_OFFSET)?.get(..4)? != MAGIC_COOKIE {
        return None;
    }
    let options = payload.get(BOOTP_OPTIONS_OFFSET..)?;
    let mut offset = 0usize;
    while offset < options.len() {
        let code = *options.get(offset)?;
        offset = offset.saturating_add(1);
        match code {
            0 => continue,
            255 => return None,
            _ => {
                let length = usize::from(*options.get(offset)?);
                offset = offset.saturating_add(1);
                let end = offset.checked_add(length)?;
                let value = options.get(offset..end)?;
                if code == 12 {
                    return Some(value);
                }
                offset = end;
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{DhcpAnalyzer, MAX_DHCP_HOSTS, dhcp_hostname_option};
    use crate::reader::packet::parse_packet;
    use etherparse::PacketBuilder;

    #[test]
    fn skips_truncated_options() {
        let mut payload = vec![0; 236];
        payload.extend_from_slice(&[99, 130, 83, 99]);
        payload.extend_from_slice(&[12, 8, b'h', b'o']);

        assert_eq!(dhcp_hostname_option(&payload), None);
    }

    #[test]
    fn caps_unique_hostname_tracking() {
        let mut analyzer = DhcpAnalyzer::default();
        for index in 0..=MAX_DHCP_HOSTS {
            let hostname = format!("host-{index}");
            let mut payload = vec![0; 236];
            payload.extend_from_slice(&[99, 130, 83, 99, 12]);
            payload.push(u8::try_from(hostname.len()).expect("synthetic hostname is short"));
            payload.extend_from_slice(hostname.as_bytes());
            payload.push(255);

            let builder = PacketBuilder::ethernet2([0, 1, 2, 3, 4, 5], [6, 7, 8, 9, 10, 11])
                .ipv4([192, 0, 2, 67], [198, 51, 100, 67], 64)
                .udp(68, 67);
            let mut frame = Vec::with_capacity(builder.size(payload.len()));
            builder
                .write(&mut frame, &payload)
                .expect("synthetic DHCP packet should serialize");
            analyzer.observe(&parse_packet(&frame, 1));
        }

        assert_eq!(analyzer.hostnames.len(), MAX_DHCP_HOSTS);
        assert!(
            analyzer
                .take_limits_hit()
                .iter()
                .any(|limit| limit == "max_dhcp_hosts")
        );
    }
}
