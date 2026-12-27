use std::collections::BTreeSet;

use serde::Serialize;

use crate::Report;
use crate::findings::Finding;

/// Signed changes from a baseline report to an incident report.
#[derive(Clone, Debug, Serialize)]
pub struct DiffSummary {
    /// Incident packet count minus baseline packet count.
    pub packets: i128,
    /// Incident captured bytes minus baseline captured bytes.
    pub bytes: i128,
    /// Incident malformed packet count minus the baseline count.
    pub malformed_packets: i128,
    /// Incident truncated packet count minus the baseline count.
    pub truncated_packets: i128,
    /// Incident duration minus baseline duration, in seconds.
    pub duration_secs: f64,
    /// Incident finding count minus baseline finding count.
    pub findings: i128,
}

/// Summary and finding changes between two capture reports.
#[derive(Clone, Debug, Serialize)]
pub struct DiffReport {
    /// Baseline capture label.
    pub baseline: String,
    /// Incident capture label.
    pub incident: String,
    /// Signed counter changes from baseline to incident.
    pub summary: DiffSummary,
    /// Findings present only in the incident capture.
    pub new_findings: Vec<Finding>,
    /// Findings present only in the baseline capture.
    pub resolved_findings: Vec<Finding>,
}

type FindingKey = (String, String, String, String);

/// Compare reports; findings are considered the same when ID, category,
/// summary, and Wireshark filter all match.
pub fn compare_reports(baseline: &Report, incident: &Report) -> DiffReport {
    let baseline_keys = baseline
        .findings
        .iter()
        .map(finding_key)
        .collect::<BTreeSet<_>>();
    let incident_keys = incident
        .findings
        .iter()
        .map(finding_key)
        .collect::<BTreeSet<_>>();
    let new_findings = incident
        .findings
        .iter()
        .filter(|finding| !baseline_keys.contains(&finding_key(finding)))
        .cloned()
        .collect();
    let resolved_findings = baseline
        .findings
        .iter()
        .filter(|finding| !incident_keys.contains(&finding_key(finding)))
        .cloned()
        .collect();

    DiffReport {
        baseline: baseline.file.path.clone(),
        incident: incident.file.path.clone(),
        summary: DiffSummary {
            packets: difference(
                baseline.summary.total_packets,
                incident.summary.total_packets,
            ),
            bytes: difference(baseline.summary.total_bytes, incident.summary.total_bytes),
            malformed_packets: difference(
                baseline.summary.malformed_packets,
                incident.summary.malformed_packets,
            ),
            truncated_packets: difference(
                baseline.summary.truncated_packets,
                incident.summary.truncated_packets,
            ),
            duration_secs: incident.summary.duration_secs - baseline.summary.duration_secs,
            findings: difference(
                u64::try_from(baseline.findings.len()).unwrap_or(u64::MAX),
                u64::try_from(incident.findings.len()).unwrap_or(u64::MAX),
            ),
        },
        new_findings,
        resolved_findings,
    }
}

fn finding_key(finding: &Finding) -> FindingKey {
    (
        finding.id.clone(),
        finding.category.clone(),
        finding.summary.clone(),
        finding.wireshark_filter.clone(),
    )
}

fn difference(baseline: u64, incident: u64) -> i128 {
    i128::from(incident) - i128::from(baseline)
}

#[cfg(test)]
mod tests {
    use super::difference;

    #[test]
    fn signed_deltas_handle_both_directions() {
        assert_eq!(difference(12, 20), 8);
        assert_eq!(difference(20, 12), -8);
    }
}
