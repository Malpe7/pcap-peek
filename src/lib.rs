#![forbid(unsafe_code)]

mod analysis;
mod error;
mod reader;

pub mod diff;
pub mod findings;
pub mod render;

pub use analysis::{AnalysisModule, AnalysisOptions};
pub use diff::{DiffReport, DiffSummary, compare_reports};
pub use error::Error;
pub use findings::{
    DhcpHostnameCount, DhcpStats, FileInfo, Finding, Flow, IcmpStats, ProtocolStat, Report,
    Severity, Summary, Talker, UdpStats,
};

use std::io::Read;
use std::path::Path;

/// Maximum number of flows accepted by one analysis request.
pub const MAX_FLOW_CAP: usize = 1_000_000;

/// Analyze one offline PCAP or PCAPNG file and return its structured report.
pub fn analyze(path: impl AsRef<Path>, options: &AnalysisOptions) -> Result<Report, Error> {
    validate_options(options)?;
    let path = path.as_ref();
    let mut stats = analysis::Stats::new(options);
    let metadata = reader::read_capture(path, &mut stats)?;
    let display_path = findings::sanitize_display(&path.to_string_lossy());

    Ok(stats.into_report(metadata, display_path, options.top))
}

/// Analyze a PCAP or PCAPNG from any `Send` reader without buffering the full input.
pub fn analyze_reader<R: Read + Send>(
    source: R,
    source_name: impl AsRef<str>,
    options: &AnalysisOptions,
) -> Result<Report, Error> {
    validate_options(options)?;
    let display_path = findings::sanitize_display(source_name.as_ref());
    let mut stats = analysis::Stats::new(options);
    let metadata = reader::read_capture_from(source, display_path.clone(), &mut stats)?;

    Ok(stats.into_report(metadata, display_path, options.top))
}

fn validate_options(options: &AnalysisOptions) -> Result<(), Error> {
    if options.max_flows > MAX_FLOW_CAP {
        return Err(Error::InvalidOptions(format!(
            "--max-flows cannot exceed {MAX_FLOW_CAP}"
        )));
    }
    Ok(())
}
