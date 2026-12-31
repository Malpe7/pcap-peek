use std::net::IpAddr;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use clap_complete::Shell;
use pcap_peek::MAX_FLOW_CAP;

/// Top-level CLI, preserving the original default analysis command.
#[derive(Debug, Parser)]
#[command(
    name = "pcap-peek",
    version,
    about = "Fast offline PCAP/PCAPNG triage",
    subcommand_precedence_over_arg = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,

    #[command(flatten)]
    pub analyze: AnalyzeArgs,
}

/// Commands supported by pcap-peek.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Compare findings and summary counters between two captures.
    Diff(DiffArgs),
    /// Print one flow from a capture; defaults to reading the capture from stdin.
    Flow(FlowArgs),
    /// Generate shell completion definitions.
    Completions(CompletionsArgs),
}

/// Options for the default capture analysis command.
#[derive(Args, Debug)]
pub struct AnalyzeArgs {
    /// Capture file to analyze, or `-` to read from stdin.
    #[arg(value_name = "INPUT")]
    pub input: Option<PathBuf>,

    /// Report output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
    pub format: OutputFormat,

    /// Include Wireshark and tshark pivots in text output.
    #[arg(long)]
    pub show_filters: bool,

    /// Write the report to a file instead of stdout.
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,

    /// Maximum rows for top talkers and flows.
    #[arg(long, default_value_t = 10)]
    pub top: usize,

    /// Maximum bidirectional flows to track.
    #[arg(long, default_value_t = 200_000, value_parser = parse_max_flows)]
    pub max_flows: usize,

    /// Restrict analysis to comma-separated modules.
    #[arg(long, value_delimiter = ',', value_enum)]
    pub only: Option<Vec<ModuleArg>>,

    /// Include only packets with this source or destination IP.
    #[arg(long)]
    pub filter_ip: Option<IpAddr>,

    /// Include raw initial TCP SYN sequence numbers in flow rows.
    #[arg(long)]
    pub tcp_isn: bool,

    /// Enable heuristic UDP payload counter gap detection.
    #[arg(long)]
    pub udp_gaps: bool,

    /// Reveal HTTP authorization and cookie values in findings.
    #[arg(long)]
    pub reveal_secrets: bool,

    /// Exit with code 1 when a HIGH finding is present.
    #[arg(long)]
    pub strict: bool,

    /// Disable ANSI colors.
    #[arg(long)]
    pub no_color: bool,

    /// Print a summary of skipped malformed frames to stderr.
    #[arg(short, long)]
    pub verbose: bool,
}

/// Input captures and output format for diff.
#[derive(Args, Debug)]
pub struct DiffArgs {
    /// Baseline capture file, or `-` to read from stdin.
    #[arg(value_name = "BASELINE")]
    pub baseline: PathBuf,

    /// Incident capture file, or `-` to read from stdin.
    #[arg(value_name = "INCIDENT")]
    pub incident: PathBuf,

    /// Diff output format.
    #[arg(long, value_enum, default_value_t = DiffOutputFormat::Table)]
    pub format: DiffOutputFormat,

    /// Write the diff to a file instead of stdout.
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,
}

/// Flow lookup options.
#[derive(Args, Debug)]
pub struct FlowArgs {
    /// One-based flow row ID from a full analysis report.
    #[arg(value_name = "ID", value_parser = clap::value_parser!(u64).range(1..))]
    pub id: u64,

    /// Capture file; defaults to stdin when omitted.
    #[arg(value_name = "INPUT", default_value = "-")]
    pub input: PathBuf,

    /// Include the raw initial SYN sequence number.
    #[arg(long)]
    pub tcp_isn: bool,
}

/// Shell completion generation options.
#[derive(Args, Debug)]
pub struct CompletionsArgs {
    /// Shell to generate completions for.
    #[arg(value_enum)]
    pub shell: Shell,
}

/// Supported report formats.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub enum OutputFormat {
    /// Human-readable terminal table.
    #[default]
    Table,
    /// JSON output.
    Json,
    /// Markdown output.
    Md,
    /// SARIF 2.1.0 output.
    Sarif,
}

/// Supported diff report formats.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub enum DiffOutputFormat {
    /// Human-readable terminal table.
    #[default]
    Table,
    /// JSON output.
    Json,
    /// Markdown output.
    Md,
}

/// Supported analysis modules exposed by `--only`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum ModuleArg {
    /// TCP sequence and health analysis.
    Tcp,
    /// UDP counters.
    Udp,
    /// DNS port-based counters.
    Dns,
    /// HTTP port-based counters.
    Http,
    /// TLS port-based counters.
    Tls,
    /// ARP counters.
    Arp,
    /// ICMP and ICMPv6 counters.
    Icmp,
}

impl From<ModuleArg> for pcap_peek::AnalysisModule {
    fn from(module: ModuleArg) -> Self {
        match module {
            ModuleArg::Tcp => Self::Tcp,
            ModuleArg::Udp => Self::Udp,
            ModuleArg::Dns => Self::Dns,
            ModuleArg::Http => Self::Http,
            ModuleArg::Tls => Self::Tls,
            ModuleArg::Arp => Self::Arp,
            ModuleArg::Icmp => Self::Icmp,
        }
    }
}

fn parse_max_flows(value: &str) -> Result<usize, String> {
    let parsed = value
        .parse::<usize>()
        .map_err(|_| "expected a non-negative integer".to_owned())?;
    if parsed > MAX_FLOW_CAP {
        return Err(format!("value must not exceed {MAX_FLOW_CAP}"));
    }
    Ok(parsed)
}
