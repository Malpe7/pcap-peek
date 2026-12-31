mod cli;

use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};

use anyhow::Context;
use clap::{CommandFactory, Parser};
use clap_complete::generate;
use pcap_peek::{
    AnalysisOptions, MAX_FLOW_CAP, Report, analyze, analyze_reader, compare_reports, render,
};

fn main() {
    match run() {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            eprintln!("pcap-peek: {error:#}");
            std::process::exit(3);
        }
    }
}

fn run() -> anyhow::Result<i32> {
    let cli = cli::Cli::parse();
    let mut analyze_args = cli.analyze;
    match cli.command {
        Some(cli::Command::Diff(args)) => run_diff(args),
        Some(cli::Command::Flow(args)) => run_flow(args),
        Some(cli::Command::Completions(args)) => {
            let mut command = cli::Cli::command();
            let mut output = Vec::new();
            generate(args.shell, &mut command, "pcap-peek", &mut output);
            io::stdout()
                .lock()
                .write_all(&output)
                .context("failed to write shell completions")?;
            Ok(0)
        }
        None => {
            let Some(input) = analyze_args.input.take() else {
                eprintln!("pcap-peek: missing INPUT; use --help for usage");
                return Ok(2);
            };
            run_analysis(input, analyze_args)
        }
    }
}

fn run_analysis(input: PathBuf, args: cli::AnalyzeArgs) -> anyhow::Result<i32> {
    let options = analysis_options(&args);
    let report = analyze_input(&input, &options).context("capture analysis failed")?;
    if args.verbose && report.summary.malformed_packets > 0 {
        eprintln!(
            "Skipped {} malformed frame(s); {} truncated frame(s).",
            report.summary.malformed_packets, report.summary.truncated_packets
        );
    }
    let output = render_report(
        &report,
        args.format,
        args.show_filters,
        args.no_color,
        args.output.is_some(),
    )?;
    write_output(&output, args.output.as_ref())?;

    if args.strict
        && report
            .findings
            .iter()
            .any(|finding| finding.severity == pcap_peek::Severity::High)
    {
        Ok(1)
    } else {
        Ok(0)
    }
}

fn run_diff(args: cli::DiffArgs) -> anyhow::Result<i32> {
    if args.baseline == Path::new("-") && args.incident == Path::new("-") {
        eprintln!("pcap-peek: diff accepts at most one stdin capture");
        return Ok(2);
    }
    let options = AnalysisOptions::default();
    let baseline =
        analyze_input(&args.baseline, &options).context("baseline capture analysis failed")?;
    let incident =
        analyze_input(&args.incident, &options).context("incident capture analysis failed")?;
    let report = compare_reports(&baseline, &incident);
    let output = match args.format {
        cli::DiffOutputFormat::Table => render::diff::render_table(&report),
        cli::DiffOutputFormat::Json => render::json::render(&report)?,
        cli::DiffOutputFormat::Md => render::diff::render_markdown(&report),
    };
    write_output(&output, args.output.as_ref())?;
    Ok(0)
}

fn run_flow(args: cli::FlowArgs) -> anyhow::Result<i32> {
    let options = AnalysisOptions {
        top: MAX_FLOW_CAP,
        tcp_isn: args.tcp_isn,
        ..AnalysisOptions::default()
    };
    let report = analyze_input(&args.input, &options).context("capture analysis failed")?;
    let Some(flow) = report.top_flows.iter().find(|flow| flow.id == args.id) else {
        eprintln!(
            "pcap-peek: flow {} was not found in '{}'",
            args.id,
            args.input.display()
        );
        return Ok(2);
    };
    let output = render::json::render(flow)?;
    write_output(&output, None)?;
    Ok(0)
}

fn analyze_input(input: &Path, options: &AnalysisOptions) -> anyhow::Result<Report> {
    if input == Path::new("-") {
        analyze_reader(io::stdin(), "-", options).context("failed to analyze stdin capture")
    } else {
        analyze(input, options).map_err(Into::into)
    }
}

fn analysis_options(args: &cli::AnalyzeArgs) -> AnalysisOptions {
    AnalysisOptions {
        top: args.top,
        max_flows: args.max_flows,
        only: args
            .only
            .clone()
            .map(|modules| modules.into_iter().map(Into::into).collect()),
        filter_ip: args.filter_ip,
        tcp_isn: args.tcp_isn,
        udp_gaps: args.udp_gaps,
        reveal_secrets: args.reveal_secrets,
    }
}

fn render_report(
    report: &Report,
    format: cli::OutputFormat,
    show_filters: bool,
    no_color: bool,
    writing_file: bool,
) -> anyhow::Result<String> {
    let color = format == cli::OutputFormat::Table
        && !no_color
        && !writing_file
        && io::stdout().is_terminal()
        && std::env::var_os("NO_COLOR").is_none();
    Ok(match format {
        cli::OutputFormat::Table => render::table::render(report, color, show_filters),
        cli::OutputFormat::Json => render::json::render(report)?,
        cli::OutputFormat::Md => render::markdown::render(report, show_filters),
        cli::OutputFormat::Sarif => render::sarif::render(report)?,
    })
}

fn write_output(output: &str, path: Option<&PathBuf>) -> anyhow::Result<()> {
    if let Some(path) = path {
        std::fs::write(path, output)
            .with_context(|| format!("failed to write report to '{}'", path.display()))?;
    } else {
        let stdout = io::stdout();
        let mut handle = stdout.lock();
        writeln!(handle, "{output}").context("failed to write report to stdout")?;
    }
    Ok(())
}
