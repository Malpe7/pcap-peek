# Changelog

All notable changes to `pcap-peek` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.1] - 2026-12-31

### Added
- Optional ICMPv6 Neighbor Solicitation and Advertisement summary counters.
- Deterministic SARIF 2.1.0 export for analysis findings.

### Changed
- Clarified skipped and malformed record counts in the large-capture benchmark notes.
- Updated the README to reflect the published v0.3.0 release.

### Testing
- Added synthetic stacked 802.1Q VLAN, IPv6 extension-header, and malformed/truncated-header integration coverage.

## [0.3.0] - 2026-12-27

### Added
- Initial repository showcase, community health files, security policy, and engineering specs.
- GitHub Copilot instruction files (`.github/copilot-instructions.md` and scoped `.github/instructions/*.instructions.md`).
- Cross-platform CI workflow (`fmt`, `clippy`, `test`).
- Streaming stdin analysis, capture diffing, flow lookup, and shell completions.
- Deterministic truncated/corrupt packet robustness coverage and cargo-dist release configuration.
