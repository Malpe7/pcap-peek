<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/banner-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="./assets/banner-light.svg">
    <img alt="Rust CLI with zero external runtime/C dependencies for sub-second offline PCAP/PCAPNG triage before opening Wireshark." src="./assets/banner-dark.svg" width="100%">
  </picture>

  <h3>Rust CLI with zero external runtime/C dependencies for sub-second offline PCAP/PCAPNG triage before opening Wireshark.</h3>

  <p>
    <a href="https://github.com/Malpe7/pcap-peek/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/Malpe7/pcap-peek/ci.yml?branch=main&amp;style=flat&amp;logo=githubactions&amp;logoColor=f8fafc&amp;label=ci&amp;labelColor=1e293b"></a>
    <a href="https://github.com/Malpe7/pcap-peek/releases"><img alt="Release v0.3.1" src="https://img.shields.io/github/v/release/Malpe7/pcap-peek?include_prereleases&amp;style=flat&amp;label=release&amp;labelColor=1e293b&amp;color=0ea5e9"></a>
    <a href="./LICENSE-MIT"><img alt="License: MIT OR Apache-2.0" src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue?style=flat&amp;labelColor=1e293b"></a>
    <img alt="Rust: forbid(unsafe_code)" src="https://img.shields.io/badge/rust-forbid(unsafe__code)-059669?style=flat&amp;labelColor=1e293b">
    <img alt="Platforms: Linux, macOS, Windows" src="https://img.shields.io/badge/platform-linux%20%C2%B7%20macos%20%C2%B7%20windows-64748b?style=flat&amp;labelColor=1e293b">
    <img alt="Dependencies: zero libpcap" src="https://img.shields.io/badge/deps-zero%20libpcap-16a34a?style=flat&amp;labelColor=1e293b">
    <img alt="Mode: offline CLI" src="https://img.shields.io/badge/mode-offline%20CLI-64748b?style=flat&amp;labelColor=1e293b">
  </p>

  <p>
    <a href="#why-pcap-peek">Why</a> ·
    <a href="#features">Features</a> ·
    <a href="#installation">Install</a> ·
    <a href="#usage">Usage</a> ·
    <a href="#architecture">Architecture</a> ·
    <a href="#benchmarks">Benchmarks</a> ·
    <a href="#contributing">Contributing</a> ·
    <a href="#security--privacy">Security</a>
  </p>
</div>

> [!NOTE]
> **Status:** The `v0.3.1` release is live on GitHub Releases, with prebuilt binaries and installers available. Publishing to `crates.io` is planned.

---

## Why `pcap-peek`?

Opening a multi-megabyte `.pcapng` file in Wireshark or remembering exact `tshark` display filters slows down incident triage, network debugging, and CTF workflows.

`pcap-peek` gives you **one single native binary** with **no `tshark`, no `libpcap`/Npcap, and no Python runtime**. Point it at a capture file and immediately get:

* What looks broken or suspicious (severity-ranked findings)
* **Exact frame numbers** as evidence
* **Copy-paste Wireshark and `tshark` filters** to pivot deeper when you need packet-level inspection

<p align="center">
  <img src="./assets/demo.gif" alt="pcap-peek v0.3.0 analyzing a sanitized PCAP capture in the terminal" width="100%">
</p>

### Actual Terminal Output

Actual excerpt from `pcap-peek v0.3.0`, captured with default secret redaction from `./local-captures/demo.pcap`. Private IPv4 addresses are replaced with stable RFC 5737 documentation addresses.

```text
pcap-peek | pcap | 246137 packet(s), 0 malformed, 0 truncated
File: ./local-captures/demo.pcap
Duration: 25197.673050s | Bytes: 21772866 | Avg: 88.46 B/packet | Rate: 9.77 pps, 0.007 Mbps
UDP: 27587 packet(s), 0 fragmented (0.00%) | ICMP unreachable: 2735, fragmentation-needed: 0
Interfaces: 1 | Linktypes: Ethernet

Protocols:
+-------+----------+---------+----------+-----------+
| Layer | Protocol | Packets | Bytes    | % packets |
+===================================================+
| L2    | Ethernet | 246137  | 21772866 | 100.00    |
| L3    | ARP      | 4389    | 273560   | 1.78      |
| L3    | IPv4     | 239267  | 21350446 | 97.21     |
| L4    | ICMP     | 2740    | 267169   | 1.11      |
| L4    | TCP      | 208940  | 19077499 | 84.89     |
| L4    | UDP      | 27587   | 2005778  | 11.21     |
| L7    | DNS      | 27546   | 2003078  | 11.19     |
+-------+----------+---------+----------+-----------+

Findings:
HIGH TCP_RETRANS: 235 retransmission(s) observed in 192.0.2.1:102 ↔ 192.0.2.3:49909; capture reordering is heuristic.
  Wireshark: tcp.analysis.retransmission && ((ip.src == 192.0.2.1 && tcp.srcport == 102 && ip.dst == 192.0.2.3 && tcp.dstport == 49909) || (ip.src == 192.0.2.3 && tcp.srcport == 49909 && ip.dst == 192.0.2.1 && tcp.dstport == 102))
  tshark: tshark -r './local-captures/demo.pcap' -Y 'tcp.analysis.retransmission && ((ip.src == 192.0.2.1 && tcp.srcport == 102 && ip.dst == 192.0.2.3 && tcp.dstport == 49909) || (ip.src == 192.0.2.3 && tcp.srcport == 49909 && ip.dst == 192.0.2.1 && tcp.dstport == 102))'
```

*Actual output excerpt with endpoint addresses anonymized; HTTP secrets remain redacted by default.*

---

## Comparison

| Capability | `pcap-peek` | Wireshark | `tshark` | Python / Scapy scripts |
| :--- | :---: | :---: | :---: | :---: |
| Instant 1-command triage | Yes | No (GUI) | Manual filters | Usually custom |
| External runtime deps | **None** | Qt + `libpcap`/Npcap | `libpcap`/Npcap | Python + venv + Scapy |
| Streaming offline reads | Yes | Loads full index | Yes | Often high RAM |
| Memory safety | `#![forbid(unsafe_code)]` | C / C++ | C | Python + C deps |
| Built-in Wireshark/`tshark` pivots | **Yes** | N/A | N/A | Rare |
| Deterministic JSON / Markdown reports | Yes | Manual export | Verbose (`-T json`) | Custom |
| Masks plaintext HTTP secrets by default | **Yes** | No | No | Rare |
| Live packet capture | Planned optional feature | Yes | Yes | Yes |

---

## Features

### Implemented: `v0.1.0` Core Streaming MVP
* **Format detection:** Legacy `.pcap` and multi-section `.pcapng` via pure-Rust streaming (`pcap-parser` + `etherparse`)
* **Overview & metrics:** Format, interface count, linktype, total/malformed packets, duration, byte volume, average packet size, `pps`, `Mbps`
* **Protocol breakdown:** L2 (`Ethernet`, `VLAN`, `ARP`), L3 (`IPv4`, `IPv6`, `ICMP`, `ICMPv6`), L4 (`TCP`, `UDP`), and L7 heuristics (`DNS`, `HTTP`, `TLS`, `DHCP`)
* **Top talkers & bidirectional flows:** Canonicalized 5-tuple accounting with byte/packet counts and TCP flag summaries
* **Outputs:** Clean terminal tables (`comfy-table`) and versioned JSON (`--format json`, `schema_version: "1.0"`)
* **Color-safe CLI:** Honors `--no-color`, `NO_COLOR`, and disables ANSI codes automatically when piped

### Implemented: `v0.2.0` Triage Engine & Pivot Filters
* **TCP health engine:** Directional `seq`/`ack` tracking for retransmissions, out-of-order packets, DupACK bursts, zero-window stalls, unanswered SYN floods/scans, RST spikes, approximate handshake RTT, and optional raw initial sequence numbers (`--tcp-isn`)
* **UDP & fragmentation:** IPv4/IPv6 fragment ratios, incomplete fragment groups, asymmetric UDP floods, and optional heuristic gap detection (`--udp-gaps`)
* **L2 / L3 / L7 inspection (no decryption):**
  * **ARP:** Multiple MAC addresses claiming the same IP (spoofing candidates)
  * **ICMP / ICMPv6:** Destination Unreachable and Fragmentation Needed (MTU) counts
  * **DNS:** Top domains, `NXDOMAIN` rate, and high Shannon-entropy labels (tunneling/DGA suspicion)
  * **TLS:** SNI extraction, legacy TLS 1.0/1.1 warnings, incomplete handshakes
  * **HTTP:** Method/host/path summary and **redacted** `Authorization` / `Cookie` findings
  * **DHCPv4:** Sanitized Option 12 hostname summary, bounded to 10,000 unique names (`max_dhcp_hosts`)
* **Pivot filters & CI mode:** `--show-filters` (Wireshark + `tshark` commands), `--format md` ticket-ready reports, and `--strict` exit code (`1` on `HIGH` findings)

### Implemented: `v0.3.0` Showcase Workflows
* **Streaming stdin:** `cat capture.pcapng | pcap-peek -`
* **Baseline diffing:** `pcap-peek diff baseline.pcap baseline-incident.pcap`
* **Flow lookup:** `pcap-peek flow 1 capture.pcapng` (or pipe a capture to `pcap-peek flow 1`)
* **Shell completions:** `bash`, `elvish`, `fish`, `powershell`, and `zsh` via `pcap-peek completions <SHELL>`
* **Cross-platform release setup:** `cargo-dist` configuration and GitHub release workflow

### Included in `v0.3.1`
* **ICMPv6 Neighbor Discovery:** Optional Neighbor Solicitation and Advertisement counters in the schema `1.0` ICMP summary
* **SARIF export:** Deterministic SARIF 2.1.0 reports from findings with `--format sarif`

### Planned: `v0.4.0+`
* Optional interactive TUI behind a feature flag (`ratatui`)
* SSH, NTP, and QUIC summaries
* DNS `TXT`/`NULL` spikes
* HTTP `4xx/5xx` ratios

> [!IMPORTANT]
> **Heuristic transparency:** TCP retransmission vs. out-of-order classification, UDP sequence gaps, ARP spoofing candidates, and DNS entropy flags are **triage heuristics**, not verdicts. Every finding includes `evidence_frames` and a Wireshark/`tshark` filter so you can verify it against the raw frames.

---

## Installation

Install directly from the Git repository, from a local checkout, or with the generated installers. The `cargo-dist` installer URLs below are available from the published v0.3.1 release artifacts (`pcap-peek-installer.sh` and `pcap-peek-installer.ps1`).

```bash
# Install the v0.3.1 tag from Git
cargo install --git https://github.com/Malpe7/pcap-peek --tag v0.3.1 --locked

# Install from a local checkout
cargo install --path . --locked

# Linux/macOS shell installer
curl --proto '=https' --tlsv1.2 -LsSf \
  https://github.com/Malpe7/pcap-peek/releases/download/v0.3.1/pcap-peek-installer.sh | sh
```

PowerShell installer:

```powershell
irm https://github.com/Malpe7/pcap-peek/releases/download/v0.3.1/pcap-peek-installer.ps1 | iex
```

The configured release includes Linux, macOS, and Windows binaries. Installers and archives are available from [GitHub Releases](https://github.com/Malpe7/pcap-peek/releases); `crates.io` publication is planned.

---

## Usage

```bash
# 1) Fast default triage summary
pcap-peek capture.pcapng

# 2) Include copy-paste Wireshark and tshark pivot commands
pcap-peek capture.pcapng --show-filters

# 3) Machine-readable JSON report (schema v1.0)
pcap-peek capture.pcapng --format json -o report.json

# 4) SARIF 2.1.0 report for findings
pcap-peek capture.pcapng --format sarif -o report.sarif

# 5) Markdown report for tickets/PRs, failing CI if any HIGH finding exists
pcap-peek capture.pcapng --format md --strict

# 6) Focus on specific protocols and hosts
pcap-peek capture.pcapng --only tcp,dns --top 10 --filter-ip 10.0.0.5

# 7) Reveal raw HTTP credential headers (masked by default)
pcap-peek capture.pcapng --reveal-secrets

# 8) Inspect raw initial TCP SYN sequence numbers (debugging / CTFs)
pcap-peek capture.pcapng --tcp-isn

# 9) Stream a capture through stdin without loading the complete file
cat capture.pcapng | pcap-peek - --format json

# 10) Compare two captures and inspect one flow
pcap-peek diff baseline.pcapng incident.pcapng

# 11) Inspect one flow from a capture
pcap-peek flow 1 incident.pcapng

# 12) Diff with an incident capture streamed on stdin
pcap-peek diff baseline.pcapng -

# 13) Generate shell completions
pcap-peek completions bash
```

> [!TIP]
> **CI & automation exit codes:** `0` = completed cleanly (or no `HIGH` findings in `--strict` mode), `1` = `HIGH` finding detected with `--strict`, `2` = invalid CLI arguments, `3` = I/O or unreadable capture header.

<details>
<summary><b>CLI Reference (current main)</b></summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `<INPUT>` | required for analysis | Path to `.pcap` / `.pcapng`, or `-` for streaming stdin |
| `--format <table\|json\|md\|sarif>` | `table` | Output renderer (`sarif` is for analysis; `diff` supports table, JSON, or Markdown) |
| `-o, --output <FILE>` | stdout | Write rendered report to file |
| `--show-filters` | `false` | Include Wireshark and `tshark` filter commands in text reports |
| `--top <N>` | `10` | Number of top talkers, flows, and domains |
| `--only <LIST>` | all | Restrict analyzers (`tcp,udp,dns,http,tls,arp,icmp`) |
| `--filter-ip <IP>` | none | Focus analysis on packets matching IP |
| `--max-flows <N>` | `200000` | Upper bound for tracked bidirectional flows (maximum `1000000`) |
| `--tcp-isn` | `false` | Show raw initial TCP SYN sequence numbers |
| `--udp-gaps` | `false` | Enable heuristic UDP counter-gap detection |
| `--reveal-secrets` | `false` | Disable default masking of HTTP auth/cookie tokens |
| `--strict` | `false` | Exit with code `1` if any `HIGH` finding exists |
| `--no-color` | `false` | Disable ANSI terminal colors (also disabled automatically when piped or `NO_COLOR` is set) |
| `-v, --verbose` | `false` | Report aggregate malformed and truncated packet counts |

The default analysis command also accepts `<INPUT>` as `-` for streaming stdin. `--reveal-secrets` is intentionally omitted from public-capture examples; it disables HTTP credential redaction and should only be used with captures whose contents are safe to expose.

Subcommands:

| Command | Behavior |
| :--- | :--- |
| `diff <BASELINE> <INCIDENT>` | Signed counter deltas plus new and resolved findings; accepts at most one `-` stdin input |
| `flow <ID> [INPUT]` | Print one one-based flow row as JSON; `INPUT` defaults to stdin |
| `completions <SHELL>` | Generate completions for `bash`, `elvish`, `fish`, `powershell`, or `zsh` |

</details>

<details>
<summary><b>JSON Output Schema Preview (<code>schema_version: "1.0"</code>)</b></summary>

```json
{
  "schema_version": "1.0",
  "file": {
    "path": "capture.pcapng",
    "format": "pcapng",
    "interfaces": 1,
    "linktypes": ["Ethernet"]
  },
  "summary": {
    "total_packets": 246137,
    "malformed_packets": 0,
    "truncated_packets": 0,
    "duration_secs": 25197.67305,
    "total_bytes": 21772866,
    "avg_packet_bytes": 88.46,
    "packets_per_sec": 9.77,
    "megabits_per_sec": 0.007
  },
  "icmp": {
    "destination_unreachable": 0,
    "fragmentation_needed": 0,
    "icmpv6_neighbor_solicitation": 1,
    "icmpv6_neighbor_advertisement": 1
  },
  "udp": {
    "packets": 27587,
    "fragmented_packets": 0,
    "fragment_ratio_percent": 0.0
  },
  "dhcp": {
    "packets": 3,
    "hostnames": [
      { "hostname": "workstation-7", "packets": 3 }
    ]
  },
  "protocols": [
    { "name": "Ethernet", "layer": "L2", "packets": 246137, "bytes": 21772866, "percent_packets": 100.0 },
    { "name": "IPv4", "layer": "L3", "packets": 239267, "bytes": 21350446, "percent_packets": 97.21 },
    { "name": "TCP", "layer": "L4", "packets": 208940, "bytes": 19077499, "percent_packets": 84.89 },
    { "name": "UDP", "layer": "L4", "packets": 27587, "bytes": 2005778, "percent_packets": 11.21 }
  ],
  "top_talkers": [],
  "top_flows": [],
  "findings": [
    {
      "id": "TCP_RETRANS",
      "severity": "HIGH",
      "category": "tcp",
      "summary": "235 retransmission(s) observed in 192.0.2.1:102 ↔ 192.0.2.3:49909; capture reordering is heuristic.",
      "evidence_frames": [2631, 3276, 3687, 4436, 4915, 5416, 5847, 6183, 6618, 7036, 7409, 7826, 8256, 8694, 9121, 9500, 9899, 10351, 10786, 11206],
      "total_evidence_count": 235,
      "wireshark_filter": "tcp.analysis.retransmission && ((ip.src == 192.0.2.1 && tcp.srcport == 102 && ip.dst == 192.0.2.3 && tcp.dstport == 49909) || (ip.src == 192.0.2.3 && tcp.srcport == 49909 && ip.dst == 192.0.2.1 && tcp.dstport == 102))",
      "tshark_cmd": "tshark -r 'capture.pcapng' -Y 'tcp.analysis.retransmission && ((ip.src == 192.0.2.1 && tcp.srcport == 102 && ip.dst == 192.0.2.3 && tcp.dstport == 49909) || (ip.src == 192.0.2.3 && tcp.srcport == 49909 && ip.dst == 192.0.2.1 && tcp.dstport == 102))'",
      "heuristic": true
    }
  ],
  "limits_hit": []
}
```

Illustrative schema preview; captured endpoint addresses use RFC 5737 placeholders. The `icmp`, `udp`, and `dhcp` objects are optional and omitted when their respective analyzer has no data; `icmp` includes optional ICMPv6 Neighbor Discovery counters, and `dhcp` includes sanitized Option 12 hostname counts.

See [`SPEC.md`](./SPEC.md) for the full locked contract.

</details>

---

## Architecture

`pcap-peek` uses a strict streaming architecture — packets are borrowed and normalized inside a single loop, and only bounded summary structs are kept in memory.

```mermaid
flowchart LR
    A[".pcap / .pcapng / stdin"] --> B["reader<br/>(pcap-parser)"]
    B --> C["normalize<br/>(etherparse LaxSlicedPacket)"]
    C --> D["analysis<br/>(Bounded State Maps)"]
    D --> D1["stats & top talkers"]
    D --> D2["TCP health engine"]
    D --> D3["UDP / ARP / ICMP"]
    D --> D4["L7: DNS · TLS · HTTP"]
    D1 & D2 & D3 & D4 --> E["findings<br/>(redact + sanitize + filters)"]
    E --> F1["table (TTY)"]
    E --> F2["json (v1.0)"]
    E --> F3["markdown"]
    E --> F4["sarif (2.1.0)"]
```

Read [`ARCHITECTURE.md`](./ARCHITECTURE.md) for module boundaries, memory guardrails, TCP wrapping-sequence arithmetic, and synthetic test design.

---

## Benchmarks

Measured on `./local-captures/big-demo.pcapng` (867,464,224 bytes; 867.464 MB / 827.278 MiB; 2,796,561 packet records) on CachyOS Linux 7.4.0-3 x86_64 with an Intel Core Ultra 7 255H. The capture contains 297,142 malformed records, including 276,704 marked truncated, and 2,160,842 records with an unknown linktype. Unknown-linktype records are counted but not dissected, so this is an end-to-end input-processing measurement, not a claim that the remaining ~2.5 million records were all successfully parsed. `hyperfine` ran two warmups and five measured runs; peak RSS is read from its `memory_peak_resident` field.

```bash
hyperfine --shell=default --warmup 2 --runs 5 --export-json hyperfine.json \
  './target/release/pcap-peek ./local-captures/big-demo.pcapng --format json > /dev/null' \
  'tshark -r ./local-captures/big-demo.pcapng -q -z io,stat,0 > /dev/null'

# Optional independent peak-RSS measurement
/usr/bin/time -v ./target/release/pcap-peek ./local-captures/big-demo.pcapng --format json > /dev/null
```

`tshark` is only an optional local comparison tool; the `pcap-peek` build does not invoke it. Results vary with hardware, filesystem cache, and capture characteristics.

| Capture | Tool | Wall time (mean ± σ, 5 runs) | Peak RSS | External deps |
| :--- | :--- | :---: | :---: | :--- |
| `big-demo.pcapng` (827.278 MiB; 2,796,561 records) | `pcap-peek` | 564.0 ± 9.4 ms | 49.9 ± 0.1 MiB | None |
| `big-demo.pcapng` (827.278 MiB; 2,796,561 records) | `tshark` | 78.814 ± 2.055 s | 2,185.1 ± 2.4 MiB | `libpcap` / Wireshark |

*On `big-demo.pcapng`, `pcap-peek` counted and skipped 297,142 malformed/truncated records (276,704 truncated and 20,438 malformed without a truncation flag) and 2,160,842 records across 116 unrecognized raw linktype IDs. Subtracting those groups leaves 338,577 records, but only 210,226 were successfully dissected as Ethernet/Raw IP: 128,351 Linux SLL/SLL2 records were recognized only for counting, and malformed/truncated records are excluded. The unknown records are spread across many IDs; the highest-count candidates are 192 (78,080 records), 204 (74,919), 119 (64,811), 122 (63,162), and 143 (56,710). This timing comparison is not apples-to-apples with `tshark`'s full dissection. Supporting selected linktypes from this capture is a `v0.3.1+` candidate.*

---

## Roadmap

- [x] **`v0.1.0`** — Streaming `.pcap`/`.pcapng` reader, summary/protocols/top talkers, table & JSON output, `PacketBuilder` tests, CI matrix
- [x] **`v0.2.0`** — TCP health engine, UDP/ARP/ICMP/DNS/TLS/HTTP triage, redacted secrets, Wireshark/`tshark` pivots, Markdown & `--strict`
- [x] **`v0.3.0` implementation** — stdin, diff/flow/completions, demo GIF, real benchmark results, and `cargo-dist` workflow
- [x] **Publish `v0.3.0`** — Release is live on GitHub Releases with prebuilt installers and archives
- [x] **Publish `v0.3.1`** — Release is live on GitHub Releases with prebuilt installers and archives
- [ ] **`v0.4.0 → v1.0.0`** — `crates.io` publish, Homebrew/AUR packaging, community analyzers, optional `ratatui` `--tui` explorer

---

## Security & Privacy

* **`#![forbid(unsafe_code)]`** enforced at the crate root.
* **Zero-panic parsing:** Truncated or adversarial frames increment `malformed_packets` rather than crashing.
* **Terminal safety:** Untrusted strings (DNS names, TLS SNI, HTTP headers/paths) strip control/ANSI escape sequences before output.
* **Secrets masked by default:** HTTP `Authorization` and cookie tokens are redacted unless `--reveal-secrets` is passed explicitly.
* **No real captures in git:** Tests generate deterministic synthetic frames in memory via `etherparse::PacketBuilder`.

To report a vulnerability (including parser crashes, OOM bypasses, or terminal escape injection), see [`SECURITY.md`](./SECURITY.md).

---

## Contributing

Contributions are welcome — code, synthetic packet tests, new heuristics, documentation, and benchmarks.

1. Read [`CONTRIBUTING.md`](./CONTRIBUTING.md) and [`AGENTS.md`](./AGENTS.md).
2. Browse [`good first issue`](https://github.com/Malpe7/pcap-peek/labels/good%20first%20issue) tickets.
3. Ensure `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test --all-features` pass locally.

All interactions follow our [`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md).

---

## License

Dual-licensed under either of:

* **MIT License** ([`LICENSE-MIT`](./LICENSE-MIT))
* **Apache License, Version 2.0** ([`LICENSE-APACHE`](./LICENSE-APACHE))

at your option. Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion shall be dual-licensed as above, without additional terms or conditions.

---

<div align="center">
  <h2>Creator</h2>
  <img src="https://github.com/Malpe7.png?size=180" width="110" height="110" alt="Malpe7 avatar">
  <p><a href="https://github.com/Malpe7"><b>@Malpe7</b></a></p>
  <p>Rust · Network Forensics · Security Tools</p>
  <p>
    <a href="https://github.com/Malpe7"><img alt="GitHub: More projects" src="https://img.shields.io/badge/GitHub-More%20projects-181717?style=flat&amp;labelColor=0f172a"></a>
    <a href="https://malpe.com.tr"><img alt="Website: malpe.com.tr" src="https://img.shields.io/badge/Website-malpe.com.tr-0ea5e9?style=flat&amp;labelColor=0f172a"></a>
    <a href="https://github.com/Malpe7/pcap-peek/discussions"><img alt="Discussions: Q&A and ideas" src="https://img.shields.io/badge/Discussions-Q%26A%20%26%20ideas-8250df?style=flat&amp;labelColor=0f172a"></a>
    <a href="https://github.com/Malpe7/pcap-peek/issues"><img alt="Issues: Feedback" src="https://img.shields.io/badge/Issues-Feedback-3fb950?style=flat&amp;labelColor=0f172a"></a>
  </p>
  <p><sub>Built with AI-assisted development, review, and documentation tooling.</sub></p>
</div>

<!--
  Uncomment after the repository gains stars:
  ## Star History
  [![Star History Chart](https://api.star-history.com/svg?repos=Malpe7/pcap-peek&type=Date)](https://star-history.com/#Malpe7/pcap-peek&Date)
-->
