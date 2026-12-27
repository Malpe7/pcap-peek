<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/banner-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="./assets/banner-light.svg">
    <img alt="pcap-peek — 1-second offline PCAP/PCAPNG triage CLI" src="./assets/banner-dark.svg" width="100%">
  </picture>

  <h3>Zero-dependency Rust CLI for 1-second offline PCAP/PCAPNG triage before opening Wireshark.</h3>

  <p>
    <a href="https://github.com/Malpe7/pcap-peek/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Malpe7/pcap-peek/actions/workflows/ci.yml/badge.svg"></a>
    <a href="./LICENSE-MIT"><img alt="License: MIT OR Apache-2.0" src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg"></a>
    <img alt="Rust: #![forbid(unsafe_code)]" src="https://img.shields.io/badge/unsafe-forbidden-success.svg">
    <img alt="Platform: Linux | macOS | Windows" src="https://img.shields.io/badge/platform-linux%20%7C%20macos%20%7C%20windows-lightgrey.svg">
    <img alt="Offline only" src="https://img.shields.io/badge/mode-offline%20%7C%20zero%20libpcap-0ea5e9.svg">
  </p>

  <p>
    <a href="#why-pcap-peek">Why</a> ·
    <a href="#features">Features</a> ·
    <a href="#installation">Install</a> ·
    <a href="#usage">Usage</a> ·
    <a href="#architecture">Architecture</a> ·
    <a href="#benchmarks">Benchmarks</a> ·
    <a href="#contributing">Contributing</a> ·
    <a href="#security">Security</a>
  </p>
</div>

> [!NOTE]
> **Status:** Preparing the first public showcase release (`v0.3.0`). No release binaries or `crates.io` package have been published yet — check [Releases](https://github.com/Malpe7/pcap-peek/releases) for the first tagged build.

---

## Why `pcap-peek`?

Opening a multi-megabyte `.pcapng` file in Wireshark or remembering exact `tshark` display filters slows down incident triage, network debugging, and CTF workflows.

`pcap-peek` gives you **one single native binary** with **no `tshark`, no `libpcap`/Npcap, and no Python runtime**. Point it at a capture file and immediately get:

* What looks broken or suspicious (severity-ranked findings)
* **Exact frame numbers** as evidence
* **Copy-paste Wireshark and `tshark` filters** to pivot deeper when you need packet-level inspection

<!-- Add the generated demo GIF here after running `vhs assets/demo.tape`. -->

To regenerate the demo from the repository root, build the release binary, place a sanitized capture at the gitignored `local-captures/demo.pcapng` path, then run:

```bash
cargo build --release --locked
vhs assets/demo.tape
```

### Target Terminal Output

```text
pcap-peek v0.2.0  |  capture.pcapng (PCAPNG, 1 iface, Ethernet)
48,214 packets (12 malformed skipped) | 39.4 MB | 00:02:18 | 349 pps | 2.3 Mbps

[Protocols]  TCP 78.2%  UDP 16.4%  ARP 2.9%  ICMP 2.5%  (TLS 41% | DNS 11% | HTTP 6%)

[Findings]
 HIGH  TCP_SYN_SCAN      192.168.1.44 -> 192.168.1.10 (1,420 unanswered SYNs)
                         Frames: 102, 103, 104 ... (+1,417)
                         Wireshark: ip.src == 192.168.1.44 && tcp.flags.syn == 1 && tcp.flags.ack == 0

 MED   TCP_RETRANS       10.0.0.8:51244 <-> 10.0.0.22:443 (84 retrans, 31 out-of-order, 12.1%)
                         Frames: 412, 419, 440 ... (+81)
                         tshark: tshark -r capture.pcapng -Y "ip.addr == 10.0.0.22 && tcp.analysis.retransmission"

 MED   DNS_HIGH_ENTROPY  *.x9a7k2m4q1.example[.]test (avg entropy 4.18, 63 queries)
                         Frames: 881, 894, 902 ... (+60)

 LOW   HTTP_BASIC_AUTH   192.168.1.15 -> 192.168.1.5 /admin (masked: Basic ********)
                         Frames: 1204
```

*Illustrative target output for the `v0.2.0` triage layout.*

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

### `v0.1.0` — Core Streaming MVP
* **Format detection:** Legacy `.pcap` and multi-section `.pcapng` via pure-Rust streaming (`pcap-parser` + `etherparse`)
* **Overview & metrics:** Format, interface count, linktype, total/malformed packets, duration, byte volume, average packet size, `pps`, `Mbps`
* **Protocol breakdown:** L2 (`Ethernet`, `VLAN`, `ARP`), L3 (`IPv4`, `IPv6`, `ICMP`, `ICMPv6`), L4 (`TCP`, `UDP`), and L7 heuristics (`DNS`, `HTTP`, `TLS`, `DHCP`)
* **Top talkers & bidirectional flows:** Canonicalized 5-tuple accounting with byte/packet counts and TCP flag summaries
* **Outputs:** Clean terminal tables (`comfy-table`) and versioned JSON (`--format json`, `schema_version: "1.0"`)
* **Color-safe CLI:** Honors `--no-color`, `NO_COLOR`, and disables ANSI codes automatically when piped

### `v0.2.0` — Triage Engine & Pivot Filters
* **TCP health engine:** Directional `seq`/`ack` tracking for retransmissions, out-of-order packets, DupACK bursts, zero-window stalls, unanswered SYN floods/scans, RST spikes, approximate handshake RTT, and optional raw initial sequence numbers (`--tcp-isn`)
* **UDP & fragmentation:** IPv4/IPv6 fragment ratios, incomplete fragment groups, asymmetric UDP floods, and optional heuristic gap detection (`--udp-gaps`)
* **L2 / L3 / L7 inspection (no decryption):**
  * **ARP:** Multiple MAC addresses claiming the same IP (spoofing candidates)
  * **ICMP / ICMPv6:** Elevated Destination Unreachable and Fragmentation Needed (MTU) counts
  * **DNS:** Top domains, `NXDOMAIN` rate, and high Shannon-entropy labels (tunneling/DGA suspicion)
  * **TLS:** SNI extraction, legacy TLS 1.0/1.1 warnings, incomplete handshakes
  * **HTTP:** Method/host/path summary and **redacted** `Authorization` / `Cookie` findings
* **Pivot filters & CI mode:** `--show-filters` (Wireshark + `tshark` commands), `--format md` ticket-ready reports, and `--strict` exit code (`1` on `HIGH` findings)

### `v0.3.0` Showcase Workflows
* **Streaming stdin:** `cat capture.pcapng | pcap-peek -`
* **Baseline diffing:** `pcap-peek diff baseline.pcap baseline-incident.pcap`
* **Flow lookup:** `pcap-peek flow 1 capture.pcapng` (or pipe a capture to `pcap-peek flow 1`)
* **Shell completions:** `bash`, `zsh`, `fish`, and PowerShell via `pcap-peek completions <SHELL>`
* **Cross-platform release setup:** `cargo-dist` configuration and GitHub release workflow
* **Optional TUI (`v0.4+`):** Interactive explorer behind a feature flag (`ratatui`)
* **Planned protocol analysis:** SSH, NTP, and QUIC summaries; DNS `TXT`/`NULL` spikes; and HTTP `4xx/5xx` ratios are not implemented yet.

> [!IMPORTANT]
> **Heuristic transparency:** TCP retransmission vs. out-of-order classification, UDP sequence gaps, ARP spoofing candidates, and DNS entropy flags are **triage heuristics**, not verdicts. Every finding includes `evidence_frames` and a Wireshark/`tshark` filter so you can verify it against the raw frames.

---

## Installation

Build and install the current source with:

```bash
# Build from source
git clone https://github.com/Malpe7/pcap-peek.git
cd pcap-peek
cargo install --path . --locked
```

Prebuilt Linux, macOS, and Windows binaries plus shell and PowerShell installers are configured with `cargo-dist`; they will be published when the `v0.3.0` release tag is pushed. No release binaries or `crates.io` package have been published yet.

---

## Usage

```bash
# 1) Fast default triage summary
pcap-peek capture.pcapng

# 2) Include copy-paste Wireshark and tshark pivot commands
pcap-peek capture.pcapng --show-filters

# 3) Machine-readable JSON report (schema v1.0)
pcap-peek capture.pcapng --format json -o report.json

# 4) Markdown report for tickets/PRs, failing CI if any HIGH finding exists
pcap-peek capture.pcapng --format md --strict

# 5) Focus on specific protocols and hosts
pcap-peek capture.pcapng --only tcp,dns --top 10 --filter-ip 10.0.0.5

# 6) Reveal raw HTTP credential headers (masked by default)
pcap-peek capture.pcapng --reveal-secrets

# 7) Inspect raw initial TCP SYN sequence numbers (debugging / CTFs)
pcap-peek capture.pcapng --tcp-isn

# 8) Stream a capture through stdin without loading the complete file
cat capture.pcapng | pcap-peek - --format json

# 9) Compare two captures and inspect one flow
pcap-peek diff baseline.pcapng incident.pcapng
pcap-peek flow 1 incident.pcapng

# 10) Generate shell completions
pcap-peek completions bash
```

> [!TIP]
> **CI & automation exit codes:** `0` = completed cleanly (or no `HIGH` findings in `--strict` mode), `1` = `HIGH` finding detected with `--strict`, `2` = invalid CLI arguments, `3` = I/O or unreadable capture header.

<details>
<summary><b>CLI Reference (v0.1–v0.3)</b></summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `<INPUT>` | required | Path to `.pcap` / `.pcapng`, or `-` for streaming stdin |
| `--format <table\|json\|md>` | `table` | Output renderer (`md` in `v0.2.0`) |
| `-o, --output <FILE>` | stdout | Write rendered report to file |
| `--show-filters` | `false` | Print Wireshark and `tshark` filter commands |
| `--top <N>` | `10` | Number of top talkers, flows, and domains |
| `--only <LIST>` | all | Restrict analyzers (`tcp,udp,dns,http,tls,arp,icmp`) |
| `--filter-ip <IP>` | none | Focus analysis on packets matching IP |
| `--max-flows <N>` | `200000` | Upper bound for tracked bidirectional flows |
| `--tcp-isn` | `false` | Show raw initial TCP SYN sequence numbers |
| `--udp-gaps` | `false` | Enable heuristic UDP counter-gap detection |
| `--reveal-secrets` | `false` | Disable default masking of HTTP auth/cookie tokens |
| `--strict` | `false` | Exit with code `1` if any `HIGH` finding exists |
| `--no-color` | auto | Disable ANSI terminal colors (also respects `NO_COLOR`) |
| `-v, --verbose` | `false` | Report skipped malformed packet reasons |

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
    "total_packets": 48214,
    "malformed_packets": 12,
    "truncated_packets": 0,
    "duration_secs": 138.42,
    "total_bytes": 41313894,
    "avg_packet_bytes": 856.9,
    "packets_per_sec": 348.3,
    "megabits_per_sec": 2.39
  },
  "findings": [
    {
      "id": "TCP_SYN_SCAN",
      "severity": "HIGH",
      "category": "tcp",
      "summary": "192.168.1.44 -> 192.168.1.10 (1,420 unanswered SYNs)",
      "evidence_frames": [102, 103, 104],
      "total_evidence_count": 1420,
      "wireshark_filter": "ip.src == 192.168.1.44 && tcp.flags.syn == 1 && tcp.flags.ack == 0",
      "tshark_cmd": "tshark -r capture.pcapng -Y \"ip.src == 192.168.1.44 && tcp.flags.syn == 1 && tcp.flags.ack == 0\"",
      "heuristic": true
    }
  ],
  "limits_hit": []
}
```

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
```

Read [`ARCHITECTURE.md`](./ARCHITECTURE.md) for module boundaries, memory guardrails, TCP wrapping-sequence arithmetic, and synthetic test design.

---

## Benchmarks

> [!WARNING]
> **Pending measurement:** No benchmark numbers are claimed. Run these commands on a large sanitized capture stored at the gitignored path `./local-captures/large-sanitized.pcapng`, then record the actual output, capture size, CPU, and OS.

```bash
# Build the release binary, then compare both tools on the same sanitized capture (Linux)
cargo build --release --locked
hyperfine --warmup 2 --runs 5 \
  './target/release/pcap-peek ./local-captures/large-sanitized.pcapng --format json > /dev/null' \
  'tshark -r ./local-captures/large-sanitized.pcapng -q -z io,stat,0 > /dev/null'
/usr/bin/time -v ./target/release/pcap-peek ./local-captures/large-sanitized.pcapng --format json > /dev/null
```

`tshark` is only an optional comparison tool in this local benchmark; the `pcap-peek` build does not invoke it.

| Capture Size | Tool | Wall Time | Peak RSS | External Deps |
| :--- | :--- | :---: | :---: | :---: |
| *TBD* | `pcap-peek` | *TBD* | *TBD* | None |
| *TBD* | `tshark` | *TBD* | *TBD* | `libpcap` / Wireshark |

---

## Roadmap

- [x] **`v0.1.0`** — Streaming `.pcap`/`.pcapng` reader, summary/protocols/top talkers, table & JSON output, `PacketBuilder` tests, CI matrix
- [x] **`v0.2.0`** — TCP health engine, UDP/ARP/ICMP/DNS/TLS/HTTP triage, redacted secrets, Wireshark/`tshark` pivots, Markdown & `--strict`
- [ ] **`v0.3.0`** — Showcase release publication after local benchmark measurements and demo GIF generation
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
  Built by <a href="https://github.com/Malpe7"><b>Malpe7</b></a> · <a href="https://malpe.com.tr">malpe.com.tr</a>
</div>

<!--
  Uncomment after the repository gains stars:
  ## Star History
  [![Star History Chart](https://api.star-history.com/svg?repos=Malpe7/pcap-peek&type=Date)](https://star-history.com/#Malpe7/pcap-peek&Date)
-->
