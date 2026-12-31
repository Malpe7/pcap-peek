# Architecture (`pcap-peek`)

`pcap-peek` is designed for **predictable low memory, high throughput, zero C dependencies, and safe handling of hostile input bytes**.

---

## 1. Repository Layout

```text
pcap-peek/
├── Cargo.toml
├── Cargo.lock
├── dist-workspace.toml
├── LICENSE-MIT
├── LICENSE-APACHE
├── README.md
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md
├── SECURITY.md
├── CHANGELOG.md
├── AGENTS.md
├── SPEC.md
├── ARCHITECTURE.md
├── COPILOT_MASTER_PROMPT.md
├── cliff.toml
├── assets/
│   ├── banner-dark.svg
│   ├── banner-light.svg
│   └── demo.tape
├── scripts/
│   ├── setup-github.sh
│   └── setup-github.ps1
├── .github/
│   ├── copilot-instructions.md
│   ├── CODEOWNERS
│   ├── dependabot.yml
│   ├── pull_request_template.md
│   ├── instructions/
│   │   ├── rust.instructions.md
│   │   ├── tests.instructions.md
│   │   └── docs-and-github.instructions.md
│   ├── ISSUE_TEMPLATE/
│   │   ├── bug_report.yml
│   │   ├── feature_request.yml
│   │   └── config.yml
│   └── workflows/
│       ├── ci.yml
│       └── release.yml          # cargo-dist tagged-release pipeline
├── src/
│   ├── main.rs                 # CLI entrypoint + exit codes
│   ├── lib.rs                  # #![forbid(unsafe_code)] + file/reader analysis APIs
│   ├── cli.rs                  # clap structs, subcommands & validation
│   ├── diff.rs                 # bounded-report comparison and finding deltas
│   ├── error.rs                # thiserror types
│   ├── findings.rs             # Finding schema, caps, sanitization, redaction, filters
│   ├── reader/
│   │   ├── mod.rs              # streaming pcap / pcapng / stdin reader
│   │   └── packet.rs           # NormalizedPacket view from pcap-parser + etherparse
│   ├── analysis/
│   │   ├── mod.rs              # Analyzer trait + bounded state container
│   │   ├── stats.rs            # totals, protocols, top talkers, canonical flows
│   │   ├── tcp.rs              # wrapping seq/ack state machine, RTT, ISN
│   │   ├── udp.rs              # fragmentation, asymmetry, opt-in counter gap heuristic
│   │   ├── l2.rs               # ARP spoof candidate tracking & VLAN summary
│   │   ├── icmp.rs             # ICMP/ICMPv6 unreachable, MTU, and Neighbor Discovery counters
│   │   └── l7/
│   │       ├── mod.rs
│   │       ├── dns.rs          # simple-dns + Shannon entropy
│   │       ├── http.rs         # lightweight HTTP parser + redaction
│   │       └── tls.rs          # tls-parser SNI + legacy TLS check
│   └── render/
│       ├── mod.rs
│       ├── table.rs            # comfy-table terminal output (color-aware)
│       ├── json.rs             # serde_json (schema v1.0)
│       ├── markdown.rs         # ticket / PR friendly report
│       ├── sarif.rs            # deterministic SARIF 2.1.0 findings export
│       └── diff.rs             # baseline vs incident delta renderers
└── tests/
    └── integration.rs          # in-memory PacketBuilder scenarios
```

---

## 2. Streaming Zero-Lifetime-Leak Pipeline

```mermaid
flowchart TB
    R["reader::open(path or stdin)<br/>pcap_parser::create_reader"] --> L["Single-pass streaming loop"]
    L -->|"frame bytes + linktype + ts"| P["etherparse::LaxSlicedPacket"]
    P -->|"NormalizedPacket (borrowed)"| F["Optional --filter-ip / --only"]
    F --> A["Analyzers update owned compact state"]
    A -->|"EOF reached"| E["finalize() -> sorted Findings + redaction + sanitization"]
    E --> O["render::{table, json, markdown, sarif}"]
    O --> D["diff reports / flow lookup"]
```

### Borrow-Checker Simplicity Rule
Do **not** store references (`&[u8]`) or parser lifetimes inside analyzer state maps. Inspect raw header slices inside the loop iteration, extract small owned scalars/structs (`IpAddr`, `u16`, `u32`, counters, capped `Vec<u64>` frame numbers), and drop the frame immediately when `reader.consume(offset)` advances.

---

## 3. Memory Bounding & Saturation Semantics

An adversarial scan capture can contain millions of unique 5-tuples or DNS labels. Every unbounded structure is banned:

| Structure | Default Bound | On Limit Reached |
| :--- | :---: | :--- |
| Bidirectional flow table | `--max-flows` (`200_000`) | Stop inserting *new* flows; continue updating global totals/protocols and append `"max_flows"` to `limits_hit` |
| TCP sequence spans | `64` recent spans per flow direction | Evict the oldest span and append `"max_tcp_seq_spans"` to `limits_hit` |
| Duplicate ACK threshold staging | `3` frame indices per flow direction | Transfer the first three frames to finding evidence; later duplicates go directly to bounded evidence |
| Unanswered SYN scan targets | `25` unique endpoints per source | Stop tracking new unique endpoints and append `"max_scan_targets"` to `limits_hit` |
| TCP host counters | `50_000` source IPs | Stop tracking new hosts and append `"max_tcp_hosts"` to `limits_hit` |
| Finding list | `50_000` findings | Retain higher-severity findings first and append `"max_findings"` to `limits_hit` |
| Unique DNS domains / labels | `50_000` | Stop inserting *new* domain keys; append `"max_dns_domains"` to `limits_hit` |
| DHCPv4 Option 12 hostnames | `10_000` unique hostnames | Stop inserting *new* hostnames; append `"max_dhcp_hosts"` to `limits_hit` |
| ARP IP→MAC table | `50_000` IPs / `8` MACs per IP | Cap entries; append `"max_arp_entries"` to `limits_hit` |
| UDP flow table | `--max-flows` (`200_000`) | Stop inserting new flows; append `"max_flows"` to `limits_hit` |
| Evidence frames per finding | `20` frame indices | Keep first 20 frames, keep incrementing `total_evidence_count`, and append `"max_evidence_frames"` to `limits_hit` when evidence is omitted |
| Fragmentation tracking table | `20_000` active IDs | Evict oldest or stop tracking new IDs; append `"max_frag_groups"` to `limits_hit` |
| TLS flow table | `--max-flows` (`200_000`) | Stop inserting new flows; append `"max_flows"` to `limits_hit` |
| HTTP findings | `50_000` records | Stop retaining new HTTP findings; append `"max_findings"` to `limits_hit` |
| HTTP header scan | `16_384` bytes / `100` lines per packet | Stop scanning additional header bytes/lines; append the corresponding `max_http_header_*` limit |
| DNS parser input | `4_096` bytes / `128` questions per packet | Skip oversized inputs/questions and append the corresponding `max_dns_*` limit |

Never fail silently when capping — surface `limits_hit` both in JSON output and as a brief warning line in `table`/`md` output.

---

## 4. Key Algorithmic Details

### Bidirectional 5-Tuple Canonicalization
Sort `(src_ip, src_port)` and `(dst_ip, dst_port)` lexicographically into `(endpoint_a, endpoint_b)` so packets in both directions share one flow record while preserving directional TCP sub-states (`a_to_b`, `b_to_a`).

### TCP Wrapping Sequence Arithmetic
TCP sequence numbers wrap modulo $2^{32}$. Compare two sequence numbers `a` and `b` using signed 32-bit difference:

```rust
fn seq_cmp(a: u32, b: u32) -> std::cmp::Ordering {
    (a.wrapping_sub(b) as i32).cmp(&0)
}
```

Use `saturating_add` / `saturating_sub` for all counters and duration conversions (`u64`/`f64`) so crafted timestamps or huge frame counters never overflow.

### Retransmission vs. Out-of-Order (Heuristic)
* Track `max_seq_end` seen per direction plus a small bounded window of recently observed `(seq, len)` spans.
* If a segment overlaps previously observed bytes with non-zero payload (or repeated pure `SYN`/`FIN`) -> count as **retransmission**.
* If `seq < max_seq_end` without overlapping a previously tracked span -> count as **out-of-order**.
* Document clearly in finding output that ambiguous capture reordering without endpoint visibility is a heuristic.

### DNS Shannon Entropy
Compute Shannon entropy $H = -\sum p_i \log_2(p_i)$ on individual candidate subdomain labels (lower-cased ASCII, skipping standard reverse-DNS `in-addr.arpa` / `ip6.arpa` zones to cut false positives).

### Sanitization & Filter Safety
* Pass all untrusted packet strings through `sanitize_display(&str)` (replaces control bytes and strips CSI escape sequences, truncates extreme lengths e.g. `> 256` chars with `...`).
* Escape double quotes/backslashes inside `tshark_cmd` file paths and filter literals.

---

## 5. Testing Strategy

* **Unit tests** inside each analyzer module verify edge cases (TCP wraparound near `u32::MAX`, `RST` burst thresholds, DNS `in-addr.arpa` exclusion, ANSI escape stripping, secret redaction).
* **Integration tests (`tests/integration.rs`)** synthesize in-memory `.pcap` files using `etherparse::PacketBuilder` and run the full `pcap_peek::analyze()` pipeline.
* **Robustness tests** feed empty files, random bytes, truncated headers, and invalid lengths to guarantee graceful errors or incremented `malformed_packets` — zero panics.
* **Streaming stdin** uses the same fixed-capacity `pcap-parser` reader as file input; input bytes are not collected into a whole-capture `Vec`.
* **CLI workflows** compare bounded reports, print a selected flow, or generate shell completions without adding runtime services or external packet tools.
* **Future fuzzing (`v0.3+`):** Optional `cargo-fuzz` target calling the streaming reader + `LaxSlicedPacket` + analyzers with small capped bounds.
