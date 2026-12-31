# GitHub Copilot Playbook & Master Prompts (`pcap-peek`)

Tailored specifically for **GitHub Copilot Student Plan** across **VS Code Copilot Agent Mode**, **Copilot Coding Agent on GitHub.com**, **Copilot Code Review**, and **Copilot CLI**.

> **Important:** All repository code, docs, comments, commits, PRs, and issues stay in **English**. Chat in your preferred language with Copilot if you like, but keep repo artifacts English per `.github/copilot-instructions.md`.

---

## Smart Student-Plan Workflow (Conserve Premium Requests)

Because Copilot Student plans include core access alongside limited monthly premium requests for higher-tier models:

1. **Let `.github/copilot-instructions.md` and `.github/instructions/*.instructions.md` do the heavy lifting** so you do not waste prompts repeating rules every turn.
2. **Use lightweight / included base models** for boilerplate, docs tweaks, YAML edits, unit-test expansion, and small single-file refactors.
3. **Save stronger reasoning models** for:
   * Prompt 1 (initial Rust streaming architecture)
   * Prompt 2 (TCP wrapping-sequence state machine)
   * Full PR security/panic audits before tagging releases
4. **Always run `cargo test` yourself in VS Code's terminal** instead of burning agent rounds on typos; paste only the failing compiler error snippet when asking for a fix.
5. **Delegate isolated `good first issue` tasks to Copilot Coding Agent** on GitHub.com only after `v0.1.0` CI is green (so the agent verifies against real CI!).

*(Bonus: `AGENTS.md`, `SPEC.md`, and `ARCHITECTURE.md` are tool-agnostic — if you want to save Copilot requests, you can point a local Ollama/Qwen model at the exact same files for drafts and review in VS Code.)*

---

## Prompt 0 — Bootstrap GitHub Repo & Initial Issues (Run with Copilot CLI or terminal)

Paste this into Copilot Chat / terminal helper when you are ready to initialize the remote repository (or simply run `./scripts/setup-github.sh`):

```text
Inspect scripts/setup-github.sh (or .ps1 on Windows). Before executing anything, explain each command it runs.
Wait for my confirmation, then help me:
1. Initialize git in pcap-peek/ on branch `main`, verify no `.pcap`/`.pcapng` files are staged via `git status`.
2. Commit the starter docs/templates with Conventional Commit: `chore: bootstrap repository docs, CI, and Copilot instructions`.
3. Create/push to https://github.com/Malpe7/pcap-peek using `gh` (only if it does not exist yet).
4. Apply the repo description, topics, and labels from scripts/setup-github.sh.
Do NOT enable destructive branch rules or push secrets.
```

---

## Prompt 1 — Build `v0.1.0` Core Streaming MVP (VS Code Agent Mode)

Use this **first** to create the compiling, tested Rust crate:

```text
Read AGENTS.md, SPEC.md, ARCHITECTURE.md, and .github/copilot-instructions.md completely before editing any files.

Implement the v0.1.0 MVP of `pcap-peek` strictly matching SPEC.md and ARCHITECTURE.md:

1. Initialize `Cargo.toml` for package `pcap-peek` (version `0.1.0`, edition matching installed rustc, license `MIT OR Apache-2.0`, repository `https://github.com/Malpe7/pcap-peek`). Use `cargo add` to add current compatible versions of:
   - `pcap-parser`
   - `etherparse`
   - `clap` (with `derive`)
   - `comfy-table`
   - `serde` (with `derive`)
   - `serde_json`
   - `anyhow`
   - `thiserror`
   Do NOT add `pcap`, `libpcap`, `tokio`, or C dependencies. Check `rustc --version` first.

2. Create the clean module skeleton:
   - `src/lib.rs` with `#![forbid(unsafe_code)]` and public `analyze()` / `Report` API
   - `src/main.rs` thin CLI + exit codes (0, 2, 3)
   - `src/cli.rs` with v0.1 flags (`<INPUT>`, `--format table|json`, `-o/--output`, `--top`, `--max-flows`, `--no-color`, `--verbose`)
   - `src/error.rs` using `thiserror`
   - `src/reader/mod.rs` and `src/reader/packet.rs` streaming `.pcap` and `.pcapng` via `pcap-parser` + `etherparse::LaxSlicedPacket` (zero-panic, count malformed/truncated frames, detect format, interface count, linktype)
   - `src/analysis/mod.rs` and `src/analysis/stats.rs` (totals, duration, pps, Mbps, L2/L3/L4 + basic port-based L7 counts, top talkers, canonical bidirectional 5-tuple flows bounded by `--max-flows` with `limits_hit`)
   - `src/findings.rs` (Finding structs matching JSON `schema_version: "1.0"`, empty findings vec in v0.1, plus `sanitize_display()` helper ready for v0.2)
   - `src/render/mod.rs`, `src/render/table.rs` (auto-disable color when piped or `NO_COLOR`/`--no-color`), `src/render/json.rs`

3. Add unit & integration tests in `tests/integration.rs` using synthetic in-memory `.pcap` bytes built with `etherparse::PacketBuilder`:
   - Clean IPv4/TCP + UDP/DNS capture (verify counts, bidirectional canonical flow, JSON schema_version "1.0")
   - Empty file and random corrupt bytes (verify graceful error or malformed count, zero panic)
   - Truncated frame bytes inside valid PCAP header (verify `malformed_packets` incremented)
   - `--max-flows 1` saturation test (verify `limits_hit` contains `"max_flows"`)

4. Run all three gates and fix any issues:
   - `cargo fmt --all -- --check`
   - `cargo clippy --all-targets --all-features -- -D warnings`
   - `cargo test --all-features`

Finish with a concise summary of created files, exact command results, and any API discrepancies encountered with installed crate versions. Keep all code, comments, and docs in English.
```

---

## Prompt 2 — Implement `v0.2.0` TCP Health Engine & Filter Pivots

Run only after `v0.1.0` CI is green:

```text
Re-read AGENTS.md, SPEC.md, and ARCHITECTURE.md. Implement the v0.2.0 TCP health engine and pivot filter layer on top of the existing v0.1.0 crate (keep edits strictly scoped):

1. Add `src/analysis/tcp.rs` with bounded directional TCP state per flow:
   - Wrapping 32-bit sequence comparison (`wrapping_sub` as `i32`)
   - Retransmission vs. out-of-order heuristic (clearly marked `heuristic: true`)
   - Duplicate ACK streaks (`>= 3`)
   - Zero-window advertisements
   - Unanswered SYN scan/flood detection (`TCP_SYN_SCAN`)
   - RST burst detection (`TCP_RST_BURST`)
   - Approximate handshake RTT (`SYN -> SYN-ACK -> ACK`)
   - Optional raw initial SYN seq (`--tcp-isn`)
   - Capped `evidence_frames` (`<= 20`) + `total_evidence_count`

2. Expand `src/findings.rs` with severity ordering (`HIGH > MEDIUM > LOW > INFO`), accurate `wireshark_filter` and safely quoted `tshark_cmd` builders (never execute `tshark`), and `src/render/markdown.rs`.

3. Wire v0.2 CLI flags: `--show-filters`, `--format md`, `--only`, `--filter-ip`, `--tcp-isn`, `--strict` (exit code 1 on any `HIGH` finding).

4. Add synthetic `PacketBuilder` tests for:
   - Sequence wraparound near `u32::MAX`
   - Retransmission vs. out-of-order frames
   - Unanswered SYN scan triggering `TCP_SYN_SCAN` and `--strict` exit code 1
   - Filter quoting for paths containing spaces

5. Run `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test --all-features`.
```

---

## Prompt 3 — Implement `v0.2.0` UDP / ARP / ICMP + L7 & Secret Redaction

```text
Re-read AGENTS.md, SPEC.md, and ARCHITECTURE.md. Add the remaining v0.2.0 pure-Rust analyzers and security hardening:

1. Use `cargo add` to add `simple-dns` and `tls-parser` (verify pure-Rust, no C deps).
2. Implement:
   - `src/analysis/udp.rs` (fragment ratios, incomplete fragment groups bounded by 20,000 IDs, asymmetric bursts, opt-in `--udp-gaps`)
   - `src/analysis/l2.rs` (ARP IP->MAC conflict detection capped at 50,000 IPs / 8 MACs per IP, VLAN counts)
   - `src/analysis/icmp.rs` (Destination Unreachable, Fragmentation Needed, and ICMPv6 Neighbor Solicitation/Advertisement counters)
   - `src/analysis/l7/dns.rs` (`NXDOMAIN` spike, Shannon entropy check excluding `in-addr.arpa`/`ip6.arpa`, capped domain tracking)
   - `src/analysis/l7/tls.rs` (ClientHello SNI, TLS 1.0/1.1 legacy warnings, incomplete handshake count)
   - `src/analysis/l7/http.rs` (bounded header scan; redact `Authorization`, `Cookie`, and `Set-Cookie` values by default unless `--reveal-secrets`)
3. Route every untrusted packet-derived string through `sanitize_display()` (strip ANSI CSI & control bytes, cap length).
4. Add `PacketBuilder` tests covering DNS tunneling entropy, `in-addr.arpa` exclusion, ARP conflict, TLS 1.0 ClientHello, HTTP redaction on/off, and ANSI escape-sequence injection inside HTTP/DNS labels.
5. Run `fmt`, `clippy -D warnings`, and `test --all-features`.
```

---

## Prompt 4 — `v0.3.0` Resilience, `stdin`, `diff`, Demo GIF & Real Benchmarks

```text
Prepare `pcap-peek` for its first public showcase release (`v0.3.0`):

1. Add `stdin` support (`pcap-peek -`) streaming without loading the entire input into RAM.
2. Add subcommands: `pcap-peek diff <BASELINE> <INCIDENT>` (delta summary & new/resolved findings), `pcap-peek flow <ID>`, and `pcap-peek completions <SHELL>`.
3. Add a stress/robustness test feeding truncated slices and deterministic pseudo-random corrupt packets to verify zero panics.
4. Do NOT invent benchmark numbers. Give me exact `hyperfine` and `/usr/bin/time -v` commands to run locally on a large sanitized `.pcapng` so I can paste real numbers back into `README.md`.
5. Verify `assets/demo.tape` matches actual CLI flags so I can run `vhs assets/demo.tape` to generate `assets/demo.gif`.
6. Check release packaging readiness for `cargo-dist` and `git-cliff` (`cliff.toml`).
7. Run `fmt`, `clippy -D warnings`, and `test --all-features`.
```

---

## Prompt 5 — Issue Body Template for Copilot Coding Agent (GitHub.com)

When assigning a small, scoped `good first issue` directly to **Copilot Coding Agent** on GitHub.com, use this structure:

```markdown
### Goal
Add DHCPv4 Option 12 (hostname) summary counters to the protocol stats output.

### Scope
- Parse UDP ports 67/68 DHCPv4 packets safely without new external crates.
- Bound unique hostnames to `10_000` (append `"max_dhcp_hosts"` to `limits_hit`).
- Pass extracted hostname strings through `sanitize_display()` before rendering.
- Keep `schema_version: "1.0"` backward compatible (add optional field).

### Non-Goals
- Do not touch `src/analysis/tcp.rs`, `src/analysis/l7/tls.rs`, or `README.md` benchmarks.
- Do not commit binary `.pcap` files.

### Acceptance Criteria
- [ ] Synthetic `PacketBuilder` test verifies valid Option 12 extraction and truncated-option resilience.
- [ ] Control characters inside hostname are stripped.
- [ ] `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test --all-features` pass.
```

---

## Prompt 6 — Pre-Release Security & Quality Audit Prompt

Paste this before merging a milestone PR:

```text
Perform a read-only security, panic, and spec-compliance audit of the current diff/repo against AGENTS.md, SPEC.md, and SECURITY.md:
1. Flag any `unsafe`, `.unwrap()`, `.expect()`, or unchecked slice/index access on packet-derived data.
2. Flag any unbounded `HashMap`, `HashSet`, or `Vec` fed by untrusted capture input.
3. Check for ANSI/control-char injection paths in table/markdown rendering and missing redaction in HTTP/JSON outputs.
4. Check for integer overflow risks in TCP seq/ack math, timestamps, or byte totals.
5. Check whether any docs/README claims contradict actual implemented CLI flags or contain placeholder/fabricated benchmarks.
Report exact file:line citations sorted by severity. Do not modify files until I approve.
```

---

## Prompt 7 — Deterministic SARIF 2.1.0 Export

```text
Add `--format sarif` for default capture analysis without changing JSON `schema_version: "1.0"`, existing render formats, diff formats, or exit codes.

1. Convert report findings to valid SARIF 2.1.0 using existing dependencies only.
2. Keep rules and results deterministic, map severities to SARIF levels, and sanitize all packet-derived strings before serialization.
3. Emit a valid run with empty `rules` and `results` arrays when no findings exist.
4. Add tests for non-empty and empty findings plus sanitization, and update README.md, SPEC.md, and ARCHITECTURE.md.
5. Run `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test --all-features`.
```
