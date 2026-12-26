# AGENTS.md — Repository Engineering Contract

> Applies to **all coding agents and humans**: GitHub Copilot Coding Agent, VS Code Copilot Agent Mode, Copilot CLI, Claude Code, Qwen, Codex, and human contributors.

## Mission

`pcap-peek` is a **zero-dependency, offline, pure-Rust CLI** for 1-second PCAP/PCAPNG triage before opening Wireshark.

## Hard Non-Goals (v0.1.0 – v0.3.0)

* **No live packet capture** on the default feature path (do not link `libpcap` or Npcap).
* **No shelling out** to `tshark`, `tcpdump`, `zeek`, or any external binary.
* **No TLS decryption** or outbound network requests / telemetry.
* **No real `.pcap` / `.pcapng` fixture files** committed to git.
* **No non-English repository text** (code, comments, docs, commits, PRs, issues must all be English).

## Core Invariants (Never Break)

1. **`#![forbid(unsafe_code)]`** at the top of `src/lib.rs`.
2. **Zero-panic on untrusted input:** Never use `.unwrap()`, `.expect()`, or unchecked slice indexing on packet bytes, lengths, offsets, or external headers. Count and skip malformed frames cleanly.
3. **Bounded memory:** Enforce upper limits on flow tables (`--max-flows`), DNS domain sets, and `evidence_frames` (max 20 stored per finding, plus `total_evidence_count`). Record saturation in `limits_hit`.
4. **Sanitize untrusted strings:** Strip C0/C1 control characters and ANSI escape sequences from packet-derived strings (DNS labels, TLS SNI, HTTP host/path, interface names) before rendering.
5. **Redact secrets by default:** Mask HTTP `Authorization`, `Cookie`, and `Set-Cookie` tokens unless `--reveal-secrets` is passed explicitly.
6. **Heuristic honesty:** Mark heuristic findings with `heuristic: true` and emit accurate Wireshark/`tshark` filter pivots so users can verify raw frames.
7. **Library-first structure:** Keep business logic inside `src/lib.rs` and submodules; keep `src/main.rs` as a thin CLI + exit-code wrapper.
8. **Synthetic tests only:** Generate test packets in memory via `etherparse::PacketBuilder`.

## Preferred Pure-Rust Stack

Use `cargo add` to resolve current compatible versions rather than guessing stale versions from memory:

* PCAP/PCAPNG streaming: `pcap-parser`
* L2–L4 slicing & test generation: `etherparse` (`LaxSlicedPacket` + `PacketBuilder`)
* L7 parsing: `tls-parser`, `simple-dns`, plus small bounds-checked HTTP/ARP parsers
* CLI & formatting: `clap` (derive), `clap_complete` (v0.3+), `comfy-table`, `serde`, `serde_json`, `anyhow`, `thiserror`
* Future optional TUI (v0.4+ behind feature flag): `ratatui`, `crossterm`

## Verification Commands (Mandatory Before Finishing)

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
```

Never claim tests or builds passed unless you actually ran them and inspected the output. Never fabricate benchmark figures or citations.

## Git & PR Discipline

* Use focused branches (`feat/`, `fix/`, `docs/`, `perf/`, `test/`, `chore/`) and Conventional Commits.
* Keep diffs strictly scoped to the task; do not refactor unrelated files.
* Update `SPEC.md` or `README.md` only when public CLI behavior or schemas intentionally change.
