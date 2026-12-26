# GitHub Copilot Repository Instructions (`pcap-peek`)

`pcap-peek` is a **pure-Rust, zero-dependency, offline CLI** for 1-second PCAP/PCAPNG triage before opening Wireshark.
Always also consult `AGENTS.md`, `SPEC.md`, and `ARCHITECTURE.md` for full architectural context.

## Mandatory Language Rule
* Write **all** repository files, code comments, docstrings, commit messages, PR descriptions, and issue drafts in **English**.

## Non-Negotiable Engineering Rules
* Keep `#![forbid(unsafe_code)]` at the root of `src/lib.rs`.
* **Never** add C libraries, `libpcap`, Npcap, `pcap` crate, or external binary invocations (`tshark`, `tcpdump`, `zeek`) to the default build.
* **Never** use `.unwrap()`, `.expect()`, or unchecked slice indexing on untrusted packet bytes, lengths, offsets, or external headers. Count and skip malformed frames cleanly.
* **Always** bound memory for every map, set, queue, and `evidence_frames` vector (default caps in `ARCHITECTURE.md`) and surface saturation in `limits_hit`.
* **Always** sanitize packet-derived strings (DNS labels, TLS SNI, HTTP host/path, interface names) against ANSI/control-character injection before rendering.
* **Always** redact HTTP `Authorization`, `Cookie`, and `Set-Cookie` values unless `--reveal-secrets` is set.
* **Never** commit real `.pcap`/`.pcapng` files or secrets; synthesize tests in memory using `etherparse::PacketBuilder`.
* Mark heuristic detections with `heuristic: true` and generate safely quoted Wireshark/`tshark` filter pivots.
* Use `cargo add` (or check installed toolchain metadata) rather than guessing stale crate versions from memory.

## Required Verification Before Concluding
Run and confirm all three gates whenever code changes:
```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
```

## PR & Scope Discipline
* Keep changes tightly scoped to the issue/prompt; avoid drive-by refactors.
* Never fabricate benchmark figures or claim a check passed without running it.
* Preserve JSON `schema_version: "1.0"` backward compatibility unless explicitly bumping versions.
