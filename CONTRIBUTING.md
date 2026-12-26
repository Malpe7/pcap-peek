# Contributing to `pcap-peek`

Thank you for helping make `pcap-peek` faster, safer, and genuinely useful for network engineers, incident responders, and CTF players.

By participating in this project, you agree to abide by our [Code of Conduct](./CODE_OF_CONDUCT.md).

---

## Ways to Contribute

You do not need to write complex TCP state-machine code to make a meaningful impact:

* **Code & analyzers:** Implement protocols, heuristics, output formats, or CLI ergonomics.
* **Synthetic test cases:** Add deterministic `etherparse::PacketBuilder` tests covering tricky packets, VLAN stacks, IPv6, or malformed headers.
* **Documentation & examples:** Improve CLI recipes, filter pivots, and onboarding guides.
* **Benchmarks:** Share reproducible `hyperfine` and Peak RSS results (with CPU/OS/file size details).
* **Bug reports & triage:** Report crashes, misclassified heuristics, or misleading filter commands using our issue forms.

Browse beginner-friendly issues labeled [`good first issue`](https://github.com/Malpe7/pcap-peek/labels/good%20first%20issue).

---

## Prerequisites & Local Setup

* **Rust stable toolchain** via [`rustup`](https://rustup.rs/) (with `rustfmt` and `clippy`)
* **Optional helpful tools:**
  * `cargo-nextest` for faster test execution
  * [`hyperfine`](https://github.com/sharkdp/hyperfine) for benchmarking
  * [`vhs`](https://github.com/charmbracelet/vhs) for regenerating `assets/demo.gif` from `assets/demo.tape`
  * [`git-cliff`](https://github.com/orhun/git-cliff) for changelog generation

```bash
git clone https://github.com/Malpe7/pcap-peek.git
cd pcap-peek
rustup component add rustfmt clippy
cargo test --all-features
```

---

## Non-Negotiable Engineering Rules

Read [`AGENTS.md`](./AGENTS.md), [`SPEC.md`](./SPEC.md), and [`ARCHITECTURE.md`](./ARCHITECTURE.md) before opening non-trivial PRs. In short:

1. **Pure safe Rust:** `#![forbid(unsafe_code)]` stays at the crate root. No `libpcap`, Npcap, `tshark`, or C dependencies on the default feature path.
2. **Zero-panic on untrusted bytes:** Never call `.unwrap()` or `.expect()` on packet bytes, lengths, offsets, or external headers. Malformed packets must be counted and skipped cleanly.
3. **Bounded memory:** Any new map, set, queue, or evidence list must enforce an upper limit and report saturation via `limits_hit`.
4. **Sanitize untrusted strings:** Strip ANSI escape sequences and C0/C1 control characters from DNS names, TLS SNI, HTTP fields, or any packet-derived text before printing.
5. **Mask secrets by default:** Plaintext credentials, authorization tokens, and cookies must be redacted unless `--reveal-secrets` is set.
6. **Zero real captures in git:** Never commit `.pcap`, `.pcapng`, `.cap`, or third-party traffic dumps. Always generate tiny synthetic captures in memory using `etherparse::PacketBuilder`.
7. **English-only repository:** Keep code, comments, commit messages, documentation, issues, and PR descriptions in English.
8. **Honest heuristics:** Flag heuristic findings with `heuristic: true` and provide accurate Wireshark/`tshark` verification filters.

---

## Repository Map

| Path | Responsibility |
| :--- | :--- |
| `src/lib.rs` | `#![forbid(unsafe_code)]`, public `analyze()` API |
| `src/main.rs` | Thin CLI entrypoint and exit-code dispatch |
| `src/cli.rs` | `clap` argument definitions and validation |
| `src/reader/` | `pcap-parser` streaming loop + `etherparse` normalization |
| `src/analysis/` | Bounded analyzers (`stats`, `tcp`, `udp`, `l2`, `l7/`) |
| `src/findings.rs` | `Finding` schema, redaction, sanitization, filter builders |
| `src/render/` | `table`, `json`, `markdown` (and future `diff`) renderers |
| `tests/` | Integration tests built with `etherparse::PacketBuilder` |

---

## Development Workflow

1. **Open or claim an issue** before starting large features so work does not collide.
2. **Create a focused branch:**
   * `feat/<short-name>` — new analyzer, flag, or renderer
   * `fix/<short-name>` — bug or panic fix
   * `docs/<short-name>` — README, specs, examples
   * `perf/<short-name>` — measurable speed or memory improvement
   * `test/<short-name>` — synthetic test coverage
   * `chore/<short-name>` — CI, tooling, dependency updates
3. **Keep PRs small and single-purpose.** Avoid mixing formatting cleanups with behavioral changes.
4. **Use [Conventional Commits](https://www.conventionalcommits.org/)** so `git-cliff` can generate changelogs automatically:
   * `feat(tcp): detect repeated zero-window advertisements`
   * `fix(dns): handle truncated compression pointers without panic`
   * `docs(readme): add stdin pipeline example`
   * `test(arp): cover conflicting MAC replies for same IPv4`

---

## Local Quality Gates

Run all three checks before pushing — CI enforces them across Linux, macOS, and Windows:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
```

For analyzer changes, check git status to ensure no unredacted sample captures were staged:

```bash
git status
```

---

## Writing Synthetic Packet Tests

Prefer minimal in-memory packets built with `etherparse::PacketBuilder` rather than binary fixture files:

* Cover at least **one happy path** (clean handshake / valid DNS query)
* Cover at least **one anomaly path** (retransmission, SYN scan, conflicting ARP, high-entropy DNS label)
* Cover at least **one malformed / truncated input** (must return an updated `malformed_packets` counter, never panic)

---

## Good First Contribution Ideas

* Add DHCPv4 hostname (`Option 12`) summary counters
* Add ICMPv6 Neighbor Discovery summary counters
* Implement a SARIF exporter derived from `schema_version: "1.0"` JSON output
* Expand synthetic edge-case tests (stacked 802.1Q VLAN tags, IPv6 extension headers, truncated PCAPNG blocks)
* Improve Wireshark/`tshark` filter accuracy notes

---

## Using AI Coding Assistants (Including GitHub Copilot)

AI-assisted PRs are welcome **if you review, understand, and verify every line** before submitting:

* Repository instructions live in [`AGENTS.md`](./AGENTS.md) and [`.github/copilot-instructions.md`](./.github/copilot-instructions.md).
* Never submit unverified code, fabricated benchmark numbers, or speculative APIs.
* Disclose large AI-generated sections briefly in the PR description if helpful for reviewers.

---

## Security & Licensing

* **Security issues:** Do **not** open a public issue. Follow [`SECURITY.md`](./SECURITY.md) to report vulnerabilities privately.
* **License:** `pcap-peek` is dual-licensed under `MIT OR Apache-2.0`. By submitting a pull request, you agree that your contribution is licensed under the same terms (without any additional terms or conditions).
