---
applyTo: "**/*.rs"
---

# Rust Conventions for `pcap-peek`

* Enforce `#![forbid(unsafe_code)]` in `src/lib.rs`.
* Avoid storing borrowed packet slices (`&[u8]`) across loop iterations; extract compact owned summaries immediately.
* Use `wrapping_sub` cast to `i32` for TCP 32-bit sequence-number comparisons (`seq_cmp`).
* Use `saturating_add` / `saturating_sub` for counters, byte totals, and timestamp arithmetic.
* Prefer explicit `Option`/`Result` handling with `thiserror` error enums in `src/error.rs` and `anyhow` only at CLI boundaries.
* Keep `src/main.rs` thin; place testable logic inside `src/lib.rs` modules.
* Do not call `println!`/`eprintln!` directly inside analyzers — return structured `Report` / `Finding` values so renderers stay decoupled.
* Write concise doc comments for public structs, functions, and heuristic thresholds.
