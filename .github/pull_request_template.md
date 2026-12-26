## Summary

<!-- Briefly explain what this PR changes and why. -->

Closes #

## Type of Change

- [ ] `feat` — new analyzer, flag, or renderer
- [ ] `fix` — bug, panic, or heuristic accuracy fix
- [ ] `perf` — performance or memory improvement (include before/after notes)
- [ ] `security` — hardening, redaction, or escaping fix
- [ ] `docs` — README, specs, or contributor guides
- [ ] `test` — synthetic `PacketBuilder` coverage
- [ ] `chore` / `ci` — tooling, workflow, or dependency updates

## Verification

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --all-targets --all-features -- -D warnings`
- [ ] `cargo test --all-features`

## Safety & Repository Checklist

- [ ] No `unsafe` code introduced (`#![forbid(unsafe_code)]` preserved)
- [ ] No `.unwrap()`, `.expect()`, or unchecked slicing on untrusted packet bytes
- [ ] All new maps/sets/evidence lists are bounded (and report `limits_hit` when capped)
- [ ] Untrusted packet strings pass through `sanitize_display()`
- [ ] Plaintext HTTP credentials remain redacted by default
- [ ] No real `.pcap`/`.pcapng` files or secrets added (tests use `etherparse::PacketBuilder`)
- [ ] Heuristic findings set `heuristic: true` and provide valid filter pivots
- [ ] Docs/comments/code are in English and `SPEC.md` remains accurate

## Notes for Reviewers

<!-- Optional: trade-offs, heuristic thresholds, or AI-assisted sections worth extra review. -->
