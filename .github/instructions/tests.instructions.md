---
applyTo: "tests/**/*.rs"
---

# Test Conventions for `pcap-peek`

* Build deterministic synthetic packets in memory using `etherparse::PacketBuilder` — never load binary `.pcap` fixtures from git.
* Use reserved documentation ranges/domains (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `10.0.0.0/8`, `.example.test`).
* For every analyzer, include: (1) normal traffic test, (2) anomaly/threshold test, and (3) truncated/malformed input test asserting zero panic.
* Verify ANSI escape stripping and secret redaction explicitly for any HTTP, DNS, TLS, or display-formatting feature.
