# Security Policy

Because `pcap-peek` parses **untrusted, potentially adversarial network capture files**, parser robustness and safe output handling are first-class security requirements.

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `main` (pre-release / active development) | Yes |
| `0.3.x` (including `0.3.1`) | Yes |
| `< 0.3.x` | No |

## Reporting a Vulnerability

**Please do not open a public GitHub issue for security vulnerabilities.**

Report privately using **GitHub Private Vulnerability Reporting**:

* <https://github.com/Malpe7/pcap-peek/security/advisories/new>

*(If Private Vulnerability Reporting is temporarily unavailable on the repository, contact `@Malpe7` privately via links on <https://github.com/Malpe7> before posting any public details.)*

### What to Include

* `pcap-peek` version or commit SHA, OS, and CPU architecture
* Vulnerability class (panic/DoS, unbounded memory/OOM, terminal escape injection, secret-redaction bypass, filter-escaping bug, etc.)
* Minimal **sanitized or synthetic** reproduction steps (for example, an `etherparse::PacketBuilder` test snippet or small hex dump — never send private network captures containing real credentials)
* Expected vs. actual behavior

### Response Targets

`pcap-peek` is maintained on a best-effort open-source basis. Typical targets are:

* **Acknowledgment:** within 72 hours
* **Triage / severity assessment:** within 7 days
* **Fix & disclosure coordination:** as fast as practical after a verified reproduction

## Threat Model & In-Scope Issues

Please report any issue where a crafted `.pcap` or `.pcapng` file can cause:

1. **Process crash / panic** (including integer overflow/underflow, out-of-bounds slicing, or infinite loops)
2. **Memory exhaustion / algorithmic complexity DoS** bypassing `--max-flows` or bounded evidence limits
3. **Terminal escape-sequence injection** via unescaped DNS labels, TLS SNI values, HTTP headers/paths, or interface names
4. **Secret-redaction bypass** leaking HTTP `Authorization`, `Cookie`, or `Set-Cookie` values when `--reveal-secrets` is **not** set
5. **Command/filter escaping bugs** in generated `tshark` / Wireshark pivot strings

## Security Design Guarantees

* `#![forbid(unsafe_code)]` enforced at the crate root
* Offline-only execution (no outbound network calls, no telemetry, no shelling out to `tshark` or external binaries)
* Default bounded-state limits with transparent `limits_hit` reporting
* Control-character sanitization on untrusted packet-derived strings
* Default credential redaction in HTTP findings
