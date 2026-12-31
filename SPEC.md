# Functional Specification (`pcap-peek`)

**Canonical Repository:** `https://github.com/Malpe7/pcap-peek`  
**Language:** English  
**License:** `MIT OR Apache-2.0`  
**Primary Platforms:** Linux, macOS, Windows (pure Rust, zero external libs)

---

## 1. CLI Interface

### Default Command

```text
pcap-peek [OPTIONS] <INPUT>
```

* `<INPUT>`: Path to `.pcap` or `.pcapng` file, or `-` to stream from standard input without buffering the full capture.

| Flag | Phase | Default | Behavior |
| :--- | :---: | :--- | :--- |
| `--format <table\|json\|md\|sarif>` | `v0.1` (`md` `v0.2`; `sarif` `v0.3.1+`) | `table` | Selects output renderer; SARIF is available for default capture analysis, while `diff` supports table, JSON, or Markdown |
| `-o, --output <FILE>` | `v0.1` | stdout | Writes report to `<FILE>` (disables ANSI colors) |
| `--show-filters` | `v0.2` | `false` | Shows Wireshark & `tshark` filter pivots per finding |
| `--top <N>` | `v0.1` | `10` | Max rows for top talkers, flows, and domains |
| `--only <LIST>` | `v0.2` | all | Comma-separated modules: `tcp,udp,dns,http,tls,arp,icmp` |
| `--filter-ip <IP>` | `v0.2` | none | Only include packets where src or dst equals `<IP>` |
| `--max-flows <N>` | `v0.1` | `200000` | Upper bound for bidirectional flow tracking |
| `--tcp-isn` | `v0.2` | `false` | Include raw initial TCP SYN sequence number per flow |
| `--udp-gaps` | `v0.2` | `false` | Enable heuristic small-counter UDP gap detection |
| `--reveal-secrets` | `v0.2` | `false` | Disable default masking of HTTP auth/cookie tokens |
| `--strict` | `v0.2` | `false` | Return exit code `1` when any `HIGH` finding exists |
| `--no-color` | `v0.1` | auto | Suppress ANSI colors (also respects `NO_COLOR` & non-TTY) |
| `-v, --verbose` | `v0.1` | `false` | Emit diagnostic summary of skipped malformed frames |

### Subcommands (`v0.3.0`)

* `pcap-peek diff <BASELINE> <INCIDENT>` — Show signed packet/byte/error/duration/finding deltas and new/resolved findings. At most one input may be `-` for stdin.
* `pcap-peek flow <ID> [INPUT]` — Print a single one-based flow row as JSON; `INPUT` defaults to `-` (stdin).
* `pcap-peek completions <SHELL>` — Generate shell completions via `clap_complete` for `bash`, `elvish`, `fish`, `powershell`, or `zsh`.

### Exit Codes

| Code | Meaning |
| :---: | :--- |
| `0` | Success (or `--strict` enabled with zero `HIGH` findings) |
| `1` | `--strict` enabled and at least one `HIGH` finding emitted |
| `2` | Invalid CLI arguments or conflicting flags |
| `3` | File I/O failure or unrecognized capture header |

`flow` returns `2` when the requested flow ID is not present. Supplying no command and no `<INPUT>` also returns `2`.

---

## 2. Locked JSON Output Schema (`schema_version: "1.0"`)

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
    "total_packets": 0,
    "malformed_packets": 0,
    "truncated_packets": 0,
    "duration_secs": 0.0,
    "total_bytes": 0,
    "avg_packet_bytes": 0.0,
    "packets_per_sec": 0.0,
    "megabits_per_sec": 0.0
  },
  "icmp": {
    "destination_unreachable": 1,
    "fragmentation_needed": 1,
    "icmpv6_neighbor_solicitation": 1,
    "icmpv6_neighbor_advertisement": 1
  },
  "udp": {
    "packets": 4,
    "fragmented_packets": 1,
    "fragment_ratio_percent": 25.0
  },
  "dhcp": {
    "packets": 2,
    "hostnames": [
      { "hostname": "workstation-7", "packets": 1 }
    ]
  },
  "protocols": [
    { "name": "TCP", "layer": "L4", "packets": 0, "bytes": 0, "percent_packets": 0.0 }
  ],
  "top_talkers": [
    { "ip": "192.168.1.10", "packets": 0, "bytes": 0 }
  ],
  "top_flows": [
    {
      "id": 1,
      "endpoint_a": "10.0.0.8:51244",
      "endpoint_b": "10.0.0.22:443",
      "protocol": "TCP",
      "packets": 0,
      "bytes": 0,
      "syn_count": 0,
      "fin_count": 0,
      "rst_count": 0,
      "initial_syn_seq": null,
      "handshake_rtt_ms": null,
      "tls_sni": "www.example.test"
    }
  ],
  "findings": [
    {
      "id": "TCP_SYN_SCAN",
      "severity": "HIGH",
      "category": "tcp",
      "summary": "Human-readable single-line sanitized description",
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

### Enum Values
* `file.format`: `"pcap" | "pcapng" | "unknown"`
* `findings[].severity`: `"INFO" | "LOW" | "MEDIUM" | "HIGH"`
* `findings[].category`: `"tcp" | "udp" | "l2" | "l3" | "dns" | "http" | "tls"`

### Schema Compatibility Rule
Within `1.0`, fields may be **added** in minor versions only when optional or non-breaking; renaming or removing fields requires bumping `schema_version` to `"2.0"`.

`top_flows[].handshake_rtt_ms` is an optional TCP metric, populated after observing a complete `SYN -> SYN-ACK -> ACK` handshake. It approximates the `SYN` to `SYN-ACK` elapsed time in milliseconds and is `null` when the handshake is incomplete or timestamps are unavailable.
`top_flows[].tls_sni`, `icmp`, and `udp` are additive fields. The optional `tls_sni` field is omitted when no SNI was captured; the `icmp` and `udp` objects are omitted when all their counters are zero. The optional ICMPv6 Neighbor Discovery counters are `icmp.icmpv6_neighbor_solicitation` and `icmp.icmpv6_neighbor_advertisement`; each counter is omitted when zero.
The optional `dhcp` object is omitted when no DHCPv4 packets are observed. It counts packets on UDP ports 67/68 and includes sanitized DHCP Option 12 hostname counts, with at most 10,000 unique hostnames; saturation is reported as `"max_dhcp_hosts"` in `limits_hit`.

### SARIF 2.1.0 Output (`v0.3.1+`)
`--format sarif` renders the current report's findings as a SARIF 2.1.0 document without changing the JSON schema or existing output formats. Findings are deterministically ordered, severity maps to SARIF `error`/`warning`/`note`, sanitized summaries and filter pivots are included as result properties, and a valid run with empty `results` is emitted when no findings exist. `diff --format` remains limited to `table`, `json`, and `md`.

---

## 3. Finding Catalog & Default Heuristic Thresholds (`v0.2.0`)

Thresholds are conservative triage defaults and should live as named constants in `src/findings.rs` (or analyzer modules) so they remain easy to audit and later expose via config:

| Finding ID | Default Severity | Trigger (Heuristic) |
| :--- | :---: | :--- |
| `TCP_SYN_SCAN` | `HIGH` | Source sends `>= 25` unanswered `SYN` packets across distinct dst ports or hosts |
| `TCP_RST_BURST` | `MEDIUM` | Flow/host observes `>= 10` `RST` packets |
| `TCP_RETRANS` | `MEDIUM` | Repeated TCP seq range; `HIGH` if `>= 15%` of flow segments and `>= 10` frames |
| `TCP_OUT_OF_ORDER` | `LOW` | Segments below expected `next_seq` not classified as retransmission (`>= 5`) |
| `TCP_DUP_ACK` | `LOW` | `>= 3` duplicate ACKs in sequence without payload advancement |
| `TCP_ZERO_WINDOW` | `MEDIUM` | Repeated `window == 0` advertisements (excluding normal final teardown) |
| `UDP_ASYMMETRIC_FLOOD` | `MEDIUM` | Unidirectional UDP burst (`>= 200` pkts, negligible reverse traffic) |
| `UDP_FRAG_INCOMPLETE` | `LOW` | Fragmented IP datagrams lacking final assembly markers |
| `UDP_SEQ_GAP` | `LOW` | Opt-in (`--udp-gaps`): heuristic gaps in small monotonic payload counters |
| `ARP_CONFLICT` | `HIGH` | Same IPv4 claimed by `>= 2` distinct non-broadcast MAC addresses |
| `ICMP_MTU_OR_UNREACH` | `LOW` | Elevated `Destination Unreachable` or `Fragmentation Needed` counts |
| `DNS_NXDOMAIN_SPIKE` | `MEDIUM` | `>= 20` `NXDOMAIN` responses or `>= 30%` rate above min query count |
| `DNS_HIGH_ENTROPY` | `MEDIUM` | Subdomain label length `>= 20` and Shannon entropy `>= 3.8` (`>= 5` queries) |
| `TLS_LEGACY_VERSION` | `LOW` | ClientHello negotiating/advertising TLS 1.0 or 1.1 |
| `TLS_INCOMPLETE_HS` | `INFO` | ClientHello observed without matching ServerHello within capture |
| `HTTP_BASIC_AUTH` | `LOW` | Plaintext `Authorization:` header (masked unless `--reveal-secrets`) |
| `HTTP_COOKIE_CLEARTEXT` | `INFO` | Plaintext `Cookie:` / `Set-Cookie:` (masked unless `--reveal-secrets`) |

---

## 4. Security, Redaction & Sanitization Rules

1. **Default redaction:** Replace values after `Authorization: Basic`, `Authorization: Bearer`, `Cookie:`, and `Set-Cookie:` with `********` (keeping scheme prefix only if helpful, e.g., `Basic ********`).
2. **Terminal escape defense:** Strip ASCII `0x00–0x1F` (except safe spacing converted to single space) and `0x7F–0x9F` (plus ANSI CSI sequences) from packet-derived display strings before emitting to `table` or `md` output. JSON escaping is handled by `serde_json`.
3. **Filter-command quoting:** Safely quote file paths containing spaces/metacharacters when rendering `tshark_cmd` hints (never execute them).
4. **No secret leakage in tests/logs:** Even unit tests use synthetic placeholder values like `Basic dGVzdDp0ZXN0` and `.example.test` domains.

---

## 5. Acceptance Criteria

### `v0.1.0` Done When
* Reads both valid `.pcap` and `.pcapng` files (endianness-safe, streaming)
* Handles truncated/corrupt byte buffers without panicking (`malformed_packets` incremented)
* Produces accurate summary, protocol breakdown, top talkers, and canonical bidirectional flows
* Supports `table` and `json` (`schema_version: "1.0"`), `-o`, `--top`, `--max-flows`, `--no-color`, `NO_COLOR`
* Passes `fmt`, `clippy -D warnings`, and `test` on Linux, macOS, and Windows CI
* Uses `#![forbid(unsafe_code)]` and zero binary `.pcap` files in git

### `v0.2.0` Done When
* All analyzers listed above work with bounded state and `limits_hit` reporting
* Every finding emits bounded `evidence_frames` (`<= 20`), `total_evidence_count`, `wireshark_filter`, `tshark_cmd`, and `heuristic` flag
* `--show-filters`, `--format md`, `--only`, `--filter-ip`, `--tcp-isn`, `--udp-gaps`, `--reveal-secrets`, and `--strict` behave exactly per this spec
* Secret-redaction and ANSI-escaping unit tests pass

### `v0.3.0` Done When
* File and stdin inputs share the bounded streaming reader; neither mode reads the entire capture into memory.
* `diff`, `flow`, and `completions` subcommands return the documented output and exit statuses.
* Stress tests exercise truncated slices and deterministic corrupt frames without panics.
