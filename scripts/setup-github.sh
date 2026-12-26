#!/usr/bin/env bash
set -euo pipefail

# Bootstraps GitHub repository metadata, topics, labels, and optional starter issues
# for https://github.com/Malpe7/pcap-peek using the GitHub CLI (`gh`).
#
# Usage:
#   ./scripts/setup-github.sh
#   ./scripts/setup-github.sh --create-issues   # Also creates v0.1.0 milestone & good first issues

REPO="${REPO:-Malpe7/pcap-peek}"
CREATE_ISSUES=false
if [[ "${1:-}" == "--create-issues" ]]; then
  CREATE_ISSUES=true
fi

command -v gh >/dev/null 2>&1 || {
  echo "Error: GitHub CLI (gh) is not installed." >&2
  exit 1
}

gh auth status >/dev/null 2>&1 || {
  echo "Error: Run 'gh auth login' first." >&2
  exit 1
}

echo "==> Checking repository: $REPO"
if ! gh repo view "$REPO" >/dev/null 2>&1; then
  echo "Repository $REPO does not exist yet."
  echo "Create it first with:"
  echo "  gh repo create $REPO --public --source=. --remote=origin --push"
  exit 1
fi

echo "==> Updating description, homepage, and topics..."
gh repo edit "$REPO" \
  --description "Zero-dependency Rust CLI for 1-second offline PCAP/PCAPNG triage before opening Wireshark." \
  --homepage "https://malpe.com.tr" \
  --enable-issues \
  --enable-discussions

for topic in pcap pcapng rust cli network-analysis wireshark tshark forensics ctf cybersecurity offline; do
  gh repo edit "$REPO" --add-topic "$topic" >/dev/null
done

echo "==> Creating/updating labels..."
create_label() {
  local name="$1" color="$2" desc="$3"
  gh label create "$name" --repo "$REPO" --color "$color" --description "$desc" --force >/dev/null
}

create_label "good first issue" "7057ff" "Well-scoped task ideal for new contributors"
create_label "help wanted"      "008672" "Community PRs welcomed"
create_label "area:tcp"         "1d76db" "TCP health state machine & sequence logic"
create_label "area:udp"         "0e8a16" "UDP, fragmentation & asymmetry checks"
create_label "area:l7"          "5319e7" "DNS, TLS, and HTTP analyzers"
create_label "area:cli"         "fbca04" "CLI flags, renderers, and exit codes"
create_label "area:docs"        "0075ca" "README, specs, and contributor guides"
create_label "security"         "b60205" "Redaction, sanitization, bounds, safety"
create_label "performance"      "d93f0b" "Streaming speed and RAM usage"
create_label "heuristic"        "c5def5" "Heuristic tuning and false-positive reports"

if [[ "$CREATE_ISSUES" == true ]]; then
  echo "==> Creating milestone v0.1.0 and starter community issues..."
  gh api "repos/$REPO/milestones" -f title="v0.1.0" -f description="Core streaming MVP, table/JSON outputs, PacketBuilder tests, CI green" >/dev/null 2>&1 || true

  gh issue create --repo "$REPO" \
    --title "feat(dhcp): summarize DHCPv4 Option 12 hostnames" \
    --label "enhancement,good first issue,help wanted,area:l7" \
    --body "Add a pure-Rust, bounds-checked DHCPv4 Option 12 hostname counter with sanitized display output and synthetic PacketBuilder tests. See SPEC.md and AGENTS.md." || true

  gh issue create --repo "$REPO" \
    --title "feat(icmp): add ICMPv6 Neighbor Discovery summary counters" \
    --label "enhancement,good first issue,help wanted,area:udp" \
    --body "Count ICMPv6 Neighbor Solicitation/Advertisement frames without new external crates. Include truncated-frame tests." || true

  gh issue create --repo "$REPO" \
    --title "feat(render): add SARIF exporter from JSON v1.0 schema" \
    --label "enhancement,help wanted,area:cli" \
    --body "Convert pcap-peek JSON schema_version 1.0 findings into SARIF 2.1.0 for GitHub Code Scanning / CI integrations." || true

  gh issue create --repo "$REPO" \
    --title "test: add synthetic stacked 802.1Q VLAN and IPv6 extension header cases" \
    --label "good first issue,help wanted" \
    --body "Add in-memory etherparse::PacketBuilder integration tests covering stacked VLAN tags and malformed headers (zero binary pcaps)." || true
fi

echo "==> Done! Manual toggles remaining in GitHub Settings -> Security:"
echo "    1. Enable Private Vulnerability Reporting (Security Advisories)"
echo "    2. Enable Dependabot alerts & security updates"
echo "    3. Enable Copilot Coding Agent / Code Review on this repo if desired"
