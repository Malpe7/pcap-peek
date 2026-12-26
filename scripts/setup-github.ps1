param(
    [string]$Repo = "Malpe7/pcap-peek",
    [switch]$CreateIssues
)

$ErrorActionPreference = "Stop"

if (-not (Get-Command gh -ErrorAction SilentlyContinue)) {
    Write-Error "GitHub CLI (gh) is not installed."
}

gh auth status | Out-Null

Write-Host "==> Checking repository: $Repo"
gh repo view $Repo | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Host "Repository $Repo does not exist yet. Create it with:"
    Write-Host "  gh repo create $Repo --public --source=. --remote=origin --push"
    exit 1
}

Write-Host "==> Updating description, homepage, and topics..."
gh repo edit $Repo `
    --description "Zero-dependency Rust CLI for 1-second offline PCAP/PCAPNG triage before opening Wireshark." `
    --homepage "https://malpe.com.tr" `
    --enable-issues `
    --enable-discussions

$topics = @("pcap", "pcapng", "rust", "cli", "network-analysis", "wireshark", "tshark", "forensics", "ctf", "cybersecurity", "offline")
foreach ($topic in $topics) {
    gh repo edit $Repo --add-topic $topic | Out-Null
}

Write-Host "==> Creating/updating labels..."
$labels = @(
    @("good first issue", "7057ff", "Well-scoped task ideal for new contributors"),
    @("help wanted",      "008672", "Community PRs welcomed"),
    @("area:tcp",         "1d76db", "TCP health state machine & sequence logic"),
    @("area:udp",         "0e8a16", "UDP, fragmentation & asymmetry checks"),
    @("area:l7",          "5319e7", "DNS, TLS, and HTTP analyzers"),
    @("area:cli",         "fbca04", "CLI flags, renderers, and exit codes"),
    @("area:docs",        "0075ca", "README, specs, and contributor guides"),
    @("security",         "b60205", "Redaction, sanitization, bounds, safety"),
    @("performance",      "d93f0b", "Streaming speed and RAM usage"),
    @("heuristic",        "c5def5", "Heuristic tuning and false-positive reports")
)

foreach ($l in $labels) {
    gh label create $l[0] --repo $Repo --color $l[1] --description $l[2] --force | Out-Null
}

if ($CreateIssues) {
    Write-Host "==> Creating milestone v0.1.0 and starter community issues..."
    gh api "repos/$Repo/milestones" -f title="v0.1.0" -f description="Core streaming MVP, table/JSON outputs, PacketBuilder tests, CI green" | Out-Null
    gh issue create --repo $Repo `
        --title "feat(dhcp): summarize DHCPv4 Option 12 hostnames" `
        --label "enhancement,good first issue,help wanted,area:l7" `
        --body "Add a pure-Rust, bounds-checked DHCPv4 Option 12 hostname counter with sanitized display output and synthetic PacketBuilder tests. See SPEC.md and AGENTS.md." | Out-Null
    gh issue create --repo $Repo `
        --title "feat(icmp): add ICMPv6 Neighbor Discovery summary counters" `
        --label "enhancement,good first issue,help wanted,area:udp" `
        --body "Count ICMPv6 Neighbor Solicitation/Advertisement frames without new external crates. Include truncated-frame tests." | Out-Null
    gh issue create --repo $Repo `
        --title "feat(render): add SARIF exporter from JSON v1.0 schema" `
        --label "enhancement,help wanted,area:cli" `
        --body "Convert pcap-peek JSON schema_version 1.0 findings into SARIF 2.1.0 for GitHub Code Scanning / CI integrations." | Out-Null
    gh issue create --repo $Repo `
        --title "test: add synthetic stacked 802.1Q VLAN and IPv6 extension header cases" `
        --label "good first issue,help wanted" `
        --body "Add in-memory etherparse::PacketBuilder integration tests covering stacked VLAN tags and malformed headers (zero binary pcaps)." | Out-Null
}

Write-Host "==> Done! Remember to enable Private Vulnerability Reporting and Dependabot in GitHub Settings -> Security."
