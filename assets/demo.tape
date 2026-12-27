# Charmbracelet VHS script for the pcap-peek v0.3.0 terminal demo.
# From the repository root, build the release binary and place a sanitized
# demo capture at local-captures/demo.pcap (gitignored), then run:
#   vhs assets/demo.tape

Output assets/demo.gif

Set Shell "bash"
Set FontSize 14
Set Width 1120
Set Height 640
Set Padding 18
Set Theme "Catppuccin Mocha"
Set TypingSpeed 25ms

Type "./target/release/pcap-peek ./local-captures/demo.pcap --show-filters --top 5 --no-color | python3 scripts/redact-demo-output.py | sed -n '1,28p;/Findings:/,+3p'"
Enter
Sleep 5s

Type "./target/release/pcap-peek ./local-captures/demo.pcap --format json --top 5 --no-color | python3 scripts/redact-demo-output.py | sed -n '1,24p'"
Enter
Sleep 4s
