# Charmbracelet VHS script for the pcap-peek v0.3.0 terminal demo.
# From the repository root, build the release binary and place a sanitized
# demo capture at local-captures/demo.pcapng (gitignored), then run:
#   vhs assets/demo.tape

Output assets/demo.gif

Set Shell "bash"
Set FontSize 14
Set Width 1120
Set Height 640
Set Padding 18
Set Theme "Catppuccin Mocha"
Set TypingSpeed 40ms

Type "./target/release/pcap-peek ./local-captures/demo.pcapng --show-filters"
Sleep 400ms
Enter
Sleep 4500ms

Type "./target/release/pcap-peek ./local-captures/demo.pcapng --format json | head -n 22"
Sleep 400ms
Enter
Sleep 3500ms
