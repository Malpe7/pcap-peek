# Charmbracelet VHS script for pcap-peek hero terminal demo.
# Prerequisites: install `vhs`, build `pcap-peek` in release mode,
# and place a SYNTHETIC demo capture at `local-captures/demo.pcapng` (gitignored!).
# Run: vhs assets/demo.tape

Output assets/demo.gif

Set Shell "bash"
Set FontSize 14
Set Width 1120
Set Height 640
Set Padding 18
Set Theme "Catppuccin Mocha"
Set TypingSpeed 40ms

Type "pcap-peek local-captures/demo.pcapng --show-filters"
Sleep 400ms
Enter
Sleep 4500ms

Type "pcap-peek local-captures/demo.pcapng --format json | head -n 22"
Sleep 400ms
Enter
Sleep 3500ms
