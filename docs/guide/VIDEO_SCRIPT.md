# SYSWATCH — YouTube Video Script & Storyboard

A ready-to-record walkthrough: **Download -> Verify -> Install -> Use**. You record and upload;
this is the script, the on-screen actions, and the spoken narration. Target length ~5-6 minutes.

> Honesty note for the voiceover: call it "post-quantum **ready**" and "quantum-**resistant**,"
> never "quantum-proof" or "unbreakable." Say "preview / unsigned build" while that is true.

---

## Scene 0 — Intro (0:00-0:30)
**On screen:** SYSWATCH dashboard idle, charts moving.
**Narration:** "SYSWATCH is a local-first endpoint security monitor. It runs on one computer,
turns raw system signals into a clear picture of what's happening, and shows it on a private
dashboard that only that computer can reach. Nothing is sent to the cloud. In this video:
download, verify, install, and use it."

## Scene 1 — Download (0:30-1:15)
**On screen:** Browser on the GitHub Releases page; cursor hovers the Windows `.exe`, macOS `.pkg`, Linux `.deb`.
**Narration:** "Grab the build for your OS from the Releases page. These preview builds aren't
code-signed yet, so your browser and OS will warn you. That's expected — which is exactly why the
next step matters."

## Scene 2 — Verify the checksum (1:15-2:10)  *(the most important scene)*
**On screen:** Terminal / PowerShell.
- Windows: `Get-FileHash .\SYSWATCH-Setup-x64.exe -Algorithm SHA256`
- Show the `SHA256SUMS.txt` from the release side by side; highlight the matching line.
**Narration:** "Before installing anything unsigned, check the fingerprint. Run the hash command,
open the published checksums file, and confirm they match character-for-character. If they don't
match, stop — delete the file. This one habit protects you more than any label on the download page."

## Scene 3 — Install (2:10-3:10)
**On screen (Windows):** double-click installer -> SmartScreen -> "More info" -> "Run anyway" -> UAC "Yes".
**Narration:** "On Windows you'll see a SmartScreen warning because the build is unsigned. Only
continue because you just verified the checksum. Click More info, Run anyway, then Yes. It installs
a background service that runs under a low-privilege account — not as administrator — and starts
automatically."
**On screen (brief):** macOS `sudo installer -pkg ...`; Linux `sudo apt install ./syswatch_*.deb`.

## Scene 4 — The dashboard (3:10-4:10)
**On screen:** Browser -> `http://127.0.0.1:8080`. Pan across: CPU/memory/disk, network, ports,
firewall/SSH posture, process lineage, "Active Causal Attack Chains."
**Narration:** "Open localhost port 8080 on the same machine. Live system health, your network
and listening ports, firewall and SSH posture, the process tree, and — the interesting part —
detected attack chains, where SYSWATCH correlates individual signals into an attack stage like
'reverse shell' or 'persistence.'"
**On screen:** run `syswatch demo` (or feed a signal) to make a chain light up.

## Scene 5 — Encryption & post-quantum (4:10-5:00)
**On screen:** terminal: `syswatch crypto keys create` then `syswatch crypto selftest` (show the PASS lines).
**Narration:** "SYSWATCH can encrypt its stored evidence with AES-256-GCM, and its keys use
post-quantum-ready exchange — the NIST ML-KEM and ML-DSA algorithms — so data captured today
stays protected against tomorrow's quantum computers. To be clear: that's quantum-*resistant*,
not quantum-proof. No honest tool claims proof."

## Scene 6 — Uninstall & wrap (5:00-5:40)
**On screen:** Windows Settings -> Apps -> SYSWATCH -> Uninstall (mention macOS/Linux one-liners).
**Narration:** "Removing it is one step, and your collected evidence is preserved unless you
explicitly purge. SYSWATCH is open source — link in the description. Verify your downloads, keep
it least-privilege, and you've got a clear window into your own machine. Thanks for watching."

---

## YouTube description (paste-ready)

```
SYSWATCH is a local-first, open-source endpoint security monitor: least-privilege, read-only,
with authenticated encryption (AES-256-GCM) and post-quantum-ready key exchange (ML-KEM-768 + X25519).

In this video: download, verify the checksum, install, and use the dashboard on all three OSes.

00:00 Intro
00:30 Download
01:15 Verify the checksum (do this every time)
02:10 Install
03:10 The dashboard
04:10 Encryption & post-quantum
05:00 Uninstall

Source & releases: https://github.com/BurhanAbdullah/Syswatch
Install docs: docs/guide/GETTING_STARTED.md in the repo

Note: preview builds are unsigned. SYSWATCH is quantum-RESISTANT (NIST PQC), not "quantum-proof,"
and is not antivirus/EDR. Always verify the SHA-256 checksum before installing.
```

## Recording tips
- 1080p or higher; use a clean test account, not your main profile with private data on screen.
- Blur or avoid any real hostnames, IPs, or tokens in the dashboard/terminal.
- Keep the checksum scene slow and readable — it's the scene that builds trust.
