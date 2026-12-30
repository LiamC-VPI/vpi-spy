![VPI Spy Social Preview](web/social-preview.svg)

# VPI Spy: Open-Source Cybersecurity Recon, TLS Audit & Zero-Upload Forensics

[![VPI Spy CI](https://github.com/LiamC-VPI/vpi-spy/actions/workflows/ci.yml/badge.svg)](https://github.com/LiamC-VPI/vpi-spy/actions/workflows/ci.yml) ![Zig 0.13.0](https://shields.io) ![Zero Custody](https://shields.io) ![License: MIT](https://shields.io)

**Watchful Eye. Zero Custody. One Operator.** VPI Spy is a lightweight, zero-dependency cybersecurity reconnaissance and client-side digital forensics workstation written in **Pure Zig (`0.13.0`)** and vanilla HTML/JS.

## Five Ways to Use VPI Spy

### 1. Live Hosted Progressive Web App (No Install Required)
Open **[spy.vpihive.com](https://spy.vpihive.com)** in any desktop or mobile browser (click **Install App** or **Add to Home Screen** for the standalone Eye of Horus PWA).

### 2. One-Line Terminal Installer (Linux / macOS / WSL2)
    curl -fsSL https://raw.githubusercontent.com/LiamC-VPI/vpi-spy/main/install.sh | bash

### 3. Clone & Build from Source
**Prerequisites:** `zig` (`0.13.0`), `curl`, `openssl`, and `python3`.

    git clone https://github.com/LiamC-VPI/vpi-spy.git
    cd vpi-spy
    zig build -Doptimize=ReleaseSafe

### 4. Self-Hosted Local Web Workstation (`127.0.0.1:8250`)
    SPY_PORT=8250 ./zig-out/bin/vpi-spy
    # Open http://127.0.0.1:8250 in your browser (OpenAPI 3.1 spec at /openapi.json)

### 5. Full-Viewport Terminal UI (`--tui`) & Headless CLI Mode
Launch the responsive `TIOCGWINSZ` full-screen terminal workstation over SSH or locally with single-keystroke POSIX raw navigation (`[1-9, d, s, r, q]`):

    ./zig-out/bin/vpi-spy --tui                 # Launch full-screen Eye of Horus Terminal UI
    ./zig-out/bin/vpi-spy --squat vpihive.com   # Armed Lookalike & Typosquat DNS Radar
    ./zig-out/bin/vpi-spy --mcp                 # Native Pure-Zig MCP JSON-RPC 2.0 AI Agent Server
    ./zig-out/bin/vpi-spy --mint-token          # Mint zero-DB stateless HMAC-SHA256 API token
    ./zig-out/bin/vpi-spy --scan vpihive.com    # Run 6-vector sweep + save local JSON dossier
    ./zig-out/bin/vpi-spy --file photo.jpg      # Zero-upload EXIF/EOF check + Zig JPEG EXIF scrubber
    ./zig-out/bin/vpi-spy --batch targets.txt   # Audit a list of domains/IPs in a live table
    ./zig-out/bin/vpi-spy --watch vpihive.com   # Continuous 20s live domain watchdog monitor
    ./zig-out/bin/vpi-spy --ots <64-hex-sha256> # Stamp SHA-256 digest onto Bitcoin OpenTimestamps
    ./zig-out/bin/vpi-spy --invoice             # Generate 30d invoice with scannable Unicode QR
    ./zig-out/bin/vpi-spy --verify-tx <txid>    # Verify Bitcoin TXID on mempool.space
    ./zig-out/bin/vpi-spy --trial-key           # Mint instant 24h recon trial API key

#### Inside the Interactive TUI (`--tui` Hotkeys)
- **`[1]` Smart Omni-Sweep:** Auto-detects Domain, IPv4, `@handle`, `AS13335`, `CVE-YYYY-NNNN`, email domain, or 64-char BTC TXID, displays an ASCII Posture Bar, and saves a local JSON dossier + `SHA-256`.
- **`[2]` Local File Forensics & Pure-Zig EXIF Scrubber:** Detects EXIF/GPS leaks and trailing EOF bytes, computes `SHA-256`, and strips JPEG `APP1` metadata into `clean_output.jpg` on `[s]`.
- **`[3]` Local `.EML` Phishing Audit:** Counts relay hops and inspects `From`, `Return-Path`, and `Authentication-Results` locally.
- **`[4]` Batch Multi-Domain Table:** Sweeps a newline-separated file of hosts.
- **`[5]` / `[s]` Bitcoin OpenTimestamps (`.ots`):** Stamps either a pasted `SHA-256` (`[5]`) or your most recent scan dossier (`[s]`) directly onto Bitcoin OpenTimestamps.
- **`[6]` Unicode Lightning QR & BTC Invoice:** Renders a scannable half-block QR code (`lightning:lcvpi@coinos.io`) and on-chain BTC address right inside the terminal.
- **`[7]` Verify Bitcoin TXID** | **`[8]` Mint 24h Trial Key** | **`[9]` Live Domain Watchdog** | **`[d]` 1-Key Demo** | **`[r]` Red-Light Night Mode** | **`[q]` Exit**.

## Core Security Capabilities & Honest Scope
- **All-In-One 8-Vector Smart Recon Sweep:** Auto-detects Domains, URLs, IPv4 addresses, `@handles`, BGP ASNs, CVEs, email domains, and 256-bit hashes/BTC TXIDs.
- **IP Geolocation & Tor Exit Radar:** Plots IPv4/hostnames onto flat OpenStreetMap tiles, inspects BGP ASN/ISP ownership, and cross-checks against the Tor Project bulk exit list (resolves to ISP regional routing hubs, never private home addresses).
- **Domain DNS, SPF/DMARC, RDAP Age & TLS X-Ray:** Audits `A`, `MX`, `TXT` (`SPF`/`DMARC`), RDAP registration date, Certificate Transparency subdomains, and live OpenSSL `x509` certificate dates.
- **Zero-Upload Browser & Terminal Forensics:** Inspects binary headers locally in memory without uploading files, scrubs EXIF metadata, and stamps `SHA-256` digests onto Bitcoin OpenTimestamps (`.ots`) or hands off to [VeriTempus](https://veritempus.com).

## VPI Sovereign Ecosystem
- **VeriTempus Notary Spec & CLI:** [LiamC-VPI/vpi-veritempus-spec](https://github.com/LiamC-VPI/vpi-veritempus-spec) (Zero-knowledge `SHA-256` & Bitcoin OpenTimestamps `.ots` proof verification).
- **VPI Spy Workstation:** [LiamC-VPI/vpi-spy](https://github.com/LiamC-VPI/vpi-spy) (Watchful Eye. Zero Custody. One Operator).

## Security Contact
- Encrypted Signal Desk: `LC_VPI.48` (https://signal.me/#eu/29GBxTYS1vAuBQZXWamrltA0dfnMCYJoh1U78tVP2uqjfZ1557ZK7aVJK28MO65R)
