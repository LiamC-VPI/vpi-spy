![VPI Spy Social Preview](web/social-preview.svg)

# VPI Spy — Open-Source Cybersecurity Recon, TLS Audit & Zero-Upload Forensics

[![VPI Spy CI](https://github.com/LiamC-VPI/vpi-spy/actions/workflows/ci.yml/badge.svg)](https://github.com/LiamC-VPI/vpi-spy/actions/workflows/ci.yml) ![Zig 0.13.0](https://shields.io) ![Zero Custody](https://shields.io) ![License: MIT](https://shields.io)

**Watchful Eye. Zero Custody. One Operator.**  VPI Spy is a lightweight, zero-dependency cybersecurity reconnaissance and client-side digital forensics workstation written in **Pure Zig (`0.13.0`)** and vanilla HTML/JS.

## Four Ways to Use VPI Spy

### 1. Live Hosted Progressive Web App (No Install Required)
Open **[spy.vpihive.com](https://spy.vpihive.com)** in any desktop or mobile browser (and click **Install App** / **Add to Home Screen** for the standalone Eye of Horus PWA).

### 2. One-Line Terminal Installer (Linux / macOS / WSL2)
    curl -fsSL https://raw.githubusercontent.com/LiamC-VPI/vpi-spy/main/install.sh | bash

### 3. Clone & Build from Source (Linux / macOS / WSL2)
**Prerequisites:** `zig` (`0.13.0`), `curl`, `openssl`, and `python3`.

    git clone https://github.com/LiamC-VPI/vpi-spy.git
    cd vpi-spy
    zig build -Doptimize=ReleaseSafe

### 4. Self-Hosted Local Web Workstation (`127.0.0.1:8250`)
Run the compiled binary with no arguments to launch the full browser dashboard and REST API locally:

    SPY_PORT=8250 ./zig-out/bin/vpi-spy
    # Open http://127.0.0.1:8250 in your browser (API spec at /openapi.json)

### 5. Interactive Terminal UI (`--tui`) & Headless CLI Mode
Run VPI Spy directly inside any Linux terminal or SSH session without a browser:

    ./zig-out/bin/vpi-spy --tui                 # Launch interactive Eye of Horus Terminal UI
    ./zig-out/bin/vpi-spy --scan vpihive.com    # Run Network/ASN + live OpenSSL TLS x509 audit
    ./zig-out/bin/vpi-spy --file photo.jpg      # Zero-upload EXIF, EOF & SHA-256 file forensics
    ./zig-out/bin/vpi-spy --ots <64-hex-sha256> # Stamp SHA-256 digest onto Bitcoin OpenTimestamps
    ./zig-out/bin/vpi-spy --invoice             # Generate 30d Coinos Lightning / BTC invoice
    ./zig-out/bin/vpi-spy --verify-tx <txid>    # Verify Bitcoin TXID on mempool.space
    ./zig-out/bin/vpi-spy --trial-key           # Mint instant 24h recon trial API key

## Core Security Capabilities & Honest Scope
- **All-In-One 8-Vector Smart Recon Sweep:** Auto-detects Domains, URLs, IPv4 addresses, `@handles`, BGP ASNs (`AS13335`), CVEs (`CVE-YYYY-NNNN`), email domains, and 256-bit hashes/BTC TXIDs.
- **IP Geolocation & Tor Exit Radar:** Plots IPv4/hostnames onto flat OpenStreetMap tiles, inspects BGP ASN/ISP ownership, and cross-checks against the Tor Project bulk exit list (resolves to ISP regional routing hubs, never private home addresses).
- **Domain DNS, SPF/DMARC, RDAP Age & TLS X-Ray:** Audits `A`, `MX`, `TXT` (`SPF`/`DMARC`), RDAP registration date, Certificate Transparency subdomains, and live OpenSSL `x509` certificate dates.
- **Server-Side Safe Link Unshortener & Header Grader:** Traces HTTP `301`/`302` redirect chains safely and grades 6 defensive browser security headers.
- **Zero-Upload Browser File & `.EML` Forensics:** Inspects JPEG/PNG binary `ArrayBuffer` chunks locally in browser memory for hidden EXIF/GPS tags and trailing EOF bytes (`FF D9` / `IEND`), scrubs metadata via Canvas, parses raw `.eml` headers, computes WebCrypto `SHA-256` fingerprints, and generates Bitcoin OpenTimestamps (`.ots`) receipts or hands off digests to [VeriTempus](https://veritempus.com).

## VPI Sovereign Ecosystem
- **VeriTempus Notary Spec & CLI:** [LiamC-VPI/vpi-veritempus-spec](https://github.com/LiamC-VPI/vpi-veritempus-spec) — Zero-knowledge `SHA-256` & Bitcoin OpenTimestamps (`.ots`) proof verification.
- **VPI Spy Workstation:** [LiamC-VPI/vpi-spy](https://github.com/LiamC-VPI/vpi-spy) — Watchful Eye. Zero Custody. One Operator.

## Security Contact
- Encrypted Signal Desk: `LC_VPI.48` (https://signal.me/#eu/29GBxTYS1vAuBQZXWamrltA0dfnMCYJoh1U78tVP2uqjfZ1557ZK7aVJK28MO65R)
