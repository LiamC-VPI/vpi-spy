![VPI Spy Social Preview](web/social-preview.svg)

# VPI Spy Open-Source Cybersecurity Recon, TLS Audit & Zero-Upload Forensics

[![VPI Spy CI](https://github.com/LiamC-VPI/vpi-spy/actions/workflows/ci.yml/badge.svg)](https://github.com/LiamC-VPI/vpi-spy/actions/workflows/ci.yml) ![Zig 0.13.0](https://shields.io) ![Zero Custody](https://shields.io) ![License: MIT](https://shields.io)

**Watchful Eye. Zero Custody. One Operator.** — VPI Spy is a lightweight, zero-dependency cybersecurity reconnaissance and client-side digital forensics workstation written in **Pure Zig (`0.13.0`)** and vanilla HTML/JS.

## Core Security Capabilities
- **All-In-One 8-Vector Smart Recon Sweep:** Auto-detects Domains, URLs, IPv4 addresses, `@handles`, BGP ASNs (`AS13335`), CVEs (`CVE-YYYY-NNNN`), email domains, and 256-bit hashes/BTC TXIDs.
- **IP Geolocation & Tor Exit Radar:** Plots IPv4/hostnames onto flat OpenStreetMap tiles, inspects BGP ASN/ISP ownership, and cross-checks against the Tor Project bulk exit list.
- **Domain DNS, SPF/DMARC, RDAP Age & TLS X-Ray:** Audits `A`, `MX`, `TXT` (`SPF`/`DMARC`), RDAP registration date, Certificate Transparency subdomains, and live OpenSSL `x509` certificate dates.
- **Server-Side Safe Link Unshortener & Header Grader:** Traces HTTP `301`/`302` redirect chains safely and grades 6 defensive browser security headers.
- **Zero-Upload Browser File & `.EML` Forensics:** Inspects JPEG/PNG binary `ArrayBuffer` chunks locally in browser memory for hidden EXIF/GPS tags and trailing EOF bytes (`FF D9` / `IEND`), scrubs metadata via Canvas, parses raw `.eml` headers, computes WebCrypto `SHA-256` fingerprints, and hands off digests to [VeriTempus](https://veritempus.com).

## Build & Run
    zig build -Doptimize=ReleaseSafe
    SPY_PORT=8250 ./zig-out/bin/vpi-spy


## Interactive Terminal UI (TUI) & CLI Mode
In addition to the web PWA on `127.0.0.1:8250`, the same Pure Zig binary runs natively in any Linux terminal or SSH session:
- `./vpi-spy --tui` — Launch the interactive Eye of Horus Terminal UI (with Red-Light night mode)
- `./vpi-spy --scan <target>` — Run Network/ASN + live OpenSSL TLS x509 audit
- `./vpi-spy --file <path>` — Run zero-upload EXIF, EOF & `SHA-256` file forensics
- `./vpi-spy --ots <sha256>` — Stamp a 64-char `SHA-256` digest onto Bitcoin OpenTimestamps (`.ots`)
- `./vpi-spy --invoice` — Generate a 30-day Coinos Lightning / Bitcoin settlement invoice
- `./vpi-spy --verify-tx <txid>` — Verify an on-chain Bitcoin transaction via `mempool.space`
- `./vpi-spy --trial-key` — Mint an instant 24h recon trial API key

## Security Contact
- Encrypted Signal Desk: `LC_VPI.48` (https://signal.me/#eu/29GBxTYS1vAuBQZXWamrltA0dfnMCYJoh1U78tVP2uqjfZ1557ZK7aVJK28MO65R)

## VPI Sovereign Ecosystem
- **VeriTempus Notary Spec & CLI:** [LiamC-VPI/vpi-veritempus-spec](https://github.com/LiamC-VPI/vpi-veritempus-spec) — Zero-knowledge `SHA-256` & Bitcoin OpenTimestamps (`.ots`) proof verification.
- **VPI Spy Workstation:** [LiamC-VPI/vpi-spy](https://github.com/LiamC-VPI/vpi-spy) — Watchful Eye. Zero Custody. One Operator.
