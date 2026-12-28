# VPI Spy — Open-Source Cybersecurity Recon, TLS Audit & Zero-Upload Forensics

VPI Spy is a lightweight, zero-dependency cybersecurity reconnaissance and client-side digital forensics workstation written in Pure Zig (0.13.0) and vanilla HTML/JS.

## Core Security Capabilities
- **IP Geolocation & Tor Exit Radar:** Maps IPv4/hostnames onto flat OpenStreetMap tiles, inspects BGP ASN/ISP ownership, and cross-checks against the Tor Project exit-node list.
- **Domain DNS, SPF/DMARC & TLS X-Ray:** Audits A and TXT (SPF/DMARC anti-spoofing) records, Certificate Transparency logs, and live OpenSSL x509 certificate expiration dates.
- **Server-Side Safe Link Unshortener:** Follows HTTP 301/302 redirect chains via backend curl HEAD requests without loading browser JavaScript or IP trackers.
- **Zero-Upload Browser File Forensics & Scrubber:** Inspects JPEG/PNG binary ArrayBuffer chunks locally in browser memory for hidden EXIF/GPS tags and trailing payload bytes past EOF (FF D9 / IEND), scrubs metadata via HTML5 Canvas, and computes WebCrypto SHA-256 fingerprints.
- **k-Anonymity Breach Exposure Check:** Hashes secrets locally via SHA-1 and queries only the 5-character prefix against PwnedPasswords.

## Build & Run
    zig build-exe src/main.zig -O ReleaseSafe -femit-bin=vpi-spy
    SPY_PORT=8250 ./vpi-spy

## Security Contact
- Encrypted Signal Desk: LC_VPI.48 (https://signal.me/#eu/29GBxTYS1vAuBQZXWamrltA0dfnMCYJoh1U78tVP2uqjfZ1557ZK7aVJK28MO65R)
