# Nscan — Automated Network Recon & VAPT CLI Workbench
**Nscan** is an automated reconnaissance and Vulnerability Assessment & Penetration Testing (VAPT) CLI tool built in Python for Kali Linux and Debian-based security environments.

---

## About & Purpose

Hey! I'm **Aviral Tiwari**, a CS undergrad who spends way too much time in Purple Teaming which is offensive+defensive security.

and Honestly brothers Running five separate recon tools only to spend another hour copy pasting messy terminal logs into a readable report is pure pain. So I locked in and built **Nscan** to put the boring recon grind on autopilot with one clean command, leaving me more time to actually hunt real bugs and ship neat reports for authorized assessments. so, Go ahead guys clone this repo, test it out on your own setups, and let me know if anything acts weird or needs a glow up. 

---

## Key Features

### 1. Subdomain Enumeration & DNS Resolution
- Multi-source passive OSINT (`crt.sh`, `HackerTarget`, `AlienVault OTX`, `AnubisDB`)
- High-speed wordlist brute-forcing with DNS-over-HTTPS (DoH) resolution
- Automatic wildcard DNS detection and noise filtering

### 2. Deep Web & TLS Security Audit
- Missing HTTP security header checks (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`)
- Session cookie flag auditing (`HttpOnly`, `Secure`, `SameSite`)
- Risky HTTP `OPTIONS` methods & wildcard CORS policy detection
- SSL/TLS certificate expiry, protocol, and hostname mismatch checks
- Sensitive path & file fuzzing (`/.env`, `/.git/config`, `/wp-json/wp/v2/users`, `/phpinfo.php`, `/admin`, etc.)

### 3. DNS Perimeter Posture
- `NS`, `MX`, `SPF` (`+all` / `~all`), and `DMARC` (`p=none`) policy verification
- CNAME-based subdomain takeover fingerprint checks

### 4. Nmap Service Fingerprinting & Live ETA
- Real-time `pty`-buffered progress bar with live ETA
- Automatic CDN edge IP filtering to focus deep scans on origin servers
- Open port/banner triage and weak TLS cipher detection

### 5. Automated CVE Lookup & Executive Reporting
- Live NIST NVD REST API v2.0 queries for CVEs and CVSS scores matching detected software versions
- Timestamped session reports exported in Markdown (`.md`) and JSON (`.json`)
- Standalone HTML report viewer (`index.html`) with one-click Word (`.doc`) and PDF export

---

## Installation

### Kali Linux / Debian

    git clone https://github.com/Avira50/nscan.git
    cd nscan
    chmod +x nscan.py
    sudo ln -sf "$(pwd)/nscan.py" /usr/local/bin/nscan

*(Prerequisites: Python 3.8+ and `nmap` installed on your system.)*

### Android (Termux)

    pkg update && pkg upgrade -y
    pkg install python nmap git -y
    git clone https://github.com/Avira50/nscan.git
    cd nscan
    chmod +x nscan.py
    ln -sf "$(pwd)/nscan.py" "$PREFIX/bin/nscan"

*(No root required; uses TCP connect scans (`-sT`) compatible with unrooted Android devices.)*

---

## Usage

    # Interactive mode (prompts for scope authorization & Light/Deep profile)
    nscan -d example.com

    # Non-interactive Deep VAPT Scan
    nscan -d example.com -m deep -y

    # Light Recon Scan with a custom subdomain wordlist
    nscan -d example.com -m light -w custom_subs.txt -y

    # Parse an existing Nmap output file
    nscan -d example.com --nmap-file scan_nmap.txt -y

### CLI Options

| Flag | Description |
| :--- | :--- |
| `-d, --domain` | Target root domain (required) |
| `-m, --mode` | Scan profile: `light` or `deep` |
| `-w, --wordlist` | Path to a custom subdomain wordlist |
| `-t, --threads` | DNS resolver thread count (default: `25`) |
| `--no-nmap` | Skip automatic Nmap port & service scan |
| `--nmap-file` | Path to an existing Nmap output file for Phase 4 parsing |
| `-o, --output` | Output filename prefix inside the session report directory |
| `-y, --yes` | Confirm authorized scope non-interactively |
| `-v, --version` | Display NSCAN version information |

---

## Viewing & Exporting Reports

Each scan generates an isolated, timestamped session folder under `reports/` (for example, `reports/16decreport1/`) containing:

- `<domain>_nmap.txt` — Raw Nmap scan output
- `<domain>_nscan.md` — Executive Markdown assessment report
- `<domain>_nscan.json` — Structured JSON telemetry

Open `index.html` in any browser and upload the generated `.json` file to review interactive findings and export formatted **Word (`.doc`)** or **PDF** reports.

---

## Legal Disclaimer & Ethical Use

**NSCAN** is developed strictly for **authorized security assessments, educational learning, and defensive research**. Always obtain explicit written permission from the system owner before running scans against any target domain or network.

---

- **Author:** Aviral Tiwari
- **LinkedIN**[https://www.linkedin.com/in/aviral-tiwari108](https://www.linkedin.com/in/aviral-tiwari108/)
