#!/usr/bin/env python3
"""
NSCAN (NetraScan) v2.0 — Automated Network Recon & VAPT CLI Workbench
Author  : Aviral Tiwari
GitHub  : https://github.com/Avira50
License : MIT (For Authorized Security Assessments & Educational Research Only)
"""

import argparse
import concurrent.futures
import html
import json
import os
import pty
import random
import re
import select
import shutil
import socket
import ssl
import time
import string
import threading
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone, timedelta
IST = timezone(timedelta(hours=5, minutes=30))

__version__ = "2.0.0"
__author__ = "Aviral Tiwari"
__github__ = "https://github.com/Avira50"


class C:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"


BANNER = f"""{C.CYAN}{C.BOLD}
 ███╗   ██╗███████╗ ██████╗ █████╗ ███╗   ██╗
 ████╗  ██║██╔════╝██╔════╝██╔══██╗████╗  ██║
 ██╔██╗ ██║███████╗██║     ███████║██╔██╗ ██║
 ██║╚██╗██║╚════██║██║     ██╔══██║██║╚██╗██║
 ██║ ╚████║███████║╚██████╗██║  ██║██║ ╚████║
 ╚═╝  ╚═══╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝{C.RESET}
 {C.WHITE}{C.BOLD}NSCAN v2.0{C.RESET} {C.DIM}// Automated Recon, CVE & VAPT Engine{C.RESET}
 {C.GREEN}Author:{C.RESET} {C.BOLD}{__author__}{C.RESET} {C.DIM}|{C.RESET} {C.CYAN}GitHub: @Avira50 ({__github__}){C.RESET}
"""

DEFAULT_WORDLIST = [
    "www", "mail", "remote", "blog", "webmail", "server", "ns1", "ns2", "ns3", "ns4",
    "smtp", "secure", "vpn", "m", "shop", "ftp", "mail2", "test", "portal", "dns",
    "admin", "host", "support", "dev", "web", "beta", "staging", "api", "app", "cdn",
    "cloud", "dashboard", "db", "demo", "docs", "forum", "git", "gitlab", "github",
    "jenkins", "jira", "login", "mobile", "old", "pay", "payment", "prod", "qa", "sso",
    "status", "store", "uat", "v1", "v2", "v3", "auth", "accounts", "account", "billing",
    "cms", "crm", "erp", "intranet", "internal", "corp", "mx", "mx1", "mx2", "imap",
    "pop", "autodiscover", "autoconfig", "exchange", "owa", "cpanel", "whm", "plesk",
    "mysql", "phpmyadmin", "adminer", "redis", "mongo", "elastic", "kibana", "grafana",
    "prometheus", "monitor", "monitoring", "logs", "sentry", "vault", "consul", "k8s",
    "kubernetes", "docker", "registry", "rancher", "ci", "cd", "build", "deploy",
    "stage", "preprod", "sandbox", "dev1", "test1", "api-dev", "api-staging", "graphql",
    "rest", "gateway", "proxy", "edge", "origin", "static", "assets", "media", "files",
    "uploads", "s3", "bucket", "storage", "backup", "backups", "bak", "archive",
    "legacy", "alpha", "preview", "lab", "labs", "partners", "student", "students",
    "faculty", "alumni", "lms", "moodle", "exam", "exams", "results", "admission",
    "admissions", "library", "help", "helpdesk", "ticket", "wiki", "confluence",
    "sharepoint", "drive", "meet", "ldap", "adfs", "idp", "oauth", "saml", "firewall",
    "gw", "router", "noc", "soc", "mgmt", "console", "panel"
]

HIGH_RISK_KEYWORDS = [
    "admin", "dev", "staging", "stage", "uat", "qa", "test", "vpn", "api", "graphql",
    "db", "mysql", "postgres", "redis", "mongo", "phpmyadmin", "adminer", "git",
    "gitlab", "jenkins", "jira", "grafana", "kibana", "prometheus", "vault", "docker",
    "k8s", "kubernetes", "rancher", "bastion", "jump", "ssh", "sftp", "rdp", "old",
    "bak", "backup", "internal", "intranet", "corp", "cpanel", "whm", "plesk", "origin"
]

MEDIUM_RISK_KEYWORDS = [
    "mail", "webmail", "smtp", "owa", "exchange", "autodiscover", "portal", "sso",
    "auth", "login", "accounts", "dashboard", "cms", "crm", "erp", "ftp", "cloud",
    "pay", "payment", "billing", "beta", "sandbox", "demo", "rest"
]

SENSITIVE_PATHS = [
    ("/.env", "HIGH", "Exposed Environment Config (.env)", r"(DB_PASSWORD|APP_KEY|AWS_SECRET|API_KEY|SECRET_KEY)="),
    ("/.git/config", "HIGH", "Exposed Git Config (/.git/config)", r"\[core\]|\[remote"),
    ("/.git/HEAD", "HIGH", "Exposed Git Repository (/.git/HEAD)", r"ref:\s*refs/heads/"),
    ("/wp-json/wp/v2/users", "MEDIUM", "WordPress User Enumeration API Exposed", r'"slug"\s*:'),
    ("/xmlrpc.php", "LOW", "WordPress XML-RPC Endpoint Enabled", r"XML-RPC server accepts POST requests only"),
    ("/phpinfo.php", "MEDIUM", "Exposed PHP Configuration (phpinfo)", r"PHP Version|phpinfo\(\)"),
    ("/phpmyadmin/", "MEDIUM", "Public phpMyAdmin Interface Exposed", r"phpMyAdmin"),
    ("/server-status", "MEDIUM", "Exposed Apache Server-Status", r"Apache Server Status"),
    ("/.DS_Store", "LOW", "Exposed macOS .DS_Store Metadata", None),
    ("/robots.txt", "INFO", "Robots.txt Disallow Rules Discovered", r"Disallow:\s*/"),
    ("/sitemap.xml", "INFO", "Public XML Sitemap Discovered", r"<urlset|<sitemapindex"),
    ("/backup.zip", "HIGH", "Exposed Backup Archive (/backup.zip)", None),
    ("/config.php.bak", "HIGH", "Exposed Backup Config File", None),
    ("/admin", "INFO", "Admin Login/Panel Endpoint Accessible", None)
]

TAKEOVER_FINGERPRINTS = {
    "github.io": "GitHub Pages",
    "herokuapp.com": "Heroku",
    "s3.amazonaws.com": "AWS S3",
    "azurewebsites.net": "Azure App Service",
    "cloudapp.net": "Azure CloudApp",
    "myshopify.com": "Shopify",
    "fastly.net": "Fastly CDN",
    "pantheonsite.io": "Pantheon",
    "zendesk.com": "Zendesk",
    "ghost.io": "Ghost",
    "netlify.app": "Netlify",
    "vercel.app": "Vercel"
}


def create_report_folder(reports_root="reports"):
    os.makedirs(reports_root, exist_ok=True)
    now = datetime.now(IST)
    prefix = f"{now.day}{now.strftime('%b').lower()}report"
    counter = 1
    while True:
        folder_name = f"{prefix}{counter}"
        full_path = os.path.join(reports_root, folder_name)
        if not os.path.exists(full_path):
            os.makedirs(full_path, exist_ok=True)
            return full_path, os.path.join(reports_root, folder_name)
        counter += 1


def http_get_json(url, headers=None, timeout=10):
    req_headers = {"User-Agent": f"Mozilla/5.0 NSCAN/{__version__} (+{__github__})"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="ignore")
            return json.loads(raw)
    except Exception:
        return None


def http_get_text(url, timeout=10):
    req = urllib.request.Request(url, headers={"User-Agent": f"Mozilla/5.0 NSCAN/{__version__} (+{__github__})"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8", errors="ignore")
    except Exception:
        return ""


def doh_query(name, rtype="A"):
    qname = urllib.parse.quote(name)
    data = http_get_json(f"https://dns.google/resolve?name={qname}&type={rtype}", timeout=6)
    if data and data.get("Status") == 0 and data.get("Answer"):
        return data["Answer"]
    cf_data = http_get_json(
        f"https://cloudflare-dns.com/dns-query?name={qname}&type={rtype}",
        headers={"Accept": "application/dns-json"},
        timeout=6
    )
    if cf_data and cf_data.get("Status") == 0 and cf_data.get("Answer"):
        return cf_data["Answer"]
    return []


def detect_wildcard_ips(domain):
    rand_label = "".join(random.choices(string.ascii_lowercase + string.digits, k=14))
    answers = doh_query(f"{rand_label}.{domain}", "A")
    return {a["data"] for a in answers if a.get("type") == 1}


# --- Phase 1: Passive OSINT + DNS Resolution ---
def gather_osint_candidates(domain):
    candidates = {}

    def add(raw_host, src):
        if not raw_host:
            return
        clean = raw_host.strip().lower().lstrip("*.").rstrip(".")
        if (clean == domain or clean.endswith("." + domain)) and "*" not in clean:
            if re.match(r"^[a-z0-9.-]+$", clean):
                candidates.setdefault(clean, set()).add(src)

    def fetch_ht():
        txt = http_get_text(f"https://api.hackertarget.com/hostsearch/?q={urllib.parse.quote(domain)}")
        if txt and "error" not in txt.lower() and "api count exceeded" not in txt.lower():
            for line in txt.splitlines():
                add(line.split(",")[0], "HackerTarget")

    def fetch_otx():
        data = http_get_json(f"https://otx.alienvault.com/api/v1/indicators/domain/{urllib.parse.quote(domain)}/passive_dns")
        if data and isinstance(data.get("passive_dns"), list):
            for rec in data["passive_dns"]:
                add(rec.get("hostname"), "AlienVault-OTX")

    def fetch_crt():
        data = http_get_json(f"https://crt.sh/?q=%25.{urllib.parse.quote(domain)}&output=json", timeout=15)
        if isinstance(data, list):
            for entry in data:
                for name in str(entry.get("name_value", "")).splitlines():
                    add(name, "crt.sh")

    def fetch_anubis():
        data = http_get_json(f"https://jldc.me/anubis/subdomains/{urllib.parse.quote(domain)}")
        if isinstance(data, list):
            for sub in data:
                add(sub, "AnubisDB")

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        futures = [ex.submit(fn) for fn in (fetch_ht, fetch_otx, fetch_crt, fetch_anubis)]
        concurrent.futures.wait(futures)

    return candidates


def resolve_host(subdomain, sources, wildcard_ips):
    answers = doh_query(subdomain, "A")
    if not answers:
        return None
    ips = [a["data"] for a in answers if a.get("type") == 1]
    cnames = [a["data"].rstrip(".") for a in answers if a.get("type") == 5]

    if wildcard_ips and sources == {"Wordlist"} and ips and set(ips).issubset(wildcard_ips):
        return None
    if not ips and not cnames:
        return None

    display_ip = (
        f"{ips[0]} (+{len(ips)-1})" if len(ips) > 1
        else (ips[0] if ips else f"CNAME: {cnames[0]}")
    )
    return {
        "subdomain": subdomain,
        "ips": ips,
        "cnames": cnames,
        "display_ip": display_ip,
        "sources": ", ".join(sorted(sources)),
        "note": ", ".join(sorted(sources)),
        "server_header": "",
        "powered_by": "",
        "page_title": "",
        "deep_findings": []
    }


# --- Phase 2: Web Probing + Deep Mode Security Audit ---
def check_tls_certificate(hostname):
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, 443), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                tls_ver = ssock.version()
                not_after = cert.get("notAfter")
                if not_after:
                    exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days_left = (exp_dt - datetime.now(timezone.utc)).days
                    if days_left < 0:
                        return ("HIGH", f"Expired SSL Certificate ({hostname})", f"Certificate expired {abs(days_left)} day(s) ago.")
                    elif days_left <= 21:
                        return ("MEDIUM", f"SSL Certificate Expiring Soon ({hostname})", f"Certificate expires in {days_left} day(s).")
                if tls_ver in ("TLSv1", "TLSv1.1"):
                    return ("MEDIUM", f"Deprecated TLS Protocol ({hostname})", f"Server negotiated weak {tls_ver}.")
    except ssl.SSLCertVerificationError as e:
        return ("MEDIUM", f"Invalid/Self-Signed SSL Certificate ({hostname})", f"TLS verification failed: {str(e)[:80]}")
    except Exception:
        pass
    return None


def probe_single_url(url, ctx, deep_mode=False):
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
    }
    methods = ("GET",) if deep_mode else ("HEAD", "GET")
    for method in methods:
        req = urllib.request.Request(url, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=6, context=ctx) as resp:
                code = resp.status
                resp_headers = {k.lower(): v.strip() for k, v in resp.headers.items()}
                raw_cookies = resp.headers.get_all("Set-Cookie") or []
                srv = resp_headers.get("server", "")
                title = ""
                if method == "GET":
                    body = resp.read(12288).decode("utf-8", errors="ignore")
                    m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
                    if m:
                        title = re.sub(r"\s+", " ", html.unescape(m.group(1))).strip()[:45]
                return {"code": code, "server": srv, "title": title, "headers": resp_headers, "cookies": raw_cookies}
        except urllib.error.HTTPError as e:
            resp_headers = {k.lower(): v.strip() for k, v in e.headers.items()} if e.headers else {}
            raw_cookies = e.headers.get_all("Set-Cookie") if e.headers else []
            srv = resp_headers.get("server", "")
            if method == "HEAD" and e.code in (400, 403, 405, 500, 501):
                continue
            return {"code": e.code, "server": srv, "title": "", "headers": resp_headers, "cookies": raw_cookies or []}
        except Exception:
            if method == "HEAD":
                continue
            return None
    return None


def check_http_options(base_url, ctx):
    req = urllib.request.Request(base_url, method="OPTIONS", headers={"User-Agent": "NSCAN-VAPT/2.0"})
    try:
        with urllib.request.urlopen(req, timeout=4, context=ctx) as resp:
            allow = resp.headers.get("Allow", "")
            risky = [m for m in ("PUT", "DELETE", "TRACE", "CONNECT") if m in allow.upper()]
            if risky:
                return ("MEDIUM", f"Dangerous HTTP Methods Allowed ({base_url})", f"Allow header permits: {', '.join(risky)}")
    except Exception:
        pass
    return None


def fuzz_sensitive_paths(base_url, ctx):
    hits = []
    headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) NSCAN-VAPT/2.0"}
    for path, sev, label, sig_regex in SENSITIVE_PATHS:
        target_url = f"{base_url}{path}"
        req = urllib.request.Request(target_url, method="GET", headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=4, context=ctx) as resp:
                if resp.status == 200:
                    snippet = resp.read(2048).decode("utf-8", errors="ignore")
                    if sig_regex:
                        if re.search(sig_regex, snippet, re.I):
                            hits.append((sev, f"{label} ({target_url})", "HTTP 200 confirmed with signature match."))
                    else:
                        ctype = resp.headers.get("Content-Type", "").lower()
                        if path.endswith(".zip") and "html" in ctype:
                            continue
                        hits.append((sev, f"{label} ({target_url})", "Accessible with HTTP 200."))
        except Exception:
            continue
    return hits


def probe_web(host_obj, deep_mode=False):
    sub = host_obj["subdomain"]
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    https_res = probe_single_url(f"https://{sub}", ctx, deep_mode=deep_mode)
    http_res = probe_single_url(f"http://{sub}", ctx, deep_mode=deep_mode)

    best = https_res or http_res
    if best:
        host_obj["server_header"] = best.get("server", "")
        host_obj["page_title"] = best.get("title", "")
        host_obj["powered_by"] = best.get("headers", {}).get("x-powered-by", "")

    if https_res and http_res:
        host_obj["web_status"] = f"HTTPS ({https_res['code']}) + HTTP ({http_res['code']})"
        host_obj["web_type"] = "WEB_LIVE"
    elif https_res:
        host_obj["web_status"] = f"HTTPS ONLY ({https_res['code']})"
        host_obj["web_type"] = "WEB_LIVE"
    elif http_res:
        host_obj["web_status"] = f"HTTP ONLY ({http_res['code']})"
        host_obj["web_type"] = "HTTP_ONLY"
    else:
        host_obj["web_status"] = "NON-WEB / FILTERED"
        host_obj["web_type"] = "NON_WEB"

    if deep_mode and best:
        hdrs = best.get("headers", {})
        missing = []
        if https_res and "strict-transport-security" not in hdrs:
            missing.append("HSTS")
        if "content-security-policy" not in hdrs:
            missing.append("CSP")
        if "x-frame-options" not in hdrs:
            missing.append("X-Frame-Options")
        if "x-content-type-options" not in hdrs:
            missing.append("X-Content-Type-Options")

        if missing:
            host_obj["deep_findings"].append((
                "LOW",
                f"Missing Web Security Headers ({sub})",
                f"Missing headers: {', '.join(missing)}."
            ))

        # Cookie Security Flags Audit
        for ck in best.get("cookies", []):
            ck_lower = ck.lower()
            ck_name = ck.split("=")[0].strip()
            flags_missing = []
            if "httponly" not in ck_lower:
                flags_missing.append("HttpOnly")
            if https_res and "secure" not in ck_lower:
                flags_missing.append("Secure")
            if "samesite" not in ck_lower:
                flags_missing.append("SameSite")
            if flags_missing:
                host_obj["deep_findings"].append((
                    "MEDIUM" if "HttpOnly" in flags_missing else "LOW",
                    f"Insecure Cookie Flags on '{ck_name}' ({sub})",
                    f"Cookie missing security attributes: {', '.join(flags_missing)}."
                ))
                break

        if hdrs.get("access-control-allow-origin") == "*":
            host_obj["deep_findings"].append((
                "MEDIUM",
                f"Wildcard CORS Policy ({sub})",
                "Access-Control-Allow-Origin is '*' — verify sensitive API data exposure."
            ))

        if "x-powered-by" in hdrs:
            host_obj["deep_findings"].append((
                "INFO",
                f"Technology Stack Disclosure ({sub})",
                f"X-Powered-By header exposes: {hdrs['x-powered-by']}"
            ))

        if https_res:
            tls_issue = check_tls_certificate(sub)
            if tls_issue:
                host_obj["deep_findings"].append(tls_issue)

        base_url = f"https://{sub}" if https_res else f"http://{sub}"
        opt_hit = check_http_options(base_url, ctx)
        if opt_hit:
            host_obj["deep_findings"].append(opt_hit)

        path_hits = fuzz_sensitive_paths(base_url, ctx)
        host_obj["deep_findings"].extend(path_hits)

    return host_obj


def classify_severity(host_obj):
    prefix = host_obj["subdomain"].split(".")[0].lower()
    note = host_obj.get("note", "")
    deep_sevs = [f[0] for f in host_obj.get("deep_findings", [])]

    if "HIGH" in deep_sevs or "CNAME ->" in note:
        host_obj["severity"] = "HIGH"
        host_obj["reason"] = "Exposed Sensitive Asset / Takeover Risk"
        return
    if any(prefix == k or f"-{k}" in prefix or f"{k}-" in prefix for k in HIGH_RISK_KEYWORDS):
        host_obj["severity"] = "HIGH"
        host_obj["reason"] = "Sensitive Infra / Dev / Admin Surface"
        return
    if "MEDIUM" in deep_sevs or host_obj.get("web_type") == "HTTP_ONLY":
        host_obj["severity"] = "MEDIUM"
        host_obj["reason"] = "HTTP-Only or Web Config Weakness"
        return
    if any(prefix == k or f"-{k}" in prefix or f"{k}-" in prefix for k in MEDIUM_RISK_KEYWORDS):
        host_obj["severity"] = "MEDIUM"
        host_obj["reason"] = "Auth / Mail / Portal Surface"
        return
    host_obj["severity"] = "LOW"
    host_obj["reason"] = "Standard Public Endpoint"


# --- Phase 3: DNS Security Audit ---
def audit_dns_posture(domain, live_hosts):
    findings = []
    records = {}

    ns_ans = doh_query(domain, "NS")
    mx_ans = doh_query(domain, "MX")
    txt_ans = doh_query(domain, "TXT")
    dmarc_ans = doh_query(f"_dmarc.{domain}", "TXT")

    if ns_ans:
        records["NS"] = [a["data"].rstrip(".") for a in ns_ans]
    if mx_ans:
        records["MX"] = [a["data"].rstrip(".") for a in mx_ans]
    else:
        findings.append(("INFO", "No MX Records Configured", f"{domain} has no public mail exchangers."))

    txts = [a["data"].strip('"') for a in txt_ans]
    spf = next((t for t in txts if t.lower().startswith("v=spf1")), None)
    if spf:
        records["SPF"] = spf
        if "+all" in spf:
            findings.append(("HIGH", "Permissive SPF Policy (+all)", f"Allows arbitrary senders to spoof {domain}."))
        elif "~all" in spf or "?all" in spf:
            findings.append(("LOW", "SoftFail/Neutral SPF Policy", f"SPF uses soft/neutral enforcement ({spf}); consider -all."))
    else:
        findings.append(("MEDIUM", "Missing SPF Record", f"No v=spf1 record found on {domain}."))

    dmarcs = [a["data"].strip('"') for a in dmarc_ans]
    dmarc = next((d for d in dmarcs if d.lower().startswith("v=dmarc1")), None)
    if dmarc:
        records["DMARC"] = dmarc
        if "p=none" in dmarc.lower():
            findings.append(("LOW", "DMARC Set to Monitoring Only (p=none)", "Unauthenticated mail is not quarantined/rejected."))
    else:
        findings.append(("MEDIUM", "Missing DMARC Policy", f"No _dmarc.{domain} TXT record configured."))

    for h in live_hosts:
        for cname in h.get("cnames", []):
            for sig, svc in TAKEOVER_FINGERPRINTS.items():
                if sig in cname.lower():
                    findings.append((
                        "HIGH",
                        f"Potential Subdomain Takeover ({h['subdomain']})",
                        f"CNAME points to {cname} ({svc}). Verify resource ownership."
                    ))
                    h["note"] = f"CNAME -> {svc} (Verify Takeover)"
        if h.get("web_type") == "HTTP_ONLY":
            findings.append((
                "LOW",
                f"HTTP-Only Service ({h['subdomain']})",
                "Responded on port 80 without TLS/HTTPS."
            ))

    return findings, records


# --- Phase 4: Nmap Runner (Live PTY Progress Bar) + Auto CVE Lookup ---
def ensure_nmap_available():
    while True:
        if shutil.which("nmap") is not None:
            return True
        print(f"\n{C.YELLOW}{C.BOLD}[!] I haven't found Nmap in your system.{C.RESET}")
        print(f"    {C.DIM}Suggestion: Install Nmap in a new terminal tab using:{C.RESET}")
        print(f"      {C.CYAN}• Termux      :{C.RESET} pkg install nmap -y")
        print(f"      {C.CYAN}• Kali/Ubuntu :{C.RESET} sudo apt install nmap -y\n")
        print(f"    Do you want to continue without Nmap scan?")
        print(f"      {C.GREEN}Press 0 for Yes{C.RESET} (Continue without Nmap scan)")
        print(f"      {C.RED}Press 1 for No{C.RESET}  (Exit tool)")

        choice = input(f"\n    {C.BOLD}Enter choice [0/1]: {C.RESET}").strip()
        if choice == "0":
            print(f"  {C.YELLOW}→{C.RESET} Continuing pipeline without Nmap port scan...")
            return False
        elif choice == "1":
            print(f"{C.RED}[!] Exiting NSCAN. Install Nmap and run the scan again.{C.RESET}")
            sys.exit(0)
        else:
            print(f"  {C.RED}Invalid input. Please enter 0 or 1.{C.RESET}")


def lookup_cves_nvd(software_query, max_results=3):
    """Queries NIST NVD REST API 2.0 for known CVEs matching software + version."""
    clean_q = re.sub(r"[^a-zA-Z0-9._ -]", " ", software_query).strip()
    if len(clean_q) < 4 or not re.search(r"\d", clean_q):
        return []

    encoded = urllib.parse.quote(clean_q)
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={encoded}&resultsPerPage={max_results}"
    data = http_get_json(url, timeout=8)
    if not data or not isinstance(data.get("vulnerabilities"), list):
        return []

    results = []
    for item in data["vulnerabilities"]:
        cve = item.get("cve", {})
        cve_id = cve.get("id", "UNKNOWN")
        metrics = cve.get("metrics", {})
        score = "N/A"
        sev = "MEDIUM"
        for m_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if m_key in metrics and metrics[m_key]:
                c_data = metrics[m_key][0].get("cvssData", {})
                score = c_data.get("baseScore", "N/A")
                sev = (metrics[m_key][0].get("baseSeverity") or c_data.get("baseSeverity") or "MEDIUM").upper()
                break

        descs = cve.get("descriptions", [])
        en_desc = next((d.get("value", "") for d in descs if d.get("lang") == "en"), "")
        short_desc = re.sub(r"\s+", " ", en_desc).strip()[:160]
        if len(en_desc) > 160:
            short_desc += "..."
        results.append({
            "cve_id": cve_id,
            "cvss": score,
            "severity": sev if sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW") else "MEDIUM",
            "software": clean_q,
            "summary": short_desc
        })
    return results


def parse_nmap_output(raw_output, live_hosts, dns_findings):
    triage_results = []
    http_open_ips = set()
    https_open_ips = set()

    blocks = re.split(r"Nmap scan report for ", raw_output, flags=re.IGNORECASE)[1:]

    port_rules = [
        (r"^(3306|5432|1433|1521)/tcp", "HIGH", "Publicly Exposed Database Port — restrict via firewall/VPN."),
        (r"^(6379|27017|9200|11211)/tcp", "HIGH", "Publicly Exposed NoSQL/Cache Datastore — bind to private VPC."),
        (r"^23/tcp", "HIGH", "Cleartext Telnet Exposed — disable immediately and enforce SSH."),
        (r"^(445|139)/tcp", "HIGH", "Public SMB Exposure — block ports 139/445 at perimeter."),
        (r"^3389/tcp", "MEDIUM", "RDP Exposed — place behind VPN/MFA gateway."),
        (r"^21/tcp", "MEDIUM", "FTP Exposed — verify anonymous login disabled & migrate to SFTP."),
        (r"^22/tcp", "INFO", "SSH Exposed — verify key-based auth & OpenSSH patch level.")
    ]

    eol_signatures = [
        (r"Apache httpd 2\.4\.(?:[0-4]\d|5[0-3])\b", "MEDIUM", "Outdated Apache HTTPD (< 2.4.54) — review CVEs and upgrade."),
        (r"Apache httpd 2\.2\.", "HIGH", "End-of-Life Apache 2.2 detected — critical upgrade required."),
        (r"OpenSSH[_ ](?:[1-7]\.\d|8\.[0-4])", "MEDIUM", "Legacy OpenSSH version detected — review CVE advisories."),
        (r"nginx/1\.(?:1\d|2[0-3])\.", "LOW", "Older Nginx branch detected — verify security patch level.")
    ]

    for blk in blocks:
        lines = [l.strip() for l in blk.splitlines() if l.strip()]
        host_header = lines[0]
        ip_m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", host_header)
        host_ip = ip_m.group(1) if ip_m else None

        parsed_ports = []
        raw_open_lines = []
        vuln_script_hits = []

        for l in lines:
            m = re.match(r"^(\d+/(?:tcp|udp))\s+(open|open\|filtered)\s+(\S+)(?:\s+(.*))?$", l, re.I)
            if m:
                port_proto = m.group(1)
                state = m.group(2)
                service = m.group(3)
                version = (m.group(4) or "").strip() or "Banner not disclosed"
                parsed_ports.append({
                    "port": port_proto,
                    "state": state,
                    "service": service,
                    "version": version
                })
                raw_open_lines.append(l)
            elif "VULNERABLE:" in l.upper() or "CVE-" in l.upper():
                vuln_script_hits.append(l.lstrip("|_ "))

        if host_ip:
            if any(p["port"].lower() in ("80/tcp", "8080/tcp") for p in parsed_ports):
                http_open_ips.add(host_ip)
            if any(p["port"].lower() in ("443/tcp", "8443/tcp") for p in parsed_ports):
                https_open_ips.add(host_ip)

        host_notes = []
        for pattern, sev, msg in port_rules:
            if any(re.match(pattern, p["port"], re.I) for p in parsed_ports):
                host_notes.append(f"[{sev}] {msg}")

        for sig, sev, msg in eol_signatures:
            if re.search(sig, blk, re.I):
                host_notes.append(f"[{sev}] {msg}")

        if re.search(r"Potentially risky methods:\s*.*TRACE", blk, re.I):
            host_notes.append("[MEDIUM] Risky HTTP TRACE method enabled (Cross-Site Tracing / XST risk) — disable TraceEnable.")

        if re.search(r"TLSv1\.[01]:", blk, re.I):
            host_notes.append("[MEDIUM] Weak TLS 1.0/1.1 ciphers supported — disable legacy TLS protocols.")

        for vh in vuln_script_hits[:8]:
            host_notes.append(f"[HIGH] Nmap NSE Vulnerability Hit: {vh}")

        triage_results.append({
            "host": host_header,
            "ip": host_ip or host_header,
            "ports": parsed_ports,
            "open_ports": raw_open_lines,
            "assessments": host_notes or ["[INFO] Standard web/network services exposed; audit TLS & security headers."]
        })

    for h in live_hosts:
        h_ips = set(h.get("ips", []))
        has_443 = bool(h_ips & https_open_ips)
        has_80 = bool(h_ips & http_open_ips)
        if has_443 and h["web_type"] in ("NON_WEB", "HTTP_ONLY"):
            h["web_status"] = "HTTPS + HTTP (Nmap Confirmed)"
            h["web_type"] = "WEB_LIVE"
        elif has_80 and h["web_type"] == "NON_WEB":
            h["web_status"] = "HTTP OPEN (Nmap Confirmed)"
            h["web_type"] = "HTTP_ONLY"
            if not any(h["subdomain"] in f[1] for f in dns_findings):
                dns_findings.append((
                    "LOW",
                    f"HTTP-Only Service ({h['subdomain']})",
                    "Nmap confirmed port 80 open without port 443 TLS."
                ))

    return triage_results


def run_phase4_nmap(targets, live_hosts, dns_findings, report_dir, domain, scan_mode="light", skip_nmap=False, nmap_file=None):
    raw_output = ""

    if nmap_file:
        if os.path.exists(nmap_file):
            print(f"  {C.GREEN}✓{C.RESET} Parsing existing Nmap file: {C.BOLD}{nmap_file}{C.RESET}")
            with open(nmap_file, "r", encoding="utf-8", errors="ignore") as f:
                raw_output = f.read()
        else:
            print(f"  {C.RED}[!] Specified Nmap file not found: {nmap_file}{C.RESET}")
            return "", []
    elif skip_nmap:
        print(f"  {C.DIM}→ Nmap scan skipped (--no-nmap flag provided).{C.RESET}")
        return "", []
    else:
        if not ensure_nmap_available():
            return "", []

        cdn_ips = set()
        for h in live_hosts:
            srv = (h.get("server_header") or "").lower()
            if any(k in srv for k in ("hcdn", "cloudflare", "cloudfront", "akamai", "fastly")):
                cdn_ips.update(h.get("ips", []))

        all_targets = sorted(list(targets))[:15]
        origin_targets = [ip for ip in all_targets if ip not in cdn_ips] or all_targets
        active_targets = origin_targets if scan_mode == "deep" else all_targets
        nmap_save_path = os.path.join(report_dir, f"{domain}_nmap.txt")

        if scan_mode == "deep":
            cmd = [
                "nmap", "-sT", "-sV", "-Pn", "--top-ports", "200",
                "--max-retries", "2", "--version-intensity", "5",
                "--script", "default,http-methods,ssl-enum-ciphers",
                
                "-oN", nmap_save_path,
                *active_targets
            ]
            timeout_sec = 900
            mode_desc = f"DEEP VAPT SCAN (Top 200 Ports + NSE SSL/HTTP Scripts on {len(active_targets)} Origin IP(s); {len(cdn_ips)} CDN IPs filtered)"
        else:
            cmd = [
                "nmap", "-sT", "-sV", "-Pn",
                "-p", "21,22,25,53,80,110,143,443,445,3306,3389,5432,8080,8443",
                
                "-oN", nmap_save_path,
                *active_targets
            ]
            timeout_sec = 300
            mode_desc = "LIGHT SCAN (Top 14 Critical Service Ports)"

        print(f"  {C.MAGENTA}→ Profile :{C.RESET} {C.BOLD}{mode_desc}{C.RESET}")
        print(f"  {C.CYAN}→ Command :{C.RESET} {C.DIM}{' '.join(cmd)}{C.RESET}")

        start_ts = datetime.now()
        try:
            target_count = len(cmd) - (cmd.index("-oN") + 2) if "-oN" in cmd else 1
            stop_spinner = threading.Event()
            frames = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]
            def _animate():
                idx = 0
                while not stop_spinner.is_set():
                    frame = frames[idx % len(frames)]
                    sys.stdout.write(f"\r  {C.CYAN}{frame}{C.RESET} Scanning ports & fingerprinting services on {C.BOLD}{target_count}{C.RESET} target(s)...   ")
                    sys.stdout.flush()
                    idx += 1
                    time.sleep(0.12)
            t_spin = threading.Thread(target=_animate, daemon=True)
            t_spin.start()
            proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                proc.wait(timeout=timeout_sec)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                stop_spinner.set()
                t_spin.join()
                print(f"\n  {C.YELLOW}[!] Nmap scan timed out after {timeout_sec}s — recovering partial results...{C.RESET}")
            finally:
                if not stop_spinner.is_set():
                    stop_spinner.set()
                    t_spin.join()
            sys.stdout.write(f"\r  {C.GREEN}✓{C.RESET} Port scan & service fingerprinting completed on {C.BOLD}{target_count}{C.RESET} target(s).          \n")
            sys.stdout.flush()
            if os.path.exists(nmap_save_path):
                with open(nmap_save_path, "r", encoding="utf-8", errors="ignore") as f:
                    raw_output = f.read()
                if raw_output.strip():
                    print(f"  {C.GREEN}✓{C.RESET} Raw Nmap output saved to: {C.BOLD}{nmap_save_path}{C.RESET}")
                else:
                    print(f"  {C.YELLOW}[!] Nmap finished with empty output (check target firewall or internet connectivity).{C.RESET}")
        except Exception as e:
            print(f"\n  {C.RED}[!] Nmap execution failed: {e}{C.RESET}")
            return "", []

    if not raw_output:
        return "", []

    triage_results = parse_nmap_output(raw_output, live_hosts, dns_findings)
    return raw_output, triage_results


# --- Phase 5: Deduplicated Executive Report + CVE Export ---
def deduplicate_findings(findings_list):
    seen = set()
    unique = []
    for sev, title, detail in findings_list:
        norm_title = re.sub(r"\(https?://www\.", "(https://", title.lower())
        norm_title = re.sub(r"\(www\.", "(", norm_title)
        key = (sev, norm_title, detail.lower())
        if key not in seen:
            seen.add(key)
            unique.append((sev, title, detail))
    return unique


def export_reports(domain, scan_mode, live_hosts, unique_ips, combined_findings, cve_suggestions, dns_records, nmap_triage, report_dir, out_prefix):
    date_str = datetime.now(IST).strftime("%Y-%m-%d %H:%M:%S")
    high_cnt = sum(1 for h in live_hosts if h["severity"] == "HIGH")
    med_cnt = sum(1 for h in live_hosts if h["severity"] == "MEDIUM")
    web_cnt = sum(1 for h in live_hosts if h["web_type"] in ("WEB_LIVE", "HTTP_ONLY"))

    md = [
        f"# NSCAN VAPT & Attack Surface Assessment Report — `{domain}`",
        f"- **Tool & Author:** NSCAN v2.0 by **{__author__}** ([GitHub: @Avira50]({__github__}))",
        f"- **Scan Profile:** `{scan_mode.upper()} VAPT SCAN`",
        f"- **Generated:** {date_str}",
        f"- **Report Location:** `{report_dir}/`",
        f"- **Active Subdomains:** {len(live_hosts)} ({high_cnt} HIGH, {med_cnt} MEDIUM)",
        f"- **Web Reachable:** {web_cnt} | **Unique IPs:** {len(unique_ips)} | **CVEs Flagged:** {len(cve_suggestions)}\n",
        "## 1. Security Findings & Perimeter Posture\n"
    ]
    if combined_findings:
        for idx, (sev, title, detail) in enumerate(combined_findings, 1):
            md.append(f"{idx}. **[{sev}] {title}** — {detail}")
    else:
        md.append("No SPF, DMARC, web header, or CNAME takeover misconfigurations flagged.")

    if cve_suggestions:
        md.append("\n## 2. Suggested CVEs & Version Advisories (NIST NVD)\n")
        md.append("| CVE ID | Severity | CVSS | Matched Software | Advisory Summary |")
        md.append("|---|---|---|---|---|")
        for c in cve_suggestions:
            md.append(f"| **{c['cve_id']}** | {c['severity']} | {c['cvss']} | `{c['software']}` | {c['summary']} |")

    md.append("\n## 3. Active Subdomains & Attack Surface\n")
    md.append("| # | Subdomain | Severity | IP / CNAME | Web Status | Server / Title |")
    md.append("|---|---|---|---|---|---|")
    for idx, h in enumerate(live_hosts, 1):
        meta = " | ".join(x for x in [h.get("server_header"), h.get("page_title")] if x) or h["note"]
        md.append(f"| {idx} | `{h['subdomain']}` | {h['severity']} | `{h['display_ip']}` | {h['web_status']} | {meta} |")

    if nmap_triage:
        md.append("\n## 4. Nmap Open Ports, Running Services & Triage\n")
        for item in nmap_triage:
            md.append(f"### Host: `{item['host']}`")
            if item["ports"]:
                md.append("| Port / Proto | State | Service | Version / Banner |")
                md.append("|---|---|---|---|")
                for p in item["ports"]:
                    md.append(f"| `{p['port']}` | {p['state']} | **{p['service']}** | {p['version']} |")
                md.append("")
            else:
                md.append("- No open ports detected in scanned range.\n")
            for a in item["assessments"]:
                md.append(f"- {a}")
            md.append("")

    md_path = os.path.join(report_dir, f"{out_prefix}.md")
    json_path = os.path.join(report_dir, f"{out_prefix}.json")

    all_findings_json = [{"severity": s, "title": t, "detail": d} for s, t, d in combined_findings]
    for c in cve_suggestions:
        all_findings_json.append({
            "severity": "HIGH" if c["severity"] in ("CRITICAL", "HIGH") else c["severity"],
            "title": f"{c['cve_id']} (CVSS {c['cvss']}) — {c['software']}",
            "detail": c["summary"]
        })

    with open(md_path, "w", encoding="utf-8") as f:
        f.write("\n".join(md) + "\n")

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump({
            "tool": "NSCAN v2.0",
            "author": __author__,
            "github": __github__,
            "scan_mode": scan_mode.upper(),
            "target": domain,
            "report_folder": report_dir,
            "generated_at": date_str,
            "metrics": {
                "active_subdomains": len(live_hosts),
                "web_reachable": web_cnt,
                "high_risk": high_cnt,
                "cves_flagged": len(cve_suggestions),
                "unique_ips": sorted(unique_ips)
            },
            "dns_records": dns_records,
            "dns_findings": all_findings_json,
            "cve_suggestions": cve_suggestions,
            "subdomains": live_hosts,
            "nmap_triage": nmap_triage
        }, f, indent=2)

    return md_path, json_path


def main():
    parser = argparse.ArgumentParser(
        prog="nscan",
        description=f"NSCAN v2.0 — Automated Recon, CVE & VAPT Engine by {__author__} ({__github__})",
        epilog=f"Developed by {__author__} | GitHub: @Avira50 ({__github__}) — Authorized security testing only."
    )
    parser.add_argument("-d", "--domain", required=True, help="Target root domain (e.g., vulnweb.com)")
    parser.add_argument("-m", "--mode", choices=["light", "deep"], help="Scan profile: 'light' or 'deep'")
    parser.add_argument("-w", "--wordlist", help="Path to custom subdomain wordlist file")
    parser.add_argument("-t", "--threads", type=int, default=25, help="Resolver thread count (default: 25)")
    parser.add_argument("--no-nmap", action="store_true", help="Skip automatic Nmap port & service scan")
    parser.add_argument("--nmap-file", help="Path to existing Nmap output file for Phase 4 parsing")
    parser.add_argument("-o", "--output", help="Output filename prefix inside report folder (default: <domain>_nscan)")
    parser.add_argument("-y", "--yes", action="store_true", help="Confirm authorized scope non-interactively")
    parser.add_argument("-v", "--version", action="version", version=f"NSCAN v2.0 by {__author__} ({__github__})")
    args = parser.parse_args()

    print(BANNER)

    domain = re.sub(r"^https?://", "", args.domain.strip().lower()).split("/")[0].split(":")[0].lstrip("*.")
    if "." not in domain:
        print(f"{C.RED}[!] Invalid domain format.{C.RESET}")
        sys.exit(1)

    if not args.yes:
        print(f"{C.YELLOW}[!] AUTHORIZED SCOPE GATE:{C.RESET} You must hold written authorization to assess {C.BOLD}{domain}{C.RESET}.")
        ans = input("Confirm explicit authorization? [y/N]: ").strip().lower()
        if ans not in ("y", "yes"):
            print(f"{C.RED}Aborted.{C.RESET}")
            sys.exit(0)

    if args.mode:
        scan_mode = args.mode.lower()
    else:
        print(f"\n{C.CYAN}{C.BOLD}[?] Select VAPT Scan Profile:{C.RESET}")
        print(f"    {C.GREEN}[1] Light Scan{C.RESET} {C.DIM}(Fast Recon: OSINT + Top 14 Ports + DNS Audit | Est. Time: ~1-2 mins){C.RESET}")
        print(f"    {C.MAGENTA}[2] Deep Scan {C.RESET} {C.DIM}(Heavy VAPT: Top 1000 Ports + NSE Vuln/SSL Scripts + Auto CVE Lookup + Cookie/Header/Path Fuzzing | Est. Time: ~1-3 mins){C.RESET}")
        mode_choice = input(f"\n    {C.BOLD}Enter choice [1/2] (default: 1): {C.RESET}").strip()
        scan_mode = "deep" if mode_choice == "2" else "light"

    deep_mode = (scan_mode == "deep")
    mode_badge = f"{C.MAGENTA}DEEP VAPT SCAN{C.RESET}" if deep_mode else f"{C.GREEN}LIGHT SCAN{C.RESET}"
    print(f"\n{C.GREEN}[+] Active Scan Mode:{C.RESET} {C.BOLD}{mode_badge}{C.RESET}")

    report_dir, folder_display = create_report_folder("reports")
    print(f"{C.GREEN}[+] Report Session Directory:{C.RESET} {C.BOLD}{folder_display}/{C.RESET}")

    # PHASE 1
    print(f"\n{C.CYAN}{C.BOLD}[PHASE 1/5] Subdomain Enumeration (OSINT + Wordlist + DoH)...{C.RESET}")
    wildcard_ips = detect_wildcard_ips(domain)
    if wildcard_ips:
        print(f"  {C.YELLOW}!{C.RESET} Wildcard DNS detected ({', '.join(wildcard_ips)}) — filtering brute-force noise.")

    candidates = gather_osint_candidates(domain)
    print(f"  {C.GREEN}✓{C.RESET} Passive OSINT collected {C.BOLD}{len(candidates)}{C.RESET} candidates.")

    words = set(DEFAULT_WORDLIST)
    if args.wordlist and os.path.exists(args.wordlist):
        with open(args.wordlist, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                w = re.sub(r"[^a-z0-9-]", "", line.strip().lower())
                if w:
                    words.add(w)

    for w in words:
        candidates.setdefault(f"{w}.{domain}", set()).add("Wordlist")
    candidates.setdefault(domain, set()).add("Root")

    total = len(candidates)
    live_hosts = []
    unique_ips = set()
    completed = 0

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.threads) as ex:
        futures = {ex.submit(resolve_host, sub, srcs, wildcard_ips): sub for sub, srcs in candidates.items()}
        for fut in concurrent.futures.as_completed(futures):
            completed += 1
            res = fut.result()
            if res:
                live_hosts.append(res)
                unique_ips.update(res["ips"])
            if completed % 15 == 0 or completed == total:
                sys.stdout.write(f"\r  {C.BLUE}→{C.RESET} Resolving DNS: {completed}/{total} ({len(live_hosts)} live)")
                sys.stdout.flush()
    print()

    # PHASE 2
    phase2_label = "Deep Web Audit (Headers, Cookies, HTTP Methods, TLS & Path Fuzzing)" if deep_mode else "Probing HTTP/HTTPS Services (HEAD + GET Fallback)"
    print(f"\n{C.CYAN}{C.BOLD}[PHASE 2/5] {phase2_label}...{C.RESET}")
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        live_hosts = list(ex.map(lambda h: probe_web(h, deep_mode=deep_mode), live_hosts))

    deep_web_findings = []
    for h in live_hosts:
        deep_web_findings.extend(h.get("deep_findings", []))

    # PHASE 3
    print(f"\n{C.CYAN}{C.BOLD}[PHASE 3/5] Auditing DNS Security Posture (SPF / DMARC / CNAME)...{C.RESET}")
    dns_findings, dns_records = audit_dns_posture(domain, live_hosts)

    # PHASE 4
    print(f"\n{C.CYAN}{C.BOLD}[PHASE 4/5] Nmap Port Scan, Service Fingerprinting & Auto CVE Lookup...{C.RESET}")
    _, nmap_triage = run_phase4_nmap(
        unique_ips or [domain],
        live_hosts,
        dns_findings,
        report_dir=report_dir,
        domain=domain,
        scan_mode=scan_mode,
        skip_nmap=args.no_nmap,
        nmap_file=args.nmap_file
    )

    # Auto CVE Lookup from detected software banners (Nmap + HTTP headers)
    cve_suggestions = []
    if deep_mode:
        software_queries = set()
        for h in live_hosts:
            for field in (h.get("powered_by", ""), h.get("server_header", "")):
                if field and re.search(r"\d+\.\d+", field):
                    software_queries.add(field.replace("/", " "))
        for item in nmap_triage:
            for p in item.get("ports", []):
                ver = p.get("version", "")
                if ver and ver != "Banner not disclosed" and re.search(r"\d+\.\d+", ver):
                    clean_ver = re.sub(r"\(.*?\)", "", ver).strip()
                    software_queries.add(clean_ver)

        if software_queries:
            print(f"  {C.MAGENTA}→{C.RESET} Querying NIST NVD API for CVEs on: {C.BOLD}{', '.join(sorted(software_queries))}{C.RESET}")
            for sq in sorted(software_queries)[:6]:
                cve_suggestions.extend(lookup_cves_nvd(sq, max_results=3))

    for h in live_hosts:
        classify_severity(h)

    sev_rank = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    live_hosts.sort(key=lambda x: (sev_rank[x["severity"]], x["subdomain"]))

    print(f"\n{C.BOLD}{'SEV':<8} {'SUBDOMAIN':<30} {'IP / CNAME':<20} {'WEB PROBE':<26} {'SERVER / TITLE'}{C.RESET}")
    print("-" * 108)
    for h in live_hosts:
        sc = C.RED if h["severity"] == "HIGH" else (C.YELLOW if h["severity"] == "MEDIUM" else C.DIM)
        info = h.get("server_header") or h.get("page_title") or "-"
        print(f"{sc}{h['severity']:<8}{C.RESET} {h['subdomain']:<30} {C.CYAN}{h['display_ip']:<20}{C.RESET} {h['web_status']:<26} {C.DIM}{info[:24]}{C.RESET}")

    if nmap_triage:
        print(f"\n{C.MAGENTA}{C.BOLD}Nmap Open Ports & Running Services Summary:{C.RESET}")
        for item in nmap_triage:
            print(f"\n  {C.BOLD}Target Host:{C.RESET} {C.CYAN}{item['host']}{C.RESET}")
            if item["ports"]:
                print(f"  {C.DIM}{'PORT':<12} {'STATE':<10} {'SERVICE':<14} {'VERSION / BANNER'}{C.RESET}")
                print(f"  {'-' * 74}")
                for p in item["ports"]:
                    print(f"  {C.GREEN}{p['port']:<12}{C.RESET} {p['state']:<10} {C.BOLD}{p['service']:<14}{C.RESET} {p['version']}")
            else:
                print(f"  {C.DIM}No open ports detected in scanned range.{C.RESET}")

            for a in item["assessments"]:
                print(f"    {C.YELLOW}•{C.RESET} {a}")

    if cve_suggestions:
        print(f"\n{C.RED}{C.BOLD}Suggested CVEs & Version Advisories ({len(cve_suggestions)}):{C.RESET}")
        for c in cve_suggestions:
            sc = C.RED if c["severity"] in ("CRITICAL", "HIGH") else C.YELLOW
            print(f"  {sc}[{c['severity']} | CVSS {c['cvss']}]{C.RESET} {C.BOLD}{c['cve_id']}{C.RESET} ({c['software']}): {c['summary']}")

    combined_obs = deduplicate_findings(dns_findings + deep_web_findings)
    if combined_obs:
        print(f"\n{C.YELLOW}{C.BOLD}Security & Perimeter Observations ({len(combined_obs)}):{C.RESET}")
        for sev, title, detail in combined_obs:
            sc = C.RED if sev == "HIGH" else (C.YELLOW if sev == "MEDIUM" else C.BLUE)
            print(f"  {sc}[{sev}]{C.RESET} {C.BOLD}{title}{C.RESET}: {detail}")

    # PHASE 5
    print(f"\n{C.CYAN}{C.BOLD}[PHASE 5/5] Compiling Executive VAPT Reports...{C.RESET}")
    out_prefix = args.output or f"{domain}_nscan"
    md_path, json_path = export_reports(
        domain, scan_mode, live_hosts, unique_ips, combined_obs, cve_suggestions, dns_records, nmap_triage, report_dir, out_prefix
    )
    print(f"  {C.GREEN}✓{C.RESET} Markdown Report : {C.BOLD}{md_path}{C.RESET}")
    print(f"  {C.GREEN}✓{C.RESET} JSON Telemetry  : {C.BOLD}{json_path}{C.RESET}\n")


if __name__ == "__main__":
    main()
