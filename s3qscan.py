#!/usr/bin/env python3
"""
s3qscan - Hidden path / exposed file scanner for website owners.

Only use this on sites you own or have written permission to test.

Normal mode:
    python3 s3qscan.py https://example.com --i-own-this

Infinite mode (keeps generating new candidate paths until Ctrl+C or --max):
    python3 s3qscan.py https://example.com --i-own-this --infinite --delay 0.2

Requires: pip install requests
"""

import argparse
import difflib
import hashlib
import itertools
import json
import random
import re
import socket
import ssl
import string
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from urllib.parse import urljoin, urlparse

import requests

requests.packages.urllib3.disable_warnings()

# ---------------------------------------------------------------- base wordlist

BUILTIN = {
    ".git/HEAD": "high", ".git/config": "high", ".svn/entries": "high",
    ".hg/": "high", ".gitignore": "low",
    ".env": "critical", ".env.local": "critical", ".env.production": "critical",
    ".env.bak": "critical", "config.php": "medium", "config.php.bak": "critical",
    "wp-config.php": "medium", "wp-config.php.bak": "critical",
    "wp-config.php~": "critical", "web.config": "medium", ".htaccess": "low",
    ".htpasswd": "critical", "config.json": "medium", "settings.py": "medium",
    "appsettings.json": "medium", "docker-compose.yml": "medium",
    "Dockerfile": "low", ".dockerenv": "low", "id_rsa": "critical",
    ".ssh/id_rsa": "critical", ".aws/credentials": "critical",
    "backup.zip": "critical", "backup.tar.gz": "critical", "backup.sql": "critical",
    "db.sql": "critical", "dump.sql": "critical", "database.sql": "critical",
    "site.zip": "high", "www.zip": "high", "public_html.zip": "high",
    "backup/": "high", "backups/": "high", "old/": "medium", "bak/": "medium",
    "admin/": "medium", "administrator/": "medium", "admin.php": "medium",
    "login": "info", "dashboard/": "medium", "phpmyadmin/": "high",
    "pma/": "high", "adminer.php": "high", "cpanel/": "medium",
    "manager/html": "high", "wp-admin/": "info", "wp-login.php": "info",
    "phpinfo.php": "high", "info.php": "high", "test.php": "medium",
    "debug/": "high", "server-status": "medium", "server-info": "medium",
    "console": "high", "actuator/": "high", "actuator/env": "critical",
    "actuator/heapdump": "critical", "_profiler/": "high", "telescope": "high",
    "error.log": "high", "error_log": "high", "access.log": "high",
    "debug.log": "high", "logs/": "medium", "storage/logs/laravel.log": "high",
    "npm-debug.log": "medium",
    "swagger.json": "medium", "swagger-ui/": "medium", "openapi.json": "medium",
    "api-docs": "medium", "graphql": "medium", "graphiql": "medium",
    "package.json": "low", "composer.json": "low", "composer.lock": "low",
    "package-lock.json": "low", ".DS_Store": "medium", "crossdomain.xml": "low",
    "robots.txt": "info", "sitemap.xml": "info", "uploads/": "low",
    "tmp/": "medium", "temp/": "medium", "private/": "medium",
}

RISK_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

SIGNATURES = {
    ".git/HEAD": r"^ref:\s*refs/",
    ".git/config": r"\[core\]",
    ".env": r"^[A-Z0-9_]+\s*=",
    "phpinfo.php": r"phpinfo\(\)|PHP Version",
    "info.php": r"phpinfo\(\)|PHP Version",
    "wp-config.php": r"DB_NAME|DB_PASSWORD",
    ".htpasswd": r"^\w+:\$?",
}

# ---------------------------------------------------------------- sensitive data detection (masked, not raw)

CRED_BEARING_NAMES = {
    ".env", "wp-config.php", "config.php", ".htpasswd", "docker-compose.yml",
    "secrets.yml", "secrets.json", "credentials.json", "service-account.json",
    "local.settings.json", "application.yml", "application.properties",
    "settings.py", "appsettings.json", "appsettings.development.json",
    "web.config", "credentials",
}

SECRET_KEY_RE = re.compile(
    r"""(?im)^[\s'"]*([A-Za-z0-9_.]*(?:PASS(?:WORD)?|SECRET|TOKEN|API[_-]?KEY|
        ACCESS[_-]?KEY|PRIVATE[_-]?KEY|DB[_-]?USER(?:NAME)?|USERNAME|AUTH)
        [A-Za-z0-9_.]*)['"]?\s*[:=]\s*['"]?([^'"\n;,}]{2,100})""",
    re.X,
)
HTPASSWD_RE = re.compile(r"(?m)^([\w.\-@]+):(\$\S+|\{SHA\}\S+)\s*$")


def is_cred_bearing(path):
    name = path.lower().rstrip("/").split("/")[-1]
    if name in CRED_BEARING_NAMES:
        return True
    if name.startswith(".env"):
        return True
    if name.startswith("wp-config.php"):
        return True
    if name.startswith("appsettings") and name.endswith(".json"):
        return True
    return False


def _mask(value):
    v = value.strip()
    if len(v) <= 4:
        return "*" * len(v)
    return f"{v[0]}{'*' * (len(v) - 2)}{v[-1]} ({len(v)} chars)"


def extract_secret_hints(path, text):
    """Finds sensitive key/value pairs but returns the value masked, never raw."""
    hints = []
    name = path.lower().rstrip("/").split("/")[-1]
    if name == ".htpasswd":
        for m in HTPASSWD_RE.finditer(text):
            hints.append((f"user:{m.group(1)}", _mask(m.group(2)), "htpasswd hash"))
            if len(hints) >= 15:
                break
    else:
        seen = set()
        for m in SECRET_KEY_RE.finditer(text):
            key, val = m.group(1).strip(), m.group(2).strip()
            if not val or key.lower() in seen:
                continue
            seen.add(key.lower())
            hints.append((key, _mask(val), ""))
            if len(hints) >= 15:
                break
    return hints

# Common words used to build combos in infinite mode (tried before raw brute-force)
COMMON_WORDS = [
    "backup", "old", "new", "test", "dev", "staging", "prod", "temp", "tmp",
    "data", "files", "upload", "uploads", "private", "secret", "hidden",
    "admin", "manage", "panel", "internal", "api", "v1", "v2", "beta",
    "archive", "export", "import", "dump", "db", "database", "sql",
    "config", "conf", "settings", "log", "logs", "cache", "storage",
    "assets", "static", "media", "docs", "doc", "report", "reports",
    "user", "users", "account", "accounts", "key", "keys", "token",
    "credential", "credentials", "source", "src", "build", "dist",
    "release", "www2", "mobile", "app", "site", "web", "portal",
]
COMMON_EXTS = ["", "/", ".php", ".zip", ".tar.gz", ".bak", ".old",
               ".sql", ".txt", ".json", ".log", ".env", "~"]

# High-risk keywords; if seen in a path name, the finding is treated as more serious
HOT_KEYWORDS = ("backup", "secret", "key", "password", "passwd", "credential",
                "dump", "sql", "env", "config", "private", "token", "db",
                "admin", "git", "aws", "ssh")


def rand_str(n=14, charset=string.ascii_lowercase + string.digits):
    return "".join(random.choices(charset, k=n))


def generate_combo_paths():
    """Combines common words + extensions + numbers; tried before raw brute-force."""
    for w in COMMON_WORDS:
        for ext in COMMON_EXTS:
            yield w + ext
    for w1, w2 in itertools.permutations(COMMON_WORDS, 2):
        for ext in ("", "/", ".zip", ".sql"):
            yield f"{w1}_{w2}{ext}"
            yield f"{w1}-{w2}{ext}"
    for w in COMMON_WORDS:
        for n in list(range(0, 30)) + [2020, 2021, 2022, 2023, 2024, 2025, 2026]:
            yield f"{w}{n}"
            yield f"{w}_{n}"
            yield f"{w}{n}.zip"
            yield f"{w}{n}/"


def generate_bruteforce_paths(charset, min_len, max_len):
    """Raw brute-force with increasing length; if max_len=None it's effectively infinite."""
    length = min_len
    while max_len is None or length <= max_len:
        for combo in itertools.product(charset, repeat=length):
            s = "".join(combo)
            yield s
            yield s + "/"
            yield s + ".php"
            yield s + ".zip"
        length += 1


def infinite_candidate_stream(charset, min_len, max_len):
    for p in generate_combo_paths():
        yield p
    for p in generate_bruteforce_paths(charset, min_len, max_len):
        yield p


# ---------------------------------------------------------------- dedicated mode: hidden admin panel finder only

ADMIN_PATHS = {
    "admin/": "info", "administrator/": "info", "admin/login": "info",
    "admin/login.php": "info", "admin/index.php": "info", "admin/home": "info",
    "admin/dashboard": "info", "admin_area/": "info", "adminpanel/": "info",
    "admincp/": "info", "admin-panel/": "info", "cp/": "info", "cpanel/": "medium",
    "controlpanel/": "info", "moderator/": "info", "manage/": "info",
    "management/": "info", "backend/": "info", "backoffice/": "info",
    "webadmin/": "info", "siteadmin/": "info", "useradmin/": "info",
    "sysadmin/": "info", "superadmin/": "info", "admin1/": "info",
    "admin2/": "info", "admin3/": "info", "admin99/": "info",
    "admin_old/": "medium", "admin_new/": "info", "admin.php": "info",
    "administrator.php": "info", "login.php": "info", "login/": "info",
    "signin/": "info", "auth/": "info", "auth/login": "info", "panel/": "info",
    "panel/login": "info", "secure/": "info", "private/admin/": "medium",
    "wp-admin/": "info", "wp-login.php": "info", "user/login": "info",
    "member/login": "info", "staff/": "info", "staff/login": "info",
    "console/": "info", "console/login": "info", "dashboard/": "info",
    "dashboard/login": "info", "system/": "info", "system/login": "info",
    "office/": "info", "intranet/": "info", "portal/": "info",
    "portal/admin": "info", "admin/cp.php": "info", "admin_login.php": "info",
    "administrator/index.php": "info", "adm/": "info", "adm/login": "info",
    # common Persian/custom names frequently used by Iranian webmasters
    "modir/": "info", "modiriat/": "info", "panel-modiriat/": "info",
    "cp-modiriat/": "info", "admin-site/": "info", "newadmin/": "info",
    "oldadmin/": "medium", "secretadmin/": "medium", "hiddenadmin/": "medium",
}

ADMIN_WORDS = [
    "admin", "administrator", "manage", "manager", "control", "cp", "panel",
    "backend", "backoffice", "webadmin", "siteadmin", "useradmin", "sysadmin",
    "superadmin", "moderator", "staff", "portal", "console", "dashboard",
    "secure", "private", "system", "office", "root", "master", "owner",
    "operator", "modir", "modiriat",
]
ADMIN_VARIANTS = ["", "/", "panel", "_panel", "-panel", "area", "_area", "cp",
                  "login", "_login", "-login", ".php", "/login", "/login.php",
                  "/index.php", "/dashboard"]
ADMIN_TAGS = ["site", "login", "secure", "new", "old", "secret", "hidden",
              "test", "backup", "v2", "2024", "2025", "2026"]


def generate_admin_combo():
    """Combines common admin-panel words + prefix/suffix; tried before raw brute-force."""
    for w in ADMIN_WORDS:
        for v in ADMIN_VARIANTS:
            yield w + v
    for w in ADMIN_WORDS:
        for n in list(range(0, 100)) + [2020, 2021, 2022, 2023, 2024, 2025, 2026]:
            yield f"{w}{n}/"
            yield f"{w}_{n}/"
            yield f"{w}{n}.php"
    for w in ADMIN_WORDS:
        for tag in ADMIN_TAGS:
            yield f"{w}-{tag}/"
            yield f"{tag}-{w}/"
            yield f"{w}_{tag}/"


def generate_admin_bruteforce(charset, min_len, max_len):
    """Raw brute-force, always combined with an admin-panel keyword; increasing length, effectively infinite."""
    length = min_len
    while max_len is None or length <= max_len:
        for combo in itertools.product(charset, repeat=length):
            s = "".join(combo)
            yield f"admin-{s}/"
            yield f"{s}-admin/"
            yield f"panel-{s}/"
            yield f"cp-{s}/"
            yield f"{s}admin/"
        length += 1


def admin_infinite_stream(charset, min_len, max_len):
    for p in generate_admin_combo():
        yield p
    for p in generate_admin_bruteforce(charset, min_len, max_len):
        yield p


# ---------------------------------------------------------------- colors

GREEN = "\033[92m"
YELLOW = "\033[93m"
GRAY = "\033[90m"
RED = "\033[91m"
RESET = "\033[0m"
RISK_COLOR = {"critical": RED, "high": RED, "medium": YELLOW, "low": GRAY, "info": GRAY}


# ---------------------------------------------------------------- suggest a switch after a failure

def suggest_for_exception(exc):
    """Based on the error type, suggests relevant CLI switch(es)."""
    msg = str(exc).lower()
    name = exc.__class__.__name__
    suggestions = []

    if isinstance(exc, requests.exceptions.SSLError) or "certificate" in msg or "ssl" in msg:
        suggestions.append("--insecure   (if the site's SSL certificate is broken or self-signed)")

    if isinstance(exc, requests.exceptions.ProxyError):
        suggestions.append("Proxy isn't responding; check --proxy / --proxy-list, or try without a proxy")

    if isinstance(exc, (requests.exceptions.ConnectTimeout, requests.exceptions.ReadTimeout)) or "timed out" in msg or "timeout" in name.lower():
        suggestions.append("--timeout 20   (increase the wait time)")
        suggestions.append("--delay 0.3    (if the server is responding slowly under load)")

    if isinstance(exc, (socket.gaierror,)) or "name or service not known" in msg or "getaddrinfo failed" in msg or "nodename nor servname" in msg:
        suggestions.append("Double-check the domain (typo, or it may have no DNS right now)")

    if isinstance(exc, requests.exceptions.ConnectionError) and not suggestions:
        suggestions.append("--proxy or --proxy-list   (if your IP got blocked by the site)")
        suggestions.append("--schemes http,https   (if this protocol isn't answering)")
        suggestions.append("--delay 0.5   (if the server is rejecting fast requests)")

    if not suggestions:
        suggestions.append("Try --insecure or --timeout 20")
        suggestions.append("--proxy / --proxy-list   (your IP may be rate-limited)")

    return suggestions


def print_failure(context, exc):
    print(f"{YELLOW}[!] {context} ({exc.__class__.__name__}: {exc}){RESET}")
    for s in suggest_for_exception(exc):
        print(f"    {GRAY}💡 Suggestion: {s}{RESET}")


def print_file_error(context, path, hint="Check the file path, it may be mistyped or not exist."):
    print(f"{YELLOW}[!] {context}: '{path}' not found or not readable.{RESET}")
    print(f"    {GRAY}💡 Suggestion: {hint}{RESET}")


def is_good_find(status, risk, note):
    """Green = the link is actually open/reachable and worth reviewing."""
    if "protected" in note or "redirect" in note:
        return False
    if status in (200, 206):
        if risk in ("critical", "high", "medium"):
            return True
        if risk == "bruteforce":  # a self-generated candidate, not predefined anywhere, but it got a response
            return True
    return False


def classify_bruteforce_risk(path):
    low = path.lower()
    if any(k in low for k in HOT_KEYWORDS):
        return "bruteforce"  # unknown finding but contains a sensitive keyword -> counted green if status 200
    return "low"


# ---------------------------------------------------------------- stronger test mode (--deep)

LISTING_RE = re.compile(
    r"Index of /|<title>Index of|Directory Listing For|<h1>Index of|"
    r"\[To Parent Directory\]|Parent Directory</a>",
    re.I,
)

EXTENDED_PATHS = {
    ".well-known/security.txt": "info", ".well-known/openid-configuration": "low",
    "xmlrpc.php": "medium", "feed/": "info", "rss.xml": "info", "humans.txt": "info",
    "ads.txt": "info", "app-ads.txt": "info",
    "WEB-INF/web.xml": "high", "WEB-INF/": "high", "META-INF/": "medium",
    "struts.xml": "high", "elmah.axd": "high", "trace.axd": "high", "glimpse.axd": "medium",
    "_catalogs/": "low", "umbraco/": "info", "typo3/": "info", "typo3conf/": "medium",
    "jenkins/": "high", "gitlab/": "info", "grafana/": "info", "kibana/": "info",
    "solr/": "high", "elasticsearch/": "high", "_vti_bin/": "medium",
    "vendor/": "medium", "vendor/composer/": "medium", "node_modules/": "low",
    ".idea/": "medium", ".vscode/": "low", ".vs/": "low",
    "yarn.lock": "low", "Gemfile": "low", "Gemfile.lock": "low",
    "requirements.txt": "low", "Pipfile": "low", "Pipfile.lock": "low",
    "manage.py": "medium", "artisan": "medium",
    "application.yml": "high", "application.properties": "high",
    "local.settings.json": "critical", "appsettings.Development.json": "critical",
    "secrets.yml": "critical", "secrets.json": "critical", "credentials.json": "critical",
    "firebase.json": "medium", "service-account.json": "critical",
    "storage/": "medium", "storage/app/": "medium", "bootstrap/cache/": "low",
    "sitemap_index.xml": "info", "sitemap1.xml": "info",
    "api/v1/": "low", "api/v2/": "low", "api/swagger/": "medium",
    "graphql/console": "medium", "health": "info", "healthz": "info",
    "metrics": "medium", "status": "info", "version": "info", "build-info.json": "info",
}

BACKUP_SUFFIXES = [".bak", ".old", ".orig", ".save", ".swp", ".tmp",
                    "~", ".1", ".copy", "_backup", ".backup", ".zip", ".rar"]

SENSITIVE_BASENAMES = ["admin", "login", "config", "backup", "dashboard",
                        "wp-admin", "upload", "db"]

RECURSE_WORDS = sorted(set(COMMON_WORDS + [
    "index.php", "index.html", ".env", "config.php", "backup.zip", "db.sql",
    ".git/HEAD", ".htaccess", "web.config", "readme.txt", "README.md",
    "error_log", "access.log", "test.php", "info.php",
]))


def backup_variants(path):
    if path.endswith("/"):
        return []
    return [path + suf for suf in BACKUP_SUFFIXES]


def case_variants(name):
    return list({name, name.capitalize(), name.upper()})


def build_deep_wordlist(base_paths):
    """For --deep mode: extended wordlist + backup-extension testing + case variants."""
    extra = dict(EXTENDED_PATHS)
    for p, risk in list(base_paths.items()):
        for v in backup_variants(p):
            extra.setdefault(v, "medium")
    for base in SENSITIVE_BASENAMES:
        base_risk = base_paths.get(base, base_paths.get(base + "/", "medium"))
        for v in case_variants(base):
            extra.setdefault(v, base_risk)
            extra.setdefault(v + "/", base_risk)
    return extra


# ---------------------------------------------------------------- scanner

class ProxyPool:
    """Rotates between multiple proxies to spread out requests; thread-safe."""

    def __init__(self, proxies):
        self.proxies = proxies or []
        self._lock = threading.Lock()
        self._cycle = itertools.cycle(self.proxies) if self.proxies else None
        self._dead = set()
        self._warned_exhausted = False

    def get(self):
        if not self._cycle:
            return None
        with self._lock:
            for _ in range(len(self.proxies)):
                p = next(self._cycle)
                if p not in self._dead:
                    return p
            if not self._warned_exhausted:
                self._warned_exhausted = True
                print(f"\n{YELLOW}[!] All given proxies have died; requests will now go out directly.{RESET}")
                print(f"    {GRAY}💡 Suggestion: refresh --proxy-list with a new set of proxies.{RESET}")
            return None  # all dead

    def mark_dead(self, proxy):
        if proxy:
            self._dead.add(proxy)

    @property
    def alive_count(self):
        return len(self.proxies) - len(self._dead)


def _to_proxies_dict(proxy_url):
    """Converts a string like 'http://ip:port' or 'http://user:pass@ip:port' into a requests proxies dict."""
    if not proxy_url:
        return None
    if "://" not in proxy_url:
        proxy_url = "http://" + proxy_url
    return {"http": proxy_url, "https": proxy_url}


class Scanner:
    def __init__(self, base, threads, timeout, delay, headers, verify, proxy_pool=None):
        self.base = base.rstrip("/") + "/"
        self.threads = threads
        self.timeout = timeout
        self.delay = delay
        self.verify = verify
        self.proxy_pool = proxy_pool
        self.session = requests.Session()
        self.session.headers.update(headers)
        self.baseline = self._calibrate()

    def _get(self, url):
        proxy = self.proxy_pool.get() if self.proxy_pool else None
        proxies = _to_proxies_dict(proxy)
        try:
            return self.session.get(
                url, timeout=self.timeout, allow_redirects=False,
                verify=self.verify, proxies=proxies,
            )
        except requests.RequestException:
            if proxy:
                self.proxy_pool.mark_dead(proxy)
            raise

    def _calibrate(self):
        samples = []
        for suffix in ("", "/", ".php"):
            try:
                r = self._get(urljoin(self.base, rand_str() + suffix))
                samples.append((r.status_code, len(r.content)))
            except requests.RequestException:
                pass
        return samples

    def _is_soft_404(self, status, length):
        for s, l in self.baseline:
            if s == status and abs(l - length) <= max(50, l * 0.03):
                return True
        return False

    def check(self, path, risk):
        if self.delay:
            time.sleep(self.delay)
        url = urljoin(self.base, path.lstrip("/"))
        try:
            r = self._get(url)
        except requests.RequestException:
            return None

        status, length = r.status_code, len(r.content)
        if status in (404, 410, 400, 500, 502, 503):
            return None
        if self._is_soft_404(status, length):
            return None

        note = ""
        if status == 200 and LISTING_RE.search(r.text[:3000]):
            note = "directory listing enabled"
            risk = "critical"
        else:
            sig = SIGNATURES.get(path)
            if sig and status == 200:
                if re.search(sig, r.text[:4000], re.M):
                    note = "content-verified"
                else:
                    return None
        if status in (301, 302, 307, 308):
            note = f"redirect -> {r.headers.get('Location', '?')}"
            if "login" in note.lower():
                risk = "info"
        if status in (401, 403):
            note = "exists but protected"

        secrets = []
        if status == 200 and is_cred_bearing(path):
            secrets = extract_secret_hints(path, r.text[:20000])
            if secrets:
                risk = "critical"
                note = (note + "; " if note else "") + f"{len(secrets)} sensitive value(s) found (masked)"

        return {
            "url": url, "path": path, "status": status,
            "size": length, "risk": risk, "note": note, "secrets": secrets,
        }

    def harvest(self):
        found = {}
        try:
            r = self._get(urljoin(self.base, "robots.txt"))
            if r.status_code == 200:
                for m in re.finditer(r"^(?:Dis)?[Aa]llow:\s*(\S+)", r.text, re.M):
                    p = m.group(1).split("*")[0].split("$")[0]
                    if p and p != "/":
                        found[p.lstrip("/")] = "info"
        except requests.RequestException:
            pass
        try:
            r = self._get(urljoin(self.base, "sitemap.xml"))
            if r.status_code == 200:
                host = urlparse(self.base).netloc
                for u in re.findall(r"<loc>([^<]+)</loc>", r.text):
                    pu = urlparse(u)
                    if pu.netloc == host and pu.path.strip("/"):
                        found[pu.path.lstrip("/")] = "info"
        except requests.RequestException:
            pass
        return found


# ---------------------------------------------------------------- site security test against this attack

STATUS_COLOR = {"pass": GREEN, "info": GRAY, "warn": YELLOW, "fail": RED}
STATUS_LABEL = {"pass": "OK", "info": "INFO", "warn": "WARN", "fail": "FAIL"}

WAF_SIGNATURES = [
    ("Cloudflare", lambda h, c: "cf-ray" in h or "cloudflare" in h.get("server", "")),
    ("Sucuri", lambda h, c: any("sucuri" in k for k in h)),
    ("Akamai", lambda h, c: "akamai" in h.get("server", "")),
    ("Imperva / Incapsula", lambda h, c: any("incap" in k.lower() for k in c)),
    ("AWS CloudFront", lambda h, c: "x-amz-cf-id" in h or "cloudfront" in h.get("via", "")),
    ("Fastly", lambda h, c: "x-fastly-request-id" in h or "fastly" in h.get("x-served-by", "")),
    ("F5 BIG-IP", lambda h, c: any("bigip" in k.lower() for k in c)),
    ("ModSecurity", lambda h, c: "mod_security" in h.get("server", "")),
    ("Vercel", lambda h, c: "x-vercel-id" in h),
]

# Generic, harmless probe requests just to observe WAF reaction (no real data extraction)
WAF_PROBES = [
    ("../../../../etc/passwd", "path traversal pattern"),
    ("%2e%2e%2f%2e%2e%2f%2e%2e%2f", "encoded traversal pattern"),
    ("?q=<script>alert(1)</script>", "XSS-like pattern"),
    ("?id=1' OR '1'='1", "SQLi-like pattern"),
]


def _security_headers_report(headers):
    h = headers
    checks = []

    csp = h.get("Content-Security-Policy")
    checks.append(("Content-Security-Policy", "pass" if csp else "warn",
                    "set" if csp else "not set"))

    hsts = h.get("Strict-Transport-Security")
    checks.append(("Strict-Transport-Security (HSTS)", "pass" if hsts else "warn",
                    hsts or "not set"))

    xcto = h.get("X-Content-Type-Options", "")
    checks.append(("X-Content-Type-Options", "pass" if xcto.lower() == "nosniff" else "warn",
                    xcto or "not set"))

    xfo = h.get("X-Frame-Options")
    has_frame_protect = bool(xfo) or (csp and "frame-ancestors" in csp)
    checks.append(("X-Frame-Options / frame-ancestors", "pass" if has_frame_protect else "warn",
                    xfo or ("via CSP" if has_frame_protect else "not set")))

    rp = h.get("Referrer-Policy")
    checks.append(("Referrer-Policy", "pass" if rp else "info", rp or "not set"))

    server = h.get("Server", "")
    xpb = h.get("X-Powered-By", "")
    disclosed = ", ".join(x for x in (server, xpb) if x)
    version_leak = bool(re.search(r"\d+\.\d+", disclosed))
    checks.append(("Server version disclosure (Server / X-Powered-By)",
                    "fail" if version_leak else ("warn" if disclosed else "pass"),
                    disclosed or "nothing disclosed"))

    return checks


def _detect_waf(headers, cookies):
    h = {k.lower(): v.lower() for k, v in headers.items()}
    c = {k.lower(): v for k, v in cookies.items()}
    return [name for name, fn in WAF_SIGNATURES if fn(h, c)]


def _check_directory_listing_sample(sc, dirs):
    found = []
    for d in dirs:
        res = sc.check(d, "info")
        if res and "listing" in res.get("note", ""):
            found.append(res["url"])
    return found


def _check_http_methods(sc):
    try:
        proxy = sc.proxy_pool.get() if sc.proxy_pool else None
        r = sc.session.options(sc.base, timeout=sc.timeout, verify=sc.verify,
                                proxies=_to_proxies_dict(proxy))
        allow = r.headers.get("Allow", "")
        risky = [m for m in ("PUT", "DELETE", "TRACE", "CONNECT") if m in allow.upper()]
        return allow, risky
    except requests.RequestException:
        return "", []


def _rate_limit_probe(sc, n=25):
    """Sends a burst of n requests to random nonexistent paths to gauge rate limiting / anti-bot protection."""
    statuses = []

    def one(_):
        try:
            r = sc._get(urljoin(sc.base, rand_str() + "-" + rand_str()))
            statuses.append(r.status_code)
        except requests.RequestException:
            statuses.append(None)

    with ThreadPoolExecutor(max_workers=min(sc.threads * 2, n)) as ex:
        list(ex.map(one, range(n)))
    blocked = sum(1 for s in statuses if s in (429, 503) or s is None)
    return statuses, blocked


def _waf_active_probe(sc):
    """Sends a few generic suspicious patterns and only looks at the status code (no real data extraction)."""
    results = []
    for payload, label in WAF_PROBES:
        try:
            if payload.startswith("?"):
                url = sc.base.rstrip("/") + "/" + payload
            else:
                url = urljoin(sc.base, payload)
            r = sc._get(url)
            blocked = r.status_code in (403, 406, 501)
            results.append((label, r.status_code, blocked))
        except requests.RequestException:
            results.append((label, None, None))
    return results


def _tls_redirect_check(base_url, headers, verify):
    parsed = urlparse(base_url)
    if parsed.scheme != "https":
        return None
    http_url = "http://" + parsed.netloc
    try:
        r = requests.get(http_url, headers=headers, timeout=8, allow_redirects=False, verify=verify)
        loc = r.headers.get("Location", "")
        return r.status_code in (301, 302, 307, 308) and loc.startswith("https")
    except requests.RequestException:
        return None


def run_security_audit(sc, base_url, level, headers, verify):
    """
    Tests the site's resilience against this exact type of scan (hidden-link discovery / ffuf).
    Level 'weak'   = quick passive checks, no load on the server.
    Level 'strong' = adds active rate-limit testing, HTTP methods, WAF reaction, and HTTPS enforcement.
    """
    print(f"\n{'='*60}\n🛡  Security Audit [{level.upper()}] — {base_url}\n{'='*60}\n")

    findings = []  # (section, status, detail)

    try:
        home = sc._get(sc.base)
    except requests.RequestException as e:
        print_failure("Couldn't connect to the site for the security test", e)
        return []

    # ---------- weak section (passive, fast) ----------
    findings.extend(_security_headers_report(home.headers))

    waf = _detect_waf(home.headers, {c.name: c.value for c in home.cookies})
    if waf:
        findings.append(("WAF / CDN detected", "pass", ", ".join(waf)))
    else:
        findings.append(("WAF / CDN detected", "warn", "nothing detected (or not behind a known WAF)"))

    sample_dirs = ["uploads/", "backup/", "files/", "images/", "assets/", "media/", "static/"]
    listing = _check_directory_listing_sample(sc, sample_dirs)
    if listing:
        findings.append(("Directory Listing (quick sample)", "fail",
                          f"{len(listing)} folder(s) with open listing: " + ", ".join(listing[:3])))
    else:
        findings.append(("Directory Listing (quick sample)", "pass", "nothing found"))

    soft404_ok = len(sc.baseline) > 0 and len({s for s, _ in sc.baseline}) <= 2
    findings.append(("Custom error page for nonexistent paths", "pass" if soft404_ok else "info",
                      "consistent 404 behavior" if soft404_ok else "unclear"))

    if level == "strong":
        # ---------- strong section (active) ----------
        allow, risky = _check_http_methods(sc)
        if risky:
            findings.append(("Dangerous HTTP methods enabled", "fail", f"Allow: {allow}"))
        elif allow:
            findings.append(("HTTP methods", "pass", f"Allow: {allow}"))
        else:
            findings.append(("HTTP methods", "info", "no response to OPTIONS"))

        print(f"{GRAY}[*] Testing rate-limiting (sending a burst of requests)... this may take a few seconds.{RESET}")
        statuses, blocked = _rate_limit_probe(sc, n=25)
        if blocked >= 5:
            findings.append(("Protection against request floods (Rate Limiting)", "pass",
                              f"{blocked}/25 requests blocked/throttled"))
        else:
            findings.append(("Protection against request floods (Rate Limiting)", "fail",
                              "none of the 25 rapid requests were blocked — the site has no protection against bulk scanning (e.g. ffuf)"))

        print(f"{GRAY}[*] Testing WAF reaction to generic suspicious patterns...{RESET}")
        waf_results = _waf_active_probe(sc)
        blocked_count = sum(1 for _, _, b in waf_results if b)
        if blocked_count >= len(WAF_PROBES) // 2 + 1:
            findings.append(("Suspicious request filtering (active WAF)", "pass",
                              f"{blocked_count}/{len(WAF_PROBES)} patterns blocked"))
        else:
            findings.append(("Suspicious request filtering (active WAF)", "warn",
                              f"only {blocked_count}/{len(WAF_PROBES)} patterns were blocked"))

        tls_ok = _tls_redirect_check(base_url, headers, verify)
        if tls_ok is None:
            findings.append(("HTTPS enforcement (redirect from HTTP)", "info", "couldn't be tested (site isn't https, or http wasn't reachable)"))
        else:
            findings.append(("HTTPS enforcement (redirect from HTTP)", "pass" if tls_ok else "warn",
                              "enabled" if tls_ok else "disabled or not configured"))

    # ---------------- print report ----------------
    for name, status, detail in findings:
        c = STATUS_COLOR[status]
        print(f"{c}[{STATUS_LABEL[status]:4}]{RESET} {name:45} {detail}")

    weights = {"pass": 0, "info": 0, "warn": 1, "fail": 2}
    score = sum(weights[s] for _, s, _ in findings)
    max_score = sum(2 for _, s, _ in findings)
    pct = 100 - int((score / max_score) * 100) if max_score else 100
    grade = ("A" if pct >= 90 else "B" if pct >= 75 else "C" if pct >= 55 else "D" if pct >= 35 else "F")
    grade_color = GREEN if pct >= 75 else YELLOW if pct >= 50 else RED
    print(f"\n{grade_color}Resilience score against hidden-link scanning: {pct}/100  (grade {grade}){RESET}")
    if level == "weak":
        print(f"{GRAY}For a fuller test (rate-limit, active WAF, HTTP methods) use --sec-check strong.{RESET}")

    return findings


# ---------------------------------------------------------------- site banner (fingerprint)

TECH_SIGNATURES = [
    ("WordPress", lambda t, h, c: "wp-content" in t or "wp-includes" in t or "wordpress_logged_in" in c),
    ("Joomla", lambda t, h, c: "joomla" in t.lower() or "/components/com_" in t),
    ("Drupal", lambda t, h, c: "drupal.settings" in t.lower() or any(k.lower().startswith("sess") for k in c)),
    ("Laravel", lambda t, h, c: "laravel_session" in c or "xsrf-token" in {k.lower() for k in c}),
    ("Django", lambda t, h, c: "csrftoken" in c or "sessionid" in c),
    ("Express / Node.js", lambda t, h, c: "express" in h.get("x-powered-by", "").lower()),
    ("Next.js", lambda t, h, c: "__next_data__" in t.lower()),
    ("ASP.NET", lambda t, h, c: "asp.net" in h.get("x-powered-by", "").lower() or "asp.net_sessionid" in c),
    ("PHP", lambda t, h, c: "php" in h.get("x-powered-by", "").lower() or "phpsessid" in c),
    ("Shopify", lambda t, h, c: "cdn.shopify.com" in t or "shopify" in h.get("x-shopify-stage", "")),
    ("Magento", lambda t, h, c: "mage-cache-storage" in t.lower() or "/skin/frontend/" in t),
    ("nginx", lambda t, h, c: "nginx" in h.get("server", "").lower()),
    ("Apache", lambda t, h, c: "apache" in h.get("server", "").lower()),
    ("IIS", lambda t, h, c: "iis" in h.get("server", "").lower()),
]


def _detect_generator_meta(html_text):
    m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', html_text, re.I)
    return m.group(1) if m else None


def _detect_tech_stack(html_text, headers, cookies):
    h = {k.lower(): v for k, v in headers.items()}
    c = {k: v for k, v in cookies.items()}
    found = [name for name, fn in TECH_SIGNATURES if fn(html_text, h, c)]
    gen = _detect_generator_meta(html_text)
    if gen and gen not in found:
        found.append(f"generator: {gen}")
    return found


def _get_tls_info(hostname, port=443, timeout=8):
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
        if not cert:
            return None

        def flat(name_tuple):
            return {k: v for item in name_tuple for k, v in item}

        subject = flat(cert.get("subject", ()))
        issuer = flat(cert.get("issuer", ()))
        not_after = cert.get("notAfter")
        not_before = cert.get("notBefore")
        san = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
        days_left = None
        if not_after:
            try:
                exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                days_left = (exp - datetime.utcnow()).days
            except ValueError:
                pass
        return {
            "subject_cn": subject.get("commonName"), "issuer": issuer.get("organizationName") or issuer.get("commonName"),
            "not_before": not_before, "not_after": not_after, "days_left": days_left,
            "san": san, "cipher": cipher[0] if cipher else None, "tls_version": cipher[1] if cipher else None,
        }
    except (socket.error, ssl.SSLError, OSError):
        return None


def run_banner_scan(sc, base_url, headers_sent):
    """Collects the site's banner and fingerprint: HTTP headers, IP, tech stack, TLS certificate."""
    print(f"\n{'='*60}\n🔎 Banner / Fingerprint — {base_url}\n{'='*60}\n")

    parsed = urlparse(base_url)
    host = parsed.hostname

    try:
        ip = socket.gethostbyname(host)
    except socket.gaierror:
        ip = None

    try:
        r = sc._get(sc.base)
    except requests.RequestException as e:
        print_failure("Couldn't fetch the banner", e)
        return None

    print(f"{GRAY}Host:{RESET}       {host}")
    print(f"{GRAY}IP:{RESET}         {ip or 'could not resolve'}")
    print(f"{GRAY}Status:{RESET}     {r.status_code}")
    print(f"{GRAY}Server:{RESET}     {r.headers.get('Server', '—')}")
    print(f"{GRAY}X-Powered-By:{RESET} {r.headers.get('X-Powered-By', '—')}")

    print(f"\n{GRAY}--- all HTTP response headers ---{RESET}")
    for k, v in r.headers.items():
        print(f"  {k}: {v}")

    cookies = {c.name: c.value for c in r.cookies}
    if cookies:
        print(f"\n{GRAY}--- Cookies ---{RESET}")
        for k in cookies:
            print(f"  {k}")

    tech = _detect_tech_stack(r.text[:20000], r.headers, cookies)
    print(f"\n{GREEN if tech else GRAY}--- detected technology ---{RESET}")
    if tech:
        for t in tech:
            print(f"  {GREEN}•{RESET} {t}")
    else:
        print("  nothing specific detected")

    tls_info = None
    if parsed.scheme == "https":
        tls_info = _get_tls_info(host, parsed.port or 443)
        print(f"\n{GRAY}--- TLS certificate ---{RESET}")
        if tls_info:
            days = tls_info["days_left"]
            color = GREEN if (days is None or days > 30) else (YELLOW if days > 7 else RED)
            print(f"  Subject CN : {tls_info['subject_cn']}")
            print(f"  Issuer     : {tls_info['issuer']}")
            print(f"  Valid to   : {tls_info['not_after']}  {color}({days} days left){RESET}" if days is not None
                  else f"  Valid to   : {tls_info['not_after']}")
            print(f"  TLS/Cipher : {tls_info['tls_version']} / {tls_info['cipher']}")
            if tls_info["san"]:
                print(f"  SAN        : {', '.join(tls_info['san'][:8])}" +
                      (" ..." if len(tls_info["san"]) > 8 else ""))
        else:
            print(f"  {YELLOW}Couldn't retrieve certificate info{RESET}")
            print(f"  {GRAY}💡 Suggestion: try --insecure, or check the domain/HTTPS port is correct{RESET}")

    return {
        "host": host, "ip": ip, "status": r.status_code,
        "server": r.headers.get("Server"), "x_powered_by": r.headers.get("X-Powered-By"),
        "headers": dict(r.headers), "cookies": list(cookies.keys()),
        "tech": tech, "tls": tls_info,
    }


# ---------------------------------------------------------------- Blue OSINT (public, passive contact discovery)
#
# Only collects contact emails the site owner / registrar already chose to publish openly
# (WHOIS/RDAP contact, RFC 9116 security.txt, DMARC report address in public DNS, mailto:
# links on the site's own pages). It does NOT attempt to enumerate individual user accounts
# or verify whether a guessed address exists (no SMTP probing, no login/registration/
# password-reset testing) — that would be an active enumeration attack, not OSINT.

MAILTO_RE = re.compile(r'mailto:([a-zA-Z0-9_.+\-]+@[a-zA-Z0-9\-]+\.[a-zA-Z0-9\-.]+)', re.I)
EMAIL_IN_TEXT_RE = re.compile(r'\b[a-zA-Z0-9_.+\-]+@[a-zA-Z0-9\-]+\.[a-zA-Z0-9\-.]+\b')

COMMON_ROLE_PREFIXES = ["admin", "webmaster", "support", "contact", "info",
                         "abuse", "security", "postmaster", "sales", "hr"]

CONTACT_PAGE_GUESSES = ["contact/", "contact-us/", "about/", "about-us/",
                         "en/contact/", "support/", "help/"]


def _extract_rdap_emails(data):
    """Pulls emails out of an RDAP JSON response's vCard entities, tagged by role."""
    found = []
    for entity in data.get("entities", []):
        roles = entity.get("roles", []) or ["unspecified"]
        vcard = entity.get("vcardArray")
        if not vcard or len(vcard) < 2:
            continue
        for field in vcard[1]:
            if len(field) >= 4 and field[0] == "email":
                email = field[3]
                if email and "@" in email:
                    found.append((", ".join(roles), email))
    return found


def _rdap_lookup(domain, timeout=8):
    try:
        r = requests.get(f"https://rdap.org/domain/{domain}", timeout=timeout,
                          headers={"Accept": "application/rdap+json"})
        if r.status_code != 200:
            return None, f"RDAP returned {r.status_code} (often means WHOIS privacy / no public contact)"
        return _extract_rdap_emails(r.json()), None
    except requests.RequestException as e:
        return None, f"{e.__class__.__name__}"
    except ValueError:
        return None, "could not parse RDAP response"


def _security_txt_contacts(sc):
    contacts = []
    for path in (".well-known/security.txt", "security.txt"):
        try:
            r = sc._get(urljoin(sc.base, path))
            if r.status_code == 200 and "contact" in r.text.lower():
                for line in r.text.splitlines():
                    if line.lower().startswith("contact:") and "mailto:" in line.lower():
                        m = MAILTO_RE.search(line)
                        if m:
                            contacts.append(m.group(1))
                if contacts:
                    break
        except requests.RequestException:
            continue
    return contacts


def _dmarc_contacts(domain):
    try:
        import dns.resolver
    except ImportError:
        return None, "dnspython not installed (pip install dnspython) — skipping DNS/DMARC lookup"
    try:
        answers = dns.resolver.resolve(f"_dmarc.{domain}", "TXT", lifetime=8)
        emails = []
        for rdata in answers:
            txt = b"".join(rdata.strings).decode("utf-8", "ignore") if hasattr(rdata, "strings") else str(rdata)
            for tag in ("rua", "ruf"):
                m = re.search(rf"{tag}=([^;]+)", txt)
                if m:
                    emails.extend(MAILTO_RE.findall(m.group(1)))
        return emails, None
    except Exception as e:
        return None, f"no DMARC record or lookup failed ({e.__class__.__name__})"


def _scrape_mailto_links(sc):
    found = set()
    pages = [sc.base] + [urljoin(sc.base, p) for p in CONTACT_PAGE_GUESSES]
    for url in pages:
        try:
            r = sc._get(url)
            if r.status_code == 200:
                found.update(MAILTO_RE.findall(r.text))
        except requests.RequestException:
            continue
    return sorted(found)


def run_osint_scan(sc, base_url):
    """Blue OSINT: collects only publicly, intentionally disclosed owner/admin contact emails."""
    domain = urlparse(base_url).hostname
    print(f"\n{'='*60}\n🔵 Blue OSINT (public contact discovery) — {domain}\n{'='*60}\n")
    print(f"{GRAY}Only passive, publicly-published sources are used. No user-account enumeration,{RESET}")
    print(f"{GRAY}no SMTP verification, no guessing games against login/registration forms.{RESET}\n")

    # ---------- WHOIS / RDAP (domain owner / admin / tech / abuse contact) ----------
    rdap_emails, rdap_err = _rdap_lookup(domain)
    print(f"{GRAY}--- WHOIS / RDAP registrant & admin contact ---{RESET}")
    if rdap_err:
        print(f"  {YELLOW}{rdap_err}{RESET}")
    elif rdap_emails:
        for role, email in rdap_emails:
            print(f"  {GREEN}•{RESET} [{role}] {email}")
    else:
        print("  none published (likely hidden behind WHOIS privacy / GDPR redaction)")

    # ---------- security.txt (RFC 9116) ----------
    sec_contacts = _security_txt_contacts(sc)
    print(f"\n{GRAY}--- security.txt contact (RFC 9116) ---{RESET}")
    if sec_contacts:
        for e in sec_contacts:
            print(f"  {GREEN}•{RESET} {e}")
    else:
        print("  not found")

    # ---------- DMARC report contact (public DNS TXT) ----------
    dmarc_emails, dmarc_err = _dmarc_contacts(domain)
    print(f"\n{GRAY}--- DMARC report contact (public DNS TXT) ---{RESET}")
    if dmarc_err:
        print(f"  {YELLOW}{dmarc_err}{RESET}")
    elif dmarc_emails:
        for e in dmarc_emails:
            print(f"  {GREEN}•{RESET} {e}")
    else:
        print("  no DMARC contact found")

    # ---------- mailto: links on the site's own pages ----------
    page_emails = _scrape_mailto_links(sc)
    print(f"\n{GRAY}--- mailto: links found on the site's own pages ---{RESET}")
    if page_emails:
        for e in page_emails:
            print(f"  {GREEN}•{RESET} {e}")
    else:
        print("  none found")

    # ---------- common role-based patterns (NOT verified to exist) ----------
    print(f"\n{GRAY}--- common role-based address patterns (unverified, for awareness only) ---{RESET}")
    print("  " + ", ".join(f"{p}@{domain}" for p in COMMON_ROLE_PREFIXES))
    print(f"  {YELLOW}These are guesses, not confirmed to exist — never tested against the site.{RESET}")

    all_confirmed = sorted(set(
        [e for _, e in (rdap_emails or [])] + sec_contacts + (dmarc_emails or []) + page_emails
    ))
    return {
        "domain": domain, "rdap": rdap_emails or [], "security_txt": sec_contacts,
        "dmarc": dmarc_emails or [], "page_mailto": page_emails,
        "confirmed_emails": all_confirmed,
        "unverified_role_guesses": [f"{p}@{domain}" for p in COMMON_ROLE_PREFIXES],
    }


# ---------------------------------------------------------------- lookalike domain / clone-banner finder
#
# Finds domains that look like typosquats of the target (brand-protection style, like dnstwist)
# and compares their homepage banner (title, server, generator meta, favicon hash) to the real
# site's to flag likely phishing clones. Only touches homepages of OTHER domains it generated
# itself and that happen to resolve — never logs in, submits forms, or inspects anything private.

KEYBOARD_ADJACENT = {
    "q": "wa", "w": "qes", "e": "wrd", "r": "etf", "t": "ryg", "y": "tuh", "u": "yij",
    "i": "uok", "o": "ipl", "p": "ol", "a": "qsz", "s": "awedz", "d": "serfc",
    "f": "drtgv", "g": "fthyb", "h": "gyujn", "j": "hikmu", "k": "jiolm", "l": "kop",
    "z": "asx", "x": "zsdc", "c": "xdfv", "v": "cfgb", "b": "vghn", "n": "bhjm", "m": "njk",
    "1": "2q", "2": "13w", "3": "24e", "4": "35r", "5": "46t",
    "6": "57y", "7": "68u", "8": "79i", "9": "80o", "0": "9p",
}

TLD_SWAPS = ["com", "net", "org", "info", "co", "io", "biz", "xyz", "top",
             "online", "site", "me", "cc", "shop", "club", "vip", "app"]

CLONE_PREFIXES = ["secure", "my", "login", "account", "verify", "support", "help", "www2"]
CLONE_SUFFIXES = ["login", "secure", "verify", "support", "account", "online", "app"]


def generate_typosquat_candidates(domain, max_candidates=300):
    """dnstwist-style lookalike domain generator: omission, duplication, adjacent-key swap,
    transposition, hyphenation, char addition, brand-abuse prefix/suffix, and TLD swap."""
    parts = domain.split(".")
    if len(parts) < 2:
        return []
    name = parts[-2]
    tld = parts[-1]
    candidates = set()

    for i in range(len(name)):  # omission
        candidates.add(name[:i] + name[i + 1:])
    for i in range(len(name)):  # duplication
        candidates.add(name[:i] + name[i] + name[i:])
    for i, ch in enumerate(name):  # adjacent-key substitution
        for sub in KEYBOARD_ADJACENT.get(ch, ""):
            candidates.add(name[:i] + sub + name[i + 1:])
    for i in range(len(name) - 1):  # transposition
        lst = list(name)
        lst[i], lst[i + 1] = lst[i + 1], lst[i]
        candidates.add("".join(lst))
    for i in range(1, len(name)):  # hyphenation
        candidates.add(name[:i] + "-" + name[i:])
    for ch in "aeiou0123456789-":  # trailing char addition
        candidates.add(name + ch)
    for pre in CLONE_PREFIXES:  # brand-abuse prefixes
        candidates.add(f"{pre}-{name}")
        candidates.add(f"{pre}{name}")
    for suf in CLONE_SUFFIXES:  # brand-abuse suffixes
        candidates.add(f"{name}-{suf}")
        candidates.add(f"{name}{suf}")

    candidates.discard(name)
    candidates.discard("")
    results = {f"{c}.{tld}" for c in candidates}
    for t in TLD_SWAPS:  # same name, different TLD
        if t != tld:
            results.add(f"{name}.{t}")

    results = sorted(results)
    if len(results) > max_candidates:
        random.shuffle(results)
        results = results[:max_candidates]
    return sorted(results)


def _domain_is_alive(domain, timeout=2.5):
    """Combined DNS-resolve + connect check; doesn't send any HTTP request yet."""
    for port in (443, 80):
        try:
            with socket.create_connection((domain, port), timeout=timeout):
                return True
        except OSError:
            continue
    return False


def _fetch_banner_fingerprint(domain, timeout=6, verify=False):
    """Fetches a candidate domain's homepage + favicon and extracts a lightweight fingerprint."""
    headers = {"User-Agent": "s3qscan/1.0 (owner-audit)"}
    for scheme in ("https", "http"):
        url = f"{scheme}://{domain}/"
        try:
            r = requests.get(url, headers=headers, timeout=timeout, verify=verify, allow_redirects=True)
            title_m = re.search(r"<title[^>]*>([^<]{0,150})</title>", r.text, re.I)
            gen_m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', r.text, re.I)
            favicon_hash = None
            try:
                fr = requests.get(urljoin(url, "/favicon.ico"), headers=headers, timeout=timeout, verify=verify)
                if fr.status_code == 200 and len(fr.content) > 0:
                    favicon_hash = hashlib.md5(fr.content).hexdigest()
            except requests.RequestException:
                pass
            return {
                "url": url, "status": r.status_code,
                "title": (title_m.group(1).strip() if title_m else ""),
                "server": r.headers.get("Server", ""),
                "generator": gen_m.group(1) if gen_m else "",
                "favicon_hash": favicon_hash,
            }
        except requests.RequestException:
            continue
    return None


def _similarity_score(original, candidate):
    """Returns (score 0-3, reasons[]) comparing a candidate's fingerprint to the real site's."""
    reasons = []
    score = 0
    if original.get("favicon_hash") and candidate.get("favicon_hash") == original.get("favicon_hash"):
        score += 2
        reasons.append("identical favicon")
    if original.get("title") and candidate.get("title"):
        ratio = difflib.SequenceMatcher(None, original["title"].lower(), candidate["title"].lower()).ratio()
        if ratio > 0.75:
            score += 1
            reasons.append(f"similar page title ({ratio:.0%} match)")
    if original.get("generator") and original.get("generator") == candidate.get("generator"):
        score += 1
        reasons.append("same generator meta tag")
    if original.get("server") and original.get("server") == candidate.get("server"):
        reasons.append("same Server header")
    return score, reasons


def run_clone_scan(sc, base_url, threads, max_candidates):
    """Finds lookalike domains and flags ones whose banner resembles the real site's (possible phishing clones)."""
    domain = urlparse(base_url).hostname
    print(f"\n{'='*60}\n🪞 Lookalike domain / clone-banner scan — {domain}\n{'='*60}\n")

    try:
        home = sc._get(sc.base)
    except requests.RequestException as e:
        print_failure("Couldn't fetch the real site's banner for comparison", e)
        return []

    title_m = re.search(r"<title[^>]*>([^<]{0,150})</title>", home.text, re.I)
    gen_m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', home.text, re.I)
    favicon_hash = None
    try:
        fr = sc._get(urljoin(sc.base, "/favicon.ico"))
        if fr.status_code == 200 and len(fr.content) > 0:
            favicon_hash = hashlib.md5(fr.content).hexdigest()
    except requests.RequestException:
        pass
    original = {
        "title": (title_m.group(1).strip() if title_m else ""),
        "server": home.headers.get("Server", ""),
        "generator": gen_m.group(1) if gen_m else "",
        "favicon_hash": favicon_hash,
    }

    candidates = generate_typosquat_candidates(domain, max_candidates=max_candidates)
    print(f"[*] Generated {len(candidates)} lookalike domain candidates, checking which ones are alive...\n")

    with ThreadPoolExecutor(max_workers=threads) as ex:
        alive = [c for c, a in zip(candidates, ex.map(_domain_is_alive, candidates)) if a]

    print(f"[*] {len(alive)}/{len(candidates)} candidates resolve and have something listening. "
          f"Fetching their banners for comparison...\n")

    findings = []
    with ThreadPoolExecutor(max_workers=threads) as ex:
        fingerprints = list(ex.map(lambda d: (d, _fetch_banner_fingerprint(d)), alive))

    for cand_domain, fp in fingerprints:
        if not fp:
            continue
        score, reasons = _similarity_score(original, fp)
        findings.append({"domain": cand_domain, "fingerprint": fp, "score": score, "reasons": reasons})

    findings.sort(key=lambda x: -x["score"])

    high = [f for f in findings if f["score"] >= 2]
    medium = [f for f in findings if f["score"] == 1]
    low = [f for f in findings if f["score"] == 0]

    if high:
        print(f"{RED}Likely clones / phishing lookalikes ({len(high)}):{RESET}")
        for f in high:
            print(f"  {RED}[HIGH]{RESET} {f['domain']}  — {', '.join(f['reasons'])}")
            print(f"         title: {f['fingerprint']['title'][:80]!r}")
    if medium:
        print(f"\n{YELLOW}Possibly related, worth a manual look ({len(medium)}):{RESET}")
        for f in medium:
            print(f"  {YELLOW}[MED] {RESET} {f['domain']}  — {', '.join(f['reasons'])}")
    if not high and not medium:
        print(f"{GREEN}No lookalike domain with a similar banner was found among the {len(alive)} live candidates ✅{RESET}")
    if low:
        print(f"\n{GRAY}{len(low)} other live lookalike domain(s) resolve but look unrelated (different content).{RESET}")

    return findings


# ---------------------------------------------------------------- admin login hardening check (2FA / rate-limit)
#
# Checks whether a discovered admin/login page is actually hardened: CAPTCHA, 2FA/OTP indicators,
# HTTPS, and whether repeated failed logins trigger lockout/rate-limiting. The attempt count is a
# small fixed number using throwaway random credentials — this is NOT a brute-force or credential
# tool; it never uses a real username guess or a password list, only enough attempts to see
# whether the server notices and reacts.

LOGIN_HARDENING_ATTEMPTS = 6          # fixed on purpose, not user-configurable
LOGIN_HARDENING_DELAY = 1.0           # seconds between dummy attempts

TWOFA_KEYWORDS = ["two-factor", "two factor", "2fa", "otp", "one-time code",
                   "authenticator", "google authenticator", "authy", "duo security",
                   "verification code", "security key", "u2f", "webauthn"]
CAPTCHA_KEYWORDS = ["captcha", "recaptcha", "hcaptcha", "cf-turnstile", "turnstile"]
LOCKOUT_KEYWORDS = ["too many attempts", "too many failed", "account locked", "temporarily locked",
                     "try again later", "rate limit", "blocked", "banned", "suspended",
                     "many requests", "slow down"]


def _find_login_form(html, page_url):
    """Best-effort HTML form parser: finds the first form with a password field."""
    for m in re.finditer(r"<form\b[^>]*>(.*?)</form>", html, re.I | re.S):
        form_tag, inner = m.group(0), m.group(1)
        action_m = re.search(r'action=["\']([^"\']*)["\']', form_tag, re.I)
        method_m = re.search(r'method=["\']([^"\']*)["\']', form_tag, re.I)
        password_field, user_field, hidden_fields = None, None, {}
        for inp in re.findall(r"<input\b([^>]*)>", inner, re.I):
            name_m = re.search(r'name=["\']([^"\']+)["\']', inp, re.I)
            type_m = re.search(r'type=["\']([^"\']+)["\']', inp, re.I)
            value_m = re.search(r'value=["\']([^"\']*)["\']', inp, re.I)
            if not name_m:
                continue
            name = name_m.group(1)
            itype = (type_m.group(1).lower() if type_m else "text")
            value = value_m.group(1) if value_m else ""
            if itype == "password":
                password_field = name
            elif itype == "hidden":
                hidden_fields[name] = value
            elif itype in ("text", "email") and user_field is None:
                user_field = name
        if password_field:
            action = urljoin(page_url, action_m.group(1)) if action_m and action_m.group(1) else page_url
            method = method_m.group(1).upper() if method_m else "POST"
            return {"action": action, "method": method, "password_field": password_field,
                    "user_field": user_field or "username", "hidden_fields": hidden_fields}
    return None


def check_login_hardening(sc, login_url):
    """Runs the passive + bounded-active checks for one discovered login page."""
    findings = []
    try:
        r = sc._get(login_url)
    except requests.RequestException as e:
        print_failure(f"Couldn't fetch {login_url} for the hardening check", e)
        return findings

    text_low = r.text.lower()
    https_ok = urlparse(login_url).scheme == "https"
    findings.append(("Served over HTTPS", "pass" if https_ok else "fail",
                      login_url.split("://")[0]))

    has_captcha = any(k in text_low for k in CAPTCHA_KEYWORDS)
    findings.append(("CAPTCHA present on login page", "pass" if has_captcha else "info",
                      "detected" if has_captcha else "not detected"))

    has_2fa_hint = any(k in text_low for k in TWOFA_KEYWORDS)
    findings.append(("2FA / OTP indicator on login page", "pass" if has_2fa_hint else "info",
                      "detected (can't confirm it's enforced without a real account)" if has_2fa_hint
                      else "not detected (doesn't rule out 2FA after a valid password)"))

    form = _find_login_form(r.text, login_url)
    if not form:
        findings.append(("Lockout / rate-limit on repeated failed logins", "info",
                          "couldn't find a login form to test (JS-rendered form or non-standard page)"))
        return findings

    print(f"{GRAY}[*] Sending {LOGIN_HARDENING_ATTEMPTS} throwaway dummy-credential attempts to "
          f"{form['action']} to check for lockout/rate-limiting...{RESET}")

    sizes, statuses, lockout_seen = [], [], False
    for i in range(LOGIN_HARDENING_ATTEMPTS):
        data = dict(form["hidden_fields"])
        data[form["user_field"]] = f"s3qscan_probe_{rand_str(6)}"
        data[form["password_field"]] = rand_str(14)
        try:
            proxy = sc.proxy_pool.get() if sc.proxy_pool else None
            resp = sc.session.request(form["method"], form["action"], data=data,
                                       timeout=sc.timeout, verify=sc.verify,
                                       proxies=_to_proxies_dict(proxy), allow_redirects=False)
            statuses.append(resp.status_code)
            sizes.append(len(resp.content))
            if resp.status_code in (429, 403) or any(k in resp.text.lower() for k in LOCKOUT_KEYWORDS):
                lockout_seen = True
        except requests.RequestException:
            statuses.append(None)
            sizes.append(None)
        time.sleep(LOGIN_HARDENING_DELAY)

    size_drifted = len({s for s in sizes if s is not None}) > 1 and sizes[0] not in (None, sizes[-1])
    if lockout_seen:
        findings.append(("Lockout / rate-limit on repeated failed logins", "pass",
                          f"triggered within {LOGIN_HARDENING_ATTEMPTS} dummy attempts"))
    elif size_drifted:
        findings.append(("Lockout / rate-limit on repeated failed logins", "warn",
                          "response changed across attempts but no clear lockout signal — worth a manual check"))
    else:
        findings.append(("Lockout / rate-limit on repeated failed logins", "fail",
                          f"no lockout/rate-limit after {LOGIN_HARDENING_ATTEMPTS} failed attempts — "
                          f"this login is brute-forceable with tools like ffuf/hydra"))

    return findings


def print_login_hardening_report(login_url, findings):
    print(f"\n{'='*60}\n🔐 Admin login hardening — {login_url}\n{'='*60}")
    for name, status, detail in findings:
        c = STATUS_COLOR[status]
        print(f"{c}[{STATUS_LABEL[status]:4}]{RESET} {name:45} {detail}")


# ---------------------------------------------------------------- full protection-stack scan
#
# Pulls together everything already detected elsewhere (WAF, security headers, directory
# listing, rate-limiting, HTTPS enforcement) plus new passive signature checks for CDN,
# bot-management, and CAPTCHA providers, then presents it three ways: WAF only, a one-line
# summary of every protection found, and a detailed category-by-category breakdown.

CDN_SIGNATURES = [
    ("Cloudflare", lambda h: "cf-ray" in h or "cloudflare" in h.get("server", "")),
    ("Fastly", lambda h: "x-fastly-request-id" in h or "fastly" in h.get("x-served-by", "")),
    ("Akamai", lambda h: "akamai" in h.get("server", "")),
    ("AWS CloudFront", lambda h: "x-amz-cf-id" in h or "cloudfront" in h.get("via", "")),
    ("KeyCDN", lambda h: "keycdn" in h.get("server", "")),
    ("StackPath", lambda h: "stackpath" in h.get("server", "")),
    ("BunnyCDN", lambda h: "bunnycdn" in h.get("server", "")),
    ("Sucuri CloudProxy", lambda h: any("sucuri" in k for k in h)),
]

BOT_MGMT_SIGNATURES = [
    ("Cloudflare Bot Management", lambda h, c: "__cf_bm" in c or "cf_clearance" in c),
    ("PerimeterX / HUMAN Security", lambda h, c: any(k.startswith("_px") for k in c)),
    ("DataDome", lambda h, c: "datadome" in c or "x-datadome" in h),
    ("Akamai Bot Manager", lambda h, c: "ak_bmsc" in c or "bm_sz" in c),
    ("Kasada", lambda h, c: any("kasada" in k for k in h) or "x-kpsdk-ct" in h),
]

CAPTCHA_SIGNATURES = [
    ("Google reCAPTCHA", r"google\.com/recaptcha|grecaptcha"),
    ("hCaptcha", r"hcaptcha\.com"),
    ("Cloudflare Turnstile", r"challenges\.cloudflare\.com/turnstile|cf-turnstile"),
]


def _detect_cdn(headers):
    h = {k.lower(): v.lower() for k, v in headers.items()}
    found = [name for name, fn in CDN_SIGNATURES if fn(h)]
    if not found and ("via" in h or "x-cache" in h):
        found.append(f"generic CDN/cache layer (Via: {h.get('via', '-')}, X-Cache: {h.get('x-cache', '-')})")
    return found


def _detect_bot_management(headers, cookies):
    h = {k.lower(): v for k, v in headers.items()}
    c = {k.lower(): v for k, v in cookies.items()}
    return [name for name, fn in BOT_MGMT_SIGNATURES if fn(h, c)]


def _detect_captcha_services(html_text):
    return [name for name, pat in CAPTCHA_SIGNATURES if re.search(pat, html_text, re.I)]


def run_protections_scan(sc, base_url, headers_sent, verify):
    """Detects the site's full protection stack and prints it as three views: WAF-only,
    an all-in-one summary, and a detailed per-category breakdown."""
    print(f"\n{'='*60}\n🛡️  Protection stack scan — {base_url}\n{'='*60}\n")

    try:
        home = sc._get(sc.base)
    except requests.RequestException as e:
        print_failure("Couldn't connect to the site for the protection scan", e)
        return None

    cookies = {c.name: c.value for c in home.cookies}
    waf = _detect_waf(home.headers, cookies)
    cdn = _detect_cdn(home.headers)
    bot_mgmt = _detect_bot_management(home.headers, cookies)
    captcha = _detect_captcha_services(home.text[:20000])
    sec_headers = _security_headers_report(home.headers)
    listing = _check_directory_listing_sample(
        sc, ["uploads/", "backup/", "files/", "images/", "assets/", "media/", "static/"])
    https_ok = urlparse(base_url).scheme == "https"
    hsts_ok = bool(home.headers.get("Strict-Transport-Security"))

    print(f"{GRAY}[*] Testing rate-limiting (short burst)...{RESET}")
    _, blocked = _rate_limit_probe(sc, n=15)
    rate_limited = blocked >= 3

    # ---------------- SECTION 1: WAF only ----------------
    print(f"{GRAY}--- Section 1: WAF only ---{RESET}")
    if waf:
        for w in waf:
            print(f"  {GREEN}•{RESET} {w}")
    else:
        print(f"  {YELLOW}no WAF signature detected (or it's an unrecognized/custom one){RESET}")

    # ---------------- SECTION 2: all protections, one-line summary ----------------
    sec_headers_ok = sum(1 for _, s, _ in sec_headers if s == "pass")
    print(f"\n{GRAY}--- Section 2: all protections (summary) ---{RESET}")
    summary_lines = [
        ("WAF", ", ".join(waf) if waf else "none detected"),
        ("CDN", ", ".join(cdn) if cdn else "none detected"),
        ("Bot management", ", ".join(bot_mgmt) if bot_mgmt else "none detected"),
        ("CAPTCHA", ", ".join(captcha) if captcha else "none detected"),
        ("Security headers", f"{sec_headers_ok}/{len(sec_headers)} configured"),
        ("Rate-limiting", "detected" if rate_limited else "not detected"),
        ("Directory listing", "closed" if not listing else f"OPEN on {len(listing)} folder(s)"),
        ("HTTPS", "enforced" if https_ok else "not the primary scheme"),
        ("HSTS", "enabled" if hsts_ok else "not set"),
    ]
    for label, value in summary_lines:
        color = GREEN if value not in ("none detected", "not detected", "not set") and "OPEN" not in value else \
                (RED if "OPEN" in value else YELLOW)
        print(f"  {color}{label:18}{RESET} {value}")

    # ---------------- SECTION 3: other protections, one by one (detailed) ----------------
    print(f"\n{GRAY}--- Section 3: other protections, one by one ---{RESET}")

    print(f"\n  {GRAY}› CDN{RESET}")
    if cdn:
        for c in cdn:
            print(f"    {GREEN}•{RESET} {c}")
    else:
        print("    none detected")

    print(f"\n  {GRAY}› Bot management{RESET}")
    if bot_mgmt:
        for b in bot_mgmt:
            print(f"    {GREEN}•{RESET} {b}")
    else:
        print("    none detected")

    print(f"\n  {GRAY}› CAPTCHA service{RESET}")
    if captcha:
        for cap in captcha:
            print(f"    {GREEN}•{RESET} {cap}")
    else:
        print("    none detected on the homepage")

    print(f"\n  {GRAY}› Security headers{RESET}")
    for name, status, detail in sec_headers:
        c = STATUS_COLOR[status]
        print(f"    {c}[{STATUS_LABEL[status]:4}]{RESET} {name:40} {detail}")

    print(f"\n  {GRAY}› Rate-limiting / anti-flood{RESET}")
    if rate_limited:
        print(f"    {GREEN}[OK]{RESET} {blocked}/15 burst requests were blocked/throttled")
    else:
        print(f"    {RED}[FAIL]{RESET} none of 15 rapid requests were blocked")

    print(f"\n  {GRAY}› Directory listing{RESET}")
    if listing:
        print(f"    {RED}[FAIL]{RESET} open listing on: {', '.join(listing)}")
    else:
        print(f"    {GREEN}[OK]{RESET} no open directory listing on sampled folders")

    print(f"\n  {GRAY}› HTTPS / TLS{RESET}")
    print(f"    {GREEN if https_ok else YELLOW}[{'OK' if https_ok else 'WARN'}]{RESET} primary scheme is {'https' if https_ok else 'http'}")
    print(f"    {GREEN if hsts_ok else YELLOW}[{'OK' if hsts_ok else 'WARN'}]{RESET} HSTS header {'present' if hsts_ok else 'not set'}")

    return {
        "waf": waf, "cdn": cdn, "bot_management": bot_mgmt, "captcha": captcha,
        "security_headers": sec_headers, "rate_limited": rate_limited,
        "directory_listing_open": listing, "https": https_ok, "hsts": hsts_ok,
    }


# ---------------------------------------------------------------- DDoS exposure score (coverage-based, no load generation)
#
# Does NOT send flood traffic or measure a breaking point — a single script can't honestly
# test resilience against a *distributed* attack, and generating real load against the site
# (and its host/CDN) without their separate sign-off is its own outage risk. Instead this
# scores how well the site is covered by the protections that actually absorb DDoS traffic
# at the edge: a reputable WAF/CDN, bot-management, confirmed rate-limiting, and basic
# transport hardening. A low score means "the origin would take a flood directly", not
# "the site will go down at X requests/sec".

MAJOR_DDOS_PROVIDERS = {"cloudflare", "akamai", "imperva", "incapsula", "aws cloudfront",
                         "fastly", "sucuri", "modsecurity", "vercel"}


def compute_ddos_exposure_score(waf, cdn, bot_mgmt, rate_limited, https_ok, hsts_ok):
    def is_major(names):
        return any(mp in n.lower() for n in names for mp in MAJOR_DDOS_PROVIDERS)

    has_major = is_major(waf) or is_major(cdn)
    rows = []  # (label, points_earned, points_max, detail)

    if has_major:
        rows.append(("Edge WAF/CDN with DDoS mitigation", 40, 40,
                      ", ".join(sorted(set(waf) | set(cdn))) or "present"))
    else:
        rows.append(("Edge WAF/CDN with DDoS mitigation", 0, 40,
                      "not detected — the origin server would receive flood traffic directly"))

    if bot_mgmt:
        rows.append(("Bot-management / anti-automation layer", 15, 15, ", ".join(bot_mgmt)))
    else:
        rows.append(("Bot-management / anti-automation layer", 0, 15, "not detected"))

    if rate_limited:
        rows.append(("Active rate-limiting confirmed", 25, 25, "requests get throttled/blocked under a burst"))
    else:
        rows.append(("Active rate-limiting confirmed", 0, 25, "no throttling observed under a burst test"))

    if has_major:
        rows.append(("General CDN presence (absorbs load before origin)", 10, 10, "covered by the edge provider above"))
    elif cdn:
        rows.append(("General CDN presence (absorbs load before origin)", 10, 10, ", ".join(cdn)))
    else:
        rows.append(("General CDN presence (absorbs load before origin)", 0, 10, "not detected"))

    if https_ok and hsts_ok:
        rows.append(("HTTPS enforced + HSTS", 10, 10, "yes"))
    elif https_ok:
        rows.append(("HTTPS enforced + HSTS", 5, 10, "HTTPS yes, HSTS missing"))
    else:
        rows.append(("HTTPS enforced + HSTS", 0, 10, "HTTPS not enforced"))

    total = sum(r[1] for r in rows)
    return total, rows


def run_ddos_exposure_score(sc, base_url, headers_sent, verify):
    """Scores DDoS-coverage (0-100) from passive signature detection + one light rate-limit probe.
    No flood traffic is ever sent to find a breaking point."""
    print(f"\n{'='*60}\n🌊 DDoS exposure score — {base_url}\n{'='*60}\n")
    print(f"{GRAY}This measures protection coverage, not a breaking point — no flood traffic is sent.{RESET}\n")

    try:
        home = sc._get(sc.base)
    except requests.RequestException as e:
        print_failure("Couldn't connect to the site for the DDoS exposure score", e)
        return None

    cookies = {c.name: c.value for c in home.cookies}
    waf = _detect_waf(home.headers, cookies)
    cdn = _detect_cdn(home.headers)
    bot_mgmt = _detect_bot_management(home.headers, cookies)
    https_ok = urlparse(base_url).scheme == "https"
    hsts_ok = bool(home.headers.get("Strict-Transport-Security"))

    print(f"{GRAY}[*] Running a light rate-limit probe (15 requests) to confirm flood-throttling is active...{RESET}")
    _, blocked = _rate_limit_probe(sc, n=15)
    rate_limited = blocked >= 3

    total, rows = compute_ddos_exposure_score(waf, cdn, bot_mgmt, rate_limited, https_ok, hsts_ok)

    for label, earned, maxp, detail in rows:
        color = GREEN if earned == maxp else (YELLOW if earned > 0 else RED)
        print(f"  {color}[{earned:>2}/{maxp:<2}]{RESET} {label:45} {detail}")

    grade = ("A" if total >= 90 else "B" if total >= 75 else "C" if total >= 55 else "D" if total >= 35 else "F")
    grade_color = GREEN if total >= 75 else YELLOW if total >= 50 else RED
    print(f"\n{grade_color}DDoS exposure coverage score: {total}/100  (grade {grade}){RESET}")
    if total < 55:
        print(f"{GRAY}💡 The biggest single improvement is usually putting the site behind a major{RESET}")
        print(f"{GRAY}   WAF/CDN (e.g. Cloudflare, Akamai, AWS Shield, Sucuri) — that's the +40 above.{RESET}")

    return {"score": total, "grade": grade, "rows": rows}


# ---------------------------------------------------------------- web server software detection

SERVER_SOFTWARE_PATTERNS = [
    ("nginx", r"nginx"),
    ("Apache", r"apache"),
    ("Microsoft-IIS", r"microsoft-iis|iis"),
    ("LiteSpeed", r"litespeed"),
    ("Caddy", r"caddy"),
    ("openresty", r"openresty"),
    ("Tengine", r"tengine"),
    ("Cloudflare (edge, origin hidden)", r"^cloudflare$"),
    ("Vercel (edge, origin hidden)", r"vercel"),
    ("Google Frontend (GFE)", r"gws|google frontend"),
    ("Amazon S3", r"amazons3"),
    ("AWS CloudFront (edge, origin hidden)", r"cloudfront"),
]

ERROR_PAGE_SERVER_PATTERNS = [
    ("nginx", r"nginx"),
    ("Apache", r"apache"),
    ("Microsoft-IIS", r"internet information services|iis"),
    ("LiteSpeed", r"litespeed"),
    ("Caddy", r"caddy"),
    ("openresty", r"openresty"),
    ("Apache Tomcat", r"apache tomcat"),
]

EDGE_ONLY_NAMES = ("cloudflare", "vercel", "cloudfront")


def detect_server_software(sc):
    """Identifies the web server software: direct Server header first, then falls back to an
    error-page content fingerprint when the header is missing or is just a CDN edge hiding the origin."""
    try:
        home = sc._get(sc.base)
    except requests.RequestException as e:
        return None, e

    server_header = home.headers.get("Server", "")
    xpb = home.headers.get("X-Powered-By", "")

    direct_name = None
    for name, pat in SERVER_SOFTWARE_PATTERNS:
        if re.search(pat, server_header, re.I):
            direct_name = name
            break

    is_edge_only = direct_name is not None and any(e in direct_name.lower() for e in EDGE_ONLY_NAMES)
    secondary_name, secondary_evidence = None, None

    if direct_name is None or is_edge_only:
        try:
            r404 = sc._get(urljoin(sc.base, rand_str() + "-s3qscan-404check"))
            err_server = r404.headers.get("Server", "")
            if err_server and err_server.lower() != server_header.lower():
                for name, pat in SERVER_SOFTWARE_PATTERNS:
                    if re.search(pat, err_server, re.I):
                        secondary_name = name
                        secondary_evidence = f"Server header on error page: {err_server}"
                        break
            if not secondary_name:
                text_low = r404.text[:3000].lower()
                for name, pat in ERROR_PAGE_SERVER_PATTERNS:
                    if re.search(pat, text_low):
                        secondary_name = name
                        secondary_evidence = "error-page content fingerprint"
                        break
        except requests.RequestException:
            pass

    if direct_name and not is_edge_only:
        detected, confidence, evidence = direct_name, "high", f"Server header: {server_header}"
    elif secondary_name:
        detected, confidence = secondary_name, "medium"
        evidence = secondary_evidence + (f" (edge: {direct_name})" if direct_name else "")
    elif direct_name:  # edge-only, no secondary signal found
        detected, confidence, evidence = direct_name, "low", f"Server header: {server_header} (origin hidden behind this edge)"
    else:
        detected, confidence, evidence = "unknown", "none", "no identifying signal found"

    return {
        "server_header": server_header, "x_powered_by": xpb,
        "detected": detected, "confidence": confidence, "evidence": evidence,
    }, None


def run_server_detect(sc, base_url):
    """Prints the detected web server software plainly, e.g. just 'nginx'."""
    print(f"\n{'='*60}\n🖥️  Web server detection — {base_url}\n{'='*60}\n")

    result, err = detect_server_software(sc)
    if err:
        print_failure("Couldn't connect to the site for server detection", err)
        return None

    print(f"{GRAY}Server header:{RESET}    {result['server_header'] or '—'}")
    print(f"{GRAY}X-Powered-By:{RESET}     {result['x_powered_by'] or '—'}")

    color = GREEN if result["confidence"] == "high" else (YELLOW if result["confidence"] in ("medium", "low") else RED)
    print(f"\n{color}Detected server software: {result['detected']}{RESET}  "
          f"{GRAY}(confidence: {result['confidence']}, from {result['evidence']}){RESET}")

    return result


# ---------------------------------------------------------------- rax: own-account public-exposure check
#
# Logs into the site with credentials the person supplies for THEIR OWN account, opens their
# own profile/account page, then re-fetches that exact URL with a fresh, logged-out session to
# see how much of it is visible to a random anonymous visitor. Reports what fraction of the
# page is publicly exposed as a T<percent> score. This only ever acts on the account whose
# credentials were given — it never tests or guesses at anyone else's account.

PHONE_IN_TEXT_RE = re.compile(r"(?<!\d)(\+?\d[\d\-\s()]{7,}\d)(?!\d)")
SENSITIVE_LABELS = ("address", "date of birth", "national id", "full name",
                     "phone number", "ssn", "social security")


def _visible_text(html):
    text = re.sub(r"<script.*?</script>|<style.*?</style>", " ", html, flags=re.S | re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def _find_sensitive_fields(text):
    found = {}
    emails = EMAIL_IN_TEXT_RE.findall(text)
    if emails:
        found["email"] = sorted(set(emails))
    phones = [p for p in PHONE_IN_TEXT_RE.findall(text) if len(re.sub(r"\D", "", p)) >= 8]
    if phones:
        found["phone"] = sorted(set(phones))
    labels = [lbl for lbl in SENSITIVE_LABELS if lbl in text.lower()]
    if labels:
        found["labels"] = labels
    return found


def _rax_login(sc, login_url, username, password):
    try:
        r = sc._get(login_url)
    except requests.RequestException as e:
        return None, e
    form = _find_login_form(r.text, login_url)
    if not form:
        return None, "couldn't find a login form on that page"
    data = dict(form["hidden_fields"])
    data[form["user_field"]] = username
    data[form["password_field"]] = password
    try:
        resp = sc.session.request(form["method"], form["action"], data=data,
                                   timeout=sc.timeout, verify=sc.verify, allow_redirects=True)
        return resp, None
    except requests.RequestException as e:
        return None, e


def run_rax_check(sc, login_url, username, password, profile_url, verify):
    """rax: checks how much of YOUR OWN profile page is visible without being logged in."""
    print(f"\n{'='*60}\n🧍 rax — own-account public exposure check\n{'='*60}\n")
    print(f"{GRAY}Logging in as '{username}' and comparing your profile page with-login vs without-login.{RESET}\n")

    resp, err = _rax_login(sc, login_url, username, password)
    if err:
        if isinstance(err, Exception):
            print_failure(f"Couldn't log in at {login_url}", err)
        else:
            print(f"{YELLOW}[!] Couldn't log in at {login_url}: {err}{RESET}")
        return None

    try:
        logged_in_resp = sc._get(profile_url)
    except requests.RequestException as e:
        print_failure(f"Logged in, but couldn't fetch the profile URL {profile_url}", e)
        return None

    if logged_in_resp.status_code != 200:
        print(f"{YELLOW}[!] Profile URL returned {logged_in_resp.status_code} even while logged in — "
              f"double-check --rax-profile-url and that the login actually worked.{RESET}")

    try:
        anon_resp = requests.get(profile_url, headers={"User-Agent": "s3qscan/1.0 (owner-audit)"},
                                  timeout=sc.timeout, verify=verify, allow_redirects=True)
    except requests.RequestException as e:
        anon_resp = None
        print_failure("Couldn't fetch the profile URL anonymously", e)

    logged_text = _visible_text(logged_in_resp.text) if logged_in_resp.status_code == 200 else ""
    anon_visible = bool(anon_resp and anon_resp.status_code == 200)
    anon_text = _visible_text(anon_resp.text) if anon_visible else ""

    print(f"{GRAY}Logged-in view:{RESET}   {logged_in_resp.status_code}, {len(logged_text)} chars of visible text")
    if anon_resp:
        redirect_note = " (redirected)" if anon_resp.history else ""
        print(f"{GRAY}Anonymous view:{RESET}   {anon_resp.status_code}{redirect_note}, "
              f"{len(anon_text)} chars of visible text")
    else:
        print(f"{GRAY}Anonymous view:{RESET}   couldn't be fetched")

    if not logged_text:
        print(f"\n{YELLOW}Can't compute an exposure score without a readable logged-in page.{RESET}")
        return None

    if not anon_visible:
        pct = 0
        print(f"\n{GREEN}Profile is NOT publicly reachable without login (status "
              f"{anon_resp.status_code if anon_resp else 'error'}) — fully protected. T0{RESET}")
    else:
        pct = min(100, round(len(anon_text) / len(logged_text) * 100))
        color = GREEN if pct <= 20 else (YELLOW if pct <= 60 else RED)
        print(f"\n{color}Public exposure score: T{pct}  "
              f"({pct}% of your profile's visible content is reachable without logging in){RESET}")

        sensitive = _find_sensitive_fields(anon_text)
        if sensitive:
            print(f"\n{RED}Sensitive-looking data visible WITHOUT login:{RESET}")
            for kind, values in sensitive.items():
                if kind == "labels":
                    print(f"  {RED}•{RESET} page mentions: {', '.join(values)}")
                else:
                    for v in values[:5]:
                        print(f"  {RED}•{RESET} {kind}: {_mask(v)}")
        else:
            print(f"\n{GRAY}No obvious email/phone/sensitive-label pattern found in the public view.{RESET}")

    return {"exposure_percent": pct, "logged_in_status": logged_in_resp.status_code,
            "anon_status": anon_resp.status_code if anon_resp else None}


# ---------------------------------------------------------------- testK: easy combo preset
#
# For people who don't want to figure out which switches to combine. One flag that: resolves
# the site's IP, checks whether port 80 is open, and runs a quick vulnerability/misconfig
# summary (reusing the weak security audit). The normal hidden-path scan still runs afterward
# as usual — testK just adds the IP/port/vulnerability picture on top, automatically.

def _check_port_open(host, port, timeout=3):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def run_testk_intro(sc, base_url, headers_sent, verify):
    """testK: IP + port 80 (and 443) status + a quick vulnerability summary, all in one switch."""
    host = urlparse(base_url).hostname
    print(f"\n{'='*60}\n⚡ testK — easy combo check — {host}\n{'='*60}\n")

    try:
        ip = socket.gethostbyname(host)
    except socket.gaierror:
        ip = None
    print(f"{GRAY}IP address:{RESET}   {ip or 'could not resolve'}")

    port80 = _check_port_open(host, 80)
    port443 = _check_port_open(host, 443)
    p80_color = GREEN if port80 else YELLOW
    p443_color = GREEN if port443 else GRAY
    print(f"{GRAY}Port 80:{RESET}      {p80_color}{'OPEN' if port80 else 'closed / filtered'}{RESET}")
    print(f"{GRAY}Port 443:{RESET}     {p443_color}{'open' if port443 else 'closed / filtered'}{RESET}  (for context)")

    print(f"\n{GRAY}[*] Running a quick vulnerability/misconfiguration summary...{RESET}")
    run_security_audit(sc, base_url, "weak", headers_sent, verify)

    print(f"\n{GRAY}[*] testK also runs the normal hidden-path scan below to find any exposed files/panels.{RESET}")


# ---------------------------------------------------------------- testO: site-aware switch advisor
#
# Runs a handful of quick, lightweight passive/spot checks against the site (tech stack, WAF/CDN,
# a few common admin paths, a directory-listing sample) and, based on what it finds, recommends
# which of this tool's own switches are actually worth running next for THIS site — instead of
# the person having to guess which combo to pick from the full --help.

QUICK_ADMIN_PROBE_PATHS = ["admin/", "wp-admin/", "wp-login.php", "administrator/", "login/", "cpanel/"]


def run_testo_advisor(sc, base_url, headers_sent, verify, threads):
    """testO: quick site probe + tailored recommendations for which switches to use next."""
    print(f"\n{'='*60}\n🧭 testO — site-aware switch advisor — {base_url}\n{'='*60}\n")

    try:
        home = sc._get(sc.base)
    except requests.RequestException as e:
        print_failure("Couldn't connect to the site for testO", e)
        return None

    cookies = {c.name: c.value for c in home.cookies}
    tech = _detect_tech_stack(home.text[:20000], home.headers, cookies)
    waf = _detect_waf(home.headers, cookies)
    cdn = _detect_cdn(home.headers)
    bot_mgmt = _detect_bot_management(home.headers, cookies)

    print(f"{GRAY}[*] Checking a handful of common admin paths...{RESET}")
    admin_hit = None
    for p in QUICK_ADMIN_PROBE_PATHS:
        res = sc.check(p, "info")
        if res and res["status"] in (200, 301, 302, 401, 403):
            admin_hit = res["url"]
            break

    print(f"{GRAY}[*] Sampling a few folders for open directory listing...{RESET}")
    listing = _check_directory_listing_sample(sc, ["uploads/", "backup/", "files/", "assets/"])

    print(f"{GRAY}[*] Quick rate-limit probe (8 requests)...{RESET}")
    _, blocked = _rate_limit_probe(sc, n=8)
    rate_limited = blocked >= 2

    # ---- quick facts ----
    print(f"\n{GRAY}--- Quick facts ---{RESET}")
    print(f"  Technology    : {', '.join(tech) if tech else 'nothing specific detected'}")
    print(f"  WAF           : {', '.join(waf) if waf else 'none detected'}")
    print(f"  CDN           : {', '.join(cdn) if cdn else 'none detected'}")
    print(f"  Bot-management: {', '.join(bot_mgmt) if bot_mgmt else 'none detected'}")
    print(f"  Admin page    : {admin_hit or 'none found in the quick probe'}")
    print(f"  Dir. listing  : {'OPEN on ' + ', '.join(listing) if listing else 'none found in the quick sample'}")
    print(f"  Rate-limiting : {'appears active' if rate_limited else 'not observed in a short burst'}")

    # ---- recommendations ----
    recs = []

    if any("wordpress" in t.lower() for t in tech) or (admin_hit and "wp-" in admin_hit.lower()):
        recs.append(("--find-admin --admin-hardening",
                      "WordPress-style admin detected — worth checking wp-login.php hardening (2FA/lockout)."))
    elif admin_hit:
        recs.append(("--find-admin --admin-hardening",
                      f"An admin/login page ({admin_hit}) answered during the quick probe."))
    else:
        recs.append(("--find-admin --infinite --delay 0.3",
                      "No admin panel found in the quick probe — worth a dedicated, longer admin search."))

    if listing:
        recs.append(("--deep",
                      "Open directory listing found — --deep's recursive crawl can dig further into it."))

    if not waf and not cdn and not bot_mgmt:
        recs.append(("--sec-check strong",
                      "No WAF/CDN/bot-management detected — worth confirming rate-limiting is really absent."))
        if not rate_limited:
            recs.append(("--deep --infinite --delay 0.3",
                          "No visible protection layer and no rate-limiting observed — a deeper/longer scan "
                          "is unlikely to get blocked, but keep --delay to stay polite to the server."))
    else:
        recs.append(("--proxy-list yourproxies.txt --delay 0.5",
                      f"{', '.join(waf or cdn or bot_mgmt)} detected — you'll likely get throttled quickly "
                      f"without pacing/rotating IPs for anything longer than the default scan."))

    recs.append(("--protections",
                  "Get the full protection-stack picture (WAF/CDN/bot-mgmt/headers) in one place."))
    recs.append(("--ddos-exposure",
                  "See a numeric coverage score for how exposed the origin is to flood traffic."))

    print(f"\n{GRAY}--- Recommended next commands for this site ---{RESET}")
    base_cmd = f"python3 s3qscan.py {base_url} --i-own-this "
    for flags, why in recs:
        print(f"\n  {GREEN}{base_cmd}{flags}{RESET}")
        print(f"  {GRAY}↳ {why}{RESET}")

    return {"tech": tech, "waf": waf, "cdn": cdn, "bot_management": bot_mgmt,
            "admin_hit": admin_hit, "directory_listing_open": listing,
            "rate_limited": rate_limited, "recommendations": recs}


# ---------------------------------------------------------------- testY: port scanner
#
# A plain TCP-connect port scanner against the target host. Takes a port, a range (80-443),
# or a comma list (80,443,8080-8090). If no ports are given on the command line, it asks once,
# interactively, which port(s) to scan.

MAX_TESTY_PORTS = 1000  # safety cap so a typo like "1-65535" doesn't turn into a silent full scan


def parse_port_spec(spec):
    """Parses '80', '80-443', '80,443,8080-8090' into a sorted list of ports. Returns (ports, truncated)."""
    ports = set()
    for part in (spec or "").replace(" ", "").split(","):
        if not part:
            continue
        if "-" in part:
            try:
                lo, hi = part.split("-", 1)
                lo, hi = int(lo), int(hi)
                if lo > hi:
                    lo, hi = hi, lo
                for p in range(lo, hi + 1):
                    if 1 <= p <= 65535:
                        ports.add(p)
            except ValueError:
                continue
        else:
            try:
                p = int(part)
                if 1 <= p <= 65535:
                    ports.add(p)
            except ValueError:
                continue
    ports = sorted(ports)
    truncated = len(ports) > MAX_TESTY_PORTS
    if truncated:
        ports = ports[:MAX_TESTY_PORTS]
    return ports, truncated


def _scan_one_port(host, port, timeout=2):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            try:
                service = socket.getservbyport(port, "tcp")
            except OSError:
                service = ""
            return port, True, service
    except OSError:
        return port, False, ""


def run_testy_portscan(host, port_spec, threads):
    """testY: TCP-connect scan of the given port(s) against the target host."""
    ports, truncated = parse_port_spec(port_spec)
    if not ports:
        print(f"{YELLOW}[!] Couldn't parse any valid port(s) from '{port_spec}'. "
              f"Examples: 80  |  80-443  |  80,443,8080{RESET}")
        return None

    print(f"\n{'='*60}\n🔌 testY — port scan — {host}\n{'='*60}\n")
    if truncated:
        print(f"{YELLOW}[!] More than {MAX_TESTY_PORTS} ports requested; only scanning the first "
              f"{MAX_TESTY_PORTS} to keep this from turning into a silent full port sweep.{RESET}")
    print(f"[*] Scanning {len(ports)} port(s)...\n")

    with ThreadPoolExecutor(max_workers=min(threads * 5, 200)) as ex:
        results = list(ex.map(lambda p: _scan_one_port(host, p), ports))

    open_ports = [r for r in results if r[1]]
    closed_count = len(results) - len(open_ports)

    if open_ports:
        print(f"{GREEN}Open ports ({len(open_ports)}):{RESET}")
        for port, _, service in sorted(open_ports):
            svc = f"  ({service})" if service else ""
            print(f"  {GREEN}[OPEN]{RESET} {port}{svc}")
    else:
        print(f"{YELLOW}No open ports found among the ones scanned.{RESET}")
    print(f"\n{GRAY}{closed_count} port(s) closed/filtered.{RESET}")

    return {"host": host, "open_ports": [p for p, _, _ in open_ports], "scanned": len(results)}


# ---------------------------------------------------------------- fri: site news & trending content finder
#
# Finds the site's own published news/articles (via its RSS/Atom feed, or a sitemap fallback)
# and whatever trending/popular-content page it publishes. Purely public, already-published
# content the site intentionally syndicates or lists — no login, no per-user data.

NEWS_FEED_PATHS = ["feed/", "rss/", "rss.xml", "atom.xml", "feed.xml", "index.xml",
                    "feed/rss/", "feed/atom/", "blog/feed/", "news/feed/"]
TRENDING_PATHS = ["trending/", "popular/", "most-read/", "top-stories/",
                   "most-viewed/", "hot/", "trends/"]
ARTICLE_PATH_HINTS = ("news", "blog", "article", "press", "story", "stories")


def _find_feed_url(sc):
    try:
        home = sc._get(sc.base)
        m = re.search(
            r'<link[^>]+type=["\']application/(?:rss|atom)\+xml["\'][^>]+href=["\']([^"\']+)["\']',
            home.text, re.I)
        if not m:
            m = re.search(
                r'<link[^>]+href=["\']([^"\']+)["\'][^>]+type=["\']application/(?:rss|atom)\+xml["\']',
                home.text, re.I)
        if m:
            return urljoin(sc.base, m.group(1))
    except requests.RequestException:
        pass
    for p in NEWS_FEED_PATHS:
        try:
            r = sc._get(urljoin(sc.base, p))
            if r.status_code == 200 and ("<rss" in r.text[:500].lower() or "<feed" in r.text[:500].lower()):
                return urljoin(sc.base, p)
        except requests.RequestException:
            continue
    return None


def _parse_feed_items(xml_text, limit=20):
    """Lightweight regex-based RSS/Atom item extraction (no XML parser, no entity-expansion risk)."""
    items = []
    for m in re.finditer(r"<item\b[^>]*>(.*?)</item>", xml_text, re.I | re.S):
        block = m.group(1)
        title_m = re.search(r"<title\b[^>]*>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</title>", block, re.I | re.S)
        link_m = re.search(r"<link\b[^>]*>(.*?)</link>", block, re.I | re.S)
        date_m = re.search(r"<pubDate\b[^>]*>(.*?)</pubDate>", block, re.I | re.S)
        items.append({"title": (title_m.group(1).strip() if title_m else ""),
                       "link": (link_m.group(1).strip() if link_m else ""),
                       "date": (date_m.group(1).strip() if date_m else "")})
        if len(items) >= limit:
            return items
    for m in re.finditer(r"<entry\b[^>]*>(.*?)</entry>", xml_text, re.I | re.S):
        block = m.group(1)
        title_m = re.search(r"<title\b[^>]*>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</title>", block, re.I | re.S)
        link_m = re.search(r'<link\b[^>]+href=["\']([^"\']+)["\']', block, re.I)
        date_m = re.search(r"<updated\b[^>]*>(.*?)</updated>", block, re.I | re.S)
        items.append({"title": (title_m.group(1).strip() if title_m else ""),
                       "link": (link_m.group(1).strip() if link_m else ""),
                       "date": (date_m.group(1).strip() if date_m else "")})
        if len(items) >= limit:
            break
    return items


def _find_trending_page(sc):
    for p in TRENDING_PATHS:
        res = sc.check(p, "info")
        if res and res["status"] == 200:
            return res["url"]
    return None


def _extract_headlines(html, limit=15):
    heads = re.findall(r"<h[1-3]\b[^>]*>(.*?)</h[1-3]>", html, re.I | re.S)
    cleaned = []
    for h in heads:
        t = _visible_text(h)
        if t and len(t) > 10:
            cleaned.append(t)
        if len(cleaned) >= limit:
            break
    return cleaned


def run_fri_scan(sc, base_url):
    """fri: finds the site's published news (RSS/Atom feed, sitemap fallback) and any trending/popular page."""
    print(f"\n{'='*60}\n📰 fri — site news & trending content — {base_url}\n{'='*60}\n")

    feed_url = _find_feed_url(sc)
    news_items = []
    if feed_url:
        print(f"{GRAY}Feed found:{RESET} {feed_url}\n")
        try:
            r = sc._get(feed_url)
            news_items = _parse_feed_items(r.text)
        except requests.RequestException as e:
            print_failure("Couldn't fetch the feed", e)
    else:
        print(f"{GRAY}No RSS/Atom feed found; falling back to sitemap-based article links...{RESET}\n")

    if news_items:
        print(f"{GREEN}Latest news/articles ({len(news_items)}):{RESET}")
        for it in news_items:
            date_part = f"  [{it['date']}]" if it["date"] else ""
            print(f"  {GREEN}•{RESET} {it['title'] or '(no title)'}{date_part}")
            if it["link"]:
                print(f"      {it['link']}")
    elif not feed_url:
        sitemap_hits = sorted(
            p for p in sc.harvest().keys()
            if any(h in p.lower() for h in ARTICLE_PATH_HINTS)
        )
        if sitemap_hits:
            print(f"{GREEN}Article-looking URLs from sitemap/robots.txt ({len(sitemap_hits)}):{RESET}")
            for p in sitemap_hits[:20]:
                print(f"  {GREEN}•{RESET} {urljoin(sc.base, p)}")
        else:
            print(f"{YELLOW}No feed and nothing article-looking found in sitemap/robots.txt.{RESET}")

    trending_url = _find_trending_page(sc)
    print(f"\n{GRAY}--- Trending / popular content page ---{RESET}")
    if trending_url:
        print(f"{GREEN}Found:{RESET} {trending_url}")
        try:
            r = sc._get(trending_url)
            headlines = _extract_headlines(r.text)
            if headlines:
                for h in headlines:
                    print(f"  {GREEN}•{RESET} {h}")
            else:
                print(f"  {GRAY}page found but no clear headline elements to list{RESET}")
        except requests.RequestException as e:
            print_failure("Couldn't fetch the trending page", e)
    else:
        print("  no dedicated trending/popular page found at common paths")

    return {"feed_url": feed_url, "news_items": news_items, "trending_url": trending_url}


def print_result(r):
    good = is_good_find(r["status"], r["risk"], r["note"])
    color = GREEN if good else YELLOW
    tag = "FOUND " if good else "seen  "
    risk_label = r["risk"] if r["risk"] != "bruteforce" else "unknown"
    print(f"{color}[{tag}]{RESET} {r['status']} {r['size']:>8}B  ({risk_label:8})  {r['url']}  {r['note']}")
    for key, masked_val, extra in r.get("secrets", []):
        label = f" ({extra})" if extra else ""
        print(f"      {RED}↳ {key} = {masked_val}{label}{RESET}")
    if r.get("secrets"):
        print(f"      {YELLOW}↳ Values are masked; open the link above yourself to see the real value and rotate it immediately.{RESET}")


def scan_one_base(base_url, args, proxy_pool):
    """Runs the full scan process (known paths + harvest + infinite) for one base URL."""
    headers = {"User-Agent": "s3qscan/1.0 (owner-audit)"}
    try:
        sc = Scanner(base_url, args.threads, args.timeout, args.delay,
                     headers, verify=not args.insecure, proxy_pool=proxy_pool)
    except requests.RequestException as e:
        print_failure(f"Couldn't connect to {base_url}, skipping", e)
        return [], [], 0

    if args.testk:
        run_testk_intro(sc, base_url, headers, verify=not args.insecure)
        # intentionally no "return" here / no _only flag: testK falls through into the
        # normal hidden-path scan below so the person still gets the full picture.

    if args.testo:
        run_testo_advisor(sc, base_url, headers, verify=not args.insecure, threads=args.threads)
        if args.testo_only:
            return [], [], 0

    if args.testy:
        host = urlparse(base_url).hostname
        run_testy_portscan(host, args.testy_ports, args.threads)
        if args.testy_only:
            return [], [], 0

    if args.fri:
        run_fri_scan(sc, base_url)
        if args.fri_only:
            return [], [], 0

    if args.osint:
        run_osint_scan(sc, base_url)
        if args.osint_only:
            return [], [], 0

    if args.find_clones:
        run_clone_scan(sc, base_url, args.threads, args.clone_max)
        if args.find_clones_only:
            return [], [], 0

    if args.protections:
        run_protections_scan(sc, base_url, headers, verify=not args.insecure)
        if args.protections_only:
            return [], [], 0

    if args.ddos_exposure:
        run_ddos_exposure_score(sc, base_url, headers, verify=not args.insecure)
        if args.ddos_exposure_only:
            return [], [], 0

    if args.server_detect:
        run_server_detect(sc, base_url)
        if args.server_detect_only:
            return [], [], 0

    if args.rax:
        login_url = args.rax_login_url or urljoin(base_url + "/", "login")
        run_rax_check(sc, login_url, args.rax_username, args.rax_password,
                       args.rax_profile_url, verify=not args.insecure)
        if args.rax_only:
            return [], [], 0

    if args.banner:
        run_banner_scan(sc, base_url, headers)
        if args.banner_only:
            return [], [], 0

    if args.sec_check:
        run_security_audit(sc, base_url, args.sec_check, headers, verify=not args.insecure)
        if args.sec_check_only:
            return [], [], 0

    if args.find_admin:
        paths = dict(ADMIN_PATHS)
        if args.admin_wordlist:
            try:
                with open(args.admin_wordlist, encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("#"):
                            paths.setdefault(line.lstrip("/"), "info")
            except OSError:
                print_file_error("--admin-wordlist file", args.admin_wordlist,
                                  "Check the file path; each line should be one path (no extra characters).")
    else:
        paths = dict(BUILTIN)
        if args.deep:
            paths.update(build_deep_wordlist(paths))
        if args.wordlist:
            try:
                with open(args.wordlist, encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("#"):
                            paths.setdefault(line.lstrip("/"), "low")
            except OSError:
                print_file_error("--wordlist file", args.wordlist,
                                  "Check the file path; each line should be one path (no extra characters).")
    paths.update({k: v for k, v in sc.harvest().items() if k not in paths})

    mode_note = ""
    if args.find_admin:
        mode_note = " (dedicated mode: admin panel search only)"
    elif args.deep:
        mode_note = " (stronger mode active: deep)"
    print(f"\n[*] Target: {base_url}\n[*] Known paths to test: {len(paths)}  Threads: {args.threads}{mode_note}\n")

    all_results = []
    seen_paths = set(paths.keys())
    count = 0

    def handle(path, risk):
        nonlocal count
        count += 1
        res = sc.check(path, risk)
        if res:
            all_results.append(res)
            print_result(res)
        if args.infinite:
            print(f"\r{GRAY}... {count} checked, {len(all_results)} found so far{RESET}   ",
                  end="", file=sys.stderr)
        return res

    try:
        with ThreadPoolExecutor(max_workers=args.threads) as ex:
            list(ex.map(lambda kv: handle(kv[0], kv[1]), paths.items()))

            if args.deep and not args.find_admin:
                print(f"\n[*] deep mode: recursive crawl inside discovered folders (depth {args.deep_depth})...\n")
                frontier = {
                    r["path"] for r in all_results
                    if r["path"].endswith("/") and r["status"] in (200, 301, 302, 401, 403)
                }
                explored = set(frontier)
                for depth in range(args.deep_depth):
                    if not frontier:
                        break
                    if len(frontier) > 50:
                        print(f"{YELLOW}[!] {len(frontier)} folders found, only opening the first 50 to avoid a combinatorial explosion.{RESET}")
                        frontier = set(list(frontier)[:50])
                    futures = []
                    for d in frontier:
                        for sub in RECURSE_WORDS:
                            cand = d + sub
                            if cand in seen_paths:
                                continue
                            seen_paths.add(cand)
                            risk = BUILTIN.get(sub) or classify_bruteforce_risk(cand)
                            futures.append(ex.submit(handle, cand, risk))
                    new_dirs = set()
                    for fu in futures:
                        res = fu.result()
                        if res and res["path"].endswith("/") and res["path"] not in explored \
                                and res["status"] in (200, 301, 302, 401, 403):
                            new_dirs.add(res["path"])
                    explored |= new_dirs
                    frontier = new_dirs

            if args.infinite:
                stream_label = "admin panel" if args.find_admin else "general"
                print(f"\n[*] wordlist exhausted, infinite mode is now active ({stream_label}) — generating its own paths...\n"
                      f"[*] Press Ctrl+C to stop.\n")
                gen = (admin_infinite_stream(args.charset, args.min_len, args.max_len) if args.find_admin
                       else infinite_candidate_stream(args.charset, args.min_len, args.max_len))
                futures = []
                for cand in gen:
                    if cand in seen_paths:
                        continue
                    seen_paths.add(cand)
                    if args.max and count >= args.max:
                        break
                    risk = classify_bruteforce_risk(cand)
                    futures.append(ex.submit(handle, cand, risk))
                    if len(futures) >= args.threads * 50:
                        for fu in futures[: args.threads * 25]:
                            fu.result()
                        futures = futures[args.threads * 25:]
                for fu in futures:
                    fu.result()
    except KeyboardInterrupt:
        print(f"\n\n[!] Stopped by user. ({count} paths checked)")
        raise

    good = [r for r in all_results if is_good_find(r["status"], r["risk"], r["note"])]
    other = [r for r in all_results if r not in good]

    if args.admin_hardening:
        login_candidates = []
        seen_urls = set()
        for r in all_results:
            if r["status"] != 200:
                continue
            p = r["path"].lower().rstrip("/")
            if "login" in p or p.split("/")[-1] in ("admin", "administrator", "wp-admin", "cp"):
                if r["url"] not in seen_urls:
                    seen_urls.add(r["url"])
                    login_candidates.append(r["url"])
        login_candidates = login_candidates[:3]  # cap to avoid hammering multiple pages
        if login_candidates:
            for login_url in login_candidates:
                hardening_findings = check_login_hardening(sc, login_url)
                print_login_hardening_report(login_url, hardening_findings)
        else:
            print(f"\n{GRAY}[*] --admin-hardening: no login-looking page was found to test "
                  f"(try combining with --find-admin).{RESET}")

    return good, other, count


def resolve_targets(raw_url, schemes_arg):
    """Based on the user's input and --schemes, builds the list of base URLs to scan."""
    if "://" in raw_url:
        scheme, rest = raw_url.split("://", 1)
        host = rest.split("/", 1)[0]
        if schemes_arg:
            schemes = [s.strip() for s in schemes_arg.split(",") if s.strip()]
        else:
            schemes = [scheme]
    else:
        host = raw_url.split("/", 1)[0]
        schemes = [s.strip() for s in (schemes_arg or "https,http").split(",") if s.strip()]
    # remove duplicates while preserving order
    seen = set()
    ordered = []
    for s in schemes:
        if s not in seen:
            seen.add(s)
            ordered.append(s)
    return [f"{s}://{host}" for s in ordered]


def main():
    ap = argparse.ArgumentParser(description="s3qscan - hidden path scanner for site owners")
    ap.add_argument("url", help="target, e.g. https://example.com or just example.com")
    ap.add_argument("--i-own-this", action="store_true", required=True,
                     help="confirms you own this site or have written permission")
    ap.add_argument("-w", "--wordlist", help="extra wordlist file (one path per line)")
    ap.add_argument("-t", "--threads", type=int, default=10)
    ap.add_argument("--timeout", type=float, default=8)
    ap.add_argument("--delay", type=float, default=0, help="delay between requests (seconds) - strongly recommended when using --infinite")
    ap.add_argument("--insecure", action="store_true", help="ignore SSL certificate errors")
    ap.add_argument("-o", "--output", help="save a JSON report")
    ap.add_argument("--infinite", action="store_true",
                     help="after the wordlist is exhausted, keep generating and trying new paths (until Ctrl+C or --max)")
    ap.add_argument("--max", type=int, default=0,
                     help="max number of requests in infinite mode (0 = no cap, run until Ctrl+C)")
    ap.add_argument("--charset", default=string.ascii_lowercase + string.digits,
                     help="allowed characters for raw brute-force")
    ap.add_argument("--min-len", type=int, default=3)
    ap.add_argument("--max-len", type=int, default=None,
                     help="length cap for raw brute-force (empty = no cap)")
    ap.add_argument("--proxy", help="a single proxy, e.g. http://127.0.0.1:8080 or http://user:pass@ip:port")
    ap.add_argument("--proxy-list", help="file with a list of proxies (one per line); rotated across requests")
    ap.add_argument("--schemes", default=None,
                     help="comma-separated list of protocols, e.g. 'https,http'. If the URL already has a scheme and this isn't set, only that one is tried; otherwise both 'https,http' are tried by default.")
    ap.add_argument("--deep", action="store_true",
                     help="stronger test mode: bigger wordlist, backup-extension testing (.bak/.old/~/...), case-variant testing on sensitive paths, Directory Listing detection, and recursive crawling into discovered folders. Slower and generates more traffic.")
    ap.add_argument("--deep-depth", type=int, default=2,
                     help="recursive crawl depth in --deep mode (default 2)")
    ap.add_argument("--sec-check", choices=["weak", "strong"], default=None,
                     help="tests the site's resilience against this type of scan. 'weak' = quick passive checks "
                          "(security headers, WAF/CDN, sample directory listing, server version disclosure). "
                          "'strong' = adds active rate-limiting (burst) testing, dangerous HTTP methods, "
                          "WAF reaction to suspicious patterns, and HTTPS enforcement.")
    ap.add_argument("--sec-check-only", action="store_true",
                     help="only run the security test (--sec-check); skip the hidden-path scan.")
    ap.add_argument("--banner", action="store_true",
                     help="grab the site's banner/fingerprint: HTTP headers, IP, server and version, technology (WordPress/Laravel/nginx/...), and TLS certificate info.")
    ap.add_argument("--banner-only", action="store_true",
                     help="only grab the banner; skip the hidden-path scan.")
    ap.add_argument("--find-admin", action="store_true",
                     help="dedicated mode: only search for a hidden admin panel link (general/deep wordlists are ignored). "
                          "Use --admin-wordlist to add your own list, and --infinite to have it keep generating "
                          "new admin-panel-style paths (admin/cp/panel/manage/... + combos) indefinitely.")
    ap.add_argument("--admin-wordlist", help="your own dedicated wordlist file for admin-panel search (one path per line); only used with --find-admin.")
    ap.add_argument("--osint", action="store_true",
                     help="Blue OSINT: collects publicly-published owner/admin contact emails only "
                          "(WHOIS/RDAP, security.txt, DMARC DNS record, mailto: links on the site). "
                          "Does not enumerate individual site users and never probes login/registration/"
                          "password-reset forms.")
    ap.add_argument("--osint-only", action="store_true",
                     help="only run the Blue OSINT contact lookup; skip the hidden-path scan.")
    ap.add_argument("--find-clones", action="store_true",
                     help="generates lookalike/typosquat domains of the target (omissions, swaps, "
                          "hyphenation, TLD swaps, brand-abuse prefixes/suffixes like secure-/-login), "
                          "checks which ones are alive, and compares their homepage banner (title, "
                          "Server header, generator tag, favicon hash) to the real site to flag likely "
                          "phishing clones. Only fetches public homepages/favicons of domains it generated itself.")
    ap.add_argument("--find-clones-only", action="store_true",
                     help="only run the lookalike-domain/clone-banner scan; skip the hidden-path scan.")
    ap.add_argument("--clone-max", type=int, default=300,
                     help="max number of lookalike-domain candidates to generate and check (default 300)")
    ap.add_argument("--admin-hardening", action="store_true",
                     help="for any discovered admin/login page, checks HTTPS, CAPTCHA, 2FA/OTP indicators, "
                          f"and whether {LOGIN_HARDENING_ATTEMPTS} throwaway dummy-credential login attempts "
                          "trigger lockout/rate-limiting. Uses only random fake credentials, never a real "
                          "username guess or a password list — this is a hardening check, not a brute-force tool. "
                          "Works best combined with --find-admin.")
    ap.add_argument("--protections", action="store_true",
                     help="scans the site's full protection stack (WAF, CDN, bot-management, CAPTCHA, "
                          "security headers, rate-limiting, directory listing, HTTPS/HSTS) and prints it "
                          "three ways: WAF only, a one-line summary of everything found, and a detailed "
                          "category-by-category breakdown.")
    ap.add_argument("--protections-only", action="store_true",
                     help="only run the protection-stack scan; skip the hidden-path scan.")
    ap.add_argument("--ddos-exposure", action="store_true",
                     help="scores (0-100) how well the site is covered against DDoS based on detected "
                          "WAF/CDN/bot-management/rate-limiting/HTTPS. Does NOT send flood traffic or "
                          "look for a breaking point — a single script can't honestly test resilience "
                          "against a distributed attack, so this measures protection coverage instead.")
    ap.add_argument("--ddos-exposure-only", action="store_true",
                     help="only run the DDoS exposure score; skip the hidden-path scan.")
    ap.add_argument("--server-detect", action="store_true",
                     help="detects the web server software (e.g. nginx, Apache, IIS, LiteSpeed, Caddy) "
                          "from the Server header, falling back to an error-page fingerprint if the "
                          "header is missing or just a CDN edge hiding the real origin.")
    ap.add_argument("--server-detect-only", action="store_true",
                     help="only run server-software detection; skip the hidden-path scan.")
    ap.add_argument("--rax", action="store_true",
                     help="checks how much of YOUR OWN account/profile page is publicly visible without "
                          "logging in. Logs in with --rax-username/--rax-password (your own account only) "
                          "and compares --rax-profile-url with-login vs anonymously, reporting a T<percent> "
                          "exposure score. Requires --rax-username, --rax-password, and --rax-profile-url.")
    ap.add_argument("--rax-username", help="your own account's username/email, for --rax")
    ap.add_argument("--rax-password", help="your own account's password, for --rax")
    ap.add_argument("--rax-profile-url", help="full URL of your own profile/account page, for --rax")
    ap.add_argument("--rax-login-url", help="login page URL, for --rax (default: <site>/login)")
    ap.add_argument("--rax-only", action="store_true",
                     help="only run the rax exposure check; skip the hidden-path scan.")
    ap.add_argument("--testK", "--testk", dest="testk", action="store_true",
                     help="easy combo preset for when you don't want to pick switches yourself: "
                          "resolves the site's IP, checks if port 80 (and 443) is open, runs a quick "
                          "vulnerability/misconfiguration summary, and still runs the normal hidden-path "
                          "scan on top of all that.")
    ap.add_argument("--testO", "--testo", dest="testo", action="store_true",
                     help="analyzes the site (tech stack, WAF/CDN/bot-management, a quick admin-path "
                          "probe, directory-listing sample, rate-limit check) and recommends which of "
                          "this tool's switches are actually worth running next for THIS specific site.")
    ap.add_argument("--testO-only", "--testo-only", dest="testo_only", action="store_true",
                     help="only run the testO advisor; skip the hidden-path scan.")
    ap.add_argument("--testY", "--testy", dest="testy", action="store_true",
                     help="plain TCP-connect port scan of the target host. Give ports with "
                          "--testY-ports, e.g. '80' or '80-443' or '80,443,8080-8090'; if you don't, "
                          "it asks you once interactively.")
    ap.add_argument("--testY-ports", "--testy-ports", dest="testy_ports", default=None,
                     help="port(s) to scan for --testY: a single port, a range like 80-443, or a "
                          "comma list like 80,443,8080-8090.")
    ap.add_argument("--testY-only", "--testy-only", dest="testy_only", action="store_true",
                     help="only run the testY port scan; skip the hidden-path scan.")
    ap.add_argument("--fri", action="store_true",
                     help="finds the site's published news/articles (via its RSS/Atom feed, falling back "
                          "to sitemap article links) and any trending/popular-content page it publishes. "
                          "Public, already-syndicated content only.")
    ap.add_argument("--fri-only", action="store_true",
                     help="only run the fri news/trending finder; skip the hidden-path scan.")
    ap.add_argument("--full-c", "--all-scan", dest="all_scan", action="store_true",
                     help="runs everything sensible in one go: banner, --sec-check strong, --protections, "
                          "--ddos-exposure, --server-detect, --osint, --find-clones, --fri, --deep, "
                          "--admin-hardening, AND a --testY port scan (80,443 by default) — all on top of "
                          "the normal hidden-path scan. Does NOT turn on --infinite (unbounded) or --rax "
                          "(needs your own credentials) — add those yourself if you want them.")
    args = ap.parse_args()

    if args.all_scan:
        args.banner = True
        args.sec_check = args.sec_check or "strong"
        args.protections = True
        args.ddos_exposure = True
        args.server_detect = True
        args.osint = True
        args.find_clones = True
        args.fri = True
        args.deep = True
        args.admin_hardening = True
        args.testy = True
        if not args.testy_ports:
            args.testy_ports = "80,443"

    if args.testy and not args.testy_ports:
        try:
            args.testy_ports = input("testY: which port(s) do you want to scan? (e.g. 80 or 80-443): ").strip()
        except EOFError:
            args.testy_ports = ""

    if args.rax and not (args.rax_username and args.rax_password and args.rax_profile_url):
        ap.error("--rax requires --rax-username, --rax-password, and --rax-profile-url (your own account only).")

    targets = resolve_targets(args.url, args.schemes)

    proxies = []
    if args.proxy:
        proxies.append(args.proxy)
    if args.proxy_list:
        try:
            with open(args.proxy_list, encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        proxies.append(line)
        except OSError:
            print_file_error("--proxy-list file", args.proxy_list,
                              "Check the file path; each line should be one proxy like http://ip:port.")
    proxy_pool = ProxyPool(proxies) if proxies else None
    if proxy_pool:
        print(f"[*] Using {len(proxies)} proxy(ies), rotating per request.")

    if len(targets) > 1:
        print(f"[*] Multiple protocols to check: {', '.join(targets)}")

    all_good, all_other, total_count = [], [], 0
    try:
        for base_url in targets:
            good, other, count = scan_one_base(base_url, args, proxy_pool)
            all_good.extend(good)
            all_other.extend(other)
            total_count += count
    except KeyboardInterrupt:
        pass  # show the results collected so far

    print(f"\n==================== FINAL RESULT ({total_count} paths checked) ====================")
    if all_good:
        print(f"{GREEN}Hidden links that are open and genuinely reachable ({len(all_good)}):{RESET}")
        for r in all_good:
            print_result(r)
    else:
        print(f"{GREEN}No open, high-risk hidden links found ✅{RESET}")

    if all_other:
        print(f"\n{YELLOW}Paths seen but low-importance/protected ({len(all_other)}):{RESET}")
        for r in all_other:
            print_result(r)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump({
                "targets": targets,
                "checked": total_count,
                "good_finds": all_good,
                "other_finds": all_other,
            }, f, indent=2, ensure_ascii=False)
        print(f"\n[+] Report saved: {args.output}")


if __name__ == "__main__":
    main()

