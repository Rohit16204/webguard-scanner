"""Core scanner: fetches a site and runs passive (+ optional active) checks."""
from __future__ import annotations

import re
import socket
import ssl
import time
import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

import requests
import urllib3

from .fixes import CATALOG, SEVERITY_ORDER, SEVERITY_PENALTY

USER_AGENT = "webguard-scanner/0.1 (+https://github.com/Rohit16204/webguard-scanner)"
TIMEOUT = 10


# --------------------------------------------------------------------------- models
@dataclass
class Finding:
    id: str
    evidence: str = ""
    severity: str = ""          # overrides catalog default if set
    title: str = ""
    category: str = ""
    description: str = ""
    fix: str = ""
    refs: list = field(default_factory=list)

    def __post_init__(self):
        meta = CATALOG[self.id]
        self.severity = self.severity or meta["severity"]
        self.title = self.title or meta["title"]
        self.category = meta["category"]
        self.description = self.description or meta["description"]
        self.fix = meta["fix"]
        self.refs = meta["refs"]


@dataclass
class ScanResult:
    target: str
    final_url: str = ""
    status_code: int = 0
    started: str = ""
    duration_s: float = 0.0
    active: bool = False
    findings: list[Finding] = field(default_factory=list)
    passed: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def score(self) -> int:
        return max(0, 100 - sum(SEVERITY_PENALTY[f.severity] for f in self.findings))

    @property
    def grade(self) -> str:
        s = self.score
        return "A" if s >= 90 else "B" if s >= 80 else "C" if s >= 65 else "D" if s >= 50 else "F"

    def counts(self) -> dict:
        c = {k: 0 for k in SEVERITY_ORDER}
        for f in self.findings:
            c[f.severity] += 1
        return c

    def to_dict(self) -> dict:
        d = asdict(self)
        d.update(score=self.score, grade=self.grade, counts=self.counts())
        return d


# --------------------------------------------------------------------------- HTML parsing
class PageParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.scripts, self.resources, self.forms, self.generator = [], [], [], None
        self._form = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "script" and a.get("src"):
            self.scripts.append(a)
        if tag in ("script", "img", "iframe", "audio", "video", "source", "embed") and a.get("src"):
            self.resources.append((tag, a["src"]))
        if tag == "link" and a.get("href") and "stylesheet" in a.get("rel", "").lower():
            self.resources.append((tag, a["href"]))
        if tag == "meta" and a.get("name", "").lower() == "generator":
            self.generator = a.get("content")
        if tag == "form":
            self._form = {"action": a.get("action", ""), "method": a.get("method", "get").lower(), "inputs": []}
            self.forms.append(self._form)
        if tag == "input" and self._form is not None:
            self._form["inputs"].append({"name": a.get("name", ""), "type": a.get("type", "text").lower()})

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None


# --------------------------------------------------------------------------- known-vulnerable libs
# (library regex on script src, first safe version, CVE / note)
VULN_LIBS = [
    (r"jquery[.-]?(\d+\.\d+\.\d+)", "jQuery", (3, 5, 0), "CVE-2020-11022 / CVE-2020-11023 (XSS)"),
    (r"bootstrap(?:@|/|[.-])(\d+\.\d+\.\d+)", "Bootstrap", (3, 4, 1), "CVE-2019-8331 (XSS in tooltip/popover)"),
    (r"lodash(?:@|/|[.-])(\d+\.\d+\.\d+)", "Lodash", (4, 17, 21), "CVE-2021-23337 (command injection)"),
    (r"angular(?:js)?(?:@|/|[.-])(1\.\d+\.\d+)", "AngularJS", (99, 0, 0), "AngularJS 1.x is end-of-life (multiple XSS CVEs)"),
    (r"moment(?:@|/|[.-])(\d+\.\d+\.\d+)", "Moment.js", (2, 29, 4), "CVE-2022-31129 (ReDoS)"),
]


def _ver(s: str) -> tuple:
    return tuple(int(x) for x in s.split("."))


# --------------------------------------------------------------------------- active probes
# path -> (signature check, severity, label)
SENSITIVE_PATHS = {
    "/.git/HEAD": (lambda b: b.startswith(b"ref:") or re.fullmatch(rb"[0-9a-f]{40}\s*", b) is not None, "critical", "Git repository (full source code can be downloaded)"),
    "/.env": (lambda b: re.search(rb"(?m)^[A-Z][A-Z0-9_]+=.+", b) is not None and b"<html" not in b.lower(), "critical", "Environment file (secrets / API keys)"),
    "/.aws/credentials": (lambda b: b"aws_access_key_id" in b.lower(), "critical", "AWS credentials"),
    "/wp-config.php.bak": (lambda b: b"DB_PASSWORD" in b, "critical", "WordPress config backup (DB password)"),
    "/config.php.bak": (lambda b: b"<?php" in b, "critical", "PHP config backup"),
    "/backup.sql": (lambda b: re.search(rb"CREATE TABLE|INSERT INTO", b, re.I) is not None, "critical", "Database dump"),
    "/dump.sql": (lambda b: re.search(rb"CREATE TABLE|INSERT INTO", b, re.I) is not None, "critical", "Database dump"),
    "/.htpasswd": (lambda b: re.search(rb"(?m)^[\w.-]+:\$?[\w./$]{10,}", b) is not None, "high", "Password hash file"),
    "/.svn/entries": (lambda b: b.strip()[:2].isdigit() or b"svn" in b.lower(), "high", "SVN metadata (source code)"),
    "/phpinfo.php": (lambda b: b"PHP Version" in b and b"phpinfo" in b.lower(), "medium", "phpinfo() page (full server config)"),
    "/server-status": (lambda b: b"Apache Server Status" in b, "medium", "Apache server-status page"),
    "/docker-compose.yml": (lambda b: b"services:" in b and b"<html" not in b.lower(), "medium", "Docker Compose file (infrastructure details)"),
    "/.DS_Store": (lambda b: b[:8] == b"\x00\x00\x00\x01Bud1", "low", "macOS .DS_Store (leaks file names)"),
}
LISTING_DIRS = ["/uploads/", "/images/", "/files/", "/backup/", "/static/", "/assets/"]


# --------------------------------------------------------------------------- scanner
class Scanner:
    def __init__(self, target: str, active: bool = False, timeout: int = TIMEOUT, verbose=None):
        self.target = target.strip()
        self.active = active
        self.timeout = timeout
        self.log = verbose or (lambda *_: None)
        self.s = requests.Session()
        self.s.headers["User-Agent"] = USER_AGENT
        self.verify = True
        self.r = ScanResult(target=self.target, active=active,
                            started=datetime.now(timezone.utc).isoformat(timespec="seconds"))

    # ---- helpers
    def add(self, fid, evidence="", **kw):
        self.r.findings.append(Finding(fid, evidence=evidence, **kw))

    def ok(self, msg):
        self.r.passed.append(msg)

    def get(self, url, **kw):
        kw.setdefault("timeout", self.timeout)
        kw.setdefault("allow_redirects", True)
        kw.setdefault("verify", self.verify)
        return self.s.get(url, **kw)

    # ---- entry
    def run(self) -> ScanResult:
        t0 = time.time()
        resp = self._fetch_main()
        if resp is not None:
            steps = [self._check_transport, self._check_headers, self._check_cookies,
                     self._check_cors, self._check_content]
            if self.active:
                steps += [self._check_files, self._check_listing, self._check_methods, self._check_security_txt]
            for step in steps:
                try:
                    step(resp)
                except requests.RequestException as e:
                    self.r.errors.append(f"{step.__name__}: {e.__class__.__name__}: {e}")
                except Exception as e:  # never crash the whole scan on one check
                    self.r.errors.append(f"{step.__name__}: {e!r}")
        self.r.findings.sort(key=lambda f: SEVERITY_ORDER[f.severity])
        self.r.duration_s = round(time.time() - t0, 2)
        return self.r

    def _fetch_main(self):
        t = self.target
        candidates = [t] if re.match(r"^https?://", t, re.I) else [f"https://{t}", f"http://{t}"]
        last = None
        for url in candidates:
            self.log(f"fetching {url}")
            try:
                resp = self.get(url)
            except requests.exceptions.SSLError as e:
                self.add("tls-invalid-cert", evidence=str(e)[:300])
                self.verify = False
                urllib3.disable_warnings()
                try:
                    resp = self.get(url)
                except requests.RequestException as e2:
                    last = e2
                    continue
            except requests.RequestException as e:
                last = e
                continue
            self.r.final_url, self.r.status_code = resp.url, resp.status_code
            return resp
        self.r.errors.append(f"Could not connect to {t}: {last}")
        return None

    # ---- transport / TLS
    def _check_transport(self, resp):
        u = urlparse(resp.url)
        host = u.hostname
        if u.scheme != "https":
            # maybe HTTPS exists but we were not redirected
            try:
                self.get(f"https://{u.netloc}/", timeout=5)
                self.add("no-https-redirect", f"{resp.url} is served without redirecting to HTTPS")
            except requests.RequestException:
                self.add("no-https", f"Final URL is {resp.url}")
            return

        # HTTP -> HTTPS redirect?
        try:
            h = self.s.get(f"http://{u.netloc}/", timeout=self.timeout, allow_redirects=True, verify=self.verify)
            if urlparse(h.url).scheme != "https":
                self.add("no-https-redirect", f"http://{u.netloc}/ ended at {h.url}")
            else:
                self.ok("HTTP redirects to HTTPS")
        except requests.RequestException:
            self.ok("Port 80 closed / HTTP not served")

        # certificate + protocol
        port = u.port or 443
        ctx = ssl.create_default_context()
        if not self.verify:
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=self.timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                proto = tls.version()
                cert = tls.getpeercert()
        if proto in ("TLSv1", "TLSv1.1", "SSLv3"):
            self.add("tls-old-protocol", f"Negotiated {proto}")
        else:
            self.ok(f"TLS protocol {proto}")
        if cert and cert.get("notAfter"):
            exp = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
            days = (exp - datetime.now(timezone.utc)).days
            if days < 0:
                self.add("tls-cert-expiry", f"Expired {-days} days ago ({exp:%Y-%m-%d})", severity="critical",
                         title="TLS certificate has expired")
            elif days < 21:
                self.add("tls-cert-expiry", f"Expires in {days} days ({exp:%Y-%m-%d})")
            else:
                self.ok(f"Certificate valid for {days} more days")

    # ---- headers
    def _check_headers(self, resp):
        h = resp.headers
        https = resp.url.startswith("https://")

        if https:
            hsts = h.get("Strict-Transport-Security")
            if not hsts:
                self.add("hsts-missing")
            else:
                m = re.search(r"max-age=(\d+)", hsts)
                if not m or int(m.group(1)) < 15552000:
                    self.add("hsts-weak", f"Strict-Transport-Security: {hsts}")
                else:
                    self.ok("HSTS set")

        csp = h.get("Content-Security-Policy", "")
        if not csp:
            self.add("csp-missing")
        else:
            bad = [t for t in ("'unsafe-inline'", "'unsafe-eval'") if t in csp]
            if re.search(r"(script-src|default-src)[^;]*\s\*(\s|;|$)", csp):
                bad.append("wildcard *")
            if bad:
                self.add("csp-unsafe", f"Contains {', '.join(bad)}")
            else:
                self.ok("Content-Security-Policy set")

        if not h.get("X-Frame-Options") and "frame-ancestors" not in csp:
            self.add("clickjacking")
        else:
            self.ok("Clickjacking protection set")

        if h.get("X-Content-Type-Options", "").lower() != "nosniff":
            self.add("nosniff-missing")
        else:
            self.ok("X-Content-Type-Options: nosniff")

        if not h.get("Referrer-Policy"):
            self.add("referrer-policy-missing")
        else:
            self.ok("Referrer-Policy set")

        if not h.get("Permissions-Policy"):
            self.add("permissions-policy-missing")

        server = h.get("Server", "")
        if re.search(r"\d", server):
            self.add("server-version-disclosure", f"Server: {server}")
        for hdr in ("X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"):
            if h.get(hdr):
                self.add("x-powered-by", f"{hdr}: {h[hdr]}", title=f"{hdr} header discloses technology")

    # ---- cookies
    def _check_cookies(self, resp):
        raw = []
        for r in list(resp.history) + [resp]:
            try:
                raw += r.raw.headers.getlist("Set-Cookie")
            except AttributeError:
                if r.headers.get("Set-Cookie"):
                    raw.append(r.headers["Set-Cookie"])
        if not raw:
            self.ok("No cookies set on landing page")
            return
        https = resp.url.startswith("https://")
        for c in raw:
            name = c.split("=", 1)[0].strip()
            attrs = c.lower()
            if https and "secure" not in [a.strip() for a in attrs.split(";")]:
                self.add("cookie-no-secure", f"Cookie '{name}'")
            if "httponly" not in attrs:
                sev = "medium" if re.search(r"sess|auth|token|sid|jwt|login", name, re.I) else "low"
                self.add("cookie-no-httponly", f"Cookie '{name}'", severity=sev)
            if "samesite" not in attrs:
                self.add("cookie-no-samesite", f"Cookie '{name}'")

    # ---- CORS
    def _check_cors(self, resp):
        evil = "https://evil-webguard.example"
        r = self.get(resp.url, headers={"Origin": evil}, allow_redirects=False)
        acao = r.headers.get("Access-Control-Allow-Origin", "")
        creds = r.headers.get("Access-Control-Allow-Credentials", "").lower() == "true"
        if acao == evil:
            self.add("cors-reflect-origin",
                     f"Origin: {evil} -> Access-Control-Allow-Origin: {acao}; credentials={creds}",
                     severity="critical" if creds else "high")
            return
        if acao == "*":
            self.add("cors-wildcard", "Access-Control-Allow-Origin: *")
            return
        r2 = self.get(resp.url, headers={"Origin": "null"}, allow_redirects=False)
        if r2.headers.get("Access-Control-Allow-Origin") == "null":
            self.add("cors-null-origin", "Origin: null is allowed")
            return
        self.ok("CORS does not trust arbitrary origins")

    # ---- page content
    def _check_content(self, resp):
        if "html" not in resp.headers.get("Content-Type", "html").lower():
            return
        p = PageParser()
        p.feed(resp.text[:2_000_000])
        page = urlparse(resp.url)

        if page.scheme == "https":
            mixed = [f"<{t}> {u}" for t, u in p.resources if u.lower().startswith("http://")]
            if mixed:
                self.add("mixed-content", "; ".join(mixed[:5]) + (" ..." if len(mixed) > 5 else ""))

        for f in p.forms:
            action = urljoin(resp.url, f["action"] or resp.url)
            if action.startswith("http://"):
                pw = any(i["type"] == "password" for i in f["inputs"])
                self.add("form-insecure-action", f"<form action=\"{action}\">" + (" (has password field)" if pw else ""),
                         severity="high" if pw or page.scheme == "https" else "medium")
            if f["method"] == "post":
                token = any(i["type"] == "hidden" and re.search(r"csrf|token|nonce|authenticity|_token|xsrf", i["name"], re.I)
                            for i in f["inputs"])
                if not token:
                    self.add("form-no-csrf", f"<form method=post action=\"{f['action'] or '(self)'}\">")

        third_party = [s["src"] for s in p.scripts
                       if urlparse(urljoin(resp.url, s["src"])).hostname not in (page.hostname, None)
                       and not s.get("integrity")]
        if third_party:
            self.add("sri-missing", "; ".join(third_party[:5]) + (" ..." if len(third_party) > 5 else ""))

        for s in p.scripts:
            for rx, name, safe, note in VULN_LIBS:
                m = re.search(rx, s["src"], re.I)
                if m and _ver(m.group(1)) < safe:
                    self.add("vulnerable-js-lib", f"{name} {m.group(1)} ({s['src']}) - {note}",
                             title=f"Outdated {name} {m.group(1)}")

        if p.generator:
            self.add("generator-disclosure", f'<meta name="generator" content="{p.generator}">')

    # ---- ACTIVE: sensitive files
    def _check_files(self, resp):
        base = f"{urlparse(resp.url).scheme}://{urlparse(resp.url).netloc}"
        # soft-404 baseline: servers that return 200 for everything
        junk = self.get(f"{base}/{uuid.uuid4().hex}.txt", allow_redirects=False)
        baseline = junk.content if junk.status_code == 200 else None
        found = 0
        for path, (sig, sev, label) in SENSITIVE_PATHS.items():
            self.log(f"probing {path}")
            r = self.get(base + path, allow_redirects=False, stream=True)
            body = r.raw.read(4096, decode_content=True) if r.status_code == 200 else b""
            r.close()
            if r.status_code == 200 and body and body != (baseline or b"")[:4096] and sig(body):
                found += 1
                self.add("exposed-file", f"{base}{path} (HTTP 200) - {label}", severity=sev,
                         title=f"Exposed: {path}")
        if not found:
            self.ok(f"No sensitive files exposed ({len(SENSITIVE_PATHS)} paths checked)")

    def _check_listing(self, resp):
        base = f"{urlparse(resp.url).scheme}://{urlparse(resp.url).netloc}"
        hits = []
        for d in LISTING_DIRS:
            r = self.get(base + d, allow_redirects=False)
            if r.status_code == 200 and re.search(r"<title>\s*Index of /|Directory listing for /", r.text[:5000], re.I):
                hits.append(base + d)
        if hits:
            self.add("directory-listing", ", ".join(hits))
        else:
            self.ok("No directory listing found")

    def _check_methods(self, resp):
        r = self.s.options(resp.url, timeout=self.timeout, verify=self.verify)
        allow = (r.headers.get("Allow", "") + "," + r.headers.get("Access-Control-Allow-Methods", "")).upper()
        risky = [m for m in ("TRACE", "PUT", "DELETE", "CONNECT") if m in allow]
        t = self.s.request("TRACE", resp.url, timeout=self.timeout, verify=self.verify,
                           headers={"X-Webguard-Trace": "1"})
        if t.status_code == 200 and "x-webguard-trace" in t.text.lower() and "TRACE" not in risky:
            risky.append("TRACE (echoes request)")
        if risky:
            self.add("dangerous-methods", f"Allowed: {', '.join(risky)}")
        else:
            self.ok("No risky HTTP methods advertised")

    def _check_security_txt(self, resp):
        base = f"{urlparse(resp.url).scheme}://{urlparse(resp.url).netloc}"
        r = self.get(base + "/.well-known/security.txt")
        if r.status_code == 200 and "contact:" in r.text.lower():
            self.ok("security.txt present")
        else:
            self.add("security-txt-missing")


def scan(target: str, active: bool = False, **kw) -> ScanResult:
    return Scanner(target, active=active, **kw).run()
