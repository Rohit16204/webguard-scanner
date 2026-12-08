# webguard-scanner

**Website vulnerability scanner that tells you *how to fix* every issue it finds.**

Enter a domain or URL. webguard-scanner checks the site for common security misconfigurations and returns a graded report (A–F). Every finding includes evidence, why it matters, and copy-paste fixes for nginx, Apache, Express, Django, Flask, and PHP.

```
$ webguard scan example.com

Score  : 58/100  Grade D
Issues : critical=0  high=1  medium=4  low=5  info=2

[1] HIGH  CORS reflects any Origin  (CORS)
    Evidence: Origin: https://evil-webguard.example -> Access-Control-Allow-Origin: https://evil-webguard.example
    Why: ...
    Fix:
      const cors = require('cors');
      app.use(cors({ origin: ['https://app.example.com'], credentials: true }));
```

## What it checks

| Area | Checks |
|---|---|
| **Transport / TLS** | HTTPS available, HTTP→HTTPS redirect, certificate validity & expiry, outdated TLS protocol |
| **Security headers** | HSTS (and its strength), CSP (and `unsafe-inline`/`unsafe-eval`/`*`), clickjacking (X-Frame-Options / frame-ancestors), X-Content-Type-Options, Referrer-Policy, Permissions-Policy |
| **Information disclosure** | `Server` version, `X-Powered-By`, ASP.NET version headers, CMS `<meta generator>` |
| **Cookies** | Missing `Secure`, `HttpOnly`, `SameSite` (session/auth cookies ranked higher) |
| **CORS** | Reflected arbitrary origin (critical with credentials), `null` origin, wildcard |
| **Page content** | Mixed content, forms posting over HTTP, POST forms without CSRF token, third-party scripts without SRI, outdated JS libs with known CVEs (jQuery, Bootstrap, Lodash, AngularJS, Moment) |
| **Active (opt-in)** | Exposed `.git`, `.env`, `.aws/credentials`, DB dumps, config backups, `.htpasswd`, `.svn`, `phpinfo`, `server-status`, `docker-compose.yml`, `.DS_Store`; directory listing; TRACE/PUT/DELETE; `security.txt` |

**Passive mode** (default) makes about 4 normal requests, the same ones a browser makes.
**Active mode** (`--active`) sends about 25 more requests to probe for exposed files. Use it only on sites you own or are authorized to test.

Exposed-file checks verify the response *content* (e.g. `.git/HEAD` must start with `ref:`). They also compare against a random-path baseline, so sites that return 200 for every URL don't produce false positives.

## Install

```bash
git clone https://github.com/Rohit16204/webguard-scanner
cd webguard-scanner
pip install -e .
# installs the `webguard` command (alias: `webguard-scanner`)
```

## Usage

### CLI
```bash
webguard scan example.com                       # passive scan
webguard scan https://mysite.com --html report.html --json report.json
webguard scan https://mysite.com --active --i-have-permission
webguard scan http://localhost:3000 --active --i-have-permission   # your local dev site
webguard scan mysite.com --fail-on high          # exit 1 in CI if any high/critical issue
```

### Web UI
```bash
webguard serve            # http://127.0.0.1:8000. Can scan localhost / LAN sites
webguard serve --public   # binds 0.0.0.0 and BLOCKS private/internal IPs (SSRF protection)
```
JSON API: `POST /api/scan` with `{"target": "example.com", "active": false, "i_have_permission": true}`

### Python library
```python
from webguard_scanner import scan
r = scan("example.com")
print(r.grade, r.score)
for f in r.findings:
    print(f.severity, f.title, f.evidence)
    print(f.fix)
```

## Try it on a deliberately vulnerable site
```bash
python demo/vulnerable_app.py        # http://127.0.0.1:5005 (never deploy this)
webguard scan http://127.0.0.1:5005 --active --i-have-permission --html demo.html
```
You should get grade **F** with ~22 findings, including the exposed `.git` and `.env`, reflected CORS with credentials, and outdated jQuery/Lodash.

## Use in CI (GitHub Actions)
```yaml
- run: pip install git+https://github.com/Rohit16204/webguard-scanner
- run: webguard scan https://staging.mysite.com --fail-on high --html webguard.html
```

## Tests
```bash
pip install -e ".[dev]" && pytest
```
The tests spin up local vulnerable and hardened servers, so they need no internet.

## Scoring
Starts at 100. Each finding subtracts: critical 30, high 15, medium 7, low 3, info 0.
A ≥ 90 · B ≥ 80 · C ≥ 65 · D ≥ 50 · F < 50.

## Limits
webguard-scanner finds **configuration** problems. It does **not** inject payloads (no SQLi/XSS fuzzing), log in, or crawl, and a good grade does not mean a site is secure. For deeper testing of your own apps, use OWASP ZAP or Burp Suite.

## Legal
Only scan websites you own or have written permission to test. Unauthorized scanning may be illegal in your country (e.g. IT Act 2000 §43 in India, CFAA in the US).

## License
MIT
