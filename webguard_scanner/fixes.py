"""Catalog of every check: what it means, why it matters, and how to fix it."""

CATALOG = {
    # ---------------- Transport / TLS ----------------
    "no-https": {
        "title": "Site is not served over HTTPS",
        "severity": "high",
        "category": "Transport",
        "description": "Traffic is unencrypted. Anyone on the network (public Wi-Fi, ISP) can read or modify pages, steal cookies and passwords.",
        "fix": """Get a free certificate from Let's Encrypt and serve the site over HTTPS.

# Ubuntu + nginx
sudo apt install certbot python3-certbot-nginx
sudo certbot --nginx -d example.com -d www.example.com

Hosting on Vercel / Netlify / Cloudflare / GitHub Pages: HTTPS is a toggle in the dashboard.""",
        "refs": ["https://letsencrypt.org/getting-started/"],
    },
    "no-https-redirect": {
        "title": "HTTP does not redirect to HTTPS",
        "severity": "medium",
        "category": "Transport",
        "description": "Users who type the bare domain land on the unencrypted version, which enables SSL-stripping attacks.",
        "fix": """Force a permanent redirect from http:// to https://.

# nginx
server {
    listen 80;
    server_name example.com www.example.com;
    return 301 https://$host$request_uri;
}

# Apache (.htaccess)
RewriteEngine On
RewriteCond %{HTTPS} off
RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]

# Express
app.use((req, res, next) => req.secure ? next() : res.redirect(301, 'https://' + req.headers.host + req.url));""",
        "refs": ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Redirections"],
    },
    "tls-invalid-cert": {
        "title": "TLS certificate is invalid or untrusted",
        "severity": "high",
        "category": "Transport",
        "description": "Browsers show a full-page warning; users who click through are open to man-in-the-middle attacks.",
        "fix": """Install a certificate from a trusted CA that matches the hostname and includes the full chain.

# nginx: use fullchain.pem, not cert.pem
ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;
ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;

Check the result: https://www.ssllabs.com/ssltest/""",
        "refs": ["https://www.ssllabs.com/ssltest/"],
    },
    "tls-cert-expiry": {
        "title": "TLS certificate expired or expiring soon",
        "severity": "medium",
        "category": "Transport",
        "description": "An expired certificate breaks the site for every visitor.",
        "fix": """Renew now and automate renewal.

sudo certbot renew
# Verify the auto-renew timer exists:
systemctl list-timers | grep certbot""",
        "refs": ["https://eff-certbot.readthedocs.io/en/stable/using.html#automated-renewals"],
    },
    "tls-old-protocol": {
        "title": "Outdated TLS protocol negotiated",
        "severity": "high",
        "category": "Transport",
        "description": "TLS 1.0/1.1 are deprecated and have known weaknesses.",
        "fix": """Allow only TLS 1.2 and 1.3.

# nginx
ssl_protocols TLSv1.2 TLSv1.3;

# Apache
SSLProtocol -all +TLSv1.2 +TLSv1.3

Generator for safe configs: https://ssl-config.mozilla.org/""",
        "refs": ["https://ssl-config.mozilla.org/"],
    },
    # ---------------- Security headers ----------------
    "hsts-missing": {
        "title": "Strict-Transport-Security (HSTS) header missing",
        "severity": "medium",
        "category": "Headers",
        "description": "Without HSTS, browsers may still try plain HTTP first, allowing SSL-stripping.",
        "fix": """# nginx
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;

# Apache
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"

# Express (npm i helmet)
app.use(require('helmet').hsts({ maxAge: 31536000, includeSubDomains: true }));""",
        "refs": ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security"],
    },
    "hsts-weak": {
        "title": "HSTS max-age is too short",
        "severity": "low",
        "category": "Headers",
        "description": "A max-age under 6 months gives weak protection.",
        "fix": """Use at least 6 months, 1 year recommended:
Strict-Transport-Security: max-age=31536000; includeSubDomains""",
        "refs": ["https://hstspreload.org/"],
    },
    "csp-missing": {
        "title": "Content-Security-Policy header missing",
        "severity": "medium",
        "category": "Headers",
        "description": "CSP is the main defense-in-depth layer against Cross-Site Scripting (XSS) and data injection.",
        "fix": """Start strict and loosen only where needed. Roll out with Report-Only first.

# nginx
add_header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'" always;

# Express
app.use(require('helmet').contentSecurityPolicy());

# Test without breaking anything:
Content-Security-Policy-Report-Only: default-src 'self'""",
        "refs": ["https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP", "https://csp-evaluator.withgoogle.com/"],
    },
    "csp-unsafe": {
        "title": "Content-Security-Policy allows unsafe sources",
        "severity": "low",
        "category": "Headers",
        "description": "'unsafe-inline', 'unsafe-eval' or wildcard sources largely cancel CSP's XSS protection.",
        "fix": """Remove 'unsafe-inline' / 'unsafe-eval' / '*'. Move inline scripts to files, or use nonces:

Content-Security-Policy: script-src 'self' 'nonce-<random-per-request>'
<script nonce="<same-random>">...</script>""",
        "refs": ["https://web.dev/articles/strict-csp"],
    },
    "clickjacking": {
        "title": "No clickjacking protection",
        "severity": "medium",
        "category": "Headers",
        "description": "Neither X-Frame-Options nor CSP frame-ancestors is set, so other sites can embed this page in an invisible iframe and trick users into clicking.",
        "fix": """# nginx
add_header X-Frame-Options "DENY" always;
add_header Content-Security-Policy "frame-ancestors 'none'" always;

# Apache
Header always set X-Frame-Options "DENY"

# Express
app.use(require('helmet').frameguard({ action: 'deny' }));""",
        "refs": ["https://owasp.org/www-community/attacks/Clickjacking"],
    },
    "nosniff-missing": {
        "title": "X-Content-Type-Options header missing",
        "severity": "low",
        "category": "Headers",
        "description": "Browsers may MIME-sniff responses and execute uploaded files as scripts.",
        "fix": """# nginx
add_header X-Content-Type-Options "nosniff" always;
# Apache
Header always set X-Content-Type-Options "nosniff"
# Express
app.use(require('helmet').noSniff());""",
        "refs": ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options"],
    },
    "referrer-policy-missing": {
        "title": "Referrer-Policy header missing",
        "severity": "low",
        "category": "Headers",
        "description": "Full URLs (which may contain tokens or IDs) can leak to third-party sites via the Referer header.",
        "fix": """add_header Referrer-Policy "strict-origin-when-cross-origin" always;   # nginx
Header always set Referrer-Policy "strict-origin-when-cross-origin"    # Apache""",
        "refs": ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy"],
    },
    "permissions-policy-missing": {
        "title": "Permissions-Policy header missing",
        "severity": "info",
        "category": "Headers",
        "description": "Restricting powerful browser features limits damage if a third-party script is compromised.",
        "fix": """add_header Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=()" always;""",
        "refs": ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy"],
    },
    "server-version-disclosure": {
        "title": "Server software version disclosed",
        "severity": "low",
        "category": "Information disclosure",
        "description": "Version numbers let attackers look up known CVEs for your exact server build.",
        "fix": """# nginx (http block)
server_tokens off;

# Apache
ServerTokens Prod
ServerSignature Off""",
        "refs": ["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/02-Fingerprint_Web_Server"],
    },
    "x-powered-by": {
        "title": "X-Powered-By header discloses technology",
        "severity": "low",
        "category": "Information disclosure",
        "description": "Reveals the framework/language and often its version.",
        "fix": """# Express
app.disable('x-powered-by');
# PHP (php.ini)
expose_php = Off
# nginx in front of an app
proxy_hide_header X-Powered-By;""",
        "refs": [],
    },
    "generator-disclosure": {
        "title": "CMS / generator version disclosed in HTML",
        "severity": "info",
        "category": "Information disclosure",
        "description": "The <meta name=\"generator\"> tag reveals the CMS and version.",
        "fix": """Remove the generator meta tag and keep the CMS updated.

# WordPress (functions.php)
remove_action('wp_head', 'wp_generator');""",
        "refs": [],
    },
    # ---------------- Cookies ----------------
    "cookie-no-secure": {
        "title": "Cookie set without the Secure flag",
        "severity": "medium",
        "category": "Cookies",
        "description": "The cookie can be sent over plain HTTP and stolen on the network.",
        "fix": """Set-Cookie: session=...; Secure; HttpOnly; SameSite=Lax

# Express
app.use(session({ cookie: { secure: true, httpOnly: true, sameSite: 'lax' } }));
# Django settings.py
SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
# Flask
app.config.update(SESSION_COOKIE_SECURE=True)""",
        "refs": ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies#restrict_access_to_cookies"],
    },
    "cookie-no-httponly": {
        "title": "Cookie set without the HttpOnly flag",
        "severity": "medium",
        "category": "Cookies",
        "description": "JavaScript can read this cookie, so any XSS bug can steal sessions.",
        "fix": """Add HttpOnly to session/auth cookies:
Set-Cookie: session=...; HttpOnly; Secure; SameSite=Lax

# Django
SESSION_COOKIE_HTTPONLY = True
# PHP
session.cookie_httponly = 1""",
        "refs": ["https://owasp.org/www-community/HttpOnly"],
    },
    "cookie-no-samesite": {
        "title": "Cookie set without SameSite",
        "severity": "low",
        "category": "Cookies",
        "description": "SameSite helps block Cross-Site Request Forgery (CSRF).",
        "fix": """Set-Cookie: session=...; SameSite=Lax; Secure; HttpOnly
(Use SameSite=Strict for highly sensitive cookies.)""",
        "refs": ["https://web.dev/articles/samesite-cookies-explained"],
    },
    # ---------------- CORS ----------------
    "cors-reflect-origin": {
        "title": "CORS reflects any Origin",
        "severity": "high",
        "category": "CORS",
        "description": "The server echoes back an arbitrary attacker Origin in Access-Control-Allow-Origin. With credentials allowed, any website can read logged-in users' data.",
        "fix": """Use an explicit allowlist. Never reflect the Origin header blindly.

# Express
const cors = require('cors');
app.use(cors({ origin: ['https://app.example.com'], credentials: true }));

# nginx
map $http_origin $cors_ok { default ""; "https://app.example.com" $http_origin; }
add_header Access-Control-Allow-Origin $cors_ok always;""",
        "refs": ["https://portswigger.net/web-security/cors"],
    },
    "cors-null-origin": {
        "title": "CORS trusts the 'null' origin",
        "severity": "medium",
        "category": "CORS",
        "description": "Sandboxed iframes and local files send Origin: null, so attackers can trigger it easily.",
        "fix": """Remove 'null' from your CORS allowlist.""",
        "refs": ["https://portswigger.net/web-security/cors"],
    },
    "cors-wildcard": {
        "title": "CORS allows any origin (*)",
        "severity": "info",
        "category": "CORS",
        "description": "Fine for truly public APIs/assets. Not fine if responses contain user-specific or internal data.",
        "fix": """If the endpoint is not meant to be public, replace '*' with your own domains.""",
        "refs": [],
    },
    # ---------------- Content ----------------
    "mixed-content": {
        "title": "Mixed content (HTTP resources on an HTTPS page)",
        "severity": "medium",
        "category": "Content",
        "description": "Scripts/images loaded over HTTP can be tampered with and are blocked or flagged by browsers.",
        "fix": """Change every http:// resource URL to https:// (or a relative URL).
Safety net header:
Content-Security-Policy: upgrade-insecure-requests""",
        "refs": ["https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content"],
    },
    "form-insecure-action": {
        "title": "Form submits data over HTTP",
        "severity": "high",
        "category": "Content",
        "description": "Form data (possibly passwords) is sent unencrypted.",
        "fix": """Make the form action https:// or relative:
<form action="/login" method="post">""",
        "refs": [],
    },
    "form-no-csrf": {
        "title": "POST form without an apparent CSRF token",
        "severity": "low",
        "category": "Content",
        "description": "Heuristic: no hidden token-like field was found. If the form changes state and you don't rely on SameSite cookies, it may be vulnerable to CSRF.",
        "fix": """Add a per-session anti-CSRF token.

# Django: {% csrf_token %} inside the form (enabled by default)
# Flask: pip install flask-wtf; CSRFProtect(app); {{ form.csrf_token }}
# Express: use a token library such as csrf-csrf
# Laravel: @csrf inside the form""",
        "refs": ["https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html"],
    },
    "sri-missing": {
        "title": "Third-party scripts without Subresource Integrity",
        "severity": "low",
        "category": "Content",
        "description": "If the CDN is compromised, modified scripts run with full access to your page.",
        "fix": """Add integrity + crossorigin attributes (get hashes from https://www.srihash.org/):
<script src="https://cdn.example.com/lib.min.js"
        integrity="sha384-..." crossorigin="anonymous"></script>""",
        "refs": ["https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity"],
    },
    "vulnerable-js-lib": {
        "title": "Outdated JavaScript library with known vulnerabilities",
        "severity": "medium",
        "category": "Components",
        "description": "A front-end library version with published CVEs is in use.",
        "fix": """Upgrade to the latest version:
npm install jquery@latest bootstrap@latest lodash@latest
Then audit regularly:  npm audit fix""",
        "refs": ["https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/"],
    },
    # ---------------- Active checks ----------------
    "exposed-file": {
        "title": "Sensitive file publicly accessible",
        "severity": "high",
        "category": "Exposure",
        "description": "A file that should never be public is downloadable. It can leak source code, credentials or database contents.",
        "fix": """1. Delete it from the web root (or move it outside).
2. Block dotfiles and backups at the server level:

# nginx
location ~ /\\.(?!well-known) { deny all; }
location ~* \\.(bak|sql|old|zip|tar|gz|env)$ { deny all; }

# Apache
<FilesMatch "^\\.">
    Require all denied
</FilesMatch>

3. If secrets leaked (.env, credentials, DB dump): ROTATE every key/password immediately.""",
        "refs": ["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information"],
    },
    "directory-listing": {
        "title": "Directory listing enabled",
        "severity": "medium",
        "category": "Exposure",
        "description": "Anyone can browse files in this folder, including ones you didn't mean to publish.",
        "fix": """# nginx
autoindex off;
# Apache
Options -Indexes""",
        "refs": [],
    },
    "dangerous-methods": {
        "title": "Risky HTTP methods enabled",
        "severity": "medium",
        "category": "Configuration",
        "description": "TRACE can help steal cookies (Cross-Site Tracing); PUT/DELETE on static servers may let anyone modify files.",
        "fix": """# nginx (inside server/location)
if ($request_method !~ ^(GET|HEAD|POST)$) { return 405; }

# Apache
TraceEnable off
<LimitExcept GET POST HEAD>
    Require all denied
</LimitExcept>""",
        "refs": [],
    },
    "security-txt-missing": {
        "title": "No security.txt",
        "severity": "info",
        "category": "Configuration",
        "description": "security.txt tells researchers how to report vulnerabilities to you.",
        "fix": """Create /.well-known/security.txt:
Contact: mailto:security@example.com
Expires: 2027-12-31T23:59:59Z

Generator: https://securitytxt.org/""",
        "refs": ["https://securitytxt.org/"],
    },
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_PENALTY = {"critical": 30, "high": 15, "medium": 7, "low": 3, "info": 0}
