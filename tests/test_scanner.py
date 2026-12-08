import sys
import threading
from pathlib import Path

import pytest
from flask import Flask, Response
from werkzeug.serving import make_server

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "demo"))

from webguard_scanner import scan  # noqa: E402
from webguard_scanner.report import to_html, to_json, to_text  # noqa: E402
from webguard_scanner.cli import main  # noqa: E402
import vulnerable_app  # noqa: E402


def _serve(app):
    srv = make_server("127.0.0.1", 0, app)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_port}"


@pytest.fixture(scope="module")
def vuln():
    srv, url = _serve(vulnerable_app.app)
    yield url
    srv.shutdown()


@pytest.fixture(scope="module")
def hardened():
    app = Flask("hardened")

    @app.after_request
    def h(r):
        r.headers.update({
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "camera=()",
            "Server": "nginx",
        })
        return r

    @app.route("/")
    def i():
        return "<html><body><h1>ok</h1></body></html>"

    @app.route("/.well-known/security.txt")
    def sec():
        return Response("Contact: mailto:a@b.c\n", mimetype="text/plain")

    srv, url = _serve(app)
    yield url
    srv.shutdown()


def ids(r):
    return {f.id for f in r.findings}


def test_vulnerable_site_passive(vuln):
    r = scan(vuln)
    got = ids(r)
    for expected in ["no-https", "csp-missing", "clickjacking", "nosniff-missing", "server-version-disclosure",
                     "x-powered-by", "cookie-no-httponly", "cookie-no-samesite", "cors-reflect-origin",
                     "form-insecure-action", "form-no-csrf", "sri-missing", "vulnerable-js-lib",
                     "generator-disclosure"]:
        assert expected in got, f"missing {expected}"
    cors = next(f for f in r.findings if f.id == "cors-reflect-origin")
    assert cors.severity == "critical"  # because credentials=true
    assert {"jQuery", "Lodash"} <= {f.title.split()[1] for f in r.findings if f.id == "vulnerable-js-lib"}
    assert "exposed-file" not in got  # passive mode must not probe
    assert r.grade == "F"


def test_vulnerable_site_active(vuln):
    r = scan(vuln, active=True)
    exposed = {f.title for f in r.findings if f.id == "exposed-file"}
    assert "Exposed: /.git/HEAD" in exposed and "Exposed: /.env" in exposed
    assert "Exposed: /.htpasswd" not in exposed  # 404s must not be flagged
    assert "directory-listing" in ids(r)
    assert "dangerous-methods" in ids(r)


def test_hardened_site(hardened):
    r = scan(hardened, active=True)
    got = ids(r)
    # (server-version-disclosure is expected here: the Werkzeug test server appends its own Server header)
    for bad in ["csp-missing", "clickjacking", "cors-reflect-origin", "exposed-file",
                "security-txt-missing", "directory-listing", "dangerous-methods", "cookie-no-httponly"]:
        assert bad not in got
    assert r.score > 80


def test_every_finding_has_fix(vuln):
    r = scan(vuln, active=True)
    assert all(f.fix and f.description for f in r.findings)


def test_reports_render(vuln):
    r = scan(vuln)
    assert "<!DOCTYPE html>" in to_html(r)
    assert '"grade"' in to_json(r)
    assert "Fix:" in to_text(r, color=False)


def test_unreachable():
    r = scan("http://127.0.0.1:1", timeout=2)
    assert r.errors and not r.findings


def test_cli_requires_permission_for_active(vuln):
    with pytest.raises(SystemExit):
        main(["scan", vuln, "--active"])


def test_cli_fail_on(vuln, tmp_path):
    out = tmp_path / "r.html"
    assert main(["scan", vuln, "--no-color", "--html", str(out), "--fail-on", "high"]) == 1
    assert out.read_text().startswith("<!DOCTYPE html>")


def test_web_ui_blocks_private_when_public(vuln):
    from webguard_scanner.web import create_app
    c = create_app(allow_private=False).test_client()
    resp = c.post("/api/scan", json={"target": vuln, "i_have_permission": True})
    assert resp.status_code == 400
    c2 = create_app(allow_private=True).test_client()
    assert c2.post("/api/scan", json={"target": vuln}).status_code == 400  # no permission
    ok = c2.post("/api/scan", json={"target": vuln, "i_have_permission": True})
    assert ok.status_code == 200 and ok.get_json()["grade"] == "F"
