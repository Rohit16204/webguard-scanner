"""Minimal web UI: enter a URL, get the report with fixes."""
import ipaddress
import socket
from urllib.parse import urlparse

from flask import Flask, jsonify, render_template_string, request

from .report import CSS, to_html
from .scanner import scan

PAGE = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>webguard-scanner</title>
<style>{{ css|safe }}
form{background:#171a21;border:1px solid #262a33;border-radius:12px;padding:20px;margin:20px 0}
input[type=text]{width:100%;padding:12px 14px;font-size:16px;border-radius:8px;border:1px solid #333;background:#0b0d11;color:#eee}
label{display:block;margin-top:12px;color:#ccc}button{margin-top:16px;padding:11px 22px;font-size:15px;font-weight:600;border:0;border-radius:8px;background:#3b82f6;color:#fff;cursor:pointer}
button:disabled{opacity:.6}.errbox{background:#3a1212;border:1px solid #7a2020;padding:12px;border-radius:8px}
</style></head><body><div class="wrap">
<h1>webguard-scanner</h1><div class="muted">Find common web vulnerabilities and get step-by-step fixes.</div>
<form method="post" action="/" onsubmit="this.querySelector('button').disabled=true;this.querySelector('button').innerText='Scanning…'">
<input type="text" name="target" placeholder="example.com or https://mysite.com" value="{{ target }}" required autofocus>
<label><input type="checkbox" name="active" {% if active %}checked{% endif %}> Active checks (exposed files like .git / .env, directory listing, HTTP methods)</label>
<label><input type="checkbox" name="permission" {% if permission %}checked{% endif %}> I own this site or am authorized to test it</label>
<button type="submit">Scan</button></form>
{% if error %}<div class="errbox">{{ error }}</div>{% endif %}
</div>{{ report|safe }}</body></html>"""


def _is_private(target: str) -> bool:
    host = urlparse(target if "://" in target else f"http://{target}").hostname or ""
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return True
    return False


def create_app(allow_private: bool = True) -> Flask:
    app = Flask(__name__)

    def validate(target, active, permission):
        if not target:
            return "Enter a URL or domain."
        if not permission:
            return "Please confirm you own this site or are authorized to test it."
        if not allow_private and _is_private(target):
            return "Scanning private/internal addresses is disabled on this public instance."
        return None

    @app.route("/", methods=["GET", "POST"])
    def index():
        ctx = dict(css=CSS, target="", active=False, permission=False, error=None, report="")
        if request.method == "POST":
            t = request.form.get("target", "").strip()
            ctx.update(target=t, active=bool(request.form.get("active")), permission=bool(request.form.get("permission")))
            ctx["error"] = validate(t, ctx["active"], ctx["permission"])
            if not ctx["error"]:
                r = scan(t, active=ctx["active"])
                ctx["report"] = to_html(r, standalone=False)
        return render_template_string(PAGE, **ctx)

    @app.post("/api/scan")
    def api():
        d = request.get_json(force=True, silent=True) or {}
        t = str(d.get("target", "")).strip()
        err = validate(t, bool(d.get("active")), bool(d.get("i_have_permission")))
        if err:
            return jsonify(error=err), 400
        return jsonify(scan(t, active=bool(d.get("active"))).to_dict())

    return app
