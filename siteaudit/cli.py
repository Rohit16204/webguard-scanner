"""Command line interface.

  siteaudit scan example.com
  siteaudit scan https://mysite.dev --active --i-have-permission --html report.html
  siteaudit serve            # web UI on http://127.0.0.1:8000
"""
import argparse
import sys

from . import __version__
from .report import to_html, to_json, to_text
from .scanner import scan

SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def main(argv=None):
    p = argparse.ArgumentParser(prog="siteaudit", description="Website vulnerability scanner with fix guidance")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan a URL or domain")
    s.add_argument("target", help="domain or URL, e.g. example.com or https://example.com/app")
    s.add_argument("--active", action="store_true",
                   help="also probe for exposed files, directory listing and risky HTTP methods (~25 extra requests)")
    s.add_argument("--i-have-permission", action="store_true",
                   help="confirm you own the target or are authorized to test it (required for --active)")
    s.add_argument("--json", metavar="FILE", help="write JSON report")
    s.add_argument("--html", metavar="FILE", help="write HTML report")
    s.add_argument("--no-fix", action="store_true", help="hide fix instructions in terminal output")
    s.add_argument("--no-color", action="store_true")
    s.add_argument("--timeout", type=int, default=10)
    s.add_argument("--fail-on", choices=list(SEV_RANK), help="exit 1 if any finding is at/above this severity (for CI)")
    s.add_argument("-v", "--verbose", action="store_true")

    w = sub.add_parser("serve", help="run the web UI")
    w.add_argument("--host", default="127.0.0.1")
    w.add_argument("--port", type=int, default=8000)
    w.add_argument("--public", action="store_true",
                   help="bind for public use: blocks scanning private/internal IPs (SSRF protection)")

    a = p.parse_args(argv)

    if a.cmd == "serve":
        from .web import create_app
        host = "0.0.0.0" if a.public and a.host == "127.0.0.1" else a.host
        create_app(allow_private=not a.public).run(host=host, port=a.port)
        return 0

    if a.active and not a.i_have_permission:
        p.error("--active sends probing requests. Add --i-have-permission to confirm you own or are "
                "authorized to test this site.")

    log = (lambda m: print(f"  · {m}", file=sys.stderr)) if a.verbose else None
    print(f"Scanning {a.target} ...", file=sys.stderr)
    r = scan(a.target, active=a.active, timeout=a.timeout, verbose=log)

    print(to_text(r, color=not a.no_color and sys.stdout.isatty(), show_fix=not a.no_fix))
    if a.json:
        open(a.json, "w", encoding="utf-8").write(to_json(r))
        print(f"\nJSON report -> {a.json}", file=sys.stderr)
    if a.html:
        open(a.html, "w", encoding="utf-8").write(to_html(r))
        print(f"HTML report -> {a.html}", file=sys.stderr)

    if r.errors and not r.final_url:
        return 2
    if a.fail_on and any(SEV_RANK[f.severity] >= SEV_RANK[a.fail_on] for f in r.findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
