"""A deliberately INSECURE local site for trying siteaudit. Never deploy this.

    python demo/vulnerable_app.py          # serves http://127.0.0.1:5005
    siteaudit scan http://127.0.0.1:5005 --active --i-have-permission
"""
from flask import Flask, Response, request

app = Flask(__name__)

HOME = """<!doctype html><html><head><title>Vuln Shop</title>
<meta name="generator" content="WordPress 5.1">
<script src="https://code.jquery.com/jquery-1.12.4.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/lodash@4.17.15/lodash.min.js"></script>
</head><body><h1>Vuln Shop</h1>
<img src="http://insecure-cdn.example/logo.png">
<form method="post" action="http://127.0.0.1:5005/login">
  <input name="user"><input type="password" name="pass"><button>Login</button>
</form></body></html>"""


@app.after_request
def bad_headers(resp):
    resp.headers["Server"] = "Apache/2.4.29 (Ubuntu)"
    resp.headers["X-Powered-By"] = "PHP/7.2.1"
    origin = request.headers.get("Origin")
    if origin:  # classic CORS misconfig: reflect anything
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Access-Control-Allow-Credentials"] = "true"
    return resp


@app.route("/", methods=["GET", "OPTIONS"])
def home():
    if request.method == "OPTIONS":
        return Response(status=200, headers={"Allow": "GET, POST, PUT, DELETE, TRACE, OPTIONS"})
    r = Response(HOME, mimetype="text/html")
    r.set_cookie("sessionid", "abc123")  # no HttpOnly / Secure / SameSite
    return r


@app.route("/.git/HEAD")
def git():
    return "ref: refs/heads/main\n"


@app.route("/.env")
def env():
    return Response("DB_PASSWORD=supersecret\nSTRIPE_KEY=sk_test_123\n", mimetype="text/plain")


@app.route("/uploads/")
def listing():
    return "<html><head><title>Index of /uploads</title></head><body><h1>Index of /uploads</h1></body></html>"


if __name__ == "__main__":
    app.run(port=5005)
