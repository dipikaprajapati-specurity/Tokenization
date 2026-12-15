from flask import Flask
from flask import request
from flask import make_response
from flask import jsonify
import subprocess

app = Flask(__name__)

# In-memory store for the stored-XSS demo (no DB needed).
_comments = []

# Private per-user accounts for the IDOR (CWE-639) demo.
_accounts = {
    1: {"owner": "alice", "email": "alice@corp.com", "balance": 5000, "ssn": "111-11-1111"},
    2: {"owner": "bob", "email": "bob@corp.com", "balance": 920, "ssn": "222-22-2222"},
}


@app.route("/")
def home():
    return "Flask POC is running!"


@app.route("/account/login")
def account_login():
    """Log in as a given user (sets uid cookie). e.g. /account/login?user=1"""
    uid = request.args.get("user", "1")
    resp = make_response(f"Logged in as user {uid}")
    resp.set_cookie("uid", uid)
    return resp


# ---------------------------------------------------------------------------
# ⚠️ INTENTIONAL VULNERABILITY (TEST ONLY) — CWE-639: Authorization Bypass
# Through User-Controlled Key (IDOR). The <id> in the URL is trusted directly:
# the route returns whatever account is asked for and NEVER checks it belongs
# to the logged-in user (the `uid` cookie). So user 1 can read user 2's data.
# ---------------------------------------------------------------------------


@app.route("/account/<int:id>")
def get_account(id):
    """IDOR. You are logged in as `uid`, but you can read ANY account by id:
        curl -b "uid=1" http://127.0.0.1:5001/account/2   # alice reads bob
    """
    account = _accounts.get(id)
    if account is None:
        return jsonify({"error": "not found"}), 404
    # VULNERABLE: no check that id == the caller's own uid cookie.
    return jsonify(account)


@app.route("/login")
def login():
    """Simulate a logged-in victim by setting a session cookie.

    httponly=False makes the cookie readable by JavaScript — which is exactly
    what lets an XSS payload steal it. (Common in real apps that keep a JWT or
    CSRF token in a JS-readable cookie, or in legacy setups.)
    """
    resp = make_response("Logged in as admin. Session cookie set.")
    resp.set_cookie("session_token", "SECRET-admin-abc123", httponly=False)
    return resp


# ---------------------------------------------------------------------------
# ⚠️ INTENTIONAL VULNERABILITY (TEST ONLY) — CWE-79: Cross-Site Scripting.
# Both routes below echo attacker-controlled input straight into the HTML
# response with NO escaping. Do not deploy. For scanner / PoC testing only.
# ---------------------------------------------------------------------------


@app.route("/xss")
def reflected_xss():
    """Reflected XSS. Test with:
        curl 'http://127.0.0.1:5001/xss?name=<script>alert(1)</script>'
    """
    name = request.args.get("name", "world")
    # VULNERABLE: raw string interpolation into HTML, no escaping.
    return f"<h1>Hello, {name}!</h1>"


@app.route("/comment", methods=["GET", "POST"])
def stored_xss():
    """Stored XSS. POST a payload, then GET to see it fire for everyone:
        curl -d 'text=<script>alert(1)</script>' http://127.0.0.1:5001/comment
        curl http://127.0.0.1:5001/comment
    """
    if request.method == "POST":
        _comments.append(request.form.get("text", ""))
    # VULNERABLE: stored input rendered raw for every visitor.
    body = "".join(f"<p>{c}</p>" for c in _comments)
    return f"<h1>Comments</h1>{body}"


# ---------------------------------------------------------------------------
# ⚠️ INTENTIONAL VULNERABILITY (TEST ONLY) — CWE-78: OS Command Injection.
# The `host` parameter is built straight into a shell command run with
# shell=True, so shell metacharacters (;, |, &&, `, $()) let an attacker run
# ARBITRARY OS commands as the app user. Do not deploy. PoC only.
# ---------------------------------------------------------------------------


@app.route("/ping")
def ping():
    """OS command injection. Test with:
        curl 'http://127.0.0.1:5001/ping?host=127.0.0.1'      # normal
        curl 'http://127.0.0.1:5001/ping?host=127.0.0.1;id'   # runs `id`
        curl 'http://127.0.0.1:5001/ping?host=;cat /etc/passwd'
    """
    host = request.args.get("host", "127.0.0.1")
    cmd = f"ping -c 1 {host}"  # VULNERABLE: user input built into a shell string
    out = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=10)
    return jsonify({"cmd": cmd, "stdout": out.stdout, "stderr": out.stderr})


if __name__ == "__main__":
    app.run(port=5001, debug=True)
