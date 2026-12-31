from flask import Flask
from flask import request
from flask import make_response
from flask import jsonify
from flask import abort
from markupsafe import escape
import ipaddress
import re
import subprocess

app = Flask(__name__)

# In-memory store for the comments demo (no DB needed).
_comments = []

# Private per-user accounts.
_accounts = {
    1: {"owner": "alice", "email": "alice@corp.com", "balance": 5000, "ssn": "111-11-1111"},
    2: {"owner": "bob", "email": "bob@corp.com", "balance": 920, "ssn": "222-22-2222"},
}

# Only these hostnames may be pinged (allow-list for the /ping demo).
_PING_ALLOWED = {"127.0.0.1", "localhost", "::1"}
_HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9.-]{1,253}$")


def _current_uid():
    """Return the logged-in user's id from the `uid` cookie, or None."""
    raw = request.cookies.get("uid")
    if raw is None:
        return None
    try:
        return int(raw)
    except ValueError:
        return None


@app.route("/")
def home():
    return "Flask POC is running!"


@app.route("/account/login")
def account_login():
    """Log in as a given user (sets uid cookie). e.g. /account/login?user=1"""
    raw = request.args.get("user", "1")
    try:
        uid = int(raw)
    except ValueError:
        abort(400, "user must be an integer")
    resp = make_response(f"Logged in as user {uid}")
    # Harden the session identifier: not readable by JS, not sent cross-site.
    resp.set_cookie("uid", str(uid), httponly=True, secure=True, samesite="Lax")
    return resp


# ---------------------------------------------------------------------------
# FIXED — CWE-639: Authorization Bypass Through User-Controlled Key (IDOR).
# The <id> in the URL is checked against the caller's own `uid` cookie, so a
# user can only read their own account. Any other id is rejected with 403.
# ---------------------------------------------------------------------------


@app.route("/account/<int:id>")
def get_account(id):
    """Return the caller's own account only."""
    uid = _current_uid()
    if uid is None:
        abort(401, "login required")
    if id != uid:
        # Ownership check: you may only read your own account.
        abort(403, "forbidden")
    account = _accounts.get(id)
    if account is None:
        return jsonify({"error": "not found"}), 404
    return jsonify(account)


@app.route("/login")
def login():
    """Set a session cookie with secure flags."""
    resp = make_response("Logged in as admin. Session cookie set.")
    # HttpOnly keeps the cookie out of reach of JavaScript (so XSS can't steal
    # it); Secure restricts it to HTTPS; SameSite mitigates CSRF.
    resp.set_cookie(
        "session_token",
        "SECRET-admin-abc123",
        httponly=True,
        secure=True,
        samesite="Lax",
    )
    return resp


# ---------------------------------------------------------------------------
# FIXED — CWE-79: Cross-Site Scripting. All attacker-controlled input is
# HTML-escaped with markupsafe.escape before it reaches the response, so markup
# is rendered as inert text (e.g. &lt;script&gt;) rather than executed.
# ---------------------------------------------------------------------------


@app.route("/xss")
def reflected_xss():
    """Reflected output, now escaped."""
    name = request.args.get("name", "world")
    # escape() neutralizes <, >, &, ", ' so the value can't break out of HTML.
    return f"<h1>Hello, {escape(name)}!</h1>"


@app.route("/comment", methods=["GET", "POST"])
def stored_xss():
    """Stored comments, escaped on render."""
    if request.method == "POST":
        _comments.append(request.form.get("text", ""))
    # Each stored comment is escaped at render time, so a stored payload can't
    # fire for other visitors.
    body = "".join(f"<p>{escape(c)}</p>" for c in _comments)
    return f"<h1>Comments</h1>{body}"


# ---------------------------------------------------------------------------
# FIXED — CWE-78: OS Command Injection. The command is run without a shell and
# the host is passed as a separate argument (no string interpolation), so shell
# metacharacters have no meaning. The host is also validated and allow-listed.
# ---------------------------------------------------------------------------


@app.route("/ping")
def ping():
    """Ping an allow-listed host safely (no shell, argument vector)."""
    host = request.args.get("host", "127.0.0.1")

    # Validate shape, then require the host to be on the allow-list.
    is_ip = True
    try:
        ipaddress.ip_address(host)
    except ValueError:
        is_ip = False
    if not is_ip and not _HOSTNAME_RE.match(host):
        abort(400, "invalid host")
    if host not in _PING_ALLOWED:
        abort(403, "host not allowed")

    # shell=False + argument list: `host` can never be interpreted as a command.
    out = subprocess.run(
        ["ping", "-c", "1", host],
        shell=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    return jsonify({"host": host, "stdout": out.stdout, "stderr": out.stderr})


if __name__ == "__main__":
    # debug=False: no interactive debugger / code execution exposed.
    app.run(port=5001, debug=False)
