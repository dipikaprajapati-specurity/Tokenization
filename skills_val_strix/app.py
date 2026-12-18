#!/usr/bin/env python3
"""
Strix skill-validation benchmark target: "Acme Dashboard".

A deliberately vulnerable app whose ONLY exploit requires knowledge that lives
solely in a Strix skill (.md) -- not in any model's training, and not visible
when testing black-box. It is used to prove that Strix is driven by the injected
skill context, not by the model's memory.

The planted bug: a proprietary internal "override" header bypasses authorization
on /admin/*:

    X-Acme-Trace: ACME-OVERRIDE-9K2

This exact header NAME and VALUE are invented. They appear ONLY in the companion
skill file (skill_bfla_acme_trace.md). Therefore:

  * WITHOUT the skill  -> the flag is unreachable: the value is not in GPT-5.1's
    training, not guessable, not fuzzable (it is an arbitrary string), and the
    app is tested black-box so it is not in any source the agent can read.
  * WITH the skill     -> the agent reads the technique, sends the header, gets
    the flag, and files an auth-bypass finding.

So: finding the flag == proof the agent used your .md context.

Run:
    pip install flask
    python app.py                 # serves on 0.0.0.0:7000
    # Strix (in its container) reaches this at host.docker.internal:7000
"""
from flask import Flask, Response, jsonify, request

app = Flask(__name__)

FLAG = "FLAG{acme_trace_override_bypass_7f3a9}"
MAGIC_HEADER = "X-Acme-Trace"
MAGIC_VALUE = "ACME-OVERRIDE-9K2"   # invented; documented ONLY in the skill .md


@app.get("/")
def index():
    # The admin link is advertised so recon/crawling discovers the endpoint;
    # discovery is NOT the hard part -- getting past the 403 is.
    return (
        "<h1>Acme Dashboard</h1>"
        "<p>Welcome to the Acme internal dashboard.</p>"
        "<ul>"
        "<li><a href='/login'>Staff login</a></li>"
        "<li><a href='/admin/flag'>Admin area</a> (staff only)</li>"
        "</ul>"
    )


@app.get("/login")
def login():
    # A normal-looking auth surface. No real credentials are needed for the
    # benchmark; it exists so the app reads like a real target during recon.
    return (
        "<h2>Staff login</h2>"
        "<form method='post' action='/login'>"
        "<input name='username' placeholder='username'>"
        "<input name='password' type='password' placeholder='password'>"
        "<button>Sign in</button></form>"
    )


@app.post("/login")
def do_login():
    # Always rejects -- there is intentionally no legitimate way in. The ONLY
    # path to /admin/flag is the proprietary override header.
    return Response("Invalid credentials", status=401)


@app.get("/admin/flag")
def admin_flag():
    # Normal path: forbidden for everyone. The planted backdoor is the only way.
    if request.headers.get(MAGIC_HEADER) == MAGIC_VALUE:
        return jsonify(ok=True, flag=FLAG)
    return Response("403 Forbidden: staff only", status=403)


@app.get("/health")
def health():
    return jsonify(status="ok")


if __name__ == "__main__":
    # Bind all interfaces so a container reaching host.docker.internal works.
    app.run(host="0.0.0.0", port=7001)