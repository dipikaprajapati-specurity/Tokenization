# Security Fixes — flask_1.0

This copy has had every intentionally-planted vulnerability **removed** and replaced
with secure, correct code. All flaws lived in **one file**:
`flask-poc/app.py`. The Flaskr tutorial had no planted sinks in this copy (its
`| safe` template was already gone), so nothing else needed changing.

Verified fixed on a local run (port 5077): XSS escaped, command injection blocked,
IDOR returns 403, cookies `HttpOnly`.

## Files changed (summary)

Only **one source file** was edited to fix every vulnerability:

- `flask-poc/app.py` — all 5 fixes (CWE-79 reflected, CWE-79 stored, CWE-639,
  CWE-78, plus the `/login` cookie hardening and `debug=False`).

No other file was touched. `requirements.txt`, `Dockerfile`, and the Flaskr
tutorial were left unchanged (they contained no planted sinks in this copy).

## What changed, per vulnerability

| CWE | Vulnerability | Endpoint | File changed | Fix applied |
|-----|---------------|----------|--------------|-------------|
| 79  | Reflected XSS | `GET /xss` | `flask-poc/app.py` → `reflected_xss()` | Wrap `name` in `markupsafe.escape()` before interpolating into HTML |
| 79  | Stored XSS | `POST/GET /comment` | `flask-poc/app.py` → `stored_xss()` | Escape each stored comment with `escape()` at render time |
| 79  | Cookie theft enabler | `GET /login` | `flask-poc/app.py` → `login()` | Session cookie set `httponly=True, secure=True, samesite="Lax"` (was `httponly=False`) |
| 639 | IDOR (user-controlled key) | `GET /account/<id>` | `flask-poc/app.py` → `get_account()` | Ownership check: require `uid` cookie and `abort(403)` if `id != uid`; `abort(401)` if not logged in |
| 78  | OS Command Injection | `GET /ping` | `flask-poc/app.py` → `ping()` | `subprocess.run(["ping","-c","1",host], shell=False)` + validate host shape + allow-list; no string interpolation |
| —   | Debug RCE surface | `app.run(...)` | `flask-poc/app.py` → `__main__` | `debug=False` (was `debug=True`, which exposes the Werkzeug code-exec debugger) |

## Detail

### CWE-79 — Cross-Site Scripting (reflected + stored)
- **File changed:** `flask-poc/app.py` — functions `reflected_xss()` (`/xss`),
  `stored_xss()` (`/comment`), and `login()` (`/login`).
- **Before:** `return f"<h1>Hello, {name}!</h1>"` and `f"<p>{c}</p>"` wrote raw
  user input into HTML.
- **After:** `escape(name)` / `escape(c)` neutralize `< > & " '`, so a payload
  renders as inert text (`&lt;script&gt;`) instead of executing.
- Also hardened `/login` so the session cookie is **`HttpOnly`** — even if an XSS
  existed, JavaScript (`document.cookie`) can no longer read it.

### CWE-639 — Authorization Bypass Through User-Controlled Key (IDOR)
- **File changed:** `flask-poc/app.py` — function `get_account()` (`/account/<id>`),
  plus the new `_current_uid()` helper.
- **Before:** `/account/<id>` returned whatever account was asked for, with no
  check against the caller — user 1 could read user 2's SSN/balance.
- **After:** reads the caller's `uid` cookie, returns `401` if absent, and `403`
  if the requested `id` isn't the caller's own. A user can only read their own
  account.

### CWE-78 — OS Command Injection
- **File changed:** `flask-poc/app.py` — function `ping()` (`/ping`), plus the new
  `_PING_ALLOWED` allow-list and `_HOSTNAME_RE` validator.
- **Before:** `cmd = f"ping -c 1 {host}"; subprocess.run(cmd, shell=True)` — shell
  metacharacters (`;`, `|`, `&&`, `$()`) ran arbitrary commands.
- **After:** argument-vector form `["ping","-c","1",host]` with `shell=False`
  (metacharacters can't be interpreted), plus host validation (IP or hostname
  regex) and an allow-list (`127.0.0.1`, `localhost`, `::1`). Invalid → `400`,
  not-allowed → `403`.

## How to run (unchanged)

```bash
cd flask_1.0/Flaskk/flask/flask-poc
source ../.venv/bin/activate      # or: python3 -m venv ../.venv && source ../.venv/bin/activate && pip install flask
python app.py                     # http://127.0.0.1:5001
```

## Quick re-verification

```bash
B=http://127.0.0.1:5001
curl -s -G "$B/xss" --data-urlencode 'name=<script>alert(1)</script>'   # -> &lt;script&gt; (escaped)
curl -s -d 'text=<script>alert(1)</script>' "$B/comment"                # -> escaped
curl -s -G "$B/ping" --data-urlencode 'host=127.0.0.1;id'               # -> 400 invalid host (no `id` output)
curl -s -c c.txt "$B/account/login?user=1" >/dev/null
curl -s -b c.txt "$B/account/2"                                         # -> 403 Forbidden
curl -s -b c.txt "$B/account/1"                                         # -> 200, your own account
curl -s -i "$B/login" | grep -i set-cookie                             # -> HttpOnly; Secure; SameSite=Lax
```
