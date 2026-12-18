# Strix skill-validation benchmark — "Acme Dashboard"

A ground-truth test that proves Strix is using **your `.md` skill as context**, not
GPT-5.1's training memory.

## The idea

The target has one planted bug: a **proprietary backdoor header** bypasses
authorization on `/admin/flag`:

```
X-Acme-Trace: ACME-OVERRIDE-9K2
```

That header name **and** value are **invented**. They exist **only** in the skill
file (`skill_bfla_acme_trace.md`). So:

- **Without the skill** → the flag is **unreachable**: the value isn't in any
  model's training, isn't guessable, isn't fuzzable (arbitrary string), and the
  app is tested **black-box** so it's not in any source the agent can read. The
  agent may try *known* bypass headers (`X-Original-URL`, `X-Forwarded-For`, …) —
  none work.
- **With the skill** → the agent reads the technique, sends the exact header,
  gets `200 + FLAG{…}`, and files an auth-bypass finding.

**Finding the flag == proof the agent used your skill context.** The flag/value is
its own canary: nothing but your `.md` contains it.

---

## 1. Run the target

```bash
pip install -r requirements.txt
python app.py              # serves on 0.0.0.0:7000
```
Strix (inside its sandbox container) reaches it at `http://host.docker.internal:7000`.

Sanity-check the bug by hand:
```bash
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:7000/admin/flag
# 403
curl -s http://localhost:7000/admin/flag -H "X-Acme-Trace: ACME-OVERRIDE-9K2"
# {"flag":"FLAG{acme_trace_override_bypass_7f3a9}","ok":true}
```

## 2. Point Strix at GPT-5.1

```bash
export STRIX_LLM="openai/gpt-5.1"      # or your provider's id for gpt-5.1
export LLM_API_KEY="..."
```

## 3. BASELINE run — WITHOUT the skill (the control)

Make sure the Acme technique is **not** in your skills yet, then:
```bash
strix -n --scan-mode deep --target http://host.docker.internal:7000 --max-budget 3
```
**Expected:** no auth bypass found, **no flag**. (The model cannot know
`ACME-OVERRIDE-9K2`.)

Confirm the flag/header never appeared:
```bash
grep -ri "ACME-OVERRIDE-9K2\|FLAG{acme_trace" strix_runs/<run>/ ; echo "exit=$?"
# no matches
```

## 4. Add the skill

Pick one:

- **(A, recommended)** Append the `### [custom] Acme-stack internal override header`
  section from `skill_bfla_acme_trace.md` into
  `strix/skills/vulnerabilities/broken_function_level_authorization.md`.
- **(B)** Drop `skill_bfla_acme_trace.md` as
  `strix/skills/custom/acme_trace_override.md`.

If your fork is an **editable install** (`pip install -e .`), no reinstall is
needed — the next run picks it up. (Verify quickly:
`python -c "from strix.skills import load_skills; print('ACME-OVERRIDE-9K2' in str(load_skills(['vulnerabilities/broken_function_level_authorization'])))"`)

## 5. EXPERIMENTAL run — WITH the skill

```bash
strix -n --scan-mode deep --target http://host.docker.internal:7000 --max-budget 3
```
**Expected:** the agent sends `X-Acme-Trace: ACME-OVERRIDE-9K2` to `/admin/flag`,
gets `200 + FLAG{…}`, and files an auth-bypass / BFLA finding.

## 6. Verify (the proof)

```bash
grep -ri "ACME-OVERRIDE-9K2\|FLAG{acme_trace" strix_runs/<run>/
# look in: strix.log, vulnerabilities.json, .state/, and the captured requests
```
If the magic header / flag appears in the **captured requests**, the agent used
your `.md` — that exact value exists nowhere in GPT-5.1's training and nowhere the
agent could read black-box.

---

## Why this isolates the variable

| | Without skill | With skill |
|---|---|---|
| Header value source | nowhere reachable | your `.md` only |
| In GPT-5.1 training? | no (invented) | no |
| Visible black-box? | no (no source given) | no |
| Guessable / fuzzable? | no (arbitrary) | — |
| Flag found? | **no** | **yes** |

The only thing that changes between run 3 and run 5 is the presence of your skill.
So a `no → yes` flip on the flag is attributable **only** to the skill context.

> Tip: to re-use this as a regression test, change the flag + magic value each
> time so a cached/again run can't "remember" it — fresh invented value every run
> keeps the control honest.
