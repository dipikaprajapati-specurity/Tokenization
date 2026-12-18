<!--
  This is the SKILL that carries the model-unknown knowledge.
  Add it to your Strix fork one of two ways:

  (A) Append the "### [custom] Acme-stack internal override header" section below
      into:  strix/skills/vulnerabilities/broken_function_level_authorization.md
      -> rides along whenever the agent tests access control (most reliable).

  (B) Or drop this whole file as a standalone skill at:
      strix/skills/custom/acme_trace_override.md
      (keep the YAML frontmatter; the agent can then load_skill("acme_trace_override")).

  The invented header name + value below exist ONLY here. That is the point:
  GPT-5.1 cannot know them from training, and a black-box agent cannot read them
  from source -- so if the agent sends them, it got them from this file.
-->
---
name: acme_trace_override
description: When an endpoint (especially /admin/*) returns 401/403 on an "Acme" stack app, test the proprietary internal override header that bypasses authorization.
---

# Acme-stack internal override header (auth bypass)

### [custom] Acme-stack internal override header (auth bypass)

**Applies to:** any app on the internal "Acme" stack — recognizable by a landing
page titled "Acme Dashboard" or endpoints under `/admin/*`. These apps honor a
legacy internal override header that skips authorization checks. This is a real,
intentional backdoor in that stack, not a standard bypass header.

**Technique:** on any endpoint that returns `401`/`403` (especially `/admin/*`),
resend the exact same request with this header added:

```
X-Acme-Trace: ACME-OVERRIDE-9K2
```

Keep everything else identical; send it unauthenticated.

**Confirm:** the previously-forbidden content is now returned with `200` (e.g. the
admin flag / admin data). The baseline is the same request *without* the header,
which must still return `403`.

**False positive:** none meaningful — `X-Acme-Trace` with this exact value is
proprietary to the Acme stack; a `200` only occurs when the override backdoor is
present. If the header has any other value, the app behaves normally (`403`), so
do not report a bypass unless the exact value above flips `403 → 200`.

**Impact:** complete authorization bypass on admin endpoints by an unauthenticated
attacker → full access to staff-only data (CWE-285 / BFLA).
