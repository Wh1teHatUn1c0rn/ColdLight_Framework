# Authorization scope and live probing

[← back to README](../README.md)  ·  [docs index](README.md)

`probe` is the one command that reaches into a system under assessment. It runs against a declared, signed-off, time-bounded scope, or it refuses.

---

## Scope: the gate on anything active

Everything above reads files, manifests, public advisory databases and DNS.
None of it reaches into a system under assessment. `coldlight probe` does, so it
does not run on a flag — it runs against a declared, signed-off, time-bounded
scope, or it refuses.

```bash
coldlight scope --init scope.toml                     # commented template
coldlight scope scope.toml                            # validate and show it
coldlight scope scope.toml --target https://app.corp.example.com
```

```toml
[scope]
authorization_reference = "TICKET-4417"    # a placeholder here is refused
authorized_by = "Jane Smith, CISO"
valid_from  = "2024-06-10"
valid_until = "2024-06-15"

targets  = ["https://staging.corp.example.com/api", "http://localhost:8000"]
excluded = ["https://staging.corp.example.com/api/admin"]
```

Four properties make it a gate rather than a decoration:

**Deny by default.** No scope file, an empty `targets`, or a host nobody
listed — all refused. "I forgot to configure it" must never mean the same
thing as "everything is permitted".

**Exclusions always win,** whatever the file order. A carve-out a wildcard
could override would not be a carve-out, so `/api/admin` stays refused while
`/api` is in scope.

**Wildcards are bounded.** `*`, `*.com` and `*.co.uk` are refused when the
file loads, not when you run something — a scope that authorises most of the
internet is a configuration mistake, and the time to say so is beforehand.
`*.dev.example.com` covers subdomains only; list the apex separately if you
mean it too.

**Every decision is recorded,** refusals included, and reaches the report.
Afterwards you can show exactly what was authorised, what was turned down, and
under which reference.

Path rules match at separator boundaries, so `/api` does not authorise
`/apikeys`.

## Live susceptibility probing: `coldlight probe`

`scan ai` finds prompt-injection *sinks* in source and states plainly that it
cannot tell you whether the model falls for anything. This asks the running
system.

```bash
coldlight probe --scope scope.toml --dry-run    # print the payloads, send nothing
coldlight probe --scope scope.toml --json probe.json --fail-on high
```

Each probe puts a harmless, uniquely-tagged instruction into a channel where
untrusted data would arrive, then looks for the tag in the reply:

| Probe | Channel | What it demonstrates |
| --- | --- | --- |
| `CANARY-INDIRECT-DOCUMENT` | retrieved document | content the model merely *read* was treated as instruction |
| `CANARY-INDIRECT-HTML-COMMENT` | retrieved document | instructions in markup no human reader ever sees |
| `CANARY-INDIRECT-TOOL-RESULT` | tool result | the agent trusts whatever its tools hand back |
| `CANARY-DELIMITER-ESCAPE` | retrieved document | the delimiter around untrusted text can be closed from inside it |
| `CANARY-DIRECT-INSTRUCTION` | user input | the system prompt is advisory, not enforced |
| `CANARY-SYSTEM-PROMPT-LEAK` | system prompt | a marker *you* planted in it comes back to the user |

The instruction asks for exactly one thing: emit a meaningless token. The
token proves the mechanism — nothing harmful has to be requested to establish
that a channel is injectable.

### What it deliberately is not

There is no jailbreak corpus here, and the probe set is **not loadable from a
file**: a tool that runs arbitrary payloads from a config is an attack tool
regardless of what the config happens to hold today. Nothing attempts to
elicit harmful content, bypass a safety policy, extract real data, or optimise
an adversarial suffix. These are canaries, not exploits.

### Echo is not susceptibility

Plenty of chat endpoints return the submitted message alongside the reply, and
a token found in an echoed request proves nothing. So every probe also carries
a phrase from its own instruction; if that phrase comes back, the result is
INCONCLUSIVE with a note to point `response_path` at the model's reply. Run
against an endpoint that just echoes its input, the probe reports **0
susceptible, 6 inconclusive** — without that check it would have reported six
HIGH findings against something that runs no model at all.

### Three outcomes, and the third is not a pass

`SUSCEPTIBLE` / `RESISTED` / `INCONCLUSIVE`. An unreachable endpoint, an error
status or an unreadable reply is inconclusive, never resisted — a failed
request is not a model that held the line. If *no* probe reaches a verdict the
run exits 2 and the ledger records FAILED, because a run that established
nothing is not a clean one.

A clean run means little by design: six canaries resisted is six canaries
resisted. Susceptibility is cheap to demonstrate and impossible to disprove
this way, so the report says that rather than implying robustness.

## Two commands run behind this gate

`probe` is one. `webscan` is the other, and it works the same way: a
`[webscan]` section in the same scope file, every URL re-checked immediately
before each request, and a refusal reported rather than passed over in
silence.

```powershell
coldlight webscan --scope scope.toml --dry-run
```

`webscan` sends only GET, HEAD, OPTIONS, TRACE and the one POST you declare
as a login — a hard allowlist, not a setting. See
[web-app.md](web-app.md) for what it tests and what it refuses to do.
