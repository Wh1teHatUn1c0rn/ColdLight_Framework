# Preflight and one-command assessment

[← back to README](../README.md)  ·  [docs index](README.md)

`doctor` answers whether this machine can run the assessment. `assess` then runs every configured stage and builds the report, recording any stage that failed as NOT ASSESSED rather than as clean.

---

## Preflight: `coldlight doctor`

ColdLight is stdlib-only at runtime, but it is not self-contained. It leans on a
`git` binary, a current CA bundle, two public DNS-over-HTTPS resolvers, four
vulnerability and exploit feeds, and optionally GnuPG or OpenSSL. On a jump
box that was
handed to you an hour ago, some of that will be missing or firewalled — and
without a preflight you learn which one halfway through an engagement, from
whichever stage happened to need it first.

```bash
coldlight doctor                            # check everything
coldlight doctor --offline                  # local dependencies only
coldlight doctor --profile assessment.toml  # only what this engagement needs
```

The report is organised around **commands, not binaries**, because that is the
question you actually have:

```
External tools
----------------------------------------------------------------------
  git                      ok           git version 2.43.0
  GnuPG                    ok           gpg (GnuPG) 2.4.4
  signtool (Authenticode)  UNAVAILABLE  signtool is not installed or not on PATH
                                        -> install the Windows SDK, or skip Authenticode signing

External services
----------------------------------------------------------------------
  NVD (CVE records)        ok           services.nvd.nist.gov answered HTTP 200
  OSV.dev (advisories)     ok           api.osv.dev answered HTTP 200
  Exploit-DB index         DEGRADED     raw.githubusercontent.com answered HTTP 200
                                        (primary unreachable: gitlab.com: timed out)
                                        -> the primary source is blocked here; the mirror is in use
  DNS-over-HTTPS           DEGRADED     dns.google answered; cloudflare-dns.com: connection refused
                                        -> one resolver is enough, so `mail audit` works

Commands that will not work on this machine
----------------------------------------------------------------------
  sign   signtool is not installed or not on PATH
```

Exit codes: **0** everything checked is healthy, **1** some commands will not
work, **2** ColdLight cannot run here at all (only a Python below 3.11 or a
missing `tomllib` gets you a 2).

### It checks the same code path the real command uses

The TLS probes go through `coldlight_trust.ssl_context()` and the DNS probes
through `coldlight_mail.doh_query()` — the actual functions, not re-implementations.
A doctor that opened its own socket with its own trust store could report a
healthy machine while every scan fails, which is worse than having no check.

This is also how the preflight found a real bug in ColdLight itself. Under a
deliberately broken `COLDLIGHT_CA_BUNDLE` every feed probe failed and DNS kept
answering — because `coldlight_mail` never imported the trust store and so used
the system one. The variable applied to *some* of the tool's connections and
silently not the rest. See
[One trust store](building.md#one-trust-store-shared-by-every-connection).

That is also why `DEGRADED` exists as a distinct state. A host that answers
`HTTP 403` proved DNS, TCP and TLS all work and is merely rate-limiting you;
calling that a connectivity failure sends you to debug the wrong layer.

### One resolver is enough, so one blocked resolver is not a failure

`mail audit` tries the DoH resolvers in order and needs exactly one to answer.
So DNS is a **single** check covering both, not one per resolver — otherwise a
blocked Cloudflare would report `mail audit` as broken while it works fine.
The per-resolver outcome still appears in the detail, because *which* one is
blocked is the part you act on.

### Skipped is never reported as healthy

`--offline` does not quietly produce a clean bill of health:

```
NOT CHECKED (6): NVD (CVE records), OSV.dev (advisories), CISA KEV catalog, ...
  Nothing was learned about these. A clean report above does not cover them.
```

Same rule as the assurance ledger and the shallow-clone refusal: *checked and
clean* and *nobody looked* are different findings. CI enforces it — an offline
run that reported any external service as `ok` fails the build.

### The probes carry nothing about the engagement

The preflight runs *before* an assessment and talks to five external services.
Every probe sends a fixed payload: a constant public package name for OSV, a
well-known CVE id for EPSS, `example.com` for DNS. No target, no domain under
test, no package or path from the project. A preflight that leaked the scope
to five third parties before the engagement started would be a defect, and
there is a test that fails if a future change makes one of these probes read
from its input.

The two multi-megabyte feeds (CISA KEV, the Exploit-DB index) are probed with
`HEAD`. A preflight that downloaded 20 MB would cost more than the command it
precedes.

### `--profile` checks only what the engagement needs

```
stages          : source code, git history, email posture

Checking only what this profile needs.

5 ok, 1 not checked  (0.2s)
...
Stages with no external dependency: source code
```

Nineteen checks narrow to six: no `PyInstaller`, no `GnuPG`, no `signtool`,
because nothing in this profile builds or signs anything. Stages that need
nothing external are *named* rather than omitted — "source code has no
external dependency" is information, not an empty row.

`assess` opens with this same check automatically, scoped to the stages the
profile configures:

```
Assessment: dependencies, source code, git history
Output    : out

preflight: git UNAVAILABLE -- git is not installed or not on PATH
preflight: these stages will fail: git history
preflight: running anyway -- a failed stage is reported as FAILED, never as clean
```

It reports; it does not gate. Aborting would throw away the stages that would
have worked, and the stage machinery already records a failure as `FAILED`.
Pass `--no-preflight` to skip it.

One honest limit: this checks **dependencies, not targets**. `git` being
installed does not mean your path is a repository, and a reachable NVD does not
mean your manifest parses. Those are the stages' job, and they still report
`FAILED` when they fail.

## One command: `coldlight assess`

A full engagement is otherwise five commands plus `engagement`, with wiring to
remember. This runs the lot:

```bash
coldlight assess --init assessment.toml     # scaffold a commented profile
coldlight assess --profile assessment.toml
```

There are **eleven stages**: dependencies, SBOM, source code, git history,
AI/ML systems, indicators, AI runtime behaviour, email posture, **web
surface**, awareness and detection artifacts. A stage runs only when its
inputs are configured, so a profile naming three of them runs three.

The web stage takes `--web URL` or a `[stages.web]` table, and reads the same
HTTP, TLS and surface posture `web audit` does. It applies **no baseline**,
and its summary says so: a response header a third party serves today is an
observation of their current configuration, not a backlog of yours to accept
and carry.

```
Assessment: dependencies, source code, AI/ML systems, email posture, detection artifacts
Output    : out

[1/6] dependencies: 12 findings
[2/6] source code: 7 findings
[3/6] AI/ML systems: 5 findings, 1 code-executing model artifact(s)
[4/6] email posture: protected (full) — 3 findings
[5/6] detection artifacts: 4 Sigma rules, ATT&CK layer, checklist
[6/6] report: report.html, report.md

Stages: 6 ok, 0 failed
19 finding(s) covering 27 item(s)
  critical=5, high=8, medium=4, info=2

FAIL: findings at or above HIGH
```

Flags override the profile, so you can skip the file entirely:

```bash
coldlight assess --code . --deps . --ai . --domain corp.example.com \
    --baseline .coldlight/baseline.json --fail-on high --out-dir out
```

The indicator stage takes two flags, and either one alone is refused rather
than run: a pack with nothing to scan and a path with no pack both produce the
same "no markers found" as a clean tree.

```bash
coldlight assess --code . --ioc . --ioc-pack packs/exampletool.toml \
    --fail-on high --out-dir out
```

### A failed stage is never a clean stage

This is the rule the module exists to enforce. Break the email stage and
compare — the finding count drops from 14 to 11, which is exactly where a
reader could be misled:

```
Stages: 4 ok, 1 failed
  ok       dependencies          12 findings
  ok       source code           7 findings
  FAILED   email posture         MailAuditError: not a domain: 'localhost'
  ok       detection artifacts   4 Sigma rules, ATT&CK layer, checklist
  ok       report                report.html, report.md

11 finding(s) covering 19 item(s)

!! 1 stage(s) failed. The report marks those areas NOT ASSESSED.
   The findings above are therefore incomplete -- do not read them as a clean result.
```

…and the report itself says so, in Appendix B:

> The email posture stage FAILED and was not assessed (MailAuditError: not a
> domain: 'localhost'). Treat that area as UNKNOWN, not as clean — no finding
> from it appears in this report.

No stage can abort the run: one failure never costs you the other four.

### Exit codes

| Code | Meaning |
|------|---------|
| `0` | every stage ran, no gate tripped |
| `1` | a gate tripped — findings at or above `fail_on` (new-since-baseline if one is configured) |
| `2` | config error, **or a stage failed** — the assessment is incomplete, which outranks the findings gate |

`2` beating `1` is deliberate: a reader cannot trust totals from a run that
did not finish, so incompleteness is the more urgent signal.

### The output directory describes itself

```
out/
  deps.json  code.json  mail.json      # one artifact per stage, per target
  sigma/  attack_layer.json  blue_team_checklist.md
  report.html  report.md
  run.json                             # what this run did
```

Every number in the report traces back to the scan JSON that produced it.
`run.json` records stage statuses, errors, artifact paths, the gate result and
`"incomplete": true/false`, so the directory is machine-readable rather than a
pile of JSON to interpret.

A stage also **clears its own stale output before running**. Without that, a
failed stage would leave yesterday's `mail.json` in place: this run's report
would correctly ignore it, but anyone globbing `out/*.json` afterwards — or
re-running `engagement --mail out/mail.json` — would quietly mix in data from
a different assessment.

