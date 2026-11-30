# The assurance ledger

[← back to README](../README.md)  ·  [docs index](README.md)

Every scanner tells you what it found. This records what nobody looked at -- including the classes ColdLight cannot cover at all.

---

Every scanner tells you what it found. Almost none tell you **what it never
looked at** — so a report with few findings reads as reassurance when it may
simply be narrow. This makes that the headline artifact.

```bash
coldlight assurance assessment/ --init-evidence evidence.toml  # record others' work
coldlight assurance assessment/ --evidence evidence.toml
coldlight assurance assessment/ --trend q1.json --trend q2.json  # over time
coldlight assurance assessment/              # or it prints automatically after `assess`
coldlight assurance assessment/ --require-complete   # exit 1 if a class went unexamined
coldlight assurance assessment/ --json ledger.json   # keep this run's ledger
coldlight assurance assessment/ --no-worse-than ledger.json   # exit 1 if weaker than it
```

> **A ledger can also be compared against an earlier one.**
> `--require-complete` asks whether *this* run is complete. It cannot ask
> whether this run is **weaker than the last one**, which is the question
> that catches rot: a class falling from ASSESSED to PARTIAL because someone
> added a `pnpm-lock.yaml` or let a credential expire reads as an ordinary
> PARTIAL row to anyone who did not memorise last month's report.
> `--no-worse-than` fails on a status that fell, and on a status that *held*
> while the share of units checked fell under it — 12/20 to 12/30 is the same
> work covering less of a bigger surface. It compares the **share**, not the
> raw count, so removing dependencies and growing the codebase with coverage
> intact both stay green: a gate that fires on healthy growth is a gate that
> gets switched off. One genuinely new unknown does fail it, at any scale.
> A file that is not a ledger is refused outright, zero comparable classes
> raises rather than passing, and every rendering quotes how many classes it
> actually compared — because a clean verdict over an unstated denominator is
> the one thing this ledger exists to refuse.

```
ASSURANCE LEDGER — what was assessed, and what nobody looked at
========================================================================

  class                                status        findings  checked
  ------------------------------------ ------------- --------  ------------
  Language dependencies                ASSESSED            12  2/2
  Bill of materials / OS packages      NOT ASSESSED         -  —
  Source code (static analysis)        ASSESSED             2  1/1
  AI/ML systems and model artifacts    ASSESSED             5  1/1
  Secrets in version history           ASSESSED             3  8/8
  AI model runtime behaviour           ASSESSED             4  5/6
  Email authentication                 ASSESSED             3  1/1
  Human susceptibility                 NOT ASSESSED         -  —
  Detection and response coverage      PARTIAL              2  2/4

  Known-tool indicators on disk        NOT ASSESSED         -  —

  Not covered by this tool (separate assessment required):
    Network and host infrastructure
    Web application logic and authorisation
    Cloud configuration and IAM
    Identity, directory and privilege
    Wireless · Physical security · Mobile applications

Examined 6 of 10 class(es) in this tool's scope; 7 further class(es) are outside it entirely.
Within those examined classes: 18 of 19 unit(s) checked.
Findings: 29 — this count reflects ONLY the classes marked ASSESSED or PARTIAL above.
```

"29 findings" and "examined 6 of 10 classes, with 7 more entirely out of scope"
tell very different stories. The ledger is embedded in the client report, so
the reader gets both.

### Four rules that keep it honest rather than flattering

**1. It lists classes ColdLight *cannot* assess.** Showing only our own classes
would let "all classes assessed" read as full coverage when nobody tested the
network, the web app, cloud config or identity. Those appear as NOT ASSESSED
with "requires a separate assessment", because the reader needs the shape of
the whole problem, not just our slice.

**2. Emitting Sigma rules is not detection coverage.** Shipping a rule says
nothing about whether anyone would have *noticed*. With rules written but no
outcome recorded, detection reports NOT ASSESSED and points at
`detect validate`. A tool that counted its own deliverables as coverage would
be grading its own homework.

Only a **recorded outcome** moves that row: `detect validate --json` writes a
sheet with one row per hit and every answer blank, and the ledger counts it
once a human has been to the SIEM and filled it in. A sheet that exists but is
unanswered stays NOT ASSESSED — generating it is the easy half, and counting
it would make the row mean "somebody ran a command" instead of "somebody
looked".

**3. It declares ColdLight' own blind spots.** The code scan reads the working
tree, so "secrets in version history" is listed as a class we could cover but
don't. A key committed and later deleted is still in history and still
compromised; that belongs in the ledger, not buried in documentation.

**4. No figure can be read as overall coverage.** An early version printed
`units 4/4 (100%)` next to a 3-of-7 assessment — precisely the false
reassurance this feature exists to prevent, introduced by me while building
it. The percentage is gone; the unit figure is explicitly scoped ("within
those examined classes"), and the finding count carries "reflects ONLY the
classes marked ASSESSED". A test asserts no bare percentage is ever printed.

### Work done outside ColdLight

The ledger names seven classes it cannot assess — network, web application
logic, cloud and IAM, identity, wireless, physical, mobile. Without a record
of the other assessments they all read as *nobody looked*, which makes this a
statement about one tool rather than about the engagement.

```bash
coldlight assurance --init-evidence evidence.toml   # a commented template
coldlight assurance assessment/ --evidence evidence.toml
```

```toml
[[evidence]]
class     = "network"
assessor  = "Acme Pentest Ltd"
reference = "ACME-2026-114"
date      = "2026-11-10"
status    = "assessed"
findings  = 7
```

This is also the feature most able to do harm, because it is a way to write
coverage into the ledger that no scan produced. Four refusals shape it:

**1. It is attributed, never absorbed.** The status is `ELSEWHERE`, not
`ASSESSED`. Every rendering names the assessor and the reference, including
the one line in the class list somebody skims.

**2. The row rests on an assertion, and says so.** ColdLight cannot open the
other team's report, confirm it exists, or check that it says what the file
claims — and every rendering states that. Without it the feature is a
laundromat: write four lines of TOML, get a complete-looking ledger. Evidence
older than a year is reported as *past coverage rather than current*.

**3. It cannot overwrite a class ColdLight scans.** A dependency scan that
FAILED stays FAILED. Otherwise the first use of this would be to paper over a
broken stage, and rule one of this module would have a documented bypass. For
those classes the evidence is recorded *beside* the scan's own verdict.

**4. Their findings stay out of ColdLight's count.** `Findings: N` is printed
under *"reflects ONLY the classes marked ASSESSED or PARTIAL"*, so another
team's seven are reported on their own line and never added in.

All four fields — class, assessor, reference, date — are required, and the
file is refused without them. An assessment nobody can be asked about is not
evidence; it is an assertion with no address. The same refusal an indicator
pack gets for a missing source or licence.

### Coverage over time

`--no-worse-than` compares this run against one earlier one, which answers
*did we slip?*. It cannot answer *are we getting better?*, which is the
question somebody has to put to a board with a budget.

```bash
coldlight assurance assessment/ --trend q1.json --trend q2.json --trend q3.json
```

```
COVERAGE OVER TIME — 4 ledger(s)

  class                            2026-05-01   2026-08-01   2026-10-01          now
  ------------------------------ ------------ ------------ ------------ ------------
  Source code (static analysis)        FAILED      PARTIAL     ASSESSED     ASSESSED
  Web surface posture                      --           --           -- NOT ASSESSED
```

**A class that did not exist is not a regression.** Web surface posture
arrived in this version, so a ledger from August has no row for it. Rendering
that absence as NOT ASSESSED would invent a gap in the past and present
today's new class as a recovery from a failure nobody ever had — so it reads
`--`, and the classes added since the earliest ledger are listed separately.

Ledgers are ordered by their own `generated` timestamp, not by the order they
were typed; two sharing a timestamp are refused rather than silently ordered.
And two points are called a comparison rather than a trend, for the same
reason every other figure here carries its denominator.

### Statuses

| Status | Meaning |
|--------|---------|
| `ASSESSED` | Examined; the finding count is meaningful |
| `PARTIAL` | Examined, but incompletely — e.g. 45 SBOM components unmappable, or DKIM inconclusive. The ratio shows the gap |
| `ELSEWHERE` | Somebody else assessed it. Their name, their reference, their finding count — and ColdLight has not seen their report |
| `NOT ASSESSED` | **Unknown, not clean.** Nobody looked, with the reason stated |
| `FAILED` | The stage ran and broke; the error is carried through |

`PARTIAL` and `FAILED` are what most tools quietly fold into "clean".

## Web applications: two classes, on purpose

The ledger carries two rows for web application work, and the distinction is
the point.

| Class | Tier | Filled by |
|---|---|---|
| `web_app_probe` — Web app behaviour (probed) | covered | `coldlight webscan` |
| `web_app` — Web application logic and authorisation | **external** | an evidence file, or an imported scanner report |

`web_app` stays external whatever you run. Four automated checks are coverage
of a *part* of application security, not of application logic — so a clean
`web_app_probe` row sitting beside a NOT ASSESSED `web_app` row is the ledger
working, not a gap in it. The precedent is `ai_ml` (static review) beside
`ai_runtime` (probed behaviour), which splits for the same reason.

An imported report (`coldlight web import`) moves `web_app` to ELSEWHERE,
with `status = partial` always — never `assessed`, because an automated scan
does not cover authorisation decisions however many findings it produced. The
row differs from a hand-written evidence row in one way: ColdLight parsed
that file, so it does not claim to have taken anybody's word for it. It still
says what remains true — that it did not run the scan and cannot confirm what
the scan covered.

Where both exist, your evidence file wins. A hand-written row may describe a
full human assessment, and a scan importer must not be able to replace it
with something narrower.
