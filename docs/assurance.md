# The assurance ledger

[← back to README](../README.md)  ·  [docs index](README.md)

Every scanner tells you what it found. This records what nobody looked at -- including the classes ColdLight cannot cover at all.

---

Every scanner tells you what it found. Almost none tell you **what it never
looked at** — so a report with few findings reads as reassurance when it may
simply be narrow. This makes that the headline artifact.

```bash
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

### Statuses

| Status | Meaning |
|--------|---------|
| `ASSESSED` | Examined; the finding count is meaningful |
| `PARTIAL` | Examined, but incompletely — e.g. 45 SBOM components unmappable, or DKIM inconclusive. The ratio shows the gap |
| `NOT ASSESSED` | **Unknown, not clean.** Nobody looked, with the reason stated |
| `FAILED` | The stage ran and broke; the error is carried through |

`PARTIAL` and `FAILED` are what most tools quietly fold into "clean".

