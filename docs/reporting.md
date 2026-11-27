# The deliverable

[← back to README](../README.md)  ·  [docs index](README.md)

Eight modules produce findings. `engagement` turns them into one report, with findings triaged rather than dumped.

---

Eight modules produce findings — dependency, SBOM, code, git history,
AI/ML, AI runtime, web surface, email posture and indicator scans. This
turns them into one report.

```bash
# produce the inputs
python coldlight.py scan deps .          --json vuln.json
python coldlight.py scan code . --exclude "tests/*" --json code.json
python coldlight.py mail audit corp.example.com   --json mail.json

# assemble
python coldlight.py engagement \
    --vuln vuln.json --code code.json --mail mail.json \
    --ioc ioc.json --hits hits.db --vex triage.json --config campaign.toml \
    --client "Acme Corp" --title "Acme Corp — Security Assessment" \
    --period "2026-11-01 to 2026-11-14" --scope "acme-portal 2.3.0" \
    --format html --out report.html
```

`--format html` (self-contained, dark-mode aware, print-ready), `md`, or
`json` for a pipeline.

### Findings are triaged, not dumped

A dependency scan can return 60 CVEs. Sixty standalone findings is a report
that gets skimmed and ignored, so it's edited the way an analyst would:

- **Known-exploited (CISA KEV) and critical items are promoted** to their own
  findings — they're the action items, and they sort to the top.
- **The long tail is grouped** into one finding carrying a table of every
  advisory — the identifier linked to its database record, the sentence the
  database wrote about it, the installed version and the fixed ones. Nothing
  is lost; nothing important is buried; nobody has to paste an identifier into
  a search box.
- **Every link says what it is.** An advisory the database typed as one reads
  *"Advisory"*. A page this tool recognised from its URL — a GitHub security
  advisory naming the finding's own identifier, which OSV types `WEB` and
  never `ADVISORY` — reads *"Advisory (inferred from the URL)"*, because
  recognising a page is not the same as the feed stating what it is. A commit
  reads *"Patch (inferred from the URL)"* for the same reason. On a real
  Next.js scan this moves a third of the findings from a bare *"Reference"*
  to an advisory link, and leaves every one of the 33 leading with an
  advisory rather than a patch. Where a database names no advisory page and
  none can be recognised, the link falls back to the OSV record the scan
  read, and says that is what it is.
- **Code findings group by rule**, not per line: *"Hardcoded credential
  assignment (3 occurrences)"* with the locations as evidence, capped with a
  tail note.
- **VEX decisions are honoured.** Anything you marked `not_affected` or
  `fixed` moves to Appendix A with its justification instead of padding the
  finding count.

The summary still reports the honest total: *"18 findings covering 32
underlying items."*

### It states what it did not establish

Appendix B is assembled from the modules themselves, not boilerplate:

- *No exploitation was attempted* — findings record a weakness, which is not
  proven exploitability. This is always present.
- SBOM components that couldn't be mapped to vulnerability data, carried
  through as UNKNOWN rather than clean.
- Static analysis is pattern-based, so absence of a finding isn't proof of
  absence of a flaw.
- DKIM probes that came back inconclusive.
- Which indicator surfaces no supplied pack covered, named one by one, because
  three quiet surfaces and three clean ones are identical in a finding count.
- Indicator matches that were **not** established as findings: the ones
  awaiting corroboration, and the ones whose indicator the pack no longer
  vouches for.
- Whether anyone *detected* the awareness activity — unmeasured unless you
  ran `detect validate --json` **and** recorded an outcome for each hit. The
  worksheet existing is not the measurement; the assurance ledger reports an
  unanswered sheet as NOT ASSESSED, with the number of hits nobody checked.

### Other properties worth knowing

Secret redaction survives into the deliverable: a hardcoded key found by
`scan code` appears as `***REDACTED***`, verified by a test asserting the raw
value never reaches the report. All content is HTML-escaped, since findings
carry snippets from scanned source. The awareness finding's remediation leads
with a **technical control** (execution policy on removable media) rather than
only training, and the executive summary is explicit that the conclusion is
not that individuals failed.

