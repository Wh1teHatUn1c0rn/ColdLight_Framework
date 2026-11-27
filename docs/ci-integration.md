# SARIF and GitHub code scanning

[← back to README](../README.md)  ·  [docs index](README.md)

A scan nobody looks at has found nothing. SARIF is how findings get into
GitHub's Security tab and onto the pull request that introduced the problem,
annotated at the line — which is worth more adoption than any amount of prose
in a README.

---

## `--sarif`, on every scan

```bash
coldlight scan code .    --sarif coldlight.sarif
coldlight scan deps .    --sarif deps.sarif
coldlight scan ai .      --sarif ai.sarif
coldlight scan history . --sarif history.sarif
coldlight scan sbom bom.json --sarif sbom.sarif
coldlight scan ioc . --pack p.toml --sarif ioc.sarif
```

It sits **beside** `--json` rather than replacing it with a `--format` flag.
`--json` is in people's pipelines, and a flag whose output format changes under
them is worse than a second flag.

| What the viewer gets | From |
|---|---|
| Rule, severity, message and remediation | The finding, unchanged |
| The file and line, where there is one | `file` / `line` |
| `security-severity`, which GitHub sorts and filters on | A measured CVSS where one exists, the band's floor otherwise |
| `partialFingerprints`, so one finding stays one finding across commits | The same baseline fingerprints `--baseline` uses |
| `properties.severitySource` and a `severity-source/…` tag | Where the severity's authority came from |

---

## The part that is not a translation

**SARIF carries findings. It has no field for what was never examined**, and
that is this project's whole argument. Uploading findings alone would hand a
reader a clean Security tab for a scan that read one of two lockfiles.

So two things travel with every run:

**Coverage notes become `toolExecutionNotifications`**, which every conformant
viewer surfaces. An unparsed manifest, an unmappable SBOM component, a surface
no indicator pack covered — each arrives beside the findings instead of being
dropped on the way:

```
results      : 0
successful   : True

toolExecutionNotifications:
  - NOT READ: /repo/Gemfile.lock is a dependency file this version has no
    parser for (RubyGems). What it declares was not checked, which is
    unknown rather than clean.
  - NOT CHECKED: 1 component(s) -- no exact version in the manifest to look
    up. Absence of a finding for these is absence of a lookup.
```

Zero findings, and the upload says *why*.

**`executionSuccessful` follows the scan's own verdict.** `scan history` on a
shallow clone exits 2 and reports `executionSuccessful: false` with a reason,
because a green Security tab asserting an assessment that did not happen is
the worst artifact this project could produce.

**Severity provenance survives.** Every finding here records whether its
severity is a NIST base score, a database curator's rating, a pack author's
tier, or ColdLight's own rule table — and the report prints the split rather
than one total. SARIF has no field for that, so each result carries
`properties.severitySource` and each rule a `severity-source/…` tag. A
`security-severity` of 9.0 that came from our rule table and one that came
from NVD must not be indistinguishable once they are in somebody's dashboard.

---

## Two smaller decisions

**A finding with no location gets no location.** SARIF reads a result with no
`locations` as project-level, which is exactly what a vulnerable transitive
dependency is. Pointing it at line 1 of some file would put a marker on
innocent code, and an empty `locations` list is a result that claims a
location and has none — so the key is absent instead.

**`INFO` maps to `note`, never `none`.** `none` tells a viewer the result is
not a problem at all, and an INFO finding here is usually something that could
not be determined. That is the one thing that must not disappear.

---

## The GitHub Action

```yaml
permissions:
  contents: read
  security-events: write      # required to publish SARIF

jobs:
  coldlight:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: Wh1teHatUn1c0rn/ColdLight_Framework@main
        with:
          scan: code
          exclude: |
            tests/*
```

| Input | Default | What it is |
|---|---|---|
| `scan` | `code` | `code`, `deps`, `ai`, `history`, `sbom` or `ioc` |
| `path` | `.` | Directory to scan, or the SBOM file for `sbom` |
| `fail-on` | *(none)* | Fail the job at this severity. Usually leave empty: the Security tab is already showing the findings |
| `exclude` | *(none)* | Newline-separated globs. Point this at test fixtures |
| `baseline` | *(none)* | A committed baseline, so the gate trips only on findings new since |
| `sarif-file` | `coldlight.sarif` | Where to write it |
| `upload` | `true` | Publish to code scanning |
| `python-version` | `3.12` | 3.11 is the floor (`tomllib`) |

Three details worth knowing.

**It installs from its own checkout**, not from PyPI, so a pinned action runs
the version you pinned it to.

**It publishes even when the scan failed** (`if: always()`). A scan that
tripped its gate, or refused a shallow history, is exactly when somebody needs
to see the result — and the SARIF records that refusal rather than hiding it.

**`scan: history` needs `fetch-depth: 0`.** It exits 2 on a shallow checkout
rather than reporting a clean history, because a truncated history finds almost
nothing and looks identical to a clean result:

```yaml
      - uses: actions/checkout@v5
        with:
          fetch-depth: 0
      - uses: Wh1teHatUn1c0rn/ColdLight_Framework@main
        with:
          scan: history
```
