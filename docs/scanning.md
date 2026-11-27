# Vulnerability and code scanning

[← back to README](../README.md)  ·  [docs index](README.md)

`scan deps`, `scan sbom`, `scan code`, `scan history` and `scan ai` -- what a finding tells you, where each severity's authority comes from, and how a baseline makes a CI gate adoptable.

---

## Vulnerability assessment

Find real, provable weaknesses — and leave with a prioritised fix list. Every
command here is **read-only**: it identifies and reports. It never fetches,
generates or runs exploit code.

### What a finding tells you

Every finding answers three questions, not just the first:

```
[KEV] CRITICAL CVE-2021-44228  org.apache.logging.log4j:log4j-core 2.14.1 (Maven)
    Remote code injection in Log4j
    cvss 10.0 | epss 1.000 (very high) | CWE-20 Improper Input Validation
    PUBLIC EXPLOIT: 3 listed on Exploit-DB, earliest 2021-12-14
        EDB-50592 (remote/java) https://www.exploit-db.com/exploits/50592
    likely patch: https://github.com/apache/logging-log4j2/pull/608
    KNOWN EXPLOITED (CISA KEV) -- due 2021-12-24  [used in ransomware campaigns]
```

**How urgent** — CVSS says how bad it would be; **EPSS** says how likely anyone
is to try. The spread is what CVSS hides: Log4Shell scores `1.000`, while a
jinja2 CVE rated HIGH scores `0.004`. Both look alike by severity alone.

**What it actually is** — `--verbose` prints the full advisory writeup plus the
weakness itself, from the bundled CWE catalogue:

```
    weakness: Improper Input Validation
      Input is used without checking that it is the expected type, length,
      format or range...
      fix: Validate against an allow-list of acceptable values, not a deny-list.
      fix: Check type, length, format and range at the trust boundary.
```

**How to fix it** — the fixed versions, plus the reference that is *actually*
the patch. NVD tags references `Patch` / `Exploit` / `Vendor Advisory` and OSV
types them `FIX` / `ADVISORY` / `WEB`; those labels used to be discarded,
leaving 70 anonymous URLs.

`patch:` means the database said so. `likely patch:` means we inferred it from
the URL shape — which is needed because **GHSA advisories in OSV never emit
`FIX`**, so for Maven, npm and NuGet the fix commit would otherwise sit
unlabelled among the rest. The inference deliberately excludes advisory-database
repos: a pull request against `github/advisory-database` changes the *advisory*,
not the vulnerable code, and a naive heuristic calls it the patch.

### Where each severity comes from

Severities in this framework have three different kinds of authority, and a
report printing "4 critical" without saying which is which invites the reader
to treat an opinion as a measurement. Every finding now records its source:

| Source | Meaning | Measurement? |
|--------|---------|--------------|
| `nvd-cvss` | NIST CVSS base severity | **yes** |
| `osv-database` | the advisory database's own rating (e.g. GHSA curator) | **yes** |
| `cisa-kev` | raised to critical *by ColdLight* because CISA lists it exploited | no |
| `coldlight-rule` | our code-scanner rule table | no |
| `coldlight-judgement` | our assessment (email posture, awareness) | no |
| `indicator-pack` | the pack author's own tier, mapped onto our words | no — **and not ours either** |
| `unscored` | nobody published a severity | no |

The report shows the split rather than a single total:

```
| Severity | Findings | Measured | Third party | Assessed by ColdLight |
|----------|----------|----------|-------------|--------------------|
| Critical | 1        | 0        | 0           | 1                  |
| High     | 2        | 1        | 1           | 0                  |

**1 of 6** severities are an external measurement, **1** is a third party's
own grade carried through with their name on it, and the remaining **4** are
ColdLight's own assessment.
```

On that run the only Critical was *entirely* our judgement — a hardcoded-key
rule — with no measured backing at all. Worth knowing before it reaches a
board pack. Each finding is labelled too: *Critical (ColdLight rule table)* reads
very differently from *Critical (NVD CVSS base score)*.

Three details that keep it honest:

- **The KEV promotion is attributed to us.** `apply_kev` raises an unscored
  finding to CRITICAL because CISA confirms exploitation. Nothing published
  that rating, so it is recorded as `cisa-kev` and never counted as measured.
- **GHSA ratings are not CVSS.** A curator's qualitative rating is a different
  authority from a NIST base score, so they are separate sources even though
  both are external.
- **A grouped finding drawing on several authorities reports `mixed sources`**
  rather than silently adopting whichever came first.
- **Someone else's grade is its own bucket.** An indicator pack's tier was not
  measured and is not our judgement, so it is counted in neither column. The
  three add up to the finding count. Before indicator findings existed the
  report said everything that was not a measurement was "assessed by
  ColdLight", which would have claimed authorship of a pack author's call.

`coldlight_codescan` and `coldlight_mail` declare their source as a literal rather
than importing the constants, so a test asserts those literals are members of
the canonical set — the two cannot drift apart.

### Exploit-DB: metadata, never exploit code

The published `files_exploits.csv` index maps CVE → EDB-ID, type, platform,
date and a **verified** flag. That a verified public exploit has existed since
2021-12-14 is prioritisation data. The CSV's `file` column — the path to the
exploit body — is never read, and a test asserts it does not appear in output.

Enrichment is on by default (`--no-exploit-intel` to skip). EPSS is one batched
request; the Exploit-DB index is ~10 MB fetched once and cached for a week as a
reduced CVE map.

### Official sources

| Source | What it gives you |
|--------|-------------------|
| **NVD** (NIST / MITRE CVE) | Canonical CVE records: description, CVSS score + vector, CWE class, references. |
| **OSV.dev** (Google) | Which advisories affect an exact open-source package version, and the version that fixes it. |
| **CISA KEV** | The CVEs *known to be exploited in the wild*. This is the signal that turns a 60-CVE list into a "fix these three first" list. |
| **Exploit-DB** | Reference **links only**, as carried in the upstream advisories — ColdLight never downloads or runs an exploit body. |

## Dependency scanning

```bash
python coldlight.py scan deps .                         # walk the repo, check every pinned dep
python coldlight.py scan deps . --json findings.json    # machine-readable report
python coldlight.py scan deps . --fail-on high          # exit 1 if anything >= HIGH (CI gate)
python coldlight.py scan deps . --enrich                # fill in CVSS/CWE from NVD (slower)
```

Understands **sixteen lockfile formats** plus `requirements*.txt`:

| Ecosystem | Read |
| --- | --- |
| Python | `requirements*.txt`, `uv.lock`, `poetry.lock`, `pdm.lock`, `Pipfile.lock` |
| npm | `npm-shrinkwrap.json`, `package-lock.json`, `package.json`, `yarn.lock` (v1 and berry), `pnpm-lock.yaml` (v5 to v9) |
| Maven | `gradle.lockfile`, `pom.xml` |
| Other | `go.mod`, `Cargo.lock`, `composer.lock`, `packages.lock.json` (NuGet), `Package.resolved` (Swift) |

Four formats still have no parser and are reported **NOT READ**:
`Gemfile.lock`, `bun.lockb`, `mix.lock`, `pubspec.lock`.

Two things those parsers are careful about, because getting either wrong
produces a false clean rather than an error. **PyPI names are PEP 503
normalised** — OSV answers on the normalised spelling, so a lockfile writing
`Flask_SQLAlchemy` asked for verbatim comes back with no advisories and reads
as a clean package. And **every ecosystem's name format was checked against
the live API** rather than inferred: OSV's `SwiftURL` keys on
`github.com/apple/swift-nio`, while the same URL with its scheme, or with
`.git` on the end, returns nothing at all.

`pom.xml` is read with two limits stated plainly. A document carrying a
`DOCTYPE` is **refused** — that stands in for defusedxml, which is a
third-party package and so unavailable, and every entity attack on
`xml.etree` needs `<!ENTITY>`, which lives only inside a DOCTYPE. And a
version that comes from a parent POM, a `<dependencyManagement>` block or a
`${property}` is reported as **NOT CHECKED**, because resolving it would mean
fetching POMs from a repository. For a module inheriting from a Spring Boot
parent that is most of them, which is the honest reading rather than an edge
case.

It skips vendored
trees (`node_modules`, `.venv`, …) and de-dupes the same package across
manifests. Where a folder holds more than one npm spelling, the one npm itself
prefers wins — shrinkwrap, then `package-lock.json`, then `package.json` — so
a repository carrying two of them is read once, not twice. Findings sort **KEV first**, then by severity,
then CVSS. Output shows the fixed version for each one.

> **Nothing is dropped quietly here either.** A dependency file in a format
> with no parser — `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`,
> `Gemfile.lock`, `pom.xml` and ten more — is reported as **NOT READ**, and a
> dependency the manifest names without pinning (`^18`, `>=2.0`, `latest`, a
> git URL) is reported as **NOT CHECKED**. Both make the `assurance` row
> **PARTIAL** rather than ASSESSED. Files and components are counted
> separately: an unread lockfile never enters the component ratio, because
> how many packages it holds is unknown until something reads it.
>
> Measured on a real Next.js repository, which is also where this came from:
> the scan reported *12 checked, 0 not checked* and a fully assessed surface,
> with eight unpinned dependencies and a 443-entry `npm-shrinkwrap.json`
> silently dropped. It reported 12 of 20 once the gap was made visible, and
> reads **442 packages** now that the shrinkwrap is parsed.

## SBOM scanning (assess something you didn't build)

A manifest scan needs the source tree. An SBOM scan doesn't — so you can assess
a **vendor container, a third-party appliance, or a binary a supplier shipped
you**, using the inventory they (or `syft`/`trivy`/`cdxgen`) already produced.

```bash
python coldlight.py scan sbom bom.json                    # CycloneDX or SPDX
python coldlight.py scan sbom bom.json --inventory-only   # summarise, no network
python coldlight.py scan sbom bom.json --fail-on critical --json out.json
```

Reads **CycloneDX JSON** (1.2–1.6, including nested components), **SPDX JSON**
(2.x) and **SPDX tag-value**. Components are identified by their
[purl](https://github.com/package-url/purl-spec), mapped to the right OSV
ecosystem: PyPI (PEP 503 normalised), npm (incl. `@scope/name`), Maven
(`group:artifact`), Go (module path, `v` stripped), crates.io, RubyGems, NuGet,
Packagist, Hex, Pub, Conan, CRAN, Swift, Hackage — plus OS packages for
**Debian, Ubuntu, Alpine, Red Hat, Rocky and AlmaLinux**.

> **Anything it can't map is reported as NOT CHECKED, with a reason — never
> silently dropped.** This is the whole safety design. Container SBOMs are
> mostly OS packages, and OSV needs the distro in the ecosystem string
> (`Debian:11`, `Alpine:v3.18`). A component quietly omitted would read as
> "clean" when it was never assessed. A known unknown is safe; a silent gap is
> not. Typical skip reasons: no purl in the SBOM, an OS package with no
> resolvable distro version, or an unsupported purl type (e.g. `docker`).

Verified behaviour worth knowing: OSV **validates** the ecosystem and returns
HTTP 400 for an unrecognised one, which ColdLight records as an error. So a bad
mapping surfaces loudly rather than as a false negative.


## Source-code scanning

```bash
python coldlight.py scan code .                         # insecure patterns + leaked secrets
python coldlight.py scan code . --fail-on critical      # CI gate
python coldlight.py scan code . --exclude "tests/*"     # skip paths (repeatable)
```

Pattern rules mapped to CWE: hardcoded credentials and cloud keys (CWE-798),
command injection sinks (CWE-78), `eval`/`exec` (CWE-95), unsafe deserialisation
(CWE-502), SQL string interpolation (CWE-89), disabled TLS verification
(CWE-295), weak hashing/RNG (CWE-327/338), XSS sinks (CWE-79), a missing or
self-defeating Content-Security-Policy (CWE-693), CSV formula injection
(CWE-1236), debug or wildcard-host exposure (CWE-489/16), CI secret handling
(CWE-532) and container privilege (CWE-250/668). Each finding carries a
remediation line.

### What a pipeline and a manifest declare

The scanner has always read `.yml` and `.yaml`; these five rules are about what
those files *declare* rather than the code in them:

| rule | fires on |
| --- | --- |
| `CI-SECRET-ENCODED` | a build step that pipes a secret through `base64`, `gzip`, `xxd`, `rev` or `openssl enc` |
| `CI-ENV-DUMP` | `env` or `printenv` piped into any of those |
| `CONTAINER-PRIVILEGED` | `privileged: true` |
| `CONTAINER-RUNTIME-SOCKET` | `/var/run/docker.sock` and the containerd/CRI-O/Podman equivalents mounted in |
| `CONTAINER-HOST-MOUNT` | a `hostPath:` key, or a compose volume whose host side is `/`, `/etc`, `/root`, `/proc`, `/sys` or `/var/lib/kubelet` |

**A decode flag means it is not a finding.** `echo "${{ secrets.GPG_KEY }}" |
base64 -d > key.gpg` pulls a stored binary secret *into* the job — the ordinary
way to carry a GPG key or a keystore — and is the opposite of hiding one on the
way out. `base64 -d`, `--decode`, `-D`, `openssl enc -d`, `gzip -d` and `xxd -r`
are all excluded. Without that exclusion the first rule would fire on half the
release workflows in existence and be switched off within a day.

Why these are rules rather than indicators: a CI step that encodes a secret
past the job log's masking, and a container mounting the node's filesystem to
harvest its credentials, are both behaviours a recent intrusion used — but as
generic rules they **never expire**, they fire on anyone's misconfiguration
rather than one tool's fingerprint, and they need no intel feed to stay useful.

They are deliberately scoped to config and shell files. A Python script that
declares a privileged container matches the same text and is not reported: the
fix for a manifest is a manifest change, and these rules exist to point at the
file a reviewer edits.

**Discovered secrets are redacted in the report** (`password = "***REDACTED***"`),
so the output can be shared without leaking the credential it just found.

### Rules derived from this project's own bugs

Three classes came out of hardening the collector, and the scanner could see
none of them at the time. Four rules now, pointed at the modules they came
from:

| rule | fires on |
| --- | --- |
| `XSS-INNERHTML` | markup assembled into `innerHTML`, `outerHTML` or `insertAdjacentHTML` — including from Python |
| `WEB-CSP-UNSAFE-INLINE` | a CSP directive granting `'unsafe-inline'` or `'unsafe-eval'` |
| `WEB-NO-CSP` | a file that serves `text/html` and sets no `Content-Security-Policy` anywhere in it |
| `DATA-CSV-FORMULA` | a CSV writer with no sign of formula-lead neutralisation in the file |

**`XSS-INNERHTML` already existed, and it was already right.** Its pattern
matched the collector's sink exactly. What made it blind was `extensions=JS`:
the only JavaScript ColdLight ships lives inside a Python string, because the
collector renders its own dashboard. The same bytes, saved with a `.js`
suffix, were flagged by that rule — which is what makes it a scoping bug
rather than a missing rule.

**Script reaches a DOM sink three ways**, and only the first was covered: the
file **is** JavaScript, the file **hosts** it in an inline `<script>`, or the
file **emits** it as a string. `CARRIES_JS` is the set that says so, and
`XSS-INNERHTML`, `CODE-EVAL`, `CODE-NEW-FUNCTION` and
`AI-OUTPUT-TO-INNERHTML` use it. The second case needed more than a scope
change: `.html` was not an extension this scanner would open at all, so no
rule could reach a web page however it was scoped. On a page with a bad
policy in a `<meta>` tag and three sinks in one `<script>`, the scan reports
four findings where it used to report none.

That set is applied per rule, not to a whole language group. `CMD-NODE-EXEC`
stays `.js`-only because `child_process.exec` is a Node API that means
nothing in a browser page or a Python string, and `XSS-DANGEROUS-HTML` stays
JSX-only for the same kind of reason.

`WEB-NO-CSP` has a limit on markup worth knowing: the same-line Content-Type
requirement that keeps it off prose also means a modern page, which declares
a charset and nothing else, is quiet even with no policy. Triggering on
`<!doctype html>` would flag every fragment, partial and email template in a
repository — and an email cannot carry a CSP — so the rule would be switched
off within a day and protect nothing.

**The last two are absences, and a line cannot show an absence.** A header
that is not sent and a guard that is not applied have no line to point at, so
these are `FileRule`s: a `trigger` paired with an `absolves`, reported only
when the first appears and the second does not, anywhere in the same file.
Both halves are judged over the same filtered lines a line rule sees, which
settles the question that matters — **a comment claiming the bug is handled
does not absolve the file.** Otherwise the cheapest way to clear the finding
would be to write a line saying it was fixed.

Their failure mode is the reverse of the line rules': the mitigation may
genuinely live in another module, where this check cannot see it. So both are
MEDIUM, their titles say the control is not *in sight* rather than that the
bug is present, and `# nosec` on the trigger line is the documented way out.

`WEB-CSP-UNSAFE-INLINE` needs the directive name on the same line as the
keyword, which is what keeps it off prose — `coldlight_collector` carries
three lines explaining why it does *not* use `'unsafe-inline'`. The cost is a
policy concatenated across source lines, which it will not match.

And they watch the two modules they came from: `coldlight_collector.py` is
asserted clean of `XSS-INNERHTML`, `WEB-NO-CSP` and `WEB-CSP-UNSAFE-INLINE`,
`coldlight_report.py` of `DATA-CSV-FORMULA`. Probes reintroduce each defect
to prove those assertions are load-bearing and not merely absent. A
reintroduction now fails the build instead of waiting for somebody to read
the file by hand — which is how all four were found the first time.


Suppress a reviewed false positive with a trailing `# nosec` or
`# coldlight:ignore` **on the flagged line**, and leave a comment saying why — see
`coldlight_report.py` for worked examples (f-string SQL where the interpolated text
is a fixed constant and all values are bound parameters).

It's a fast pattern-based first pass, not a replacement for semgrep or CodeQL —
confirm findings in context and pair it with a full SAST engine for depth.

Every scan on this page also writes **SARIF 2.1.0** with `--sarif`, for
GitHub code scanning and any other SARIF viewer — carrying the coverage
statement the format has no field for. See
[ci-integration.md](ci-integration.md).

## Secrets in git history

```bash
python coldlight.py scan history .                    # all reachable history
python coldlight.py scan history . --removed-only     # only what `scan code` can't see
python coldlight.py scan history . --fail-on critical # CI gate
python coldlight.py scan history . --since "1 year ago"
```

`scan code` reads the working tree, which answers the less interesting
question. The dangerous case is the key someone committed, noticed, deleted in
the next commit, and considered dealt with. It is still in the object store,
still in every clone, and still valid.

Every finding says which of the two it is:

| State | Meaning |
| --- | --- |
| **still in HEAD** | `scan code` already found it — same problem, reported once in each place |
| **GONE FROM HEAD** | the interesting one. Someone believes this was fixed; deleting the line changed nothing |

On a throwaway repo with one key committed-then-deleted and one still live,
`scan code` reports **1** finding and `scan history` reports **2** — the
difference is the whole point of the command.

The same credential re-added across several commits collapses into one finding
with a commit count and the commit that introduced it, attributed to its
author so you know who to ask about rotation.

**A shallow clone is reported NOT ASSESSED and exits 2.** This matters more
than it sounds: CI checks out with `fetch-depth: 1` by default, which is
exactly where you would run this, and a truncated history finds almost nothing
and looks identical to a clean result. So it refuses rather than reassures.
Use `fetch-depth: 0`, or `--allow-shallow` to scan the little there is (still
reported as incomplete).

Secrets are redacted for display and reduced to a SHA-256 fingerprint for
grouping, so the report can say "the same key appears in 14 commits" without
the report becoming another place the key is written down. Verified: no raw
credential appears in any generated artifact.

### Rotation is the fix, not history rewriting

The remediation text says so plainly, because the instinct is backwards.
`git filter-repo` changes what *future* clones get, needs every collaborator
to re-clone, and does nothing about copies already taken. Rotating the
credential is the only step that helps.

### What it does not cover

Reachable history — what someone with a clone can recover. Not dangling
objects from amended or rebased commits, and not the local reflog: neither
travels with a clone, so neither is what an outsider gets. And whether a
credential was ever rotated cannot be determined from the repository, so a
finding means *recoverable*, not necessarily still valid.


## AI/ML security assessment

```bash
python coldlight.py scan ai .                      # AI/LLM code + model artifacts
python coldlight.py scan ai . --fail-on high       # CI gate
python coldlight.py scan ai . --exclude "tests/*"  # skip paths (repeatable)
```

20 rules mapped to the **OWASP Top 10 for LLM Applications (2025)**, to CWE,
and — where the identifier is certain — to **MITRE ATLAS**:

| What it finds | OWASP | CWE |
| --- | --- | --- |
| `torch.load` without `weights_only=True`; pickle/joblib/dill model loads; `trust_remote_code=True`; Keras without `safe_mode`; unpinned hub revisions | LLM03 Supply Chain | 502, 494 |
| Model output passed to `eval`, a shell, SQL or `innerHTML` | LLM05 Improper Output Handling | 95, 78, 89, 79 |
| Prompts built from request data; retrieved documents concatenated into the prompt | LLM01 Prompt Injection, LLM08 | 74 |
| Agents handed shell/REPL tools; tool calls auto-approved | LLM06 Excessive Agency | 269 |
| Provider API keys in source; prompts and completions written to logs | LLM02 Sensitive Information Disclosure | 798, 312 |
| Model calls with no token ceiling | LLM10 Unbounded Consumption | 400 |

Most of these are not novel AI problems — they are classic weaknesses wearing
new clothes, which is exactly why they get missed. Loading a pickle-based model
is CWE-502 deserialisation; `trust_remote_code=True` is documented behaviour
rather than a bug, routinely set by someone copying a quickstart; passing model
output to a shell is the same injection it always was, with the model as a new
untrusted source.

Each provider's keys get their own rule, so the report names the right one.
Anthropic keys also begin `sk-`, and a rule that lumps them in with OpenAI's
sends you to revoke the wrong credential.

**Model artifacts are classified by reading four bytes** — extension plus
pickle/zip magic — so `.pkl`, `.pt`, `.pth`, `.joblib`, `.h5` and `.ckpt` are
reported as code-executing formats, and `.safetensors`, `.onnx`, `.gguf` and
`.tflite` as safe. It never calls `pickle.load` or `torch.load`, because
deserialising an untrusted model *is* the vulnerability being reported. A test
enforces that by failing the suite if any unpickler is called during a scan.

Notebooks are scanned including **stored cell output** — a committed `.ipynb`
with a key printed in a result leaks it just as surely as source does.

### What this does not tell you

Static review only. **No model is prompted, probed or adversarially tested**, so
susceptibility to prompt injection, jailbreak or data extraction is *not*
established by this scan. The report and the assurance ledger both say so, in
those words, rather than letting a quiet scan imply a robust model. Pair it with
a live evaluation harness for that.

## CVE lookup & triage

```bash
python coldlight.py cve CVE-2021-44228          # one CVE: CVSS, CWE, refs, KEV status
python coldlight.py vulns "apache struts"       # keyword-search NVD
python coldlight.py vulns "fortinet" --kev-only # only what's actively exploited
python coldlight.py kev --search fortinet       # browse the KEV catalog directly
```

### Notes

- **No API key needed.** Optionally set `NVD_API_KEY` to lift NVD's rate limit
  (~5 req/30s → ~50 req/30s); ColdLight throttles itself either way.
- The KEV catalog is cached for 24h (`--refresh` to force; `COLDLIGHT_CACHE` to
  relocate).
- **TLS verification is always on and cannot be disabled.** If a lookup fails
  with a certificate error, that's usually a stale CA bundle on *your* machine,
  not a bad server — point ColdLight at a current one with
  `COLDLIGHT_CA_BUNDLE=/path/cacert.pem` (or `pip install certifi`).


## Baseline / diff: only what's new

`--fail-on high` is unadoptable on its own. Point it at any real codebase with
a backlog and it fails on commit one, so nobody leaves it enabled. A baseline
fixes that: accept the backlog once, then the gate trips only on findings that
appeared **since**.

```bash
# 1. the gate fails on the existing backlog -- correct, but unusable in CI
python coldlight.py scan code . --fail-on high              # exit 1

# 2. accept the current state (commit the file)
python coldlight.py scan code . --baseline .coldlight/baseline.json --update-baseline

# 3. same code, same gate -- now passes
python coldlight.py scan code . --baseline .coldlight/baseline.json --fail-on high

#    3 finding(s) total
#      3 in baseline (accepted 2026-11-17)
#      0 new since baseline                              # exit 0
```

Later, after someone adds an `eval()` and deletes an md5 call:

```
3 finding(s) total
  2 in baseline (accepted 2026-11-17)
  1 NEW since baseline:
    HIGH      Dynamic code evaluation (eval/exec) — app.py:29

  1 RESOLVED since baseline (no longer present):
    MEDIUM    Weak hash algorithm (MD5/SHA1) — app.py:15

FAIL: 1 new finding(s) at or above HIGH.
```

Available on `scan deps`, `scan sbom`, `scan code` and `mail audit`. One
baseline file can hold all four — `--update-baseline` for one source leaves
the others intact.

### Fingerprinting (why it actually holds up)

A baseline is worthless if irrelevant changes break the match, so identity
deliberately excludes volatile detail:

| Source | Keyed on | Deliberately **not** keyed on |
|--------|----------|-------------------------------|
| Code | rule + file + whitespace-normalised snippet | **line number** — it shifts whenever anything above it is edited, which would make every refactor look like a wave of new findings |
| Dependencies | vulnerability + ecosystem + package | **installed version** — a bump that doesn't fix the issue is the same finding; one that does fix it disappears on its own |
| Email | domain + check + title | — |

Paths are normalised to posix and made relative to the scan root, so CI and a
developer laptop agree. In the example above, the two surviving findings moved
down 13 lines and still matched.

Identical occurrences of one pattern in one file share a fingerprint, so
counts are tracked per fingerprint: accepting one occurrence does not license
three — an increase is reported as new.

**Known limitation, asserted in a test rather than glossed over:**
normalisation absorbs indentation and trailing space, but adding space inside
an expression (`f(cmd)` → `f( cmd )`) changes the snippet and therefore the
fingerprint. Stripping all whitespace would risk merging genuinely different
code, so that reformat shows up as resolved + new — noisy, but it never
silently hides a finding.

The baseline file is designed to be **committed and reviewed**: keys are
readable and namespaced (`code:CMD-OS-SYSTEM@app.py#ca1df150b8`), entries are
sorted for clean diffs, each carries a human label, severity and `first_seen`,
and `first_seen` is preserved across updates so accepting new findings doesn't
rewrite the history of old ones.

