# ColdLight — Security Assessment Framework

[![CI](https://github.com/Wh1teHatUn1c0rn/ColdLight_Framework/actions/workflows/ci.yml/badge.svg)](https://github.com/Wh1teHatUn1c0rn/ColdLight_Framework/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/downloads/)
[![License](https://img.shields.io/badge/license-MIT-lightgrey)](LICENSE)
[![Dependencies](https://img.shields.io/badge/runtime%20deps-none-brightgreen)](pyproject.toml)

A **benign** security assessment toolkit. It finds problems, proves it looked,
and says plainly what it did not check.

One idea runs through all of it: **"checked and clean" must never look like
"nobody looked."** Most tools report what they found. This one also reports
what it never examined, and refuses to let a failed stage, a blocked feed or
an unreadable lockfile quietly become a clean result.

Nothing here exploits anything. No payload execution, no credential capture,
no persistence, no privilege escalation, no lateral movement, no evasion, and
no exploit code is ever fetched or run. See [Guardrails](#guardrails).

---

## Try it in a minute

No dependencies, no API key, no account. The runtime is stdlib-only.

```bash
git clone https://github.com/Wh1teHatUn1c0rn/ColdLight_Framework
cd ColdLight_Framework

python coldlight.py doctor                            # will any of this work here?
python coldlight.py gui                               # the whole thing, in a window
python coldlight.py scan code .                       # insecure patterns + leaked secrets
python coldlight.py scan deps .                       # dependencies vs OSV.dev + CISA KEV
python coldlight.py mail audit example.com            # can someone spoof this domain?
python coldlight.py web audit https://example.com     # headers, TLS, subdomains
```

Run `doctor` first. It reports which commands will work on this machine and
which will not, rather than letting you find out halfway through an
engagement.

---

## What it does

| | Command | Documentation |
|---|---|---|
| **Dependency & SBOM vulnerabilities** | `scan deps`, `scan sbom` | [docs/scanning.md](docs/scanning.md) |
| **Source code & git history** | `scan code`, `scan history` | [docs/scanning.md](docs/scanning.md) |
| **AI/ML security** | `scan ai` | [docs/scanning.md](docs/scanning.md) |
| **Known-tool indicators on disk** | `scan ioc`, `ioc import` | [docs/indicators.md](docs/indicators.md) |
| **Web-surface posture** | `web audit` | [docs/web-and-mail.md](docs/web-and-mail.md) |
| **Email spoofability** | `mail audit` | [docs/web-and-mail.md](docs/web-and-mail.md) |
| **Human susceptibility (USB / link / QR)** | `new`, `build`, `serve`, `report`, `qr` | [docs/awareness.md](docs/awareness.md) |
| **Live prompt-injection probing** | `probe`, `scope` | [docs/scope-and-probe.md](docs/scope-and-probe.md) |
| **Did anyone notice?** | `detect` | [docs/purple-team.md](docs/purple-team.md) |
| **Exploitability statements** | `vex` | [docs/vex.md](docs/vex.md) |
| **One-command assessment** | `assess`, `doctor` | [docs/assess.md](docs/assess.md) |
| **Coverage ledger** | `assurance` | [docs/assurance.md](docs/assurance.md) |
| **Signed, verifiable results** | `attest` | [docs/attestation.md](docs/attestation.md) |
| **SARIF for GitHub code scanning** | `scan … --sarif` | [docs/ci-integration.md](docs/ci-integration.md) |
| **The client deliverable** | `engagement` | [docs/reporting.md](docs/reporting.md) |

Everything above is read-only — files, manifests, public advisory databases and
DNS — with two exceptions that are gated on written authorization: the
awareness campaign, and `probe`.

---

## The console

A window, for the work that is a sequence rather than a single command:

```bash
python coldlight.py gui          # from a checkout
coldlight-gui                    # after pip install
```

Eight tabs. Six are the campaign in order — **1. Set up**, **2. Check**,
**3. Make the USB**, **4. QR poster**, **5. Collect**, **6. Results** — and two
are the assessment side: **Exposure** (email spoofability and the authorization
scope file) and **Known problems** (dependency and code scanning, one assembled
report, and CVE/KEV lookups).

It is written for somebody who has not read this README: every step carries a
button, a paragraph saying what happens and why it matters, and a **Where to
get this** note saying where the values in the boxes come from. Every step
shells out to the same CLI a terminal would call, printing the exact command
first — so the window is a way into the tool rather than a second
implementation of its rules. The collector's two tokens travel in the
environment rather than in that command, where every local account could read
them for as long as the server ran.

It also freezes into a standalone `.exe`:

```bash
python build_gui.py --verify     # dist/coldlight-gui.exe, then prove it works
```

Full detail, including why a frozen console needs to locate a real interpreter
to build payloads: [docs/console.md](docs/console.md).

---

## Install

```bash
pip install .                 # the assessment commands; no dependencies at all
pip install ".[dev]"          # + pytest, pyyaml (to run the test suite)
pip install ".[build,qr]"     # + PyInstaller and qrcode, for campaign building
coldlight --version
```

**The runtime is stdlib-only.** `scan`, `web`, `mail`, `detect`, `vex`,
`engagement`, `assess`, `assurance`, `attest`, `scope`, `probe`, `doctor`,
`cve`, `vulns`, `kev`, `report` and `purge` all run on a bare Python 3.11+
(3.11 is the floor because of `tomllib`). Extras are needed for exactly two
commands: `build` (PyInstaller) and `qr` (qrcode) — both say so clearly rather
than failing with a traceback.

Two commands, `new` and `build`, need the campaign templates and so must run
from a checkout or from the single-file bundle. Details and the reasoning:
[docs/install.md](docs/install.md).

Need to assess a jump box with no pip and no network? Build one file that
carries everything:

```bash
python build_bundle.py --verify   # -> dist/coldlight-standalone.py (502 KiB)
```

See [docs/building.md](docs/building.md).

---

## Command reference

26 top-level commands, 42 including subcommands. `--help` works at every level.

| Command | What it does |
|---|---|
| `doctor` | Preflight: which external dependencies work here, and which commands stop working without them |
| `gui` | Open the console (a window, not a terminal) |
| `assess` | Run every configured stage and produce the report in one command |
| `assurance` | The coverage ledger: what was assessed, what was partial, what nobody looked at |
| `attest create` / `verify` | Bind the report to its inputs *and its scope*, signed via GnuPG/OpenSSL |
| `engagement` | Assemble every module's findings into one HTML / Markdown / JSON report |
| `scan deps` | Dependencies in the tree vs OSV.dev, NVD and CISA KEV |
| `scan sbom` | The same, from a CycloneDX or SPDX inventory — no source tree needed |
| `scan code` | Insecure patterns and leaked secrets, CWE-mapped |
| `scan history` | Secrets committed to git history, including ones later deleted |
| `scan ai` | AI/ML security: unsafe model loads, prompt-injection sinks, agent permissions |
| `scan ioc` | Known-tool markers on disk, from an indicator pack |
| `ioc lint` | Check a pack loads and what it would cover, before an engagement rather than during one |
| `ioc import` | Turn a published STIX 2.1 bundle into a pack this scanner can evaluate |
| `web audit` | Response headers, cookie flags, TLS versions, the certificate, redirects, security.txt, subdomains in Certificate Transparency |
| `web import` | Carry a ZAP / Nuclei / SARIF web app report into the deliverable, with that tool's name on every finding |
| `mail audit` | SPF / DKIM / DMARC / MTA-STS / TLS-RPT / DNSSEC over DNS-over-HTTPS |
| `detect map` · `rules` · `navigator` · `checklist` · `predict` · `validate` · `outcomes` | Purple team: ATT&CK mapping, Sigma rules, and whether anyone actually noticed |
| `vex init` / `validate` / `emit` | State which findings apply, as OpenVEX / CycloneDX / CSAF |
| `scope` | The authorization gate: declared targets, bounded wildcards, expiry. Deny by default |
| `probe` | Benign prompt-injection susceptibility probing of a live endpoint |
| `webscan` | Benign, scope-gated probing of a web app: authorisation differentials, anonymous access, reflection, session rotation |
| `cve` / `vulns` / `kev` | Look up one CVE, search NVD by keyword, browse the CISA exploited-in-the-wild catalogue |
| `new` / `validate` / `build` | Scaffold, check and compile an awareness campaign |
| `serve` / `report` / `purge` | Collect campaign results, summarise them, and delete them on a retention policy |
| `qr` | A printable QR poster pointing at the landing page |
| `sign` | Authenticode-sign a built exe, for *trust* so AV does not confound the result |

---

## What makes it different

Four rules, enforced by tests rather than intent.

**A failed stage is never a clean stage.** Break one stage of an `assess` run
and the finding count drops — which is exactly where a reader is misled. So
the run reports `FAILED`, the report marks that area NOT ASSESSED, and the
exit code is `2`, which outranks the findings gate: a total from a run that
did not finish cannot be trusted.

**Inconclusive is not clean.** A server that discloses no version cannot be
cross-referenced against NVD, so it is reported as undetermined with the
reason. A negative DKIM probe is inconclusive, never "DKIM missing" — selectors
cannot be enumerated from DNS. A shallow clone makes `scan history` exit `2`
rather than report a clean history. An unparsed lockfile is NOT READ, not
absent.

**Verification is never weakened to learn more.** One shared TLS trust store
([`coldlight_trust.py`](coldlight_trust.py)) owns the CA-bundle precedence and
the verifying context, and it has no switch to turn checking off. The test
suite parses every module and fails if any `urlopen` call bypasses it — because
every individual call site looked correct the one time this was wrong; only the
*set* of them was not.

**Nothing counts its own deliverables as coverage.** Shipping a Sigma rule says
nothing about whether anyone would have noticed. Detection stays NOT ASSESSED
until a human records an outcome per hit. A tool that graded its own homework
would be the most flattering and least useful kind.

The [assurance ledger](docs/assurance.md) is where this becomes an artifact:
alongside the findings it prints the eleven classes ColdLight can examine — marked
assessed, partial or not assessed — and the seven that are outside this tool
entirely (network and host infrastructure, web application logic and
authorisation, cloud configuration and IAM, identity and privilege, wireless,
physical security, mobile applications) and need a separate assessment.

---

## Guardrails

ColdLight **identifies and reports**. It does not weaponize.

| In scope | Out of scope |
|---|---|
| Measuring who runs an unknown file or clicks an unknown link | Payload execution, shellcode, droppers |
| Finding known-vulnerable dependencies and insecure code | Fetching or running exploit code / PoCs |
| CVE, CVSS, CWE, EPSS and KEV intelligence from official feeds | Auto-exploitation ("scan → pop the box") |
| Reporting findings with remediation guidance | Credential capture, persistence, privilege escalation, lateral movement |
| Code-signing for *trust*, so AV does not confound results | AV/EDR evasion, obfuscation, self-propagation |
| Canary tokens that prove a channel is injectable | Jailbreak corpora, adversarial suffix optimisation |

Exploit-DB is read for **metadata only** — CVE, EDB-ID, type, platform, date,
verified flag. The column holding the path to the exploit body is never read,
and a test asserts it never appears in output.

`probe` is the only command that reaches into a system under assessment, and it
runs only against a declared, signed-off, time-bounded
[scope file](docs/scope-and-probe.md) — or it refuses. No scope file, an empty
target list, or an unlisted host are all refused: "I forgot to configure it"
must never mean the same thing as "everything is permitted".

The ledger can also record assessments **somebody else** performed, so it describes
the engagement rather than this tool's slice of it. Those rows read `ELSEWHERE`,
name the assessor, and state plainly that ColdLight has not seen the report —
and they can never change the verdict of a scan ColdLight ran itself. See
[docs/assurance.md](docs/assurance.md).

If an engagement needs the right-hand column, that is a different, separately
scoped and separately authorized effort with purpose-built tooling — not this
kit. The full policy is in [SECURITY.md](SECURITY.md).

---

## Project layout

| | |
|---|---|
| [`coldlight.py`](coldlight.py) | The CLI. Every command above dispatches from here |
| [`coldlight_gui.py`](coldlight_gui.py) | The console ([docs/console.md](docs/console.md)) |
| [`coldlight_assess.py`](coldlight_assess.py) | The orchestrator: eleven stages, honest failures ([docs/assess.md](docs/assess.md)) |
| [`coldlight_assurance.py`](coldlight_assurance.py) | The coverage ledger ([docs/assurance.md](docs/assurance.md)) |
| [`coldlight_engagement.py`](coldlight_engagement.py) | The deliverable ([docs/reporting.md](docs/reporting.md)) |
| [`coldlight_attest.py`](coldlight_attest.py) | In-toto attestation and tamper detection ([docs/attestation.md](docs/attestation.md)) |
| `coldlight_vulnintel.py` · `coldlight_sbom.py` · `coldlight_exploitintel.py` · `coldlight_cwe.py` | Vulnerability intelligence, inventory ingest, EPSS/Exploit-DB metadata, and a bundled 41-entry CWE catalogue |
| `coldlight_codescan.py` · `coldlight_history.py` · `coldlight_aisec.py` | Static analysis, git history, AI/ML review ([docs/scanning.md](docs/scanning.md)) |
| `coldlight_ioc.py` · `coldlight_stix.py` | Indicator packs and STIX import ([docs/indicators.md](docs/indicators.md)) |
| `coldlight_web.py` · `coldlight_mail.py` | Web and email posture ([docs/web-and-mail.md](docs/web-and-mail.md)) |
| `coldlight_webscan.py` · `coldlight_webimport.py` | Scope-gated web app probing, and importing another scanner's findings ([docs/web-app.md](docs/web-app.md)) |
| `coldlight_scope.py` · `coldlight_canary.py` | The authorization gate and live probing ([docs/scope-and-probe.md](docs/scope-and-probe.md)) |
| [`coldlight_detect.py`](coldlight_detect.py) | Purple-team layer ([docs/purple-team.md](docs/purple-team.md)) |
| [`coldlight_vex.py`](coldlight_vex.py) | VEX triage and emitters ([docs/vex.md](docs/vex.md)) |
| [`coldlight_baseline.py`](coldlight_baseline.py) | Stable fingerprints, so a gate reports only what is new |
| [`coldlight_sarif.py`](coldlight_sarif.py) | SARIF 2.1.0 output, carrying the coverage statement SARIF has no field for ([docs/ci-integration.md](docs/ci-integration.md)) |
| [`action.yml`](action.yml) | A composite GitHub Action: scan, then publish to code scanning |
| [`coldlight_trust.py`](coldlight_trust.py) | The one TLS trust store every network call shares |
| [`coldlight_doctor.py`](coldlight_doctor.py) | Preflight ([docs/assess.md](docs/assess.md#preflight-coldlight-doctor)) |
| `coldlight_awareness.py` · `coldlight_config.py` · `coldlight_collector.py` · `coldlight_report.py` · `coldlight_safelist.py` · `coldlight_qr.py` · `coldlight_sign.py` | The awareness campaign: payload, config, collector, storage, opt-out safe-list, QR posters, signing ([docs/awareness.md](docs/awareness.md)) |
| `campaign.toml` · `awareness_message.html` | Campaign config you edit, and the training page template |
| `examples/ioc/` | A worked indicator pack and STIX bundle, with invented markers |
| `build_bundle.py` · `build_gui.py` | Build the single file and the console exe ([docs/building.md](docs/building.md)) |
| `tests/` | 2,305 tests across 33 files. No network required |
| `.coldlight/baseline.json` | The accepted finding backlog. Committed on purpose, so it can be reviewed |
| `.gitignore` | Excludes campaign results, which contain PII, and signing material. **Keeps** `.coldlight/baseline.json` |
| `.gitattributes` | Enforces LF line endings, so a Windows checkout does not change every file |

---

## Tests and CI

```bash
pip install ".[dev]"
pytest
```

**2,305 tests, no network access required** — every upstream HTTP call is
stubbed, so the suite is deterministic offline. On a machine without GnuPG one
signing test skips; everything else runs.

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs **nine jobs**: the
suite on Windows and Linux across Python 3.11, 3.12 and 3.13 (six), plus a
dogfood job that scans ColdLight with ColdLight and asserts the authorization
gate still refuses by default, a single-file job that rebuilds the bundle and
runs the suite against the sources extracted back out of it, and a packaging
job that installs the wheel into a clean venv and runs the CLI there.

More on what the suite deliberately proves, and the mutation probes behind it:
[docs/building.md](docs/building.md#tests).

---

## Documentation

| | |
|---|---|
| [docs/install.md](docs/install.md) | Installing, the stdlib-only guarantee, and the two commands that need a checkout |
| [docs/web-app.md](docs/web-app.md) | Web applications: what `webscan` probes, what it refuses to do, and how an external scanner's findings are carried |
| [docs/console.md](docs/console.md) | The window, its wording, and freezing it into an exe |
| [docs/assess.md](docs/assess.md) | `doctor` and `assess`: one command, eleven stages, honest exit codes |
| [docs/assurance.md](docs/assurance.md) | The coverage ledger and the four rules that keep it honest |
| [docs/attestation.md](docs/attestation.md) | Signing a report to its inputs and its scope |
| [docs/scanning.md](docs/scanning.md) | `scan deps` / `sbom` / `code` / `history` / `ai`, severity provenance, baselines |
| [docs/indicators.md](docs/indicators.md) | Indicator packs, five surfaces, and STIX import |
| [docs/vex.md](docs/vex.md) | Exploitability statements in three formats |
| [docs/web-and-mail.md](docs/web-and-mail.md) | Web-surface posture and email spoofability |
| [docs/awareness.md](docs/awareness.md) | The campaign: build, vectors, collector, safe-list, retention |
| [docs/scope-and-probe.md](docs/scope-and-probe.md) | The authorization gate and live susceptibility probing |
| [docs/purple-team.md](docs/purple-team.md) | ATT&CK mapping, Sigma rules, and measuring detection |
| [docs/reporting.md](docs/reporting.md) | The client deliverable |
| [docs/building.md](docs/building.md) | The single-file bundle, the trust store, CI and tests |
| [CHANGELOG.md](CHANGELOG.md) | Release notes, including the bugs found and fixed along the way |
| [SECURITY.md](SECURITY.md) | Security policy and the list of things this tool will never do |

---

## After a test

Report **aggregate** numbers to leadership and treat individuals supportively —
the training message already tells people they are not in trouble. Pair results
with short follow-up training, and purge the collected data when the campaign
closes (`purge`, which is a dry run until you pass `--yes`).

Only test people and machines you are explicitly authorized to, under a signed
rules-of-engagement document. `validate` and `build` refuse placeholder
`engagement_id` and `authorization_reference` values for that reason.

## License

[MIT](LICENSE).
