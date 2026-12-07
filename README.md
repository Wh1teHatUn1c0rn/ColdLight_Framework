# ColdLight — Security Assessment Framework

[![CI](https://github.com/Wh1teHatUn1c0rn/ColdLight_Framework/actions/workflows/ci.yml/badge.svg)](https://github.com/Wh1teHatUn1c0rn/ColdLight_Framework/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/downloads/)
[![License](https://img.shields.io/badge/license-MIT-lightgrey)](LICENSE)
[![Dependencies](https://img.shields.io/badge/runtime%20deps-none-brightgreen)](pyproject.toml)

A benign security assessment toolkit that finds problems, proves it looked, and says plainly what
it did not check. The one idea behind it: **"checked and clean" must never look like "nobody
looked."** A failed stage, a blocked feed or an unreadable lockfile is reported as *not assessed*,
never as a clean result.

Nothing here exploits anything — no payloads, no credential capture, no persistence or evasion.

## Architecture

![ColdLight architecture: inputs, the assessment stages, the assurance ledger and what it produces](docs/architecture.drawio.svg)

The SVG carries its draw.io source, so it opens for editing in [draw.io](https://app.diagrams.net).

## Quick start

Stdlib-only: no dependencies, no API key, no account.

```bash
git clone https://github.com/Wh1teHatUn1c0rn/ColdLight_Framework
cd ColdLight_Framework
python coldlight.py doctor                          # will any of this work here?
python coldlight.py gui                             # the whole thing, in a window
python coldlight.py scan code .                     # insecure patterns + leaked secrets
python coldlight.py scan deps .                     # dependencies vs OSV.dev + CISA KEV
python coldlight.py mail audit example.com          # can someone spoof this domain?
python coldlight.py web audit https://example.com   # headers, TLS, subdomains
```

Run `doctor` first: it says which commands will work on this machine before you rely on them.

## What it does

- **Vulnerabilities** — dependencies and SBOMs vs OSV.dev, NVD and CISA KEV (`scan deps`, `scan sbom`)
- **Code & secrets** — insecure patterns, and secrets in files and git history (`scan code`, `scan history`)
- **AI/ML** — unsafe model loads, prompt-injection sinks, agent permissions (`scan ai`)
- **Web & email posture** — headers, TLS, CT subdomains; SPF/DKIM/DMARC spoofability (`web audit`, `mail audit`)
- **Awareness campaigns** — USB / link / QR susceptibility tests (authorization-gated)
- **Live prompt-injection probing** — scope-gated, deny by default (`probe`)
- **Reporting** — one deliverable (HTML/MD/JSON), SARIF for code scanning, signed attestations, and a
  coverage ledger of what was *not* assessed

Everything is read-only except the awareness campaign and `probe`, which require written authorization.
Full command reference and guides: [`docs/`](docs).

## Proof of concept

`python examples/poc/run_poc.py` builds a throwaway project with 15 planted flaws and assesses it
twice. A full clone finds all 15, including an AWS key that was deleted but is still in git
history. A shallow clone, which is what CI checks out by default, reports the history stage
**FAILED** and exits 2, rather than showing one finding fewer. Walkthrough:
[examples/poc](examples/poc/README.md). Output: [sample report](docs/sample-report/README.md).

## Commands

26 top-level commands, 42 including subcommands. `--help` works at every level.

| Area | Commands |
|---|---|
| Run and report | `assess`, `assurance`, `engagement`, `attest create` / `verify`, `doctor`, `gui` |
| Code and dependencies | `scan deps`, `scan sbom`, `scan code`, `scan history`, `scan ai`, `scan ioc`, `ioc lint` / `import` |
| Web and email | `web audit` / `import`, `webscan`, `mail audit` |
| Vulnerability data | `cve`, `vulns`, `kev`, `vex init` / `validate` / `emit` |
| Purple team | `detect map` · `rules` · `navigator` · `checklist` · `predict` · `validate` · `outcomes` |
| Scope-gated testing | `scope`, `probe` |
| Awareness campaigns | `new`, `validate`, `build`, `serve`, `report`, `purge`, `qr`, `sign` |

## Install

```bash
pip install .            # assessment commands, zero dependencies
pip install ".[dev]"     # + pytest to run the suite
pip install ".[build,qr]"  # + PyInstaller and qrcode for campaign building
```

Runs on a bare Python 3.11+. For an air-gapped box, `python build_bundle.py` makes one self-contained file.

## Guardrails

ColdLight identifies and reports; it does not weaponize. No exploit code is ever fetched or run
(Exploit-DB is read for metadata only). `probe` runs only against a declared, signed-off,
time-bounded scope file, or it refuses — "I forgot to configure it" must never mean "everything is
permitted." Full policy: [SECURITY.md](SECURITY.md).

## Tests

```bash
pip install ".[dev]" && pytest
```

2,498 tests, no network required (every upstream call is stubbed). CI runs the suite on Windows and
Linux across Python 3.11–3.13, plus packaging and single-file-bundle jobs.

## License

[MIT](LICENSE).
