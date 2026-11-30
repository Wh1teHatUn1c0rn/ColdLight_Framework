# ColdLight documentation

[← back to README](../README.md)

The [main README](../README.md) is the short version: what ColdLight is, how to
install it, and every command in one table. These pages are the long version —
one per area, each explaining not just what a command does but why it refuses
the things it refuses.

## Getting set up

| | |
|---|---|
| [install.md](install.md) | `pip install`, the stdlib-only guarantee, and the two commands that need a checkout |
| [console.md](console.md) | The window: eight tabs, the wording behind them, and freezing it into a standalone exe |
| [building.md](building.md) | The single-file bundle for a box with no pip, the shared TLS trust store, CI, and what the test suite asserts |
| [ci-integration.md](ci-integration.md) | SARIF output and the composite GitHub Action, for findings in the Security tab |

## Running an assessment

| | |
|---|---|
| [assess.md](assess.md) | `doctor` for preflight, then `assess`: eleven stages, one command, and why a failed stage exits `2` |
| [scanning.md](scanning.md) | `scan deps` / `sbom` / `code` / `history` / `ai` — findings, severity provenance, and baselines |
| [indicators.md](indicators.md) | `scan ioc` and `ioc import`: five surfaces, expiry, corroboration, and STIX |
| [web-and-mail.md](web-and-mail.md) | `web audit` for HTTP/TLS posture, `mail audit` for spoofability |
| [web-app.md](web-app.md) | Web applications: scope-gated probing with `webscan`, and importing a ZAP / Nuclei / SARIF report |
| [scope-and-probe.md](scope-and-probe.md) | The authorization gate, and the one command that touches a live system |
| [awareness.md](awareness.md) | The USB / link / QR campaign: build, collect, safe-list, purge |

## Reporting what you found — and what you didn't

| | |
|---|---|
| [reporting.md](reporting.md) | `engagement`: eight finding sources into one triaged report |
| [assurance.md](assurance.md) | The coverage ledger, and the four rules that keep it honest rather than flattering |
| [attestation.md](attestation.md) | `attest`: binding the report to its inputs *and its scope* |
| [vex.md](vex.md) | Stating which findings actually apply, in OpenVEX, CycloneDX or CSAF |
| [purple-team.md](purple-team.md) | `detect`: ATT&CK mapping, Sigma rules, and measuring whether anyone noticed |

## Reading order, if you are new

1. [install.md](install.md), then run `coldlight doctor`.
2. [scanning.md](scanning.md) — the commands you will use most.
3. [assurance.md](assurance.md) — the idea the rest of the design serves.
4. [assess.md](assess.md) — once you want all of it in one command.

Anything involving people or a live system ([awareness.md](awareness.md),
[scope-and-probe.md](scope-and-probe.md)) needs written authorization first.
Both refuse to run on placeholder values, by design.
