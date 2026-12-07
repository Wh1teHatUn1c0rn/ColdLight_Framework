# Sample report

Unedited output of `python examples/poc/run_poc.py --live` on 2026-12-07, run against the fictional
`acme-helpdesk` project that the [proof of concept](../../examples/poc/README.md) builds. No real
client or credential is involved, and secrets are redacted in the reports, as they always are.

| Run | Markdown | HTML | Result |
|---|---|---|---|
| Full clone | [report.md](full-clone/report.md) | [report.html](full-clone/report.html) | 89 findings, every stage ran, exit 0 |
| Shallow clone | [report.md](shallow-clone/report.md) | [report.html](shallow-clone/report.html) | 87 findings, git history **FAILED**, exit 2 |

Compare the two *Assurance: what was assessed* sections. The shallow clone has fewer findings, and
its report says why ("Secrets in version history: FAILED") rather than presenting the lower number
as a cleaner result.

GitHub shows the HTML as source; download it to view it as the client would. Advisory counts reflect
OSV.dev and NVD on the day of the run, so a rerun with `--live` will differ.
