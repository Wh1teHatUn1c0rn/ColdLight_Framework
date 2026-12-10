# ColdLight

A security assessment tool in Python. It checks dependencies for known vulnerabilities, scans code
and git history for leaked secrets, checks whether a domain's email can be spoofed, audits a
website's headers and TLS, and puts it all in one report. When a check can't run (a feed is down, a
file can't be read), the report says "not assessed" instead of counting it as clean.

It doesn't exploit anything. Everything is read-only except awareness campaigns and `probe`, which
need written authorization and a scope file.

![ColdLight architecture](docs/architecture.drawio.svg)

## Install

Python 3.11 or newer. No other dependencies, no API keys.

```bash
git clone https://github.com/Wh1teHatUn1c0rn/ColdLight_Framework
cd ColdLight_Framework
```

## Usage

```bash
python coldlight.py doctor                          # shows what works on this machine
python coldlight.py gui                             # everything in one window
python coldlight.py scan code .                     # insecure code and leaked secrets
python coldlight.py scan deps .                     # dependencies against OSV.dev and CISA KEV
python coldlight.py mail audit example.com          # can this domain's email be spoofed?
python coldlight.py web audit https://example.com   # headers, TLS, subdomains
```

`--help` works on every command. The full command reference is in [`docs/`](docs).

## What it covers

- Dependencies and SBOMs against OSV.dev, NVD and CISA KEV
- Insecure code, and secrets in files and git history
- AI code: unsafe model loading, prompt-injection paths, agent permissions
- Web headers, TLS and subdomains; SPF, DKIM and DMARC
- Awareness campaigns (USB, link, QR) and prompt-injection testing, with authorization
- Reports in HTML, Markdown and JSON, SARIF for GitHub code scanning, and signed results

## Example

`python examples/poc/run_poc.py` builds a test project with 15 planted flaws and scans it twice. A
full clone finds all 15, including an AWS key that was deleted but is still in git history. A
shallow clone (the default in CI) can't see that history, so the history check reports FAILED
instead of quietly showing one finding fewer. Details: [examples/poc](examples/poc/README.md).

## Tests

```bash
pip install ".[dev]" && pytest
```

No network needed.

## License

MIT, see [LICENSE](LICENSE).
