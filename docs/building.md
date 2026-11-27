# Building, the trust store, CI and tests

[← back to README](../README.md)  ·  [docs index](README.md)

The single-file bundle for a box with no pip, the one TLS trust store every connection shares, what CI proves, and what the test suite is actually asserting.

---

## Single-file build (drop it on any box)

Sometimes you are handed a jump box and told "assess this". No pip, no venv, no
network to PyPI.

```bash
python build_bundle.py --verify        # -> dist/coldlight-standalone.py  (502 KiB)

# then just copy that one file and run it
scp dist/coldlight-standalone.py host:/tmp/coldlight.py
python /tmp/coldlight.py scan code /srv/app
python /tmp/coldlight.py mail audit corp.example.com
python /tmp/coldlight.py engagement --vuln v.json --code c.json --out report.html
```

One file, Python 3.11+, **nothing else**. Verified by running it on an
interpreter created with `venv --without-pip`, where no third-party module is
importable at all.

### How it works, and why it can't corrupt the code

Each module is zlib-compressed and base64-encoded into a table, and a
meta-path finder serves those sources to the import system on demand — so
`import coldlight_config` inside the bundled code resolves exactly as it does
from real files, with **no rewriting of the sources** and no dependence on
load order.

The encoding is base64 rather than inlined text on purpose. These modules are
full of regexes and Windows paths; any text-embedding scheme has to escape
them, and a bundler that silently mangles one backslash yields a scanner whose
rules quietly match nothing — a corrupted security tool that still reports
"clean". That failure would be invisible. Compressed base64 cannot corrupt the
payload, and the build proves it:

```
[1/3] round-trip: 32 module(s) + 2 asset(s) OK -- byte-identical
[2/3] test suite against extracted sources: 2251 passed, 54 skipped
[3/3] CLI smoke tests: 3 passed
```

Step 2 is the one that matters: the suite runs against the code *extracted
back out of the bundle*, so the file you ship is provably the code the tests
passed on. The 54 skips are accounted for and expected — the 29 bundler
tests plus 3 repo-metadata tests, 4 that read the example indicator pack and
6 that read the example STIX bundle, none of which can run outside a checkout
(`build_bundle.py` is a dev tool and is deliberately not embedded in its own
output, and `examples/` is documentation rather than a module), and one
signing test that needs GnuPG on the box, and the tests that read `action.yml`
or the example pack — neither is a module, so neither is embedded.
2251 + 54 = the full 2305.

### Auditable, and more capable than the wheel

```bash
python coldlight-standalone.py --extract ./coldlight-src   # verbatim sources back out
```

Every embedded module and template is written out byte-for-byte, so anyone
asked to run this on their estate can read exactly what it does. The header
also carries a SHA-256 of the sources it was built from.

Because the campaign templates are embedded too, **`new` and `build` work from
the standalone file** — which the installed wheel cannot do. Templates come
from the bundle; output still goes to your working directory.

One honest note: scanning a directory containing this file will flag an
`exec()` at CWE-95. That is a **true positive** — the loader genuinely does
dynamic execution, as every bundler must. It carries a `# nosec` with the
reasoning inline, so it reads as a documented decision rather than a mystery
hit.

## Continuous integration

`.github/workflows/ci.yml` defines four jobs, which fan out to nine
runs because the test job is a matrix:

| Job | What it does |
|-----|--------------|
| **tests** | The suite on Windows **and** Linux × Python 3.11/3.12/3.13. It must pass with **no network access** — every upstream HTTP call is stubbed. Also asserts the `coldlight` console script installed. |
| **dogfood** | Runs `scan code` against ColdLight' own source with `--baseline`, so it fails only on *new* findings. |
| **single-file** | Builds `coldlight-standalone.py`, verifies byte-identical extraction and runs the suite against the extracted sources, then runs it on an interpreter with nothing installed. |
| **build** | Builds the sdist and wheel, installs the wheel into a clean venv, and runs the CLI there — catching anything that only breaks once packaged. |

The suite was developed on Windows, and for a long time that was the only
place it had ever run — the Linux leg was included on the reasoning that
nothing in it looks platform-specific (the only `C:\` strings in the tests are
Sigma-rule literals, not filesystem access, and `tkinter` is imported lazily
inside `show_message` so a headless runner can still import the payload), with
the caveat that the first CI run would be what actually proved it.

It has now run. All nine jobs pass on both platforms across Python 3.11, 3.12
and 3.13, including the dogfood job's `scan history` step — which cannot be
exercised locally from a directory that is not a git repository, and so had
never been run against a real history until the first push.


## One trust store, shared by every connection

`coldlight_trust.py` owns the CA-bundle precedence and the verifying context, and
every module that makes a network call imports it: vulnerability lookups, the
Exploit-DB index, email auditing, `probe`, and the preflight itself.

It did not start that way. The context lived inside `coldlight_vulnintel`, so it
was effectively that module's private property — whatever imported it got the
configured trust store, and whatever didn't quietly used the system default.
`coldlight_mail` was in the second group, which meant `COLDLIGHT_CA_BUNDLE` fixed
your NVD and OSV lookups and did **nothing** for `mail audit`, with no way to
tell which of your connections honoured it.

A trust store that applies to only some of a tool's connections is worse than
one that applies to none, because it looks like it is working.

The guard against a recurrence is structural, because nothing else would have
caught it — every individual call site looked correct; only the *set* of them
was wrong. The suite parses every `coldlight*.py` module and fails if any
`urlopen` is called without the shared context:

```
urlopen without context=ssl_context() -- these calls use the system trust
store instead of the configured one: ['coldlight_mail.py:125']
```

One module is exempt, and the exemption has to state why: `coldlight_awareness.py`
is the awareness payload. It runs on a *found USB on someone else's machine*,
where the assessor's `COLDLIGHT_CA_BUNDLE` is neither present nor relevant, and
it's frozen into an exe carrying only `coldlight_config` beside it. It gets the
stdlib default context, which verifies normally. A test asserts that the
payload still makes a TLS call at all, so a dead exemption cannot sit there
covering nothing.

Honest consequence: `mail audit` now **fails** on a machine where
`COLDLIGHT_CA_BUNDLE` points at an unusable bundle, where before it quietly
worked. That is the correct behaviour — the alternative is an email audit
whose transport security differs from the rest of the tool for no stated
reason — but it is a behaviour change, and `coldlight doctor` tells you which
bundle is in use before you hit it.


## Tests

```bash
pip install ".[dev]"
pytest
```
2,305 tests covering config loading/validation, the reporting layer (dedup,
metrics, export, spreadsheet-formula neutralisation), the collector (the two
tokens and that neither can do the other's job, landing-page label
constraints, response headers and CSP nonces, rate-table pruning, the
connection ceiling, auth-failure counting, retention failures being stated
rather than swallowed), the
payload, the signing helper, the vulnerability-intelligence layer (manifest
parsers, NVD/OSV parsing, KEV prioritisation, CI gating, TLS trust), SBOM
ingest (purl parsing, every ecosystem mapping, CycloneDX/SPDX/tag-value, and
that unmappable components are reported rather than dropped), VEX (every
status/justification mapping in all three formats, the conformance rules, and
the triage round-trip), email authentication (SPF lookup counting through
nested includes and loops, every DMARC policy combination, DER key sizing,
wildcard and null-MX handling), the code scanner (every rule, secret
redaction, suppression, tree-walking), the purple-team layer (ATT&CK mapping,
Sigma generation, worksheet rendering) the report assembler (grouping, VEX
suppression, limitation collection, HTML escaping and self-containment) and
the baseline layer (fingerprint stability across line shifts, reformatting and
version bumps; occurrence counting; cross-source merging), indicator packs
(per-indicator expiry, the corroboration rule across surfaces, every surface
accounted for separately, and the `assess` stage that carries their matches
into the deliverable without re-grading them), the STIX importer (every
pattern form it carries and every one it refuses, the grades it derives and
the one it defaults, TOML escaping, and that the pack it writes is one the
scanner loads) and the CLI itself
(exit codes, and that every command fails with an explanation rather than a
traceback when run outside a checkout or without an optional dependency).

**No network access required** — the vuln-intel tests stub the HTTP layer, so
the suite is deterministic and runs offline.

The Sigma emitter is hand-rolled (no pyyaml at runtime), so the tests parse
every generated rule with a **real** YAML parser and assert the regexes and
Windows paths survive quoting intact — a mangled regex silently matches
nothing, which looks like "no detections" rather than a broken rule. Those
tests skip cleanly if pyyaml isn't installed.
