# Known-tool indicators

[← back to README](../README.md)  ·  [docs index](README.md)

`scan ioc` looks for the markers a known tool leaves on disk, from a pack somebody else published. Five surfaces, each accounted for separately.

---

```bash
python coldlight.py scan ioc . --pack artex-1.1.5.toml
python coldlight.py scan ioc . --pack a.toml --pack b.toml   # several packs
python coldlight.py scan ioc . --pack p.toml --stale-after 30 # tighter freshness
python coldlight.py scan ioc . --pack p.toml --fail-on high  # CI gate
```

Published indicator packs are **not bundled**. They carry their own licences,
and they expire on their authors' schedules rather than this project's, so
`--pack` points at a copy you fetched and verified yourself — or at one
`coldlight ioc import` wrote for you from the bundle that pack publishes (see
below). `examples/ioc/example-pack.toml` documents the format with invented
markers.

Three rules separate this from grepping for a list of strings, and they are
the reason the module exists:

- **An expired indicator is never a finding.** Packs date their own
  indicators, often in months. A scanner still matching a string a year after
  its author stopped standing behind it is reporting its own staleness as
  evidence. Matches past `valid_until` are reported as `EXPIRED`, counted
  apart, and excluded from the findings list — and from `--fail-on`.
- **A weak indicator does not alert alone.** Pack authors grade how unique
  each marker is, because a port number or an ordinary filename occurs
  innocently all the time. Those classes are promoted to a finding only when
  something else in the same scan also matched, and the promoted finding
  records which indicator corroborated it. One common marker found in forty
  files is still one marker, not forty signals.
- **A pack that is old is reported as old.** Freshness is a coverage claim,
  not a finding, so a stale pack still produces its matches and downgrades the
  assurance ledger entry to PARTIAL. "I checked" and "I checked with current
  intel" are different sentences.

## Five surfaces, each accounted for separately

**An indicator's `kind` says where to look**, and the report lists every surface with what it examined. An indicator's `kind` says
where to look, and the report lists every surface with what it examined:

| kind | what it matches |
| --- | --- |
| `file_content` | text inside the files the source walker reads |
| `file_name` | a path or filename, against **every** file in the tree — a dropped binary has no extension the content walker would open, so this surface has its own walk |
| `file_digest` | the SHA-256 of a file's contents. The one marker a rename cannot defeat, and the only surface that reads every byte of every file |
| `listening_port` | a port number a configuration file declares, compared as a number in a port-like position rather than searched for as digits |
| `container_image` | an image reference a Dockerfile or a compose/k8s manifest deploys, as opposed to one a README mentions |

The digest surface is the expensive one, and the one that earns its cost. A
content pattern can be matched on the first two megabytes and a filename needs
no read at all; a truncated hash is not a hash, so this surface hashes whole
files — including the ones the content surface is too large to read, which is
routinely where a dropped binary sits. Files above `MAX_DIGEST_BYTES` are
counted as **skipped** in the surface row rather than passed over, and so is
anything that could not be opened. An MD5 or SHA-1 value does not load: this
surface computes SHA-256, and either would sit in the indicator count having
evaluated nothing.

A surface no loaded indicator covers is reported as `NOT COVERED by these
packs` rather than left out, because an omitted row reads as a clean one. A
covered surface with nothing to examine — `0 manifest(s), 1 indicator(s)` —
is a different statement again: the first looked and found no manifests, the
second was never asked to look.

A `listening_port` indicator **cannot be graded A or B**, and a pack that
grades one that way does not load. Every port is some unrelated software's
default, so a standalone finding on a two-byte integer would be noise with a
severity attached; graded C it waits for a second marker. That is what the
extra surfaces buy: a port in a config and a filename on disk are each too
common to alert on alone, and a tool that leaves one trace in each is the
ordinary case, so corroboration is scan-wide rather than per file.

Evidence is assembled in one order on purpose — what matched verbatim, then
the rest of the line masked:

```
port 18788 in: listen_address = "***REDACTED***"
```

`redact()` hides quoted values, which is exactly the shape of a quoted path, a
quoted port mapping and a quoted image reference. Masking the whole line would
leave a line number and a row of asterisks where the marker should be.

Two things are refused outright rather than warned about, because a warning is
not enough when the failure mode is a silent clean result: a pack with no
source URL or licence does not load, and neither does a pack using an
indicator kind this version cannot evaluate. Skipping what it cannot assess
would produce a clean scan of a surface nothing ever looked at. A value that
could never match — a port outside 1–65535, an image reference with a space in
it — is refused for the same reason: it would load, count towards the
indicators the scan claims to have evaluated, and never fire.

The ledger's denominator for this class is **indicators the pack could still
vouch for**, not files — `9/10` means one indicator had expired and was
carried but not used. Which surfaces a pack covers does not change that count; the
scan's own report and the deliverable's limitations are where that is stated.

## Checking a pack: `ioc lint`

`scan ioc` refuses a pack it cannot fully evaluate, which is right — a partly
run pack produces a clean scan of a surface nothing looked at. But the refusal
arrives when you run the scan, which is the wrong moment to learn that the
pack you hand-edited last night does not load.

```bash
coldlight ioc lint artex.toml
coldlight ioc lint artex.toml --expect-sha256 06a40ba4…
```

It reports how fresh the pack is, how many indicators it can **still vouch
for** (an expired one is carried and never used), which of the five surfaces
it covers and which it leaves untouched, and how many of its indicators would
alert on their own rather than waiting for a second marker.

Two things it will not do.

**It does not reimplement the loader.** It calls `load_pack`, the same
function `scan ioc` calls, and judges freshness and expiry through the same
methods — so "lint clean" and "the scanner accepts this" cannot drift apart.
A separate validator is a second set of rules, and the one that drifts is the
one that lets something through.

**It does not verify provenance, and says so.** `--expect-sha256` confirms the
bytes are the ones you checked elsewhere, and exits **2** on a mismatch rather
than 1 — this is not the file you verified, so nothing has been established
about it. It cannot tell you a pack is genuine, because nothing in this tool
knows what genuine would look like.

## Getting a real pack: `ioc import`

Nobody hand-types a hundred indicators. Published packs ship a STIX 2.1
bundle, so that is what this reads:

```bash
coldlight ioc import artex-bundle.json --out artex.toml --json import.json
coldlight scan ioc . --pack artex.toml
```

What comes out is a pack `scan ioc` loads — and the command **loads it back
itself** before reporting success, because a generated pack the scanner
refuses is worse than an import that failed: you would keep a file that looks
like intel and find out at scan time.

What it carries, and nothing else:

| STIX pattern | becomes |
| --- | --- |
| `[file:name = '...']` | `file_name` |
| `[file:name MATCHES '...']` | `file_name` with `regex = true` |
| `[file:hashes.'SHA-256' = '...']` | `file_digest` |
| `[network-traffic:dst_port = N]` | `listening_port` |

**The refusal list is the output that matters.** A real bundle is mostly
things this tool cannot see, and the import says so, grouped and counted:

```
imported          : 5
refused           : 7

NOT imported -- this is the coverage statement for the pack:
    1  ipv4-addr is a network address: no file on disk carries it
    1  domain-name is DNS, which this tool does not read
    1  compound pattern (AND): importing one comparison from it would match
       more than the author described
    1  a sigma rule, which ColdLight does not evaluate
    1  file:hashes.md5 is an MD5 digest; the digest surface computes SHA-256
    1  user-account is an account, and ColdLight has no account surface
    1  no tier label and no confidence, so the severity a report would print
       has no basis in the bundle
```

Four of those refusals are the whole design:

- **A compound pattern is not narrowed to the half we understand.**
  `[file:name = 'x' AND file:size = 4096]` describes one file; the
  `file:name` half alone describes every file with that name. Importing it
  would hand you an indicator that looks like the author's and matches more
  than they said.
- **A rule in another language is not translated.** Bundles carry Sigma,
  Suricata and YARA patterns, and ColdLight evaluates none of them. Matching
  one string out of a correlation rule would claim coverage of the sequence.
- **An MD5 or SHA-1 is refused, not hashed anyway.** The digest surface
  computes SHA-256; either would load and never match.
- **An indicator with no tier and no confidence is refused.** Tier maps to the
  severity a report prints *and attributes to the pack author*. Inventing it
  would put our guess in their mouth.

**One default is applied rather than refused.** STIX has no field for the
uniqueness class, so an indicator that states none gets `C` — it cannot alert
alone and waits for a second marker. `A` would print standalone findings the
author never graded as distinctive, and refusing would discard most real
bundles. Every indicator that took the default says so in its `note`, which
the report prints beside the finding, and the summary counts them.

Two smaller decisions worth knowing:

- **A TLP marking is not read as a licence.** TLP:CLEAR says who may see the
  data, not the terms of reuse. Without a statement marking the import stops
  and asks for `--license`, the same way it asks for `--source` when the
  bundle carries no external reference — a pack that cannot be attributed
  does not load anyway.
- **`retrieved` is the bundle's own last-modified date**, not today, when the
  bundle is older. A pack fetched today from a year-old bundle is a year-old
  pack, and `retrieved` is what the coverage ledger reads to decide whether
  the intel is still current. It never runs ahead of the clock either, so a
  bundle stamped in the future cannot report as fresh.

`examples/ioc/example-bundle.json` is a worked bundle: five importable
indicators across three surfaces, and seven deliberately refused — one of each
class above — so the thing you can read is not only the happy path.

## In the pipeline

`scan ioc` also runs as an `assess` stage, which puts its matches in the
report beside the vulnerabilities:

```toml
[stages.ioc]
paths = ["."]
packs = ["packs/exampletool.toml"]
# NOT inherited from the code stage, unlike the AI stage's: a pattern added to
# quieten code-scan noise would also hide a planted artifact.
exclude = []
stale_after = 90
```

```
[2/3] indicators: 3 finding(s), 1 awaiting corroboration, 2 surface(s) NOT COVERED
```

What the deliverable does with them:

- They are their own category, **Known-tool indicators**, and the executive
  summary says in as many words that they are not vulnerabilities: *"these are
  the only findings in this report that may describe something that has
  already happened rather than something that could"*. The opening paragraph's
  "before the next release cycle" is the wrong clock for a marker on disk.
- A match **awaiting corroboration never becomes a finding**, and is stated in
  the limitations with its indicator id. It matched something real; a reader
  who is never told cannot go and look, and a reader who sees it in the
  findings table has been alerted over a port number.
- The remediation leads with *establish whether this belongs here*, then
  **preserve the host before cleaning it** — deleting the artifact destroys
  the evidence of how it arrived.
- **No baseline is applied to this stage**, and the summary line says so. An
  indicator match is not a backlog item to accept and carry.
- A pack whose **every** indicator has expired **fails** the stage: exit 2, the
  class marked FAILED in the ledger, and the area reported NOT ASSESSED. The
  artifact is kept, because what those indicators would have flagged is worth
  reading — it is just not a clean result.

Suppression comments (`# nosec`, `# coldlight:ignore`) are honoured by
`scan code` and deliberately ignored here. A developer may reasonably silence
a rule about code they wrote; a file being searched for an intrusion marker is,
by hypothesis, a file someone else may have written, and letting its contents
switch off its own detection would hand the suppression mechanism to whoever
planted the marker.

**What this is not.** It looks at a local filesystem: what files are there,
what is inside them, and what the configuration and manifests among them say.
It does not read logs, netflow, sign-in events or cloud audit trails, which is
where most of any real indicator pack lives — those classes are declared out of scope in the ledger,
and importing a SIEM ruleset would mean claiming coverage this tool does not
have. Absence of these markers is not absence of compromise.

