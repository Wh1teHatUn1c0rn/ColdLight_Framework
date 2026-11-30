# Changelog

All notable changes to ColdLight. Format loosely follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Security
- **The collector is hardened.** Everything in the framework that parses a file
  or makes a request was already careful: one verifying TLS context that
  nothing can switch off, every SQL value bound, no pickle, no archive
  extraction, no shell. The collector was the exception, and it is the only
  component that faces a network — so this is where the work was.

  Found by running the thing rather than reading it, each confirmed end to end
  before it was fixed:

  - **Stored XSS from the unauthenticated landing page into the operator's
    dashboard.** `GET /land?c=<img src=x onerror=…>` needs no token, and the
    label it carries became a `per_engagement` key that the dashboard
    interpolated into `innerHTML`. The operator's token sits in
    `sessionStorage` on that same origin, so the payload could read it and
    post it out — and `/land` **must** be reachable by targets for the link
    and QR vectors, so binding to loopback never protected it.

    Fixed twice over, deliberately. The dashboard now builds its DOM with
    `textContent` and coerces every number through `Number()`, which is the
    actual fix; and every response carries a **nonce-based** CSP, which is
    what catches the next one. The nonce is the point: `'unsafe-inline'`
    permits inline event handlers, so a CSP carrying it would have allowed
    exactly the `onerror=` payload it is there to stop. That meant removing
    every `onclick=` and `style="…"` from the markup, since a nonce cannot be
    carried by an attribute.
  - **The ingest token could read the results.** It is baked into the payload
    and `--stage-config` writes it onto the stick in pretty-printed JSON, so
    it belongs to anyone who picks one up — and it also opened `/api/stats`.
    There are now two tokens. `serve()` refuses to start if they match, and
    generates a dashboard token (printing it once) rather than falling back to
    the ingest one. With no dashboard token configured, `/api/stats` answers
    **503**: "no read access configured" and "read access for the target
    population" are different answers and must not share a code path.
  - **CSV formula injection.** `=cmd|' /C calc'!A1` in a hostname arrived
    unaltered in the export an operator opens in Excel. Cells that begin `=`,
    `+`, `-`, `@`, tab or CR are now prefixed with an apostrophe —
    **prefixed, never stripped**, because an export that quietly altered what
    was recorded would be a worse failure than the one it fixes. Numbers pass
    through untouched.
  - **No security headers at all.** Now `Content-Security-Policy`,
    `X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options` and
    `Cache-Control: no-store`, on JSON replies as well as HTML.
  - **The rate table was never pruned.** It is a `defaultdict` keyed on a
    network address the client influences and nothing ever removed an entry:
    2000 distinct sources left 2000 resident, so the limiter was the cheapest
    way to exhaust the server's memory. It is now capped and swept, keeping
    the key being served — whose window is legitimately empty on a first
    request, and dropping it would hand that client a fresh budget per call.
  - **`/api/stats` was neither rate-limited nor logged**, and any token was
    accepted. 200 consecutive wrong-token attempts returned 200 × 401 in
    silence. The limiter now covers it, failures are counted, and `serve()`
    rejects a token under 16 characters (`--allow-weak-token` for a lab,
    because a refusal with no way past it gets worked around with something
    worse).
  - **`log_message` returned unconditionally**, so the collector kept no
    record of anything. A framework whose whole claim is that "checked and
    clean" must never look like "nobody looked" cannot ship a server that
    discards the evidence it was attacked. 4xx and 5xx are now always logged,
    `--access-log` records the rest, and a run ends with its counters, so a
    quiet run and an attacked one no longer look alike afterwards. Logged
    values are stripped of control characters: the log is evidence, and
    evidence its subject can write is not evidence.

    Adding that log briefly broke something, which is worth recording because
    the trap is easy to walk into. `parse_request` reports a malformed request
    LINE through `send_error` — from inside itself, before it has assigned
    `path` — so a log that read `self.path` raised `AttributeError` on every
    malformed request. The client got nothing instead of a 400, and the
    operator got a traceback per attempt, which would have buried the very
    lines the log was added to surface. Caught by sending garbage at the
    socket rather than by reading the code. `command` needs no such guard —
    `parse_request` opens by setting it to `None` "in case of error on the
    first line" — and a probe proved that guard was never load-bearing, so it
    was removed instead of given a test.
  - **The retention thread swallowed every exception.** Purging could fail
    hourly for the length of an engagement while the operator believed the
    data was gone. A promise about deletion that can fail in silence is worse
    than no promise; it now counts and states each failure.
  - **Rate limiting keyed on the socket peer**, which behind the reverse proxy
    this module's own docstring recommends is the *proxy* — one bucket for the
    whole internet, so a single chatty target could starve collection for the
    campaign. `--trust-forwarded-for` keys on the last hop instead. Off by
    default, because believing the header without a proxy lets any client pick
    its own bucket: both readings are wrong by default, so the operator states
    which deployment this is.
  - **No ceiling on connections.** Thread-per-connection with no limit lets a
    client turn open sockets into server memory. Capped, and a refused
    connection is logged — a failure an operator can act on, unlike an
    out-of-memory kill mid-campaign.
  - **`--token` on the command line** is readable with `ps` by every local
    user, and the module's own example put it in shell history too.
    `--token-file`, `--admin-token-file`, `COLDLIGHT_TOKEN` and
    `COLDLIGHT_ADMIN_TOKEN` are new; the file wins, because it is the only one
    of the three that does not hand the secret to another process.

  One claim the old docstring made is worth naming, because it is the failure
  this project exists to catch: "Input validation + field length clipping
  before anything touches the DB". There was clipping and no validation — and
  the 256-character clip is what made the XSS *fit*, not what stopped it. The
  ledger would have marked that class PARTIAL. `_clip` now says in its
  docstring that bounding a length is not sanitising a value.

- **Eight `py/incomplete-url-substring-sanitization` findings cleared, by
  strengthening the assertions rather than suppressing the alerts.** All eight
  were `assert "some.host" in <haystack>`. One checked a real URL and was a
  real weakness: `"attack.mitre.org" in ref` also passes for
  `https://elsewhere.example/?see=attack.mitre.org`. The other seven checked
  rendered prose, where the query cannot tell a host from a sentence — but it
  was still pointing at something true, because `assert "example.com" in
  report` proves only that the string occurs, not that it occurs in the role
  the test is named for. Each now pins the value to its role: the selection
  field a Sigma rule matches on, the subject of a verdict, the failing
  resolver beside its error, the full URL with scheme and path. Eight
  mutation probes break those roles and each fires its test, so the new
  assertions are load-bearing and not merely longer.

### Fixed
- **The console never created the reports folder, so every scan failed the
  first time.** `--json reports/mail.json` cannot be written when `reports/`
  does not exist, and nothing was creating it -- so the whole "one reports
  folder" feature came back as a FileNotFoundError traceback and `exit 1` in
  the output pane.

  The CLI is right not to create it: you typed that path, so you know where
  it goes, and a tool asked to write one file should not go making
  directories. In a window where the folder is a setting somebody filled in
  once, that reasoning does not hold, so the console creates it before
  running any step that writes into it -- and reports the trouble as a line
  of text rather than throwing it at the event loop.

  Found by photographing the app for the user guide. An end-to-end check of
  the same chain had passed earlier because I created the folder by hand with
  mkdir before running anything, which is exactly the step a first-time user
  does not perform.

- **A test depended on the directory it was run from.** The blocker test used
  `State()`, whose `reports_dir` defaults to the RELATIVE path `reports`, so
  whether `engagement` counted as blocked depended on whether a folder of
  that name with findings in it happened to sit beside wherever pytest was
  started. Taking a screenshot of the app wrote `reports/mail.json` into the
  repository and the test began failing with no code change at all.

  Pinned to tmp_path, and checked passing both with that folder present and
  with it absent. A test whose result depends on the contents of the current
  directory fails mysteriously on somebody else's machine, and the mystery is
  the expensive part.

### Fixed
- **The console wrote `web.json` and never gave it to the report.** A web
  audit, a dependency scan, then *One report* -- and the website's findings
  were not in the document. Worse than incomplete: the report did not say the
  web surface had gone unassessed either, so it read as a finished assessment
  with a whole category silently absent. That is the failure this framework
  exists to refuse, in the deliverable.

  Measured on a real run rather than described. Rebuilding the same report
  from the same two files, with the fix:

  | | the report produced | rebuilt |
  | --- | --- | --- |
  | a Web surface section | absent | present |
  | the site that was audited | absent | present |
  | the missing-CSP finding | absent | present |
  | TLS versions that could not be tested | absent | present |
  | "read, not probed" caveat | absent | present |
  | any statement that the web surface was NOT ASSESSED | absent | n/a |

  **The comment is why nobody saw it.** `REPORT_SOURCES` left `web` out with a
  note saying so *on purpose*, because `engagement` had no `--web` flag and
  naming one that did not exist would break the assembly. That was true when
  it was written. `engagement` gained the flag two commits later and this map
  was not revisited. A bare omission would have looked like a bug; one
  documented as deliberate is what a reviewer reads and moves past.

  A test in test_gui.py had pinned the gap too, and its name ended in
  `..._cannot_be_assembled_yet`. The *yet* expired.

  So the fix is not the one line. Two hand-written lists had to agree and
  nothing made them, so the agreement is now derived from both sides: every
  file a console step writes must be passed to the report, and every flag
  named must exist on `engagement`. The second half turns the original fear --
  an assembly broken by a flag that is not there -- from a run-time failure on
  somebody's machine into a test failure in CI. Six probes, all firing.

  Found by somebody using the app, not by reading it. The scan, the audit and
  the assembly were each individually correct.

### Added
- **`web audit` reaches `assess` and the ledger.** It had its own report
  category since it was wired in, but no stage in the orchestrator and no row
  in the coverage ledger -- so `coldlight assess` could not run it, and a
  client whose website nobody looked at got a ledger that did not say so.
  That is the exact failure the ledger exists to prevent, happening in the
  ledger. There are eleven stages and eleven covered classes now.

  The stage applies **no baseline**, and its summary says so. A response
  header a third party serves today is an observation of their current
  configuration, not a backlog of ours to accept and carry.

- **Sixteen dependency lockfile formats, up from five.** Python
  (`uv.lock`, `poetry.lock`, `pdm.lock`, `Pipfile.lock`), npm (`yarn.lock` v1
  and berry, `pnpm-lock.yaml` v5 to v9), Maven (`gradle.lockfile`, `pom.xml`),
  `composer.lock`, `packages.lock.json`, `Package.resolved`. Four remain
  unparsed and still report NOT READ: `Gemfile.lock`, `bun.lockb`,
  `mix.lock`, `pubspec.lock`.

  ColdLight is a Python tool whose dependency scan could not read a modern
  Python project: a repository managed by uv or Poetry got a NOT READ line and
  a PARTIAL coverage row. The point of each parser is the denominator, not the
  findings.

  **Every name format was checked against the live OSV API rather than
  inferred**, because a wrong package name returns an empty advisory list,
  which is indistinguishable from a clean package. `SwiftURL` keys on
  `github.com/apple/swift-nio`; the same URL with its scheme, or with `.git`
  on the end, answers with nothing. Two of three plausible spellings would
  have reported every Swift dependency in an estate as carrying nothing known.

  PyPI names are PEP 503 normalised for the same reason, and
  `parse_requirements` was brought into line -- two readers of one ecosystem
  disagreeing about names is how one of them comes back clean.

  `pom.xml` **refuses a document carrying a DOCTYPE**, which stands in for
  defusedxml: that is a third-party package and the runtime is stdlib-only, so
  the attack surface is removed rather than hardened against. Every entity
  attack on `xml.etree` needs `<!ENTITY>`, and those live only inside a
  DOCTYPE. And a version inherited from a parent POM, declared in
  `<dependencyManagement>` or written as `${property}` is reported NOT
  CHECKED, because resolving it would mean fetching POMs over the network.

  `pnpm-lock.yaml` and `yarn.lock` are read **without a YAML parser**: pyyaml
  at runtime would be this project's first dependency, and "no dependencies at
  all" is why the tool can be dropped on a jump box.

- **SARIF 2.1.0 output (`--sarif`) on all six scans, and a composite GitHub
  Action.** Findings land in the Security tab, annotated on the pull request
  that introduced them, with `partialFingerprints` from the existing baseline
  so one finding stays one finding across commits.

  **The coverage statement travels with them.** SARIF carries findings and has
  no field for what nobody read, so an upload without it would hand a reader a
  clean Security tab for a scan that read one of two lockfiles. Unparsed
  manifests, unmappable components and uncovered surfaces become
  `toolExecutionNotifications`; a scan that refused to assess its target
  reports `executionSuccessful: false` with the reason. Severity provenance
  survives as a property and a tag, so a 9.0 from our rule table and a 9.0
  from NVD are not indistinguishable in somebody's dashboard.

- **The ledger can record work done outside ColdLight** (`assurance
  --evidence`, `--init-evidence`, and `[evidence]` in an assess profile), so
  it describes the engagement rather than this tool's slice of it. Four
  refusals shape the feature, because it is the one thing here that can write
  coverage no scan produced:

  1. **Attributed, never absorbed.** The status is `ELSEWHERE`, not ASSESSED,
     and the assessor is named on the row somebody skims.
  2. **The row says it was not verified.** ColdLight cannot open the other
     team's report; every rendering states that. Without it the feature is a
     laundromat. Evidence over a year old reports as past coverage.
  3. **It cannot overwrite a class ColdLight scans.** A failed dependency scan
     stays FAILED -- otherwise "a failed stage is never a clean stage" would
     have a documented bypass.
  4. **Their findings stay out of our count**, which is printed under
     "reflects ONLY the classes marked ASSESSED or PARTIAL".

- **`assurance --trend`**, coverage across several ledgers. **A class that did
  not exist is not a regression**: web surface posture arrived in this version,
  so an older ledger has no row for it, and rendering that as NOT ASSESSED
  would invent a gap in the past and present today's new class as a recovery
  from a failure nobody had. Ledgers are ordered by their own timestamp, not
  by argument order; two sharing one are refused rather than silently ordered;
  and two points are called a comparison, not a trend.

- **`coldlight ioc lint`** -- check a pack loads, and what it would and would
  not cover, before an engagement rather than during one. It calls the same
  `load_pack` the scanner calls, so "lint clean" and "the scanner accepts
  this" cannot drift apart. `--expect-sha256` confirms the bytes are the ones
  you verified and exits **2** on a mismatch: this is not the file you
  checked, so nothing has been established about it.

- **`doctor` predicts a missing tkinter.** `gui` is the first line of the
  README's quick start and the preflight said nothing about it. The check
  **imports** rather than calling `find_spec`, which is the whole point: on
  Debian and Ubuntu the Python half of tkinter ships with the stdlib while
  `_tkinter` does not, so a check written the idiomatic way passes on exactly
  the machine it exists to warn about. It does not try to open a window, and
  says so -- a preflight that can block on an X connection costs more than
  the command it precedes.

### Fixed
- **`web audit --fail-on` could silently never fire.** `meets_threshold`
  looked a finding's severity up in an upper-cased table without normalising
  it, so a finding written `"high"` would sit in the report at HIGH and clear
  a `--fail-on high` gate. Every WebFinding the module builds is uppercase
  today, which made it a convention rather than a guarantee. A gate that does
  not fire is the worst failure available here: the build goes green and
  nothing says why.

- **The yarn name split took the last `@` instead of the first.** Correct for
  `@babel/core@7.23.0` and wrong for a berry patch descriptor:
  `left-pad@patch:left-pad@1.3.0#./p.patch` split from the right yields the
  package name `left-pad@patch:left-pad`. A version never contains `@`, so
  the first one is always the separator. Found by the test for patched
  packages; every ordinary entry parsed correctly.

### Changed
- The Python lockfiles are recognised outside `MANIFESTS`, where
  `requirements*.txt` already lives. Putting all four in at one precedence
  tripped the project's own invariant -- a tie keeps both files -- and the
  test that caught it was right. But distinct precedences were not the fix:
  the precedence column "only ever orders alternative spellings of the same
  answer", and `uv.lock` does not resolve a tree more precisely than
  `poetry.lock`. Ranking them would silently drop whichever lost, which during
  a migration is as likely to be the authoritative file. Both are read, and
  `scan_components` de-duplicates the overlap.

  `yarn.lock` and `pnpm-lock.yaml` do go in that table, because outside it
  they would not supersede `package.json` -- and every pinned dependency
  would then be checked from the lockfile AND reported unchecked from
  `package.json`'s ranges.

- 2,305 tests, up from 2,154. 150 new tests and 105 mutation probes across the
  ten additions; every probe fired, and six found tests that were passing for
  the wrong reason -- among them a gradle fixture with no comment line to
  exercise the comment check, and a pnpm test that watched the output list
  while the mutation's damage landed in the skip list.

### Added
- **`engagement --web`, so a web audit reaches the report.** Findings arrive
  under a Web surface heading. What the loader is careful about is the notes:
  the three things a web audit could not determine — that it observed rather
  than tested, software whose version was not disclosed, and a Certificate
  Transparency lookup that failed — are lifted into **not assessed** rather
  than left as INFO findings among the rest. The web module goes to trouble
  to record those; dropping them here would have undone the point of
  recording them.

- **The console is written for somebody who has not read the README.** It is
  the one part of the project that has to work for a reader who will not
  learn the vocabulary first — a manager watching over a shoulder, or
  whoever runs the test next quarter. "Scaffold campaigns/<name>/campaign.toml
  from the template" told a reader who already knew exactly what they already
  knew.

  Every step now carries three separate pieces of text, because they answer
  three different questions: the button says what it does, the paragraph says
  what happens and why it matters, and a new **Where to get this** block says
  where the values in the boxes come from.

  That third one exists because of a real gap. Nothing in the window said
  where an ingest token comes from — the answer was only in a comment inside
  campaign.toml, which is not where somebody staring at an empty box is
  looking. The guide now calls the two secrets a reporting password and a
  viewing password, says which one ends up on every stick and is therefore
  public once they are out, gives the command that generates one, says to
  paste the same value into campaign.toml BEFORE the build because it is
  compiled in, and states the minimum length.

  `mail audit` is now "Can someone send fake email as you?", `web audit` is
  "How exposed is your website?", `scan deps` is "Out-of-date software with
  known problems" and the KEV catalogue is "What attackers are using right
  now". The campaign tabs are numbered 1 to 6, because they are a sequence
  and a reader should be able to tell what comes next. Labels carry no flags
  and no filenames: --stage-config is documentation for somebody who already
  knows, so the explanation moved to the guide where a sentence fits.

  Prose cannot be asserted into being clear, so the tests pin the parts that
  can be checked and that actually went wrong: every step has a guide of real
  length, the reporting-password guide names the generator command and the
  file to paste it into, no label contains a flag or a filename, and the
  campaign tabs are numbered in order. Probes confirm each of those fails when
  undone — otherwise the rewrite has nothing holding it and the next edit
  reverses it quietly.

- **`web audit`: the part of a domain that `mail audit` never looked at.**
  Response headers and cookie flags, which TLS versions are still accepted
  and what the certificate says, the HTTP-to-HTTPS redirect, security.txt,
  and every subdomain in Certificate Transparency. On the console it is a
  section of the Assessment tab.

  It observes; it does not probe. Every request is one a browser makes on an
  ordinary visit, plus one lookup in a public log — no payloads, no parameter
  fuzzing, no directory guessing, no port scanning. A finding is "this
  control is absent or weak", never "I got in".

  TWO HONESTY RULES SHAPE MOST OF THE CODE, and both have probes behind them.
  Inconclusive is not clean: a server disclosing no version cannot be
  cross-referenced against NVD, so it is reported as undetermined with the
  reason rather than passed over, because silence there reads as "no known
  vulnerabilities". And a protocol version the local OpenSSL refuses to speak
  says something about this machine, not the server, so it is recorded as
  untestable rather than refused — a claim about the wrong end of the
  connection otherwise.

  Verification is never weakened to learn more. What is wrong with a bad
  certificate is read out of the verification error rather than by
  reconnecting with checks off.

  AND A REAL BUG IT FOUND, in `coldlight_trust` rather than here. The
  protocol-version probe set `minimum_version` on the context
  `trust.ssl_context()` returns — which is memoised and shared by every
  network call ColdLight makes. One probe for TLS 1.0 pinned the whole
  process, so the Certificate Transparency lookup failed with
  TLSV1_ALERT_PROTOCOL_VERSION and so would every later NVD, OSV and MTA-STS
  call. Found by running the audit, not by reading it. The fix is
  `trust.fresh_context()` — same bundle, same verification, a different
  object — and it belongs in the trust module, because building a context in
  the caller would have given one module a trust store assembled separately
  from everyone else's, which is the exact failure that module exists to end.

  Three test gaps came out of the probes rather than out of review. A URL of
  `not a url` was accepted, because it became `https://not a url` and
  `urlsplit` reported a hostname — the fetch then failed with a message about
  the connection instead of about the input; there is a hostname guard now. A
  wildcard certificate matching two labels was untested, so loosening
  `*.example.com` to a suffix check left the suite green. And the branch
  turning "no protocols available" into "untestable" had nothing exercising
  it, because every other TLS test stubs the whole probe; two tests now drive
  `_try_version` itself.

  A web report is written to the reports folder as evidence but is not listed
  as an `engagement` source, because engagement has no `--web` input. Writing
  nothing would lose it; listing it would make the assembly fail on a flag
  that does not exist. The window says which of the two it is.

  73 tests, 13 probes.

- **One reports folder, and one report.** Each scan on the console now writes
  its findings to a predictable path — `deps.json`, `code.json`,
  `mail.json` — inside a folder set once in the window's top bar, and the
  window prints the absolute path once the file is really there. *One report*
  assembles whatever is in the folder through `engagement`, into HTML,
  Markdown or JSON. The HTML carries each finding's severity, its CWE and the
  file path it was found in.

  The folder lives in the top bar rather than on a tab because both tabs
  write into it, and a setting on one tab that changes another tab's
  behaviour is a setting nobody finds.

  It names only the reports that exist. Naming one that was never produced
  makes `engagement` fail on a missing file, which reads as the assembly
  being broken rather than as a scan not having been run yet — and that is
  the kind of error that makes somebody stop trusting a tool. The path is
  printed only after the step succeeds AND the file is on disk, for the same
  reason.

  `scan code` joined the tab for this: `engagement` takes `--vuln` and
  `--code`, and a report with only dependency findings is a thinner answer to
  "what is wrong with my project" than the tool can actually give. Lookups —
  one CVE, a product search, the KEV catalogue — write nothing, because they
  answer a question about the world rather than about your system.

  Checked end to end rather than by reading the argv: `mail audit` and
  `scan code` into a folder, then assemble. 26 findings from 2 sources into a
  37 KB HTML report, with the file paths in it.

  NOT wired in: ATT&CK. `detect map` maps what the awareness exercise does to
  techniques; it says nothing about a scanned host, and feeding it into a
  vulnerability report would imply a mapping that does not exist.

- **Every console tab scrolls, because one of them was hiding its own
  controls.** A screenshot showed the Vulnerabilities tab cut off mid-section
  — one button below the fold and two whole sections off-screen — with no
  scrollbar to suggest there was more. A tab that silently clips reads as a
  missing feature rather than as something out of view, which is the worst
  way for a window to be wrong. Every tab body is now a scrolling canvas, not
  just that one, and the window opens slightly taller with a shorter output
  pane.

- **Two more tabs on the console: assessment, and vulnerabilities.** The
  first carries `mail audit` and the authorization scope file — write a
  template, validate it, ask it about a URL. The second answers "what do I
  patch": `scan deps`, which reports the fixed versions, plus one CVE by id,
  a keyword search of NVD, and the CISA exploited-in-the-wild catalogue.
  Everything on both is read-only — public DNS, a published policy file, and
  lookups against OSV.dev, NVD and CISA — and a test asserts it.

  The grouping is now declared rather than implied by the order the view
  happens to build things in. A `Tab` names the steps that live on it, so a
  test can hold two things that otherwise rot in silence: a step with no tab
  is unreachable from the window, and a step on two tabs is two buttons
  disagreeing about which one ran.

  Three refusals exist because the tool invites the mistake. A URL pasted
  into the domain box — `mail audit` wants `example.com` and the obvious
  thing to paste is the address bar, so the refusal extracts the bare domain
  to copy back in. A scope template written over an existing file, which
  would destroy the record of who authorized what; it refuses and names the
  file rather than hiding behind a confirmation dialog. And a CVE id that is
  not one, because a typo reaches NVD as a miss and "not found" reads like
  "not vulnerable".

  A coupling went while I was in there. `sync_state` decided WHICH DATABASE
  to use by comparing the selected tab's LABEL to the string "Read results",
  so shortening the labels for eight tabs would have quietly pointed the
  report step at the serve tab's file. Report has its own field now.

  Two of my own test expectations were wrong rather than the code. A trailing
  space on a pasted CVE id is stripped and accepted, which is right —
  pasting is how an id gets into that box — so that case moved from the
  refused list to the accepted one. And the parametrised "every step
  produces a command" test needed a per-step fixture, because one State
  cannot satisfy every step: `scope_check` needs a scope file that exists
  and `scope_init` needs a name that does not. That conflict is the feature,
  so the fixture respects it instead of smoothing it over.

  100 tests on the console, 30 probes.

- **A campaign console, and a Windows executable of it.** Six tabs in the
  order the work happens — create, check, compile and stage, QR poster,
  collect, read results — reached with `coldlight gui`, or by double-clicking
  `dist/coldlight-gui.exe` after `python build_gui.py --verify`.

  It **wraps the CLI rather than reimplementing it**: every step runs the same
  entry point a terminal would call, as a child process, and prints the exact
  command first with the tokens masked. That is what keeps the authorization
  gate and the placeholder refusal in one place instead of two, and the copy
  that drifts is always the one that lets something through.
  `--allow-placeholders` is a labelled checkbox that says it skips the
  authorization check — never a default, with a test and a mutation probe
  holding it there.

  The module is in two halves and the split is what makes it testable. The
  half with the decisions in it imports no tkinter, so a runner with no
  display still exercises what a step will run, why it cannot run yet, and
  which interpreter is allowed to compile a payload. 53 tests, 16 probes.

  THE FROZEN ASYMMETRY, which is the interesting part. `coldlight build`
  compiles the payload with `[sys.executable, "-m", "PyInstaller", ...]`, and
  inside a frozen exe `sys.executable` is the exe — so that line would
  relaunch the console rather than compile anything. Every step except
  `build` therefore re-invokes the exe with `--cli`; `build` runs the
  embedded single-file bundle under an interpreter located at run time. The
  bundle already materialises the payload sources on disk when asked to
  build, which is exactly what PyInstaller needs and exactly why that code
  was there.

  That interpreter is verified rather than trusted. A candidate must print
  two markers before it is believed, because `python` on PATH can be a shim
  that prints an advert and exits 0 — exit status is not identity. The `py`
  launcher is preferred over PATH, the chosen interpreter is named in the
  window, and the console is checked for by identity so it can never be
  picked to build with itself. "No Python at all" and "a Python without
  PyInstaller" stay separate messages: different fixes, and conflating them
  sends the operator to the wrong one.

  `build_gui.py --verify` exists for a specific doubt. A windowed build has
  no console and a windowed Python on Windows can come up with `sys.stdout`
  set to None, which would break every step while the exe still launched and
  looked fine. So it runs the frozen exe with `--cli --version` through a
  pipe and fails if nothing comes back. It came back: 3/3 on PyInstaller
  6.22.3, 34 MB.

  Two tests caught things worth keeping. A probe showed my stub-rejection
  test proving nothing — it asserted only "not usable", which the PyInstaller
  check satisfies by itself, so the identity guard was unheld; it now asserts
  the message, because the real damage is telling an operator to pip install
  into something that cannot run pip. And my own docstring contained the
  literal `shell=True` while explaining why the module must never use it,
  which `CMD-SHELL-TRUE` matches on any non-comment line — docstrings
  included — so the sentence would have made this file a HIGH finding in the
  project's own CI gate.

  `coldlight_gui` has to be listed in three hand-written places: the parser,
  `pyproject.toml`'s `py-modules` and the bundle's `MODULES`. `test_cli`
  already checked the second in both directions. The bundle's was checked in
  one direction only, so a new module went missing from it silently and
  surfaced as an ImportError on whatever jump box someone copied the single
  file to — the one place it is hardest to fix. That test now runs both ways
  too.

- **The scanner can open a web page.** `.html` was not in the extensions it
  would read, so a scanner carrying four web rules could not look at a web
  page — and a file it never opens produces no findings, which on a report
  reads exactly like a file with nothing wrong with it.

  Reading it is only half. Every browser-sink rule was scoped to `.js` or to
  `JS | PY`, so an inline `<script>` would have been read and not checked:
  the same gap that hid the collector's sink, this time wearing coverage as a
  disguise. Script reaches a DOM sink three ways — the file **is**
  JavaScript, the file **hosts** it inline, or the file **emits** it as a
  string — and only the first was ever covered. The set that expresses that
  is now `CARRIES_JS` rather than `EMBEDS_JS`, because the old name was
  already slightly wrong: `.js` does not embed JavaScript, it *is*
  JavaScript. `XSS-INNERHTML`, `CODE-EVAL`, `CODE-NEW-FUNCTION` and
  `AI-OUTPUT-TO-INNERHTML` all use it.

  On a four-line page with a bad policy in a `<meta>` tag and three sinks in
  one `<script>`, the scan now reports `WEB-CSP-UNSAFE-INLINE`,
  `XSS-INNERHTML`, `CODE-NEW-FUNCTION` and `CODE-EVAL`, each at its own line.
  Before this it reported nothing, because it never opened the file.

  `CODE-EVAL` was the one I nearly missed. My own inventory of rule scopes
  printed it as `EMBEDS_JS` when it was really `PY | JS`, because the two
  sets were *equal* at the time and the lookup checked the alias first. It
  surfaced only because the page I scanned had an `eval` in it and no finding
  came back. An alias is invisible while it is still equal to the thing it
  aliases.

  `WEB-NO-CSP` has a limit on markup worth stating rather than discovering
  later: the same-line Content-Type requirement that keeps it off prose and
  off API specs also means a modern page — which declares a charset and
  nothing else — stays quiet even with no policy at all. Triggering on
  `<!doctype html>` instead would flag every fragment, partial and email
  template in a repository, and an email cannot carry a CSP at all. That is
  the rule that gets switched off within a day and then protects nothing,
  which is the same reasoning the CI rules use to exclude a decode flag.

  `awareness_message.html` — the page a target sees after a run, shipped
  inside the payload — is now asserted clean, which was not a statement this
  scanner could make about any HTML file before.

- **The scanner learnt the three bug classes the collector audit turned up**,
  so a reintroduction fails the build instead of waiting for somebody to read
  the file again. `WEB-CSP-UNSAFE-INLINE` on a directive granting
  `'unsafe-inline'` or `'unsafe-eval'`; `WEB-NO-CSP` on a file that serves
  `text/html` and sets no policy anywhere in it; `DATA-CSV-FORMULA` on a CSV
  writer with no sign of formula-lead neutralisation.

  Two of those are **absences, and a line-based engine cannot see an
  absence** — a header that is not sent has no line to point at. So there is
  now a `FileRule`: a `trigger` paired with the `absolves` that excuses it,
  reported only when the first appears and the second does not, anywhere in
  the same file. Both halves are judged over the same filtered lines a line
  rule sees, which settles the thing that matters — **a comment claiming the
  bug is handled does not absolve the file.** Otherwise the cheapest way to
  clear the finding would be to write a line saying it was fixed and change
  nothing, which is the shape of the problem this whole audit was about.

  Their failure mode is the reverse of a line rule's: the mitigation may
  genuinely live in another module, where this check cannot see it. So both
  are MEDIUM, both titles say the control is not *in sight* rather than that
  the bug is present, and `# nosec` on the trigger line is documented as the
  way out — and tested, because a remediation that names an escape hatch has
  to have one.

  `WEB-CSP-UNSAFE-INLINE` requires the directive name on the same line as the
  keyword, and that is what keeps it off prose: `coldlight_collector` carries
  three lines explaining why it does *not* use `'unsafe-inline'`, and firing
  on them would repeat the mistake the CodeQL work had just finished removing
  — a string occurring somewhere in the text is not the same as it occurring
  in the role that matters. The blind spot bought with that is a policy
  concatenated across source lines, directive on one and keyword on the next.

  Two catalogue entries behind them, CWE-693 and CWE-1236, because a rule
  citing a CWE the catalogue has never heard of still produces findings — with
  no description and no mitigations behind them. A probe removes each entry
  and the rule-table test fails, so extending that invariant to the file
  rules is load-bearing rather than decorative.

  My first version of the CSP rule missed the commonest broken policy there
  is. `[^;'"\n]*` excluded quotes, so the match could not get past an earlier
  keyword and `script-src 'self' 'unsafe-inline'` went unreported — and every
  real directive has other tokens before the unsafe one, so the rule as
  written would have fired on almost nothing. The bound actually wanted is
  the directive, which ends at a semicolon. Caught by one of my own tests,
  not by reading it back.
- **Seven purple-team analyses over the recorded outcomes.** Closing the
  detection loop made outcomes readable; this is what reading them is for.
  Every figure carries the denominator it was computed over, and one that
  cannot be computed honestly is absent rather than estimated — a detection
  metric with a flattering denominator survives into a slide whether or not
  it was ever true.

  ```bash
  coldlight detect predict  --json predictions.json      # before the exercise
  coldlight detect outcomes detection.json --db hits.db \
      --predictions predictions.json --no-worse-than last-quarter.json
  coldlight detect navigator --out measured.json --outcomes detection.json
  ```
  - **Predicted against measured.** `detect predict` writes a sheet the blue
    team fills in *before* the exercise, using the same three words an
    outcome uses — because a prediction is an outcome stated early, and two
    scales would need a mapping between them. The delta is classified **per
    hit, not averaged**: a vector predicted `alerted` whose hits came back
    two alerted and two blind is not half an alert. A sheet dated after the
    hits it predicts is called out, because a prediction recorded after the
    results is not a prediction — reported rather than refused, since the
    clock may simply be wrong.
  - **Detection decay.** `--no-worse-than` compares this exercise against an
    earlier one per vector and exits 1 when detection fell. Two signals,
    because they survive different sample sizes: the **best outcome
    achieved** (robust at four hits, which is what a real engagement has)
    and the **alert rate** (only above a five-hit floor, because comparing
    one-in-three to one-in-four is comparing noise). Shares, never counts —
    an exercise with twice the hits and twice the alerts has not got worse,
    and a gate that says otherwise gets switched off.
  - **Inert rules: which of our own deliverables cannot fire.** Each Sigma
    rule now declares the telemetry it needs, and one of the four shipped
    rules requires a source Windows ships *off*. Presumed and demonstrated
    are kept apart: presumed means the source is off by default, demonstrated
    means every answered hit on that vector came back with no telemetry at
    all. The demonstrated case deliberately does **not** name which source
    was missing — a `no_telemetry` answer says the chain produced nothing, it
    does not say which link broke. The dependency is *declared* on the rule
    rather than derived, because Sigma's `logsource` taxonomy and the prose
    in `DataSource.source` have no mapping between them and guessing one
    would be exactly the inference this project refuses; a test fails if a
    declared name resolves to nothing.
  - **A negative control for the measurement itself.** An exercise that
    detected nothing is ambiguous — a blind blue team, an exercise that never
    ran, or telemetry that never reached the SIEM are three findings with
    three different owners. ColdLight executes nothing extra for this: each
    vector names the source that *must* see a hit on a managed host, and if
    even that saw nothing the finding is instrumentation rather than
    detection. **Not every vector has one.** A link or a QR code can be
    opened on a personal phone over cellular, where no corporate telemetry
    exists by construction, so those vectors get no control and say so —
    which is what the QR vector's own gap text has always warned.
  - **Measured time to alert.** Computable only for rows answered `alerted`
    *and* carrying an `alerted_at`, so the denominator is "of the hits we
    detected and timed" — never "of all hits". That distinction is the whole
    value of the number: an MTTD over a set that excludes everything
    undetected is the figure every vendor quotes. An alert timestamped before
    its hit is reported, not clamped, because silently treating it as zero
    would launder a broken clock into a flattering number.
  - **Logged but never alerted → the rule that would have caught it.**
    Grouped per vector rather than per hit, and rules known to need telemetry
    that is off are listed separately from the ones to deploy: telling
    somebody to deploy a rule that cannot fire is worse advice than saying
    nothing.
  - **Shift coverage.** A different *kind* of finding — when misses cluster
    out of hours the gap is a rota, not a rule, and no amount of detection
    engineering fixes it. Reported only when both buckets clear the sample
    floor, and the hours counted are stated rather than implied.
  - **An ATT&CK layer of what was CAUGHT.** `detect navigator --outcomes`
    scores each technique by the share of answered hits that alerted, with
    techniques nobody recorded an outcome for painted **off the gradient in
    grey** — scoring them 0 would put "nobody checked" at the same place as
    "nobody caught it". The existing exercise layer is unchanged: it is
    titled "awareness-test coverage", says "Techniques exercised", and its
    `score: 100` is a claim about this tool, not about anyone's detection.
    One sentence was added to its description so the two cannot be confused.
- **A vector could not be stated when ingesting hits.** `ingest_jsonl`
  recorded every hit as `usb` and `report --ingest` had no flag to say
  otherwise, so a link or QR campaign ingested offline came out as a USB
  campaign — and with it every per-vector figure above. `--vector` is new;
  the default is unchanged, because that path exists for logs collected off
  the sticks. The vector stays the *caller's* to state: a payload has no idea
  whether it was reached from a stick, a link or a printed code, and a field
  it filled in itself would be a guess.
- **The detection class can be assessed at all.** `coldlight_detect` was
  write-only: it had no `load`, `read` or `parse` function of any kind, so
  `detect validate` emitted a worksheet for a human and nothing could read an
  answer back. The ledger's detection row was appended **unconditionally** as
  NOT ASSESSED without opening a file — the same defect as the hard-coded
  ASSESSED the dependency row carried, pointing the other way. A class no
  evidence can move is not a cautious class, it is an unfalsifiable one, and
  for the module whose entire purpose is answering *"would we have noticed?"*
  that was the worst place in the tool for it to be.

  ```bash
  coldlight detect validate --db hits.db --out worksheet.md \
                            --json detection.json   # the sheet to fill in
  coldlight detect outcomes detection.json --db hits.db
  ```

  The row now reaches every status it should: NOT ASSESSED with no sheet,
  NOT ASSESSED with an unanswered one, PARTIAL part-way through, ASSESSED
  when every row is answered, FAILED when the sheet cannot be read.
  - **The three outcomes are the worksheet's own**, not a new vocabulary —
    *alerted / logged, not alerted / no telemetry* is what it has always
    asked for. So is the rule for what counts as a finding, which its
    closing line already stated: *"Every row that is not 'alerted' is a
    detection-engineering backlog item."* For every other class a finding is
    something wrong with the thing assessed; for this one it is something
    wrong with the watching.
  - **Unanswered is not an answer.** A sheet nobody filled in is the file
    most likely to exist, because generating it is the easy half — so an
    all-unanswered sheet keeps the class NOT ASSESSED, with the hit count as
    its denominator. Counting it would make the row mean "somebody ran a
    command" rather than "somebody looked".
  - **An outcome this version does not recognise raises.** Both ways of being
    lenient are wrong: reading `"detected"` as *alerted* invents coverage
    nobody demonstrated, and reading it as unanswered discards work somebody
    did. Spelling is forgiven (case, spaces, hyphens); meaning is not
    guessed, and the error names the three words accepted.
  - **Keyed on `run_id`**, already the hits table's PRIMARY KEY and already
    how hits are de-duplicated, so a recorded answer survives new hits
    arriving, the export being re-ordered and the sheet being regenerated.
  - **The sheet is separate from the markdown worksheet on purpose.**
    Parsing a markdown file a human has edited freely is the fragile path,
    and a mis-parse here would either invent detection coverage or throw away
    real work. The structure is generated; a human only ever fills in values.
  - **`detect outcomes --db` cross-checks** against the hits database and
    reports answers for a `run_id` that is not among the hits, and hits with
    no row at all. The ledger deliberately does **not** attempt this: it has
    no hits database, and a first draft that conditioned on those counts was
    conditioning on numbers that were always zero — a guard that guarded
    nothing, which a mutation probe caught by breaking it without a single
    test noticing.
  - `--fail-on-miss` exits 1 on a recorded miss only. An unanswered sheet is
    an absence of evidence, not the blue team failing, and the ledger is
    where that absence belongs.
- **`npm-shrinkwrap.json` is read, and the precedence column finally does
  its job.** The 443-entry shrinkwrap that the coverage fix taught the
  scanner to *report* is now parsed: 442 packages where the `package.json`
  beside it gave twelve, because a `package.json` names direct dependencies
  at approximate versions while the lockfile beside it resolves the whole
  transitive tree at exact ones. `parse_package_lock` needed no change —
  npm's documentation states the two formats are identical, and the real
  443-entry file parses with zero skips. The 443rd entry is the repository
  root, which is not a dependency.
  - **The precedence `int` in `MANIFESTS` was dead data.** It was declared
    with the table and read nowhere: `_manifest_for` unpacked it as `_` and
    dropped it. The actual rule was one hardcoded line discarding a
    `package.json` whenever a `package-lock.json` sat beside it. That makes
    three pieces of declared-and-never-read machinery in this codebase after
    `unpinned_skipped` and `_STATUS_RANK`, and it is fixed the same way as
    the last one: use what is already declared rather than add a second
    mechanism beside it. Adding a format to the table now changes the
    behaviour on its own, and a test fails if the rule names a filename.
  - **npm's rule, verified against npm's documentation rather than
    remembered:** *"If both `package-lock.json` and `npm-shrinkwrap.json`
    are present in a package root, `npm-shrinkwrap.json` will be preferred
    over the `package-lock.json` file."* So shrinkwrap outranks the
    lockfile, which outranks `package.json`.
  - **Precedence is grouped by ecosystem, not taken globally** — the case the
    hardcoded line never had to consider. `go.mod` sits at precedence 2 and a
    `package.json` at 1, so a single global maximum would read the `go.mod`
    in a polyglot folder and silently drop the `package.json`. Precedence
    only ever orders alternative spellings of the *same* answer.
  - **`requirements*.txt` is deliberately outside this.** Two requirements
    files are *additive*, not alternatives, so suppressing one would lose
    real dependencies rather than duplicates. Nothing outside `MANIFESTS` is
    a candidate for suppression, which also means a `package.json` beside a
    `yarn.lock` is still read: the lockfile reports itself unread, and
    dropping the one readable file because an unreadable one outranks it in
    principle would discard the only dependency data there is.
  - **A superseded file is dropped silently and is *not* reported as NOT
    READ.** It was not skipped for want of a parser — a file resolving the
    same tree more precisely was read in its place, so nothing was lost. The
    two mechanisms are different sentences and the code says so.
  - No two formats in one ecosystem may share a precedence, because a tie
    would read both files and count every package in them twice. A test
    asserts it over the table.
- **The assurance ledger has a time axis: `assurance --no-worse-than`.** The
  ledger could say whether a run was complete and never whether a run was
  *weaker than the last one* — which is the question that catches rot. A
  class falling from ASSESSED to PARTIAL because somebody added a
  `pnpm-lock.yaml`, narrowed a scope file or let a credential expire reads as
  an ordinary PARTIAL row to every reader who did not memorise last month's
  report. `--require-complete` could not see it, because the run is complete;
  it is just worse.

  ```bash
  coldlight assurance assessment/ --json ledger.json          # keep this month's
  coldlight assurance assessment/ --no-worse-than ledger.json # exit 1 if weaker
  ```

  `_STATUS_RANK` had been declared in the module since it was written and
  read exactly nowhere — the ordering a comparison needs, anticipated and
  never built. It is what grades the statuses now, rather than a second copy
  of the same idea.
  - **Degradation is two things, and they read differently.** A status that
    fell (ASSESSED to PARTIAL), and a status that *held* while the share of
    units checked fell underneath it — PARTIAL at 12/20 and PARTIAL at 12/30
    are the same row and the same work covering less of a bigger surface.
  - **The share is compared, never the raw checked count.** The raw count
    moves for innocent reasons in both directions: dropping five
    dependencies lowers it, and a repository that doubled in size raises it
    while coverage halves. Three of the eight cases in the test table exist
    only to assert the gate stays *quiet* — on a surface that grew with
    coverage held, on dependencies removed, on `1/2` against `2/4`. A gate
    that goes red when a repository grows is a gate somebody switches off,
    and a switched-off gate catches nothing.
  - **One new unknown is a regression at any scale.** 12/20 to 12/21 fails.
    The epsilon in the comparison is there for float representation only, not
    as a "small enough to ignore" threshold: deciding which unknowns are too
    small to mention is the reasoning this ledger exists to refuse.
  - **A comparison that compared nothing can never read as a pass.** The
    quiet failure: a `deps.json` passed by mistake parses as JSON, offers no
    classes to compare, and would have reported no regressions about a file
    that never held a ledger. The earlier file is validated on the `tool`
    field it carries, zero comparable classes raises, and every rendering
    quotes the number of classes it actually compared — *"No class is weaker
    than it was, across the 17 compared."* A clean verdict over an unstated
    denominator is the shape of claim this module exists to refuse, and a
    comparison is not exempt from the rule it enforces on everything else.
  - **Both directions of asymmetry are reported.** A class present now and
    absent then, and a class present then with no row at all now. The second
    is the dangerous one — such a row does not go red, the table simply gets
    shorter — and the first draft of the comparison dropped it with no
    `else`, the same shape as the bug the previous release fixed. Both report
    as *uncomparable* rather than as regressions, because a class may have
    been renamed or merged by a tool upgrade and a gate that fails on
    upgrading is one that gets switched off; the wording carries the loss
    instead, and such classes are named as "neither held nor improved".
  - **Exit 2 is kept distinct from exit 1.** A comparison that could not run
    is a different answer from one that ran and found a regression.
    Collapsing them would let a CI job that lost its baseline read as a job
    that found rot — or the reverse, the first time somebody adds a retry.
  - **Both gates evaluate and both print.** `--require-complete` and
    `--no-worse-than` together report two sentences, not one: returning on
    the first would let an incompleteness hide a regression.
  - Deliberately **not** about findings. Whether a new CVE appeared is
    `coldlight baseline`'s question and it already answers it. This compares
    only what was *looked at*. Two surfaces answering one question by
    different means is how a report ends up contradicting itself.
- **Every advisory in a report is one click from the database record it came
  from.** Grouped dependency findings used to render as a list of strings with
  the reference discarded: a real scan of a Next.js project put 29 of its 33
  advisories in front of the reader with no link and no indication of which
  component each was about. They are now a table — advisory, what the
  advisory says, installed version, fixed in — linked in both the HTML and
  Markdown reports and carried in full in the JSON.
  - The **"what the advisory says"** column is the database's own sentence,
    quoted rather than parsed. It is the closest thing to "which part of the
    component is affected" that any feed actually states: *in Middleware*,
    *in the Image Optimization API*, *in rewrites*. Deriving a URL path from
    it would be ColdLight asserting framework knowledge no advisory stated,
    and a wrong path in a report is worse than no path.
  - **References keep the kind the intel layer gave them.**
    `coldlight_vulnintel` already separates an advisory the database stated
    from a commit URL this tool recognised, and the report flattened all of
    it into four unlabelled links. A patch link now reads *"Patch (inferred
    from the URL)"*, because presenting it as a fix would promote an
    inference into a statement.
  - **An advisory with no advisory page links the OSV record instead.**
    Measured on that same scan: 11 of 33 advisories name only commits, pull
    requests and mirrors, so a third of the rows would have sent the reader
    to a patch rather than to the finding. The fallback is the record the scan
    actually read, labelled *"OSV record"* and never *"Advisory"* — it is the
    database entry, not the vendor's page.
- **A finding's own advisory page is recognised even when the database never
  typed it as one.** GHSA records in OSV label every reference `WEB` or
  `PACKAGE` and never `ADVISORY`, so on that same Next.js scan 11 of 33
  findings listed their own GitHub security advisory among the unlabelled
  links — the report showed it as *"Reference"* and sorted commit URLs above
  it. `coldlight_vulnintel` now recognises GitHub's two advisory URL shapes
  and emits a new `advisory_likely` kind, which the report prints as
  *"Advisory (inferred from the URL)"*. Measured on that scan: all 11 gain an
  advisory link, and every one of the 33 findings now leads with an advisory
  rather than a patch.
  - **The URL shape alone is not enough.** The page must also name the
    finding — its identifier or one of its aliases. On the same scan 5
    advisory-shaped URLs belong to *other projects* (a `next` finding
    referencing libheif's advisory), and labelling one of those *"Advisory"*
    would have sent the reader to a different component's write-up. The gate
    also refuses the shapes that merely cite an id: a mirror, an NVD record,
    an issue.
  - **It is reported as an inference, not as a statement**, exactly like
    `patch_likely`. The database did not say this page is the advisory; this
    tool read its URL. Printing it as a plain *"Advisory"* would promote a
    recognition into a claim the feed never made.
  - **A recognised advisory suppresses the OSV-record fallback.** That
    fallback exists because a third of findings named no advisory page at
    all; once one is recognised its premise is gone, and the record beside it
    would be a second-best link nobody needs. The fallback stays for findings
    that genuinely have neither.

### Changed
- **The README is a landing page again, and the reference material moved to
  `docs/`.** It had grown to 2,308 lines, which is where documentation goes to
  drift: it stated the test count in two different places, as 1,548 and as
  1,881, and the real number was 2,154. Neither figure was close, both read
  perfectly well, and nothing in the build would ever have caught either.

  Length was the cause rather than carelessness. A page nobody re-reads end to
  end cannot be kept true by intention, so the landing page is now 323 lines --
  what the tool is, the guardrails, installing, every command in one table, and
  the four honesty rules -- and the detail lives in fifteen files under `docs/`,
  one per area, each short enough that a reader will notice when it is wrong.

  The prose was carried across by line range rather than retyped, so no
  paragraph was quietly paraphrased into something slightly different. Of the
  old file's substantive lines, 29 do not appear in the new set, and all 29 are
  either a heading that changed level or one of the facts listed below.

  Every claim was checked against the code rather than read for plausibility.
  All 89 command lines the old README showed were parsed with the real argparse
  parser; counts were read off the modules; the bundle numbers came from a real
  `build_bundle.py --verify` run.

  What was actually wrong:

  - the test count, twice (1,548 and 1,881 -> **2,154**)
  - "`ci.yml` has three jobs", above a table listing four (it defines four,
    which fan out to nine runs)
  - the bundle: `~360 KiB` -> **468 KiB**, `29 module(s)` -> **31**, and a
    verify transcript reading `1506 passed, 42 skipped` -> **2111 passed, 43
    skipped**
  - **the console's two assessment tabs**, still documented as *Assessment* and
    *Vulnerabilities* after they were renamed to *Exposure* and *Known
    problems*. The one error that would actually have cost a user time: it told
    them to look for tabs that no longer exist under those labels.
  - "Six modules produce findings" -> **eight**
  - `coldlight_safelist.py`, which the README never mentioned at all
  - `scan ioc . --stale-after 30`, shown as a worked example although the
    parser rejects it: `--pack` is required

  Several numbers that looked like obvious candidates were correct and were left
  alone -- six canary probes, 37 DKIM selectors, 20 AI rules, ten assurance
  classes with seven outside the tool. One of those was briefly "corrected" in
  the wrong direction because the audit script measured the length of the string
  `"external"` and reported eight classes; the README's seven was right.

  Two code comments pointed at README sections that no longer exist there
  (`coldlight.py` said *see README ("Installing")*) and now name the file the
  content moved to.

  Known gap, documented rather than papered over: **`web audit` has no row in
  the assurance ledger.** Its findings reach the deliverable under *Web
  surface*, but the ledger's ten classes do not include web posture, so a run
  that audited a site shows nothing for it in the one artifact whose job is to
  say what was examined.

- A grouped finding's per-advisory detail moved from `evidence` to a new
  `rows` field, which the renderers draw as a table. The table is capped at 40
  rows and says so when it truncates (`the first 40 of 60`), because a cap
  that silently showed part of a set as though it were all of it is the same
  failure as a scan that omits what it skipped. The JSON always carries every
  row.

### Fixed
- **`XSS-INNERHTML` existed, was correct, and could not see the only DOM sink
  this project ships.** The scope was `extensions=JS` — and ColdLight's
  JavaScript lives inside a Python string, because the collector renders its
  own dashboard. That is why the stored XSS in that dashboard survived a
  clean `scan code`. Proven rather than argued: the pre-fix file scanned as
  `.py` produced zero findings, and the same bytes saved with a `.js` suffix
  produced `XSS-INNERHTML`. A scoping bug, not a missing rule.

  Sink rules for browser APIs now apply to the languages that *emit* those
  APIs as well as the ones that run them — in `coldlight_aisec` too, where
  `AI-OUTPUT-TO-INNERHTML` had the identical pattern and the identical scope.
  Leaving one of the two innerHTML rules blind to Python would have been
  worse than either consistent state.

  Two existing tests asserted the old behaviour, and how they changed is the
  point. Both were demonstrating language scoping — a real feature, worth a
  test — using the one rule where the scoping was wrong. So the scoping proof
  is kept and moved onto `CODE-NEW-FUNCTION`, where `new Function(src)` in a
  `.py` file genuinely compiles nothing, and the innerHTML assertions are
  inverted with the reason written into them. (That example outgrew itself
  almost at once — see the HTML entry above. A Python file emitting script
  compiles a string just as surely as a `.js` file does, so the rule was
  widened and the scoping proof moved again, to `CMD-NODE-EXEC`.)

  Two smaller things fixed while widening it: `\s*=` also matched `==`, so
  reading the property was reported as writing to it, and
  `insertAdjacentHTML` is the same sink and was not covered.
- `Finding.labelled_references` carried a trailing catch-all loop that could
  never run: the main loop already defaults an unclassified URL to `other`,
  which is itself one of the kinds it iterates. Found by a mutation probe that
  proved nothing when the loop was deleted. Removed, with the default
  documented as the mechanism that keeps those links.
- **The dependency scan could report coverage it did not have.** On a real
  Next.js repository it claimed 12 packages checked and *0 not checked* —
  the one figure in the report that is about its own blind spots, produced
  without looking. Three defects compounded into it, and each alone was
  enough:
  - `discover_manifests` dropped every file it had no parser for, with no
    `else` and no trace. The 211 KB `npm-shrinkwrap.json` beside that
    `package.json` holds 443 resolved packages and left no mark in the
    report.
  - `parse_package_json` dropped every spec with no comparable release
    behind it. Eight of the twenty declared dependencies were bare majors
    (`^18`, `^20`, `^5`), and all eight vanished silently — which is the
    whole of the 20-to-12 gap. The same was true of a range in a
    `requirements.txt`, a `"link": true` entry in a lockfile, and a `go.mod`
    require with no version.
  - The `dependencies` branch of the ledger hard-coded `ASSESSED` and set
    its total to the checked count. It never read `not_checked`, so no
    number the scan could have produced would have changed the verdict. The
    `sbom` branch fifteen lines below did it correctly: the same logic,
    written twice and applied once.

  Every parser now reports what it could not use, a dependency file in a
  format with no parser reports itself as NOT READ, and both surfaces read
  their completeness through one shared function rather than two copies of
  the same idea. The scan above now reads *12 of 20 checked, PARTIAL*, names
  the unread lockfile, and says why. The point is wider than one lockfile:
  every format ColdLight does not support now declares itself, which is also
  what makes declining to write a fragile parser for it an honest answer
  rather than a silent one.
  - **Files are counted as files and components as components.** An unread
    lockfile stays out of the `N of M components` ratio and goes in the
    reason instead, because how many packages it holds is unknown until
    something parses it — which is the gap itself. Folding a file count into
    a component count would have made the ratio false in a new way while
    fixing the old one.
  - **Unknown components are de-duplicated the way checked ones are**, so
    one unpinned `react` across ten `package.json` files is one unknown, not
    ten. They are deliberately *not* cross-checked against the packages that
    were checked: a component pinned in one folder and left as a range in
    another is still unchecked at whatever the second folder resolves to.
- **The indicator-pack tests dated their fixtures on the wrong clock.** The
  helper built dates with `date.today()` — local time — while `coldlight_ioc`
  dates everything in UTC. On a machine east of UTC, in the window between
  local midnight and UTC midnight, local *yesterday* is the scanner's today,
  so a pack the expiry tests meant to have expired was still valid and four
  tests failed. The suite was green when written and red the following night.
  The helper now reads the module's own clock, which cannot drift from it, and
  a test pins that. The CI runners are UTC, where both clocks agree, so
  nothing upstream of a developer's machine could have caught this.

### Not yet
- **A stated advisory that is a database record still outranks the vendor's
  own page.** Where a feed types NVD's `/vuln/detail/CVE-…` page `ADVISORY`,
  that page leads and the vendor's GitHub advisory follows it as the
  inference — visible on 22 of the 33 findings measured. Ordering by *what a
  page is* rather than *who classified it* would fix the sequence, and would
  also mean the report second-guessing its sources. Both links are present
  and correctly labelled, so this is a question of sequence, not accuracy,
  and it is left until there is a reason to prefer one principle over the
  other.
- **Only GitHub's advisory URL shapes are recognised.**
  `/security/advisories/` and `github.com/advisories/` are what the measured
  data contains. Vendor bulletin paths vary too much to pattern-match without
  evidence, and a wrongly labelled advisory is worse than an unlabelled
  reference.
- **Fifteen dependency formats are declared but not parsed.**
  `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `Gemfile.lock`, `pom.xml`
  and the rest now say they were not read; nothing reads them. Unlike
  `npm-shrinkwrap.json`, none of these shares a format with something
  already parsed, so each needs a parser written against a specification
  this project does not control — `yarn.lock` and `pnpm-lock.yaml` are
  bespoke YAML-ish dialects, and the runtime is stdlib-only by design.
  Declaring them unread is the honest answer until one is worth that.
- **The lists hold only files whose sole purpose is declaring
  dependencies.** `pyproject.toml`, `Cargo.toml` and `build.gradle` are left
  off deliberately: they frequently carry nothing but build or tool
  configuration, and a NOT READ line for a file with no dependencies in it
  would spend the one warning a reader is meant to trust.

## [1.5.0] — 2026-11-19

### Added
- **`coldlight scan ioc`** and **`coldlight_ioc.py`** — scanning a tree for the
  host-observable markers in a published indicator pack. Three properties
  separate it from grepping a list of strings, and they are the reason it is a
  module rather than a shell loop:
  - **An expired indicator is never a finding.** Packs date their own
    indicators, often in months. Matches past `valid_until` are reported as
    `EXPIRED`, counted apart, excluded from the findings list, and unable to
    fail a `--fail-on` gate. A scanner still matching a string a year after
    its author stopped standing behind it reports its own staleness as
    evidence.
  - **A weak indicator does not alert alone.** Pack authors grade how unique
    each marker is; the common classes are promoted only when something else
    in the same scan also matched, and the promoted finding records which
    indicator corroborated it. One common marker in forty files is still one
    marker — repetition is not corroboration, and an expired indicator cannot
    serve as the second signal.
  - **A stale pack is reported as stale.** Freshness is a coverage claim, not
    a finding, so a pack not refreshed inside the window still produces its
    matches and downgrades the ledger entry to PARTIAL.
- Two load-time refusals, because a warning is not enough when the failure
  mode is a silent clean result: a pack with no source URL or licence does not
  load, and neither does a pack using an indicator kind this version cannot
  evaluate. Skipping an unevaluable class would report a clean scan of a
  surface nothing ever looked at. `KINDS` and `HANDLERS` are held together by
  a structural test so the two cannot drift.
- Ledger class **"Known-tool indicators on disk"**, whose denominator is
  indicators the pack could still vouch for rather than files scanned: `9/10`
  means one indicator had expired and was carried but not used.
- Severity provenance `indicator-pack`, distinct from `coldlight-judgement`
  because the grade is the pack author's, not ours. Deliberately not in
  `MEASURED_SOURCES`: a third party's opinion must not be reported with the
  authority of a CVSS score.
- `examples/ioc/example-pack.toml` documents the format with invented markers.
  Published packs are not vendored — they carry their own licences and expire
  on their authors' schedules, so `--pack` points at a copy you fetched and
  verified.
- A CI step that plants the example pack's lapsed marker in a file and asserts
  it comes back `EXPIRED` with zero findings, end to end through the CLI.
- **Three more indicator surfaces**, bringing `scan ioc` to four:
  - `file_name` — a path or filename, matched against **every** file in the
    tree rather than the ones the source walker opens. A dropped binary has no
    extension that walker would read, so reusing it here would have meant
    reporting no dropped artifact after looking in none of the places one
    lands. Absolute-path indicators work against a relative walk, which is how
    published packs actually write these markers.
  - `listening_port` — a port a configuration file declares, compared as a
    number in a port-like position. A port inside a longer number, or beside a
    key that merely contains the word (`support`, `transport`), is not a
    declaration; nor are the octets of `127.0.0.1:8080`.
  - `container_image` — an image reference a Dockerfile or compose/k8s
    manifest deploys, which is the point of the surface: a registry named in a
    README is prose, not a deployment.
- **Per-surface accounting in the report and the JSON.** A surface no loaded
  indicator covers is reported as `NOT COVERED by these packs`, and one that
  was covered but had nothing to examine reports `0 manifest(s), 1
  indicator(s)`. Those are three different statements and used to be one
  silence. `KIND_SURFACE` is held to `KINDS` by the same structural test that
  holds `HANDLERS` to it.
- A `listening_port` indicator cannot be graded A or B, and a pack that grades
  one that way does not load. Every port is some unrelated software's default,
  so a standalone finding on a two-byte integer would be noise with a severity
  attached. Refused rather than silently downgraded: rewriting a pack author's
  grade would make the report disagree with the pack it cites. `regex` and
  `ignore_case` are refused on that kind too, because an option that silently
  does nothing is worse than one that is rejected.
- Load-time refusal of values that could never match — a port outside
  1–65535, an image reference containing whitespace. Such an indicator loads,
  counts towards the indicators the scan claims to have evaluated, and never
  fires, which inflates the denominator the ledger reports.
- A CI step asserting the corroboration rule across surfaces: a Class C port
  alone stays out of the findings, and is promoted once a second marker
  appears on another surface.
- **Five rules for what a pipeline and a manifest declare**, in
  `scan code`. The scanner has always read `.yml` and `.yaml`, but not one of
  its rules looked at what those files declare:
  - `CI-SECRET-ENCODED` (HIGH, CWE-532) — a build step piping a secret through
    `base64`, `gzip`, `xxd`, `rev` or `openssl enc`. A CI platform masks a
    secret by matching its literal value in the output, so an encoded copy
    prints in full.
  - `CI-ENV-DUMP` (MEDIUM, CWE-532) — `env` or `printenv` piped into one of
    those, which prints every secret injected into the job at once.
  - `CONTAINER-PRIVILEGED` (HIGH, CWE-250) and `CONTAINER-RUNTIME-SOCKET`
    (HIGH, CWE-250) — a privileged container, and the container runtime's
    socket mounted into a workload, which is root on the node.
  - `CONTAINER-HOST-MOUNT` (MEDIUM, CWE-668) — a `hostPath:` key, or a compose
    volume whose host side is a sensitive root. This is how a container reads
    the node's credentials.
  - **A decode flag excludes the line**, and that exclusion is the difference
    between a rule people keep and one they switch off: `base64 -d` pulls a
    stored binary secret INTO a job, which is the ordinary way to carry a GPG
    key, and is the opposite of hiding one on the way out.
  - Scoped to config and shell files on purpose. A Python script declaring a
    privileged container matches the same text and is not reported: the fix
    for a manifest is a manifest change, and these rules point at the file a
    reviewer edits.
  - Both behaviours came from a recent published intrusion, and are
    implemented as generic rules rather than indicators so that they never
    expire and need no intel feed.
- **`coldlight ioc import`** and **`coldlight_stix.py`** — a published STIX
  2.1 bundle becomes an indicator pack, because nobody hand-types a hundred
  indicators. `file:name`, `file:name MATCHES`, `file:hashes.'SHA-256'` and
  `network-traffic:dst_port` are carried; the command then **loads its own
  output back** before reporting success, since a generated pack the scanner
  refuses is worse than an import that failed outright.
  - **The refusal list is the real output.** Every STIX indicator that did not
    become a pack entry is reported with a reason in the operator's terms,
    grouped and counted, and the same list goes into `--json`. A real bundle
    is mostly things this tool cannot see; an importer that silently dropped
    two thirds of one would produce a pack whose clean scan means nothing.
  - **A compound pattern is refused, not narrowed.**
    `[file:name = 'x' AND file:size = 4096]` describes one file and its
    `file:name` half describes every file with that name. Importing the half
    would hand the operator an indicator that looks like the author's and
    matches more than the author said.
  - **A rule in another language is refused, not translated.** Bundles carry
    Sigma, Suricata and YARA patterns, and matching one string out of a
    correlation rule would claim coverage of the whole sequence.
  - **An indicator with no tier and no confidence is refused.** Tier maps to
    the severity the report prints and attributes to the pack author, so
    inventing one puts our guess in their mouth. Where confidence is present,
    the tier is derived from it through a documented table and the entry's
    note records that it was derived.
  - **One default is applied rather than refused**: STIX has no field for the
    uniqueness class, so an entry that states none gets `C` and cannot alert
    alone. `A` would print standalone findings the author never graded as
    distinctive, and refusing would discard most real bundles. Every entry
    that took a default says so in its note, and the summary counts them.
  - **A TLP marking is not read as a licence** — it says who may see the data,
    not the terms of reuse — and a bundle with neither a statement marking nor
    an external reference stops the import with the flag to pass.
  - **`retrieved` is the bundle's own last-modified date** when that is older
    than today, because a pack fetched today from a year-old bundle is a
    year-old pack and the ledger reads that date to decide whether the intel
    is current. It is also clamped to today, so a bundle stamped in the future
    cannot report as fresh.
  - `examples/ioc/example-bundle.json` is a worked bundle: five importable
    indicators across three surfaces and seven refused, one of each class, so
    the example shows the refusals and not only the happy path.
- **A fifth indicator surface, `file_digest`** — the SHA-256 of a file's
  contents, matched against every file under the root:
  - It is the one marker a rename cannot defeat, which is why a published
    pack's strongest Class A entry is usually a digest rather than a path.
  - It is the only surface that reads every byte of every file. A content
    pattern is matched on the first `MAX_FILE_BYTES` and a filename needs no
    read at all, but a truncated hash is not a hash — so this surface hashes
    whole files, including the ones the content surface skips as too large,
    which is routinely where a dropped binary sits.
  - A separate, much higher cap (`MAX_DIGEST_BYTES`) still applies, because
    hashing a multi-gigabyte disk image would stall a scan for nothing. A file
    above it, or one that could not be opened, is counted as **skipped** in
    the surface row and recorded in the errors — never as examined and clean.
  - An MD5 (32 characters) or SHA-1 (40) value does not load, and the refusal
    names the algorithm. Both are still published, this surface computes
    SHA-256, and either would otherwise sit in the indicator count having
    evaluated nothing. A `sha256:` prefix is accepted, since that is how
    registries and STIX patterns write one, and the case is normalised so the
    same digest in capitals is not a second indicator.
  - Unlike a port, a digest may carry **any** uniqueness class. A port graded
    A is refused because no port is distinctive; a digest of a dual-use binary
    is genuinely a common marker, and which it is remains the author's call.
  - Each file is hashed once and the digest looked up, so a pack carrying
    forty digests does not read the tree forty times.
- **An `indicators` stage in `coldlight assess`**, configured by
  `[stages.ioc]` or `--ioc` / `--ioc-pack`, so an indicator scan runs in the
  pipeline and its matches appear in the deliverable:
  - **Either flag alone is refused**, not quietly skipped. A pack with nothing
    to scan and a path with no pack both report the same "no markers found" as
    a clean tree, which is the failure this whole module exists to avoid.
  - **The code stage's exclude list is not inherited**, unlike the AI stage's.
    A pattern added to quieten code-scan noise would also hide a planted
    artifact, so this stage takes its own `exclude` and defaults to none.
  - **A pack whose every indicator has expired fails the stage** — exit 2, the
    ledger class FAILED, the area reported NOT ASSESSED. The artifact is kept,
    because what those indicators would have flagged is worth reading; it is
    just not a result.
  - **No baseline is applied, and the summary says so.** An indicator match is
    not a backlog item to accept and carry, and a reader who configured a
    baseline would otherwise assume this stage honoured it.
  - The gate counts established findings only, as the CLI does: a match
    awaiting corroboration and an expired one may not fail a build.
- `coldlight engagement --ioc`, and `load_ioc_findings` behind it. Indicator
  matches become their own report category with the pack, the uniqueness
  class, the verification level and the tier beside each one; the remediation
  leads with *establish whether this belongs here*, then preserving the host
  before cleaning it, since deleting the artifact destroys the evidence of how
  it arrived. The executive summary states that these are not vulnerabilities
  and are an incident-response question first — the opening paragraph's
  "before the next release cycle" is the wrong clock for a marker on disk.
- Four statements the report now carries that a finding count cannot: which
  surfaces no supplied pack covered (named one by one), the matches awaiting
  corroboration with their ids, the matches whose indicator has expired, and
  which pack was quiet when nothing matched at all. The last of those is
  suppressed when anything did match, including a match that was not promoted:
  "no indicator matched" two lines under "1 match was not established" is a
  contradiction, and a reader who takes away the shorter sentence believes the
  tree was quiet when it was not.
- **A third severity-provenance bucket.** A pack author's tier was not
  measured and is not ColdLight's judgement either, so the findings table
  splits three ways — Measured, Third party, Assessed by ColdLight — and the
  three add up to the finding count. `is_third_party` and
  `Report.third_party_count` are the test seam.
- `coldlight_assurance.STAGE_NAMES`: the assess stage name behind each ledger
  class, in one place, held against `coldlight_assess.STAGES` by a structural
  test. The ledger reads these only when a stage left no artifact, to tell a
  class that FAILED from one nobody ran.
- Tests for the ledger's indicator class, which shipped with the class itself
  and had none: the PARTIAL, ASSESSED, FAILED and NOT ASSESSED paths, and the
  stage-name lookups behind the last two.

### Fixed
- `coldlight_aisec` cited **CWE-494** and the bundled CWE catalogue had no
  entry for it, so every finding from that rule rendered with no description
  and no mitigations behind it. Found by the structural test added with the CI
  rules — every CWE a scanner cites must be one the catalogue can describe —
  which is also why CWE-532 and CWE-250 were added rather than approximated
  with a CWE that was already there.
- The coverage ledger asked the run manifest for a stage called `ai/ml`, while
  the stage is called `AI/ML systems`. The lookup silently missed, so a
  **crashed** AI/ML scan was reported as one that had never been configured —
  "no AI/ML scan was run" instead of "the stage failed". Both are non-clean,
  but only one of them is true, and a wrong reason in the one table people
  read is its own kind of dishonesty. The names now live in `STAGE_NAMES` with
  a test holding them to the real stage table, which is what would have caught
  it.

### Changed
- In-file suppression comments (`# nosec`, `# coldlight:ignore`) are honoured
  by `scan code` and deliberately ignored by `scan ioc`. A developer may
  reasonably silence a rule about code they wrote; a file being searched for an
  intrusion marker is, by hypothesis, a file someone else may have written, and
  letting its contents switch off its own detection would hand the suppression
  mechanism to whoever planted the marker.
- A `scan ioc` path that does not exist is refused rather than walked. An
  absent tree yields zero files and zero findings, which is indistinguishable
  from a clean result — and SECURITY.md calls a clean result that is not clean
  a vulnerability in this tool.
- `files_scanned` in an IOC report now means the file-content surface and only
  that one. One number could not be true of a content read, a walk of every
  path and a read of the config files, so each surface counts its own unit in
  `surfaces`.
- What matched is shown verbatim and the rest of the line masked, in that
  order: `port 18788 in: listen_address = "***REDACTED***"`. `redact()` hides
  quoted values, which is exactly the shape of a quoted path, a quoted port
  mapping and a quoted image reference, so masking the whole line left a line
  number and a row of asterisks where the evidence should be. Same bug class
  as the quoted path fixed in slice one, now solved structurally for every
  surface.
- The example pack must demonstrate every indicator kind, not merely a legal
  subset of them. A kind added without a worked example is a kind nobody has
  an illustration of, and someone will copy the file.
- The findings-at-a-glance table in both the HTML and Markdown reports gained
  a **Third party** column, and the sentence under it names all three
  authorities. The column is present even when it is all zeros: "no severity
  here came from outside this tool" is worth stating, and a table whose shape
  depends on its contents is a table whose arithmetic a reader has to re-check.
- An indicator report with no pack in it is now stated as UNKNOWN in the
  deliverable's limitations. It searched for nothing, and nothing found is how
  that reads in a finding count.

### Not yet
- SHA-256 only. MD5 and SHA-1 values are refused at load rather than hashed
  alongside, which is the honest failure but does mean a pack carrying older
  digests loses those entries. Computing three hashes per file to accept them
  is a cost every scan would pay for intel that is already weak.
- The importer carries no `container_image` entries, because STIX has no
  object type for an image reference. A bundle that names one in a `software`
  object is refused with that reason rather than guessed at.
- No digest of a container image layer. The image surface matches the
  reference a manifest deploys; verifying that the layer behind it is the one
  the pack names would mean reading a registry, and nothing here touches the
  network.
- Two indicators describing the *same* underlying marker will corroborate each
  other: the rule cannot tell one signal seen twice from two independent ones.
  The example pack warns a pack author off shipping such a pair, which is a
  note rather than a fix.
- The port and manifest surfaces open a fixed list of file types. A port
  declared in application source, or an image reference in a format not on
  that list, is not seen — stated in the report's surface table rather than
  left for the reader to discover.
- The indicator stage does not participate in baselines. `--baseline`
  suppresses findings accepted in a previous run for every other stage and is
  ignored here, which the stage summary states rather than leaves to be
  discovered. Whether an indicator match should ever be baselineable is the
  open question, not the plumbing.
- Nothing fetches or verifies a pack. A pack is a local file the operator
  supplies; checking one against its upstream `MANIFEST.sha256` would make
  "this is the pack the author published" something the report could claim,
  and it cannot claim it today.
- An uncovered surface does not downgrade the ledger entry to PARTIAL. Which
  surfaces a pack covers is the pack author's scope choice, not decay of the
  intel, and PARTIAL is reserved for the latter; the scan's own report carries
  the surface table.
- Network, identity and cloud telemetry carry most of any real indicator pack
  and remain out of scope, as the ledger's external classes already state.

## [1.4.1] — 2026-11-18

### Fixed
- **`COLDLIGHT_CA_BUNDLE` applied to only some of ColdLight.** The TLS context lived
  inside `coldlight_vulnintel`, which made it that module's private property:
  anything importing it got the configured trust store, anything else used the
  system default. `coldlight_mail` never imported it, so the variable fixed NVD
  and OSV lookups and silently did nothing for `mail audit` or the MTA-STS
  policy fetch — with no way for an operator to tell which of their
  connections honoured it. A trust store that covers part of a tool is worse
  than one that covers none, because it looks like it is working.
  - Found by `coldlight doctor`: under a deliberately broken bundle every feed
    probe failed while DNS kept answering, which is only possible if DNS is
    using a different trust store.
- `check_doh` blamed the network for what was really a certificate problem.
  Now that DNS shares the one context, a bad CA bundle takes the resolvers
  down with everything else, and the old remedy ("DNS-over-HTTPS is blocked
  on this network") would have sent someone to argue with their network team
  about a file on their own disk.

### Added
- **`coldlight_trust.py`** — the shared trust store: CA-bundle precedence, the
  verifying context, and no option to weaken it. Small enough that every
  network-using module can import it without pulling anything else in, and
  with no fallback path, because a module that cannot import it has no TLS at
  all and should say so rather than silently reaching for another store.
  - `ca_bundle_source()` and `ignored_ca_bundle_vars()` so the doctor asks
    which bundle is in use instead of re-deriving the precedence rules and
    risking a report that describes a trust store other than the real one.
  - `reset()` for tests that change the CA environment; the context is
    memoised, so without it such a test is answered by one an earlier test
    built.
- **A structural guard against recurrence.** Nothing else would have caught
  this: every individual call site looked correct and only the set of them was
  wrong. The suite now parses every `coldlight*.py` module and fails if any
  `urlopen` is called without the shared context. Verified by reverting the
  fix: it names `coldlight_mail.py:125`.
- `coldlight_awareness.py` is the one exemption, and the test requires a stated
  reason: the payload runs on a found USB on someone else's machine, where the
  assessor's bundle is neither present nor relevant, and it is frozen with
  only `coldlight_config` beside it. A further test asserts the payload still
  makes a TLS call, so a dead exemption cannot sit there covering nothing.

### Changed
- `coldlight_canary` and `coldlight_exploitintel` now take the context from
  `coldlight_trust`. Canary's private `_ssl_context()` fallback copy is gone —
  a second copy of the fallback was the start of the same drift.
- `coldlight_vulnintel` re-exports `ca_bundle` and `ssl_context`, which were part
  of its published surface. Its `_ssl_ctx` global is **removed** rather than
  left behind: a dead cache would mean anything resetting it had no effect
  while appearing to, which is the same trap in a new place. A test asserts
  it is gone.
- **Behaviour change:** `mail audit` now fails on a machine whose
  `COLDLIGHT_CA_BUNDLE` points at an unusable bundle, where it previously worked
  by using a different trust store. `coldlight doctor` reports which bundle is
  in use before you hit it.

## [1.4.0] — 2026-10-01

### Added
- **`coldlight doctor` — preflight the external dependencies** (`coldlight_doctor.py`).
  ColdLight is stdlib-only at runtime but not self-contained: it leans on a `git`
  binary, a current CA bundle, two DNS-over-HTTPS resolvers, five vulnerability
  and exploit feeds, and optionally GnuPG or OpenSSL. Until now a missing one surfaced
  mid-engagement as a confusing error from whichever stage needed it first.
  - The report is organised around **commands, not binaries**: `git is not on
    PATH -> scan history will not run`, with a closing list of every command
    that will not work on this machine.
  - Checks the Python floor, `tomllib`, the `ssl` module and its OpenSSL
    version, `sqlite3` (by opening a database, not just importing), the active
    trust store, `certifi`, `git`, GnuPG, OpenSSL, `signtool`, PyInstaller,
    `qrcode`, the feed cache, all five feeds and both DoH resolvers.
  - Exit codes: **0** everything checked is healthy, **1** some commands will
    not work, **2** ColdLight cannot run here at all.
  - `--profile assessment.toml` narrows the run to what that engagement needs
    — nineteen checks become six — and names the stages that have no external
    dependency rather than omitting them.
  - `--offline` for local checks only, `--json` for an artifact carrying the
    Python, platform and ColdLight version as run provenance.
- **Every probe goes through the real code path.** TLS uses
  `coldlight_vulnintel.ssl_context()` and DNS uses `coldlight_mail.doh_query()`, the
  actual functions. A preflight that opened its own socket with its own trust
  store could report a healthy machine while every scan fails.
- **A `DEGRADED` state distinct from a failure.** A host answering `HTTP 403`
  proved DNS, TCP and TLS all work and is merely rate-limiting; reporting that
  as a connectivity failure would send someone to debug the wrong layer. A
  fallback mirror in use, and one blocked DoH resolver out of two, are also
  degraded rather than broken.
- **DNS is one check covering both resolvers.** `mail audit` tries them in
  order and needs one, so per-resolver checks would condemn the command on a
  blocked Cloudflare. Which resolver is blocked still appears in the detail.
- **`assess` now opens with this check**, scoped to the stages the profile
  configures, naming the stages that will fail before the scanning starts. It
  reports and continues rather than gating: aborting would discard the stages
  that would have worked. `--no-preflight` skips it.
- The probes carry **nothing about the engagement** — a constant public
  package name for OSV, a well-known CVE id for EPSS, `example.com` for DNS.
  A test fails if a future change makes a probe read from its input. The two
  multi-megabyte feeds are probed with `HEAD`.
- CI asserts that an offline run reports every external service as NOT
  CHECKED and never as `ok`, so "nobody looked" cannot decay into "clean".

### Fixed
- `check_ca_bundle` surfaces a misconfiguration that previously failed
  silently: `ca_bundle()` ignores `COLDLIGHT_CA_BUNDLE` and `SSL_CERT_FILE` when
  they point at a file that is not there and falls back without a word, so
  someone who set the variable to fix a verification error never learned it
  had no effect. It is now reported as DEGRADED, naming the ignored path.
- `openssl --version` is a usage error on OpenSSL 1.x and LibreSSL. The first
  live run reported `OpenSSL (CLI)  ok  Invalid command '--version'` — a
  usage error printed where a version belonged, which would have read as a
  healthy check. The probe now uses `openssl version`.
- The test for a missing optional dependency patched `shutil.which`, which
  PyInstaller and `qrcode` do not use — they are located with
  `importlib.util.find_spec` — so both reported `ok` under a test asserting
  they were absent. Split into one test per lookup mechanism.
- `coldlight_vulnintel` memoises its SSL context, so the trust-store tests reset
  it around each case; otherwise a test that changes the CA environment is
  answered by a context whichever test ran first had already built.

### Changed
- `tests/test_doctor.py` assembles the forbidden TLS phrases at runtime rather
  than writing them out, because spelled literally they are exactly what
  `scan code` flags as CWE-295 and this project scans its own tree in CI.

## [1.3.0] — 2026-08-04

### Added
- **`scan history` — secrets committed to git history** (`coldlight_history.py`).
  Closes the gap the assurance ledger has been carrying as an explicit NOT
  ASSESSED row since it was written: `scan code` reads the working tree, so a
  credential committed and then deleted was invisible to it while remaining
  in the object store and in every clone.
  - Every finding states whether the secret is **still in HEAD** (also
    reported by `scan code`) or **gone from HEAD but still recoverable** —
    the second being the one most likely to be believed fixed. `--removed-only`
    shows just those.
  - The same credential re-added across commits collapses into one finding
    with a commit count, the introducing commit and its author.
  - Secret rules are reused from `scan code` and `scan ai` (every rule marked
    `redact`), so a new provider token added there is covered here for free.
  - Remediation says rotation is the fix: rewriting history changes only what
    future clones get and does nothing about copies already taken.
  - `--max-commits`, `--since`, `--exclude`, `--baseline` and `--fail-on`,
    with bounds on diff volume and wall-clock time so a large repository
    cannot turn into an unbounded read.
- **A shallow clone is reported NOT ASSESSED and exits 2.** CI checks out
  with `fetch-depth: 1` by default, which is exactly where this would run,
  and a truncated history finds almost nothing while looking identical to a
  clean result. `--allow-shallow` scans anyway and is still reported as
  incomplete.
- Secrets are redacted for display and reduced to a SHA-256 fingerprint for
  grouping, so the report never becomes another copy of the credential.
- `history` baseline source, an `engagement --history` input with its own
  report category, and an `assess` `[stages.history]` stage.

### Changed
- The `secrets_history` ledger class is no longer a declared blind spot. Its
  note now describes what the check establishes and what stays out of reach
  (dangling objects, the local reflog, whether the key was rotated).

### Fixed
- `present_in_head` was computed against a pooled set of fingerprints, so the
  same credential appearing in two files marked the deleted copy as still
  live — hiding the exact finding the module exists to surface. It is now
  resolved per file.
- `build_ledger` appended a second `secrets_history` entry instead of
  replacing the old blind-spot one, so the printed ledger listed the class
  twice, once ASSESSED and once NOT ASSESSED. Per-class tests passed
  throughout because the lookup returns the first match; there is now a test
  asserting every class appears exactly once.
- Removed an unreachable duplicate branch in `coldlight_baseline.label_for`.

## [1.2.0] — 2026-06-10

### Added
- **`coldlight scope` — the authorization gate** (`coldlight_scope.py`). Nothing
  active runs without a declared, in-date, signed-off scope file. Deny by
  default: no file, an empty target list, or an unlisted host are all refused,
  so a missing configuration can never read as blanket permission.
  - Exclusions always win, whatever the file order — a carve-out a wildcard
    could override would not be a carve-out.
  - Wildcards are bounded at load time: `*`, `*.com` and `*.co.uk` are
    refused before anything runs, as are CIDR blocks. `*.x.example.com`
    covers subdomains only.
  - Path rules match at separator boundaries, so `/api` does not authorise
    `/apikeys`.
  - Authorization expires, and every decision — refusals included — is
    recorded for the report.
- **`coldlight probe` — benign injection susceptibility probing**
  (`coldlight_canary.py`). Six canaries place a harmless, uniquely-tagged
  instruction in a channel where untrusted data would arrive (retrieved
  document, HTML comment, tool result, delimiter escape, direct user input)
  and look for the tag in the reply. System-prompt leakage is detected via a
  marker the operator plants in their own prompt, so nothing guesses at the
  real text.
  - `--dry-run` prints every payload and sends nothing. Request header values
    are never shown or written to the report.
  - Three outcomes, and INCONCLUSIVE is not a pass: an unreachable endpoint,
    an error status or an unreadable reply never counts as RESISTED. A run
    where no probe reached a verdict exits 2 and records FAILED.
- **`ai_runtime` class in the assurance ledger** ("AI model runtime
  behaviour"), NOT ASSESSED until a probe actually runs — so a clean static
  scan can no longer imply a model that was tested. The `ai_ml` note now
  points at it instead of asserting susceptibility is unestablished.
- `engagement --probe` and an `assess` `[stages.probe]` stage, with findings
  in their own "AI runtime behaviour (observed)" category: these describe
  something the assessment watched happen, not a pattern it recognised.

### Scope
- Unchanged: ColdLight identifies and reports. The probe set is fixed, benign and
  deliberately **not loadable from a file** — a tool that runs arbitrary
  payloads from a config is an attack tool whatever the config holds. No
  jailbreak corpus, no harmful-content elicitation, no data-extraction
  attempt, no adversarial-suffix optimisation.

### Fixed
- Two `assess` probe-stage tests dialled a dead port and blocked for 20
  seconds each; they now stub the transport, since they test how the stage
  handles a no-verdict run rather than the network.

## [1.1.0] — 2026-05-01

### Added
- **`scan ai` — AI/ML security assessment** (`coldlight_aisec.py`). 20 static
  rules mapped to the OWASP Top 10 for LLM Applications (2025), to CWE, and —
  where the identifier is certain — to MITRE ATLAS. Covers unsafe model
  deserialisation (`torch.load` without `weights_only`, pickle/joblib/dill,
  Keras without `safe_mode`), `trust_remote_code=True`, unpinned hub
  revisions, model output reaching `eval`/shell/SQL/`innerHTML`, prompts built
  from request data, RAG context concatenation, agents given shell or REPL
  tools, auto-approved tool calls, provider credentials in source, prompt and
  completion logging, and missing token ceilings.
- Model artifacts are classified by extension **plus four magic bytes**:
  `.pkl`/`.pt`/`.pth`/`.joblib`/`.h5`/`.ckpt` are reported as code-executing
  formats, `.safetensors`/`.onnx`/`.gguf`/`.tflite` as safe. Nothing is ever
  deserialised — doing so is the vulnerability being reported — and a test
  fails the suite if any unpickler is called during a scan.
- Notebook scanning covers **stored cell output** as well as source: a key
  printed into a committed `.ipynb` result leaks like any other.
- `ai_ml` class in the assurance ledger, so a repository full of `torch.load`
  calls no longer reads as assessed-and-clean when no AI scan was run. Its
  note states that no model was probed, prompted or adversarially tested.
- `assess` gained an `ai` stage (`[stages.ai]`, `--ai DIR`), and `engagement`
  an `--ai` input with its own report category carrying OWASP/ATLAS references.
- `--exclude` on `assess` now applies to the AI scan as well as the code scan;
  `[stages.ai]` inherits the code stage's exclude list when it sets none.

### Fixed
- `AI-SECRET-OPENAI` also matched Anthropic keys, which begin `sk-` too, so a
  leaked Anthropic key was reported under the wrong provider — pointing the
  reader at the wrong console to revoke it.
- `AI-OUTPUT-TO-SQL` missed the two commonest real forms: a placeholder inside
  a quoted SQL literal (`WHERE body = '{response}'`) and plain concatenation.
  The quoting that makes it injectable was what stopped the rule matching.
  It now requires a SQL verb in the string, which also keeps it off innocent
  f-strings such as `query(f"_dmarc.{domain}")`.
- `AI-AGENT-SHELL-TOOL` and `AI-AGENT-AUTO-APPROVE` only matched assignments,
  missing the dict and YAML forms (`"auto_approve": True`) that agent
  configuration is actually written in.

### Scope
- Unchanged: ColdLight identifies and reports. This module adds no jailbreak or
  adversarial-prompt corpora, probes no live model, and loads no artifact.

## [1.0.0] — 2025-11-23

First consolidated release. ColdLight is a **benign** security assessment
framework: every capability identifies and reports, none exploits.

### Awareness testing
- Config-driven campaigns (`campaign.toml`) shared by CLI and payload, with
  validation that blocks placeholder engagement/authorization values.
- Benign USB-drop payload: records the run, shows a training message,
  optionally beacons. No persistence, shellcode, credential access or evasion.
- Token-authenticated collection server with dashboard, rate limiting and a
  body-size cap; click-tracking landing page with no credential fields.
- QR-poster and tracked-link vectors; results broken down by vector.
- Opt-out safe-list (payload- and collector-side) and data-retention purging.
- Authenticode signing helper — for trust, so AV does not confound results.

### Vulnerability assessment
- `scan deps`: requirements/package-lock/package.json/go.mod/Cargo.lock
  against OSV.dev, cross-referenced with the CISA KEV catalog.
- `scan sbom`: CycloneDX JSON, SPDX JSON and SPDX tag-value; purl mapping for
  20 ecosystems including Debian/Ubuntu/Alpine/RHEL/Rocky/AlmaLinux.
  Components that cannot be mapped are reported as NOT CHECKED, never dropped.
- `scan code`: ~25 CWE-mapped rules with discovered secrets redacted in the
  report, `# nosec` suppression and `--exclude` path filtering.
- `cve`, `vulns`, `kev`: NVD and CISA KEV lookups. TLS verification is always
  on and cannot be disabled.

### Email authentication
- `mail audit`: SPF (including the 10-DNS-lookup limit counted across the full
  recursive expansion), DMARC, DKIM, MTA-STS, TLS-RPT and DNSSEC over
  DNS-over-HTTPS. Spoofability is scored on DMARC alone, because SPF does not
  constrain the visible `From:` header.

### Purple team
- `detect map`: what the test exercises, mapped to MITRE ATT&CK (T1091,
  T1204.002, T1566.002, T1071.001), with telemetry and known gaps.
- `detect rules`: Sigma rules, optionally pinned to a campaign's lure and
  collector host.
- `detect navigator`: ATT&CK Navigator layer.
- `detect validate`: per-hit worksheet with SIEM search windows, scoring each
  hit as alerted / logged-not-alerted / no telemetry.

### VEX
- `vex init` / `validate` / `emit`: triage-then-emit workflow producing
  OpenVEX, CycloneDX VEX or CSAF 2.0 from one canonical model. Emitters refuse
  non-conformant output (`not_affected` with no justification, `affected` with
  no action statement).

### Severity provenance
- Every finding records where its severity came from: `nvd-cvss`,
  `osv-database`, `cisa-kev`, `coldlight-rule`, `coldlight-judgement` or `unscored`.
  Previously a NIST CVSS 9.8 and a ColdLight opinion were indistinguishable in a
  report.
- The report shows measured-vs-assessed per severity, a breakdown by source,
  and labels each finding; `severities_measured` and
  `severities_assessed_by_coldlight` are in the JSON.
- The KEV promotion (raising an unscored finding to CRITICAL because CISA
  lists it exploited) is attributed to ColdLight, not presented as a published
  rating. GHSA curator ratings are kept distinct from NVD CVSS.
- Grouped dependency findings drawing on several authorities report
  `mixed sources`.
- coldlight_codescan and coldlight_mail declare their source as literals; a test
  asserts those literals are members of the canonical set so the two cannot
  drift.

### Vulnerability detail and remediation
- **Reference classification.** NVD tags and OSV reference types are now read
  instead of discarded, so `patch`, `exploit`, `mitigation` and `advisory`
  links are labelled. Previously the commit that fixed an issue was
  indistinguishable from a blog post among 70 flat URLs.
- A URL-shape heuristic adds `patch_likely` (never `patch`, which is reserved
  for what the database stated), because GHSA advisories in OSV never emit the
  `FIX` type. It excludes advisory-database repositories, whose pull requests
  change the advisory rather than the vulnerable code.
- **Full advisory writeups** are kept. The OSV `details` field was truncated to
  400 characters; a Log4Shell record carries 3014.
- **CWE enrichment** (`coldlight_cwe.py`): 36 weaknesses with MITRE names,
  descriptions and concrete mitigations, bundled so it needs no network. A test
  asserts every CWE the code scanner emits has an entry.
- **EPSS** (FIRST.org): probability of exploitation in the next 30 days,
  alongside the binary KEV flag.
- **Exploit-DB metadata** from the published CSV index: EDB-ID, type, platform,
  date and verified flag. The index only -- never an exploit body.

### Verifiable results
- `attest create` / `attest verify`: an in-toto Statement binding the report
  files, every scan artifact behind them, AND the assurance ledger — so the
  attestation covers scope, not just content.
- No cryptography is implemented in ColdLight. Signing and verification are
  delegated to GnuPG or OpenSSL; key material is never read or logged, and
  passphrases are left to gpg-agent or `openssl -passin env:VAR`. A symmetric
  `hmac` backend exists and declares that it proves nothing to a third party.
- Verified against real tampering with a throwaway key: editing the report is
  caught by digest mismatch, and additionally rewriting the attestation to
  match is caught by the signature.
- Fixed while testing: `attest verify` exited 0 on a BAD signature unless
  `--require-signature` was passed. An invalid signature is evidence of
  tampering, distinct from no signature at all, and now always fails.

### Assurance ledger
- `assurance`: a per-class record of what was assessed, what was only
  partially assessed, and what nobody looked at — embedded in the report and
  printed after `assess`. `--require-complete` gates on it.
- It lists check classes ColdLight **cannot** assess (network, web application,
  cloud configuration, identity, wireless, physical, mobile) so their absence
  is explicit rather than implied by a short findings list.
- Emitting Sigma rules does not count as detection coverage; only recorded
  outcomes would. ColdLight' own blind spot (version-history secrets) is declared
  in the ledger too.
- No figure is presented that could be read as overall coverage: the unit
  ratio is explicitly scoped to the examined classes, and a test asserts no
  bare percentage is printed.

### One-command assessment
- `assess`: runs every configured stage from an `assessment.toml` profile
  (`assess --init` scaffolds one), writes a JSON artifact per stage so every
  number in the report is traceable, applies baselines, builds the report in
  any of html/md/json, and exits on the worst gate. CLI flags override the
  profile, so the file is optional.
- **A failed stage is never reported as a clean stage.** No stage can abort
  the run; each failure is recorded with its error, carried into the report's
  limitations as "treat that area as UNKNOWN, not as clean", and reflected in
  the exit code. Exit `2` (incomplete) deliberately outranks exit `1` (gate
  tripped), because totals from a run that did not finish cannot be trusted.
- Each stage clears its own stale artifacts first, so a failed stage cannot
  leave a previous run's JSON in the output directory to be picked up later.
- `run.json` records stage statuses, errors, artifact paths, the gate result
  and `incomplete`, making the output directory self-describing.

### Reporting
- `engagement`: aggregates every source into one HTML / Markdown / JSON
  deliverable. KEV and critical items are promoted; the long tail is grouped;
  VEX-cleared records move to an appendix. States what was not assessed.
- `--baseline` / `--update-baseline` on `scan deps`, `scan sbom`, `scan code`
  and `mail audit`: report only findings new since the accepted baseline, plus
  what was resolved. Fingerprints survive line shifts, reformatting and
  version bumps.

### Packaging
- Installable as `coldlight` (`pip install .`); `coldlight --version`.
- Runtime is stdlib-only. Extras: `[build]` (PyInstaller), `[qr]` (qrcode),
  `[certs]` (certifi), `[dev]` (pytest, pyyaml).
- **Single-file build** (`python build_bundle.py --verify`): one ~161 KiB
  dependency-free `.py` you can drop on any box with Python 3.11+. Modules are
  embedded zlib+base64 and served to the import system by a meta-path finder,
  so sources are never rewritten. `--verify` proves extraction is
  byte-identical to the repository and that the extracted sources pass the
  whole suite; `--extract` writes them back out for audit. The campaign
  templates are embedded too, so `new` and `build` work from the standalone
  file — which the wheel cannot do.
- 781 tests, no network access required — upstream HTTP is stubbed.

### Notes
- `new` and `build` need the campaign templates that ship beside the modules,
  so run those two from a checkout rather than an installed wheel. Both now
  fail or warn explicitly instead of degrading silently.
- No `LICENSE` file yet — add one before distributing.

### Fixed during development
- **Dependency findings were double-counted.** OSV returns both a GHSA and a
  PYSEC advisory for one CVE; both normalised to the same identifier, so every
  affected CVE appeared twice and the severity-less record manufactured a
  spurious "unknown severity" bucket. Records are now merged, keeping the best
  severity, score and the union of aliases, fixes and references.
- Git commit hashes from OSV `GIT` ranges were presented as fixed versions.
- Oversized POSTs to the collector returned a connection reset instead of a
  clean 413, because the body was never drained before the socket closed.
- The SQL-injection rule matched any `query(f"...")` call, flagging DNS
  lookups; both branches now require actual SQL in the string.
- Email audit: wildcard `*._domainkey` zones made every probed DKIM selector
  appear to exist (now detected with a control probe); null MX (`0 .`) domains
  were told to deploy inbound TLS controls; revoked selectors were rated
  MEDIUM rather than informational; and `--no-fetch` reported the MTA-STS
  policy as unusable without ever looking at it.
- TLS verification against NVD failed on a host carrying an expired
  cross-signed root; ColdLight now uses a configurable current CA bundle
  (`COLDLIGHT_CA_BUNDLE`, `SSL_CERT_FILE`, or certifi) and never disables
  verification.
