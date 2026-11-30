# Web applications

ColdLight reaches a web application in two ways, and neither of them is a web
application assessment.

| Command | Whose work | Ledger class | Ledger status |
|---|---|---|---|
| `webscan` | ColdLight's | `web_app_probe` (covered) | ASSESSED / PARTIAL |
| `web import` | another tool's | `web_app` (external) | ELSEWHERE |

`web audit` is a third thing and belongs to neither: it reads a site's
posture without sending a parameter. See
[web-and-mail.md](web-and-mail.md).

The class `web_app` — "Web application logic and authorisation" — stays
**external** whatever you run. Four automated checks and somebody else's
scanner output are both coverage of a part of it, not of it. A coverage page
that showed `web_app` as ASSESSED because a scanner finished would be the
exact overclaim this ledger exists to prevent.

---

## `webscan` — probing, under authorisation

`webscan` is the web-application counterpart of [`probe`](scope-and-probe.md).
Like `probe` it touches a live system, and like `probe` it refuses to do so
without a scope file naming a ticket, a sign-off, a validity window and the
exact targets. Every request is checked against that file **immediately
before it is sent** — not once at startup — so a redirect cannot carry the
run somewhere nobody authorised.

```powershell
coldlight webscan --scope scope.toml --dry-run
```

Start there. `--dry-run` prints every request it would make and sends none.

```powershell
coldlight webscan --scope scope.toml --json webscan.json --fail-on HIGH
```

### What it tests

Four behaviours, each chosen because it can be shown by comparison or by a
harmless marker rather than by exploitation.

**Authorisation differential.** Given two identities and what each is
supposed to own, does one identity's object answer for the other? It sends
ordinary reads and compares the responses by digest. Three answers:

- same digest → the other identity received the owner's page. **HIGH.**
- 401/403 → the control works for this object. Held up.
- a *different* page → **inconclusive, deliberately.** Correct per-user
  rendering and a partial leak look identical from outside. Only somebody
  who knows the application can say which, and this check says so rather
  than guessing.

That third case is the normal one, not an edge case. Expect to read it.

**Anonymous access.** Do endpoints you declared login-only answer with no
credentials at all? **HIGH** when they do.

**Reflection.** Does an inert marker come back with its metacharacters
unescaped? Phase one sends the marker alone; only if it is reflected does
phase two send the metacharacters, each in its own tagged slot:

```
COLDLIGHT-REFL-A1B2...0<COLDLIGHT-REFL-A1B2...1>COLDLIGHT-REFL-A1B2...2"...
```

The tagging is what makes the echo readable. `MARKER0<` can only appear in a
response if that `<` came back raw immediately after a marker unique to this
run. An earlier version read a window around the marker instead and reported
every correctly-escaped page as vulnerable, because the window reached the
page's own `</body></html>`. A false positive on code that is already right
is the worst thing a scanner can produce, and there is a test named after it.

HIGH in an HTML or script response, LOW in JSON — where it matters only if
something later renders it as markup, which is said in the finding.

**Session rotation.** Does the session identifier change when a login
succeeds? One request pair. A value that survives the login is fixation,
**MEDIUM**. The cookie values themselves are never reported; the finding
carries a digest.

### What it will not do

By construction, not by configuration:

- **No exploitation.** Nothing it sends is designed to execute, and no
  finding is confirmed by making the application do something harmful.
- **No data extraction.** Response bodies are hashed and measured, never
  stored or reported. A digest proves two identities saw the same page and
  carries none of the page.
- **No destructive methods.** `METHODS_ALLOWED` is a hard allowlist — GET,
  HEAD, OPTIONS, TRACE, plus POST for the one declared login. PUT, PATCH and
  DELETE are not reachable from the module at all, and a test asserts it.
- **No brute force.** Credentials come from your scope file and are redacted
  everywhere, including in `--dry-run` output.
- **No evasion.** Requests carry `coldlight-webscan (authorised security
  assessment)` and the marker is deliberately conspicuous. This run should be
  obvious in your own logs — anyone reading them should be able to tell at
  once what touched the system.

**No header you supply crosses an origin boundary**, even inside scope.
Forwarding one to another host is a credential leak performed by the
assessment tool, so a redirect to a different origin is followed with
nothing but this scanner's own `User-Agent` and `Accept`, and the report
says that is what happened.

Not "no credentials" — none of them. The code used to strip the header names
it recognised and forward the rest, which this paragraph described as not
forwarding credentials and which was true only of the names on the list. A
header you named yourself, `X-Tenant-Session` say, is a credential too, and
a list that has to be complete to be safe is not safe.

### What a clean run does not mean

It tests four behaviours against the URLs you gave it. It does not read the
application, follow its workflows, or know what any object is for — so it
cannot find a business-logic flaw, a broken multi-step process, or an
authorisation rule that is wrong rather than missing.

A clean `web_app_probe` row sitting beside a NOT ASSESSED `web_app` row is
not a gap in the report. It is the report working.

**Configuring some of the four is normal, and the row says so.** A site with
no accounts cannot support the authorisation differential, the login-only
check or the session comparison, so a scope file for one configures the
reflection check alone. The ledger then reads `PARTIAL` with the fraction —
`1/4` — and names each behaviour nothing configured, as unknown rather than
acceptable.

It did not always. The denominator used to be the number of checks that ran,
which can never be smaller than the numerator, so a run covering one
behaviour reported `1/1` and read `ASSESSED` next to the paragraph above
promising four. That was found by running this against a real site rather
than by reading it: every test fixture configured all four, so every test
was 4 of 4 and nothing could see it.

### Configuration

`webscan` reads a `[webscan]` section from the same scope file the gate uses.
Every URL in it must *also* be an allowed target in `[scope].targets`.
`coldlight scope --init` writes a commented template.

```toml
[scope]
authorization_reference = "PT-2026-0417"
authorized_by = "Dana Okafor, Head of Engineering"
valid_from  = "2026-11-28"
valid_until = "2026-12-12"
targets = ["https://staging.example.com"]

[webscan]
authenticated_only = ["https://staging.example.com/api/customers"]
delay_ms     = 250    # pause between requests
max_requests = 400    # ceiling on the whole run

[[webscan.identity]]
name = "alice"
owns = ["https://staging.example.com/api/orders/1001"]
[webscan.identity.headers]
"Cookie" = "session=..."

[[webscan.identity]]
name = "bob"
owns = ["https://staging.example.com/api/orders/2002"]
[webscan.identity.headers]
"Cookie" = "session=..."

[[webscan.reflect]]
url    = "https://staging.example.com/search"
params = ["q", "sort"]

[webscan.login]
url    = "https://staging.example.com/login"
method = "POST"
body   = "user=testaccount&pass=..."   # redacted in all output
cookie = "session"
```

`owns` is what makes the differential mean anything. Without it, two
identities reading the same page is not a finding — it is two requests. A
configuration that would produce a clean result for a check that never ran
is refused rather than degraded:

| Refused | Because |
|---|---|
| one identity | nothing to compare it against |
| an identity with no `owns` | the differential has no ground truth |
| an identity with no headers | it is not authenticated as anybody |
| two identities with the same name | the report could not say which reached what |
| a `reflect` block with no `params` | there is nothing to put the marker in |
| a `login` with no `cookie` | nothing to watch across the login |
| a `CHANGE-ME` URL | a scan of nothing, reported as clean |
| an empty `[webscan]` | the most misleading output this tool could produce |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | the run completed; no finding reached `--fail-on` |
| 1 | a finding reached `--fail-on` |
| 2 | the scope refused it, the configuration was unusable, or **nothing reached the application** |

That last one matters. A run where every request failed established nothing,
and an incomplete assessment is not a clean one.

---

## `web import` — carrying another tool's findings

A real web application assessment is a separate engagement, usually run with
ZAP, Nuclei, Burp or a human. Without this command its output lives in a
different file and the ColdLight deliverable reads as though nobody tested
the application.

```powershell
coldlight web import zap-report.json --json webimport.json
```

Nothing is sent anywhere; it reads a file. Three formats, detected by shape
rather than extension, because all three get written to `.json` by somebody:

| Format | Recognised by |
|---|---|
| OWASP ZAP | a `site` key |
| Nuclei | `template-id`, as JSONL or a JSON array |
| SARIF 2.1.0 | a `runs` key |

### What it keeps

Every finding carries the name of the tool that produced it, and its severity
is attributed to that tool — `external-scanner`, which sits in the same
bucket as an indicator pack's own tier: somebody else's grade, not a
measurement and not ColdLight's judgement. The provenance table in the
report will say so, and a clean run of this on its own reads **0 of N
severities are ColdLight's own assessment**.

Nuclei emits one line per match, so matches are grouped by template: a
template that fired on forty URLs is one finding with forty instances, not
forty findings that say the same thing.

### The gate that cannot fire

ZAP's scale has no CRITICAL — it grades 0–3, topping out at High. So
`--fail-on CRITICAL` against a ZAP report could never fire however bad the
application is. Rather than pass silently, the command **refuses**:

```
error: --fail-on CRITICAL can never fire on OWASP ZAP output, which grades
no higher than HIGH.
  Use --fail-on HIGH or lower for this report.
```

SARIF is the same trap with an extra turn. Its four levels stop at
`error` → HIGH; only its optional `security-severity` score reaches CRITICAL.
So the ceiling is computed per report: a SARIF file carrying scores can reach
CRITICAL, and one carrying only levels cannot — and says so.

### What it cannot tell you

It reads what the other tool wrote down. It cannot know what that tool was
pointed at, what it was allowed to reach, whether it authenticated, or which
of its own checks it skipped. A scan of one page and a scan of a whole
application produce the same shape of file. Every import says this, in the
report and in the ledger row.

A severity no map covers is carried as INFO **and named** in the report,
because a HIGH that silently became informational is how a finding
disappears. A partly-torn Nuclei file is refused outright rather than
imported partially — a partial finding list that looks complete is worse than
no import.

---

## Into the report and the ledger

Both commands write a `--json` report that `engagement` ingests:

```powershell
coldlight engagement --authorization PT-2026-0417 --client "Example Ltd" `
  --webscan webscan.json --web-import webimport.json `
  --web web.json --format html --out engagement.html
```

They arrive under separate category headings, so a reader scanning the report
can see at a glance which findings ColdLight produced and which it carried:

- **Web application behaviour (observed)** — `webscan`
- **Web application (external scanner)** — `web import`
- **Web surface** — `web audit`

For the ledger, drop the JSON files in the `assurance` directory. The three
are told apart by the `tool` field each one records, not by filename — a
`webscan.json` used to be swallowed by the posture row's `web*.json` glob and
have its findings counted there.

An imported report moves `web_app` to ELSEWHERE through the evidence
mechanism, with one difference from a hand-written
[evidence file](assurance.md): ColdLight read this report, so the row does
*not* carry the "on the operator's word" caveat. It carries the one that is
still true — that ColdLight did not run the scan and cannot confirm what it
covered. Your own evidence file wins where both exist: a hand-written row may
describe a full assessment, and a scan importer must not be able to replace
it with something narrower.

---

## Not wired into `assess`

Deliberately, and worth stating rather than leaving to be discovered.

`assess` runs eleven stages unattended. `webscan` needs two sets of live
credentials and an `owns` map that only somebody who knows the application
can write, and `web import` needs a report from an engagement that has
already happened. Neither fits a stage that has to run without being asked.

So both are standalone commands whose JSON you feed to `engagement` and
`assurance`, which is also why neither appears in `doctor`'s stage
dependency table — that table is keyed by `assess` stages. The
`web_app_probe` row reads NOT ASSESSED after an `assess` run, with the
command to run in its reason.
