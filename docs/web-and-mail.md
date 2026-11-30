# Web and email posture

[← back to README](../README.md)  ·  [docs index](README.md)

`web audit` reads what a browser would see on an ordinary visit. `mail audit` answers whether somebody could put your domain in the `From:` line.

---

## Web-surface posture

`mail audit` was the only command that took a bare domain, so a domain got
DNS-depth coverage and nothing else. This is the rest of it:

```bash
python coldlight.py web audit https://example.com --verbose
python coldlight.py web audit example.com --no-ct --no-cve --fail-on high
```

| group | what it reads |
| --- | --- |
| **Headers** | CSP (absent, or carrying `'unsafe-inline'`), HSTS and its max-age, nosniff, framing via X-Frame-Options *or* CSP `frame-ancestors`, Referrer-Policy, Permissions-Policy |
| **Cookies** | Secure, HttpOnly and SameSite, judged per cookie |
| **TLS** | which protocol versions are still accepted, the certificate's issuer, expiry and whether its names cover the host |
| **Paths** | the HTTP-to-HTTPS redirect, and `/.well-known/security.txt` |
| **Surface** | every subdomain in Certificate Transparency |

`web audit` also runs as the **web surface** stage of `coldlight assess` (`--web URL`, or a `[stages.web]` table), and has its own row in the assurance ledger — so a run that audited no URL says so rather than leaving the question out. Feed a standalone audit into a report with `engagement --web web.json`. Its findings
arrive under a *Web surface* heading, and the three things the audit could
not determine — that it observed rather than tested, software whose version
was not disclosed, and a Certificate Transparency lookup that failed — are
carried into the report's **not assessed** section rather than dropped. A
report that loses "nobody could tell" reads as a report that checked and
found nothing.

**It observes; it does not probe.** Every request is one a browser makes on an
ordinary visit, plus one lookup in a public log. No payloads, no parameter
fuzzing, no directory guessing, no port scanning. A finding is "this control
is absent or weak", never "I got in".

### Two rules shape most of the output

**Inconclusive is not clean.** A server that discloses no version cannot be
cross-referenced against NVD, and saying nothing would read as "no known
vulnerabilities" — so it is reported as undetermined, with the reason:

```
INFO  [SOFTWARE] No CVE list for Vercel
      no version is disclosed, so nothing can be cross-referenced -- this is
      not evidence that it is current
```

The same applies to a protocol version the local OpenSSL refuses to speak.
That says something about *this machine*, not about the server, so it is
recorded as untestable rather than as refused.

**Verification is never weakened to learn more.** What is wrong with a bad
certificate is read out of the verification error, not by reconnecting with
checks turned off — `coldlight_trust` has no switch for that, and this module
does not add one. Less detail, and the right trade.

### `--no-ct` and `--no-cve`

Both extras are on by default because both are usually wanted. Skip the
Certificate Transparency lookup when you would rather not query a third-party
log; skip the NVD cross-reference when offline, or to stay under its rate
limit.



## Email authentication: *why* the phishing worked

A click rate tells you people are human. This tells you whether an attacker
could put **your** domain in the `From:` line — which turns "31% clicked" from
a finding about people into a finding about a control you can fix this week.

```bash
python coldlight.py mail audit example.com
python coldlight.py mail audit example.com --records-only   # just the DNS to publish
python coldlight.py mail audit example.com --fail-on high --json out.json
```

### The misconception this exists to correct

**SPF does not stop spoofing of the visible `From:` header.** SPF
authenticates the SMTP envelope sender (`MAIL FROM` / Return-Path), which the
recipient never sees. A domain can publish a flawless `v=spf1 ... -all` and
still be trivially spoofable in the only field a human reads. Only **DMARC**
requires alignment with the visible `From:`, so DMARC policy alone decides
spoofability — and that is exactly how the tool scores it.

| DMARC | `spoofable` | `protection_level` |
|-------|-------------|--------------------|
| absent, or `p=none` | yes | `none` |
| `p=quarantine` | yes — accepted and filed to spam, not refused | `partial` |
| `p=reject; pct<100` | yes — enforced on only part of your mail | `partial` |
| `p=reject` at 100% | no | `full` |

Quarantine counts as spoofable on purpose: the forgery is still *accepted*,
recipients do read spam, and the spec leaves quarantine handling to the
receiver. `protection_level` carries the three-way nuance so a bool can't
over-reassure.

### What it checks

- **SPF** — qualifier (`-all` / `~all` / `?all` / `+all` / absent), and the
  **10-DNS-lookup limit counted across the full recursive expansion**. Over the
  limit, RFC 7208 says permerror, which commonly **fails open** — so the record
  you think protects you may never be evaluated. A top-level record can look
  short and still blow the limit through its includes, which is why the count
  follows every `include:`.
- **DMARC** — policy, subdomain policy (`sp=`), enforcement percentage,
  alignment modes, and whether `rua=` reporting exists (without it, moving to
  enforcement is guesswork). `p=reject` with `sp=none` is flagged: subdomains
  stay spoofable, and attackers prefer them precisely because they look related.
- **DKIM** — probes ~37 common selectors, parses the key and derives RSA
  modulus size by **walking the DER**, not guessing from base64 length.
- **MTA-STS / TLS-RPT / DNSSEC / MX** — inbound transport hardening, plus
  RFC 7505 null-MX detection.

Then it prints the exact DNS records to publish.

### Accuracy guardrails

These exist because a report full of false findings gets ignored:

- **A negative DKIM result is reported as inconclusive, never as "DKIM
  missing."** Selectors are arbitrary strings and cannot be enumerated from
  DNS. Use `--selector` with the value from a real `DKIM-Signature` header.
- **Wildcard `*._domainkey` is detected with a control probe.** Some zones
  answer for *any* selector; without the control every probe looks like a hit
  and you get dozens of bogus entries instead of one real observation.
- **Null MX (`0 .`) suppresses inbound-transport findings.** A domain that
  declares it accepts no mail should not be told to deploy MTA-STS.
- **A revoked DKIM selector (`p=` empty) is INFO, not a vulnerability** — it's
  the RFC 6376 way to retire a key, so normal rotation isn't flagged as a flaw.
- **`--no-fetch` never manufactures a finding.** If the MTA-STS policy wasn't
  fetched, the report says so instead of claiming it's unusable.

### Passive by design

Everything here reads **public DNS** over DNS-over-HTTPS (Cloudflare, falling
back to Google). The only request that touches the target's own infrastructure
is the well-known MTA-STS policy file over HTTPS, which `--no-fetch` disables.
Nothing is sent, probed or exploited — this is the same data any receiving mail
server consults.

## This is not an application test

`web audit` observes; it does not probe. No parameter, form, path or port is
touched, so it reports whether a control is present and never that the
application behind it is sound.

Two other commands do reach into an application, and both are documented in
[web-app.md](web-app.md):

- `coldlight webscan` — ColdLight's own probing of authorisation, anonymous
  access, reflection and session rotation, gated on a scope file exactly as
  `probe` is.
- `coldlight web import` — somebody else's ZAP, Nuclei or SARIF report,
  carried into the deliverable with their name on every finding.

Web application logic and authorisation remain an **external** assurance
class whichever of these you run. See [assurance.md](assurance.md).
