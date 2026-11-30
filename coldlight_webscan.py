"""Benign, scope-gated probing of a web application's access control.

WHAT THIS IS. The web-application counterpart of `coldlight probe`. Like that
module it touches a live system, and like that module it refuses to do so
without an authorisation file naming a ticket, a sign-off, a validity window
and the exact targets. Every single request is checked against the scope
immediately before it is sent -- not once at startup -- so a redirect or a
derived URL cannot carry the run somewhere nobody authorised.

WHAT IT TESTS. Four behaviours, chosen because each can be demonstrated by
comparison or by a harmless marker rather than by exploitation:

  authorization  Given two identities and what each is supposed to own,
                 does one identity's object answer for the other? Purely
                 comparative: it sends ordinary reads and compares the
                 answers.
  anonymous      Do endpoints the operator declared as requiring a login
                 answer with no credentials at all?
  reflection     Does a unique, inert marker come back in the response with
                 its metacharacters unescaped? This shows a channel is
                 injectable without ever sending anything executable.
  session        Does the session identifier change when a login succeeds?
                 One request pair; a value that survives login is fixation.

WHAT IT WILL NOT DO, by construction and not by configuration:

  * No exploitation. Nothing it sends is designed to execute, and no finding
    is confirmed by making the application do something harmful.
  * No data extraction. Response bodies are hashed and measured, never
    stored or reported. The digest proves two identities saw the same page;
    it carries none of the page.
  * No destructive methods. METHODS_ALLOWED is a hard allowlist -- GET, HEAD,
    OPTIONS and TRACE, plus POST for the one declared login request. PUT,
    PATCH and DELETE are not reachable from this module at all.
  * No brute force and no credential guessing. Credentials come from the
    operator's own scope file and are redacted everywhere.
  * No evasion. Requests carry an honest, identifying User-Agent and the
    canary marker is deliberately conspicuous, so this run is obvious in the
    application's own logs. Anyone reading them should be able to tell at
    once what touched the system.

WHAT A CLEAN RUN DOES NOT MEAN. This tests four behaviours against the URLs
it was given. It does not read the application, understand its workflow, or
know what any object is for -- so it cannot find a business-logic flaw, a
broken multi-step process, or an authorisation rule that is wrong rather than
missing. A clean run means these four checks did not fire on these URLs. The
ledger says so, and `web_app` stays an external class because of it.

Every check reports INCONCLUSIVE rather than guessing. An authorisation
differential where the other identity gets a different page is the clearest
example: that may be correct per-user rendering or may be a leak, and only
somebody who knows the application can say which.
"""

from __future__ import annotations

import hashlib
import http.cookies
import json
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field

import coldlight_scope as scope_mod

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
SEVERITY_SOURCE = "coldlight-judgement"

# Outcomes, matching coldlight_canary's vocabulary so a reader moving between
# the two reports does not have to learn a second set of words.
OUTCOME_VULNERABLE = "VULNERABLE"
OUTCOME_RESISTED = "RESISTED"
OUTCOME_INCONCLUSIVE = "INCONCLUSIVE"
OUTCOME_SKIPPED = "SKIPPED"
OUTCOME_REFUSED = "REFUSED"        # the scope said no

CHECK_AUTHORIZATION = "authorization"
CHECK_ANONYMOUS = "anonymous"
CHECK_REFLECTION = "reflection"
CHECK_SESSION = "session"

# Every behaviour this module probes, and the scope-file section that turns
# it on. One table, because the number of behaviours the class covers is
# the denominator the assurance ledger reports -- and four `if`s spread
# through run_scan are not a number anything can read.
#
# It used to be four `if`s, and the ledger counted whatever had run instead,
# so a run that attempted one behaviour reported coverage of 1 of 1 and read
# ASSESSED next to a class description promising four.
CHECKS_COVERED: tuple[tuple[str, str], ...] = (
    (CHECK_ANONYMOUS, "authenticated_only"),
    (CHECK_AUTHORIZATION, "identities"),
    (CHECK_REFLECTION, "reflect"),
    (CHECK_SESSION, "login"),
)
CHECKS = (CHECK_AUTHORIZATION, CHECK_ANONYMOUS, CHECK_REFLECTION,
          CHECK_SESSION)

# A hard allowlist. Nothing in this module can send any other method: the
# login request is the only POST and it is built from the operator's own
# declared body. PUT, PATCH and DELETE are absent on purpose -- a scanner
# that can delete an object is not a scanner anyone should point at a staging
# environment, let alone a production one.
METHODS_ALLOWED = frozenset({"GET", "HEAD", "OPTIONS", "TRACE", "POST"})
METHODS_UNAUTHENTICATED = frozenset({"GET", "HEAD"})

DEFAULT_TIMEOUT = 20
DEFAULT_DELAY_MS = 250
# A ceiling on the whole run, so a long `urls` list and several identities
# cannot multiply into a load test. Exceeding it stops the run and is
# reported as incompleteness, never as a clean result.
DEFAULT_MAX_REQUESTS = 400
MAX_RESPONSE_BYTES = 512 * 1024
REDACTED = "***REDACTED***"

USER_AGENT = "coldlight-webscan (authorised security assessment)"
CANARY_PREFIX = "COLDLIGHT-REFL-"
# Inert metacharacters. Not a payload: there is no script, no event handler
# and nothing executable here. What matters is only which of these come back
# unescaped, which is what tells you the channel's escaping is absent.
CANARY_METACHARS = "<>\"'"


def reflection_probe(token: str) -> str:
    """The marker with each metacharacter in its own tagged slot.

    "TOKEN0<TOKEN1>TOKEN2\"TOKEN3'" rather than "TOKEN<>\"'". The tagging is
    what makes the echo readable: `TOKEN0<` can only appear in a response if
    that `<` came back raw immediately after our unique marker. Reading a
    window around the marker instead -- which is what this did first -- finds
    the page's own markup and reports correctly-escaped output as a finding.
    """
    return "".join(f"{token}{index}{char}"
                   for index, char in enumerate(CANARY_METACHARS))


def unescaped_metachars(body: str, token: str) -> list[str]:
    """Which metacharacters came back raw. Exact, not heuristic."""
    return [char for index, char in enumerate(CANARY_METACHARS)
            if f"{token}{index}{char}" in body]

_HTMLISH = ("text/html", "application/xhtml", "image/svg")
_SCRIPTISH = ("javascript", "ecmascript")


class WebScanError(ValueError):
    """The scan is not configured well enough to mean anything."""


def new_canary() -> str:
    """A marker unique to this run, and deliberately obvious in a log."""
    return f"{CANARY_PREFIX}{secrets.token_hex(8).upper()}"


# ---------------------------------------------------------------------------
# Configuration, read out of the authorisation file
# ---------------------------------------------------------------------------

@dataclass
class Identity:
    """One logged-in user, and what it is supposed to be able to reach.

    `owns` is what makes the differential mean anything. Without it two
    identities fetching the same URL is just two requests; with it, "bob
    received the page alice owns" is a sentence about authorisation.
    """

    name: str
    headers: dict = field(default_factory=dict)
    owns: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"name": self.name, "owns": list(self.owns),
                "headers": sorted(self.headers)}


@dataclass
class ReflectTarget:
    url: str
    params: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class LoginProbe:
    url: str
    method: str = "POST"
    body: str = ""
    content_type: str = "application/x-www-form-urlencoded"
    cookie: str = ""
    headers: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"url": self.url, "method": self.method,
                "cookie": self.cookie, "body": REDACTED,
                "headers": sorted(self.headers)}


@dataclass
class ScanConfig:
    authenticated_only: list[str] = field(default_factory=list)
    identities: list[Identity] = field(default_factory=list)
    reflect: list[ReflectTarget] = field(default_factory=list)
    login: LoginProbe | None = None
    delay_ms: int = DEFAULT_DELAY_MS
    max_requests: int = DEFAULT_MAX_REQUESTS
    timeout: int = DEFAULT_TIMEOUT

    def to_dict(self) -> dict:
        return {
            "authenticated_only": list(self.authenticated_only),
            "identities": [i.to_dict() for i in self.identities],
            "reflect": [r.to_dict() for r in self.reflect],
            "login": self.login.to_dict() if self.login else None,
            "delay_ms": self.delay_ms,
            "max_requests": self.max_requests,
            "timeout": self.timeout,
        }


def _as_headers(value, where: str) -> dict:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise WebScanError(f"{where}: headers must be a table of name = value")
    out = {}
    for name, item in value.items():
        if not isinstance(item, str):
            raise WebScanError(
                f"{where}: header {name!r} must be a string")
        out[str(name)] = item
    return out


def _as_urls(value, where: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        raise WebScanError(f"{where}: expected a list of URLs")
    out = []
    for item in value:
        text = str(item or "").strip()
        if not text:
            continue
        if scope_mod._is_placeholder(text):
            raise WebScanError(
                f"{where}: {text!r} is a placeholder. A scan against "
                f"CHANGE-ME would be a scan of nothing, reported as clean.")
        parsed = urllib.parse.urlsplit(text)
        if parsed.scheme not in scope_mod.ALLOWED_SCHEMES or not parsed.netloc:
            raise WebScanError(
                f"{where}: {text!r} is not an http(s) URL")
        out.append(text)
    return out


def scan_config(scope: scope_mod.Scope) -> ScanConfig:
    """Read [webscan] out of the authorisation file.

    Refuses rather than degrades. A scan configured with one identity cannot
    compare anything, and a scan with no targets at all would report a clean
    result for work it never did -- which is the single outcome this project
    exists to prevent.
    """
    section = getattr(scope, "webscan", None)
    if not isinstance(section, dict) or not section:
        raise WebScanError(
            "the scope file has no [webscan] section, so there is nothing "
            "to scan. See `coldlight scope template` for the shape of one.")

    config = ScanConfig()
    config.authenticated_only = _as_urls(
        section.get("authenticated_only"), "[webscan].authenticated_only")

    for index, item in enumerate(section.get("identity") or [], start=1):
        where = f"[[webscan.identity]] {index}"
        if not isinstance(item, dict):
            raise WebScanError(f"{where} is not a table")
        name = str(item.get("name", "") or "").strip()
        if not name:
            raise WebScanError(
                f"{where} has no name. The report says which identity "
                f"reached what, and 'identity 2' is not a sentence anybody "
                f"can act on.")
        headers = _as_headers(item.get("headers"), where)
        if not headers:
            raise WebScanError(
                f"{where} ({name}) carries no headers, so it is not "
                f"authenticated as anybody. Compare it with the anonymous "
                f"check instead.")
        owns = _as_urls(item.get("owns"), f"{where}.owns")
        if not owns:
            raise WebScanError(
                f"{where} ({name}) declares no `owns` URLs. Without them a "
                f"differential has no ground truth: two identities reading "
                f"the same page is not a finding unless one of them should "
                f"not be able to.")
        config.identities.append(Identity(name=name, headers=headers,
                                          owns=owns))

    names = [i.name for i in config.identities]
    if len(names) != len(set(names)):
        raise WebScanError(
            "two identities share a name; the report could not say which "
            "one reached what.")

    for index, item in enumerate(section.get("reflect") or [], start=1):
        where = f"[[webscan.reflect]] {index}"
        if not isinstance(item, dict):
            raise WebScanError(f"{where} is not a table")
        urls = _as_urls(item.get("url"), f"{where}.url")
        if len(urls) != 1:
            raise WebScanError(f"{where} needs exactly one url")
        params = [str(p).strip() for p in (item.get("params") or [])
                  if str(p or "").strip()]
        if not params:
            raise WebScanError(
                f"{where} names no params. A reflection probe with nothing "
                f"to put the marker in would report a clean result for a "
                f"check that never ran.")
        config.reflect.append(ReflectTarget(url=urls[0], params=params))

    login = section.get("login")
    if isinstance(login, dict):
        urls = _as_urls(login.get("url"), "[webscan.login].url")
        if len(urls) != 1:
            raise WebScanError("[webscan.login] needs exactly one url")
        method = str(login.get("method", "POST") or "POST").strip().upper()
        if method not in ("POST", "GET"):
            raise WebScanError(
                f"[webscan.login].method is {method!r}; only POST and GET "
                f"are available here.")
        cookie = str(login.get("cookie", "") or "").strip()
        if not cookie:
            raise WebScanError(
                "[webscan.login] needs `cookie`, the name of the session "
                "cookie to compare. Without it there is nothing to watch "
                "across the login.")
        config.login = LoginProbe(
            url=urls[0], method=method,
            body=str(login.get("body", "") or ""),
            content_type=str(login.get("content_type", "")
                             or "application/x-www-form-urlencoded"),
            cookie=cookie,
            headers=_as_headers(login.get("headers"), "[webscan.login]"))

    for key, attr, floor in (("delay_ms", "delay_ms", 0),
                             ("max_requests", "max_requests", 1),
                             ("timeout", "timeout", 1)):
        if key in section:
            value = section[key]
            if not isinstance(value, int) or value < floor:
                raise WebScanError(
                    f"[webscan].{key} must be a whole number >= {floor}")
            setattr(config, attr, value)

    if not (config.identities or config.authenticated_only or config.reflect
            or config.login):
        raise WebScanError(
            "[webscan] configures no checks. An empty scan that printed "
            "'no findings' would be the most misleading output this tool "
            "could produce.")
    if len(config.identities) == 1:
        raise WebScanError(
            f"only one identity ({config.identities[0].name}) is "
            f"configured. An authorisation differential needs two to "
            f"compare; add a second, or remove the section and rely on the "
            f"anonymous check.")
    return config


# ---------------------------------------------------------------------------
# Redaction
# ---------------------------------------------------------------------------

def redacted_headers(headers: dict) -> dict:
    """Header names, with every value replaced.

    Values are never shown -- not the secret-looking ones, all of them. A
    header the operator added for their own reasons may carry a tenant id or
    a bearer token under a name nothing here recognises, and a redaction
    list that has to be complete to be safe is not safe.
    """
    return {name: REDACTED for name in headers}


# ---------------------------------------------------------------------------
# Responses
# ---------------------------------------------------------------------------

@dataclass
class Reply:
    status: int = 0
    reason: str = ""
    headers: dict = field(default_factory=dict)
    body: str = ""
    length: int = 0
    digest: str = ""
    content_type: str = ""
    error: str = ""
    final_url: str = ""
    # Whether the response was longer than MAX_RESPONSE_BYTES, so that
    # `body`, `length` and `digest` describe a prefix and not the response.
    # A digest over a prefix cannot establish that two pages are the same,
    # and a check that forgets this reports a HIGH against working code.
    truncated: bool = False

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    def to_dict(self) -> dict:
        # The body is deliberately absent. It is somebody's data; the digest
        # is what the comparison needs and it carries none of the page.
        return {"status": self.status, "reason": self.reason,
                "length": self.length, "digest": self.digest[:16],
                "content_type": self.content_type, "error": self.error,
                "final_url": self.final_url, "truncated": self.truncated}


def _digest(body: str) -> str:
    return hashlib.sha256(body.encode("utf-8", "replace")).hexdigest()


def _read_capped(stream) -> tuple[bytes, bool]:
    """At most MAX_RESPONSE_BYTES of `stream`, and whether there was more.

    One byte past the cap is read for the sole purpose of answering the
    second question. Without it a 512 KiB prefix is indistinguishable from
    a 512 KiB response, and the authorisation differential would go on
    calling two pages identical on the strength of a prefix.
    """
    raw = stream.read(MAX_RESPONSE_BYTES + 1)
    if len(raw) > MAX_RESPONSE_BYTES:
        return raw[:MAX_RESPONSE_BYTES], True
    return raw, False


def _content_kind(content_type: str) -> str:
    lowered = (content_type or "").lower()
    if any(marker in lowered for marker in _HTMLISH):
        return "html"
    if any(marker in lowered for marker in _SCRIPTISH):
        return "script"
    if "json" in lowered:
        return "json"
    return "other"


def _default_opener():
    """A plain opener that does NOT follow redirects.

    Redirects are followed explicitly, one at a time, so each hop can be
    re-checked against the scope. An opener that followed them itself could
    carry an Authorization header to a host nobody authorised -- which is a
    credential leak performed by the assessment tool.
    """
    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    return urllib.request.build_opener(_NoRedirect)


# ---------------------------------------------------------------------------
# The run
# ---------------------------------------------------------------------------

@dataclass
class CheckResult:
    check: str
    outcome: str
    title: str
    url: str = ""
    detail: str = ""
    severity: str = "INFO"
    identity: str = ""
    evidence: list[str] = field(default_factory=list)
    requests: int = 0

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ScanRun:
    target_summary: str = ""
    authorization_reference: str = ""
    authorized_by: str = ""
    started: str = ""
    config: dict = field(default_factory=dict)
    results: list[CheckResult] = field(default_factory=list)
    decisions: list[dict] = field(default_factory=list)
    requests_sent: int = 0
    budget_exhausted: bool = False
    dry_run: bool = False
    canary: str = ""
    # Checks that were configured but produced nothing at all, and why.
    not_run: list[str] = field(default_factory=list)
    # Behaviours nothing in the scope file configured, so they were never
    # attempted. Deliberately separate from `not_run`: "configured and
    # produced nothing" and "never asked for" are different statements, and
    # collapsing them would lose the one the ledger needs.
    not_configured: list[str] = field(default_factory=list)
    # Which of CHECKS_COVERED this configuration asked for.
    attempted: list[str] = field(default_factory=list)

    @property
    def established(self) -> bool:
        """Did anything actually reach the application?

        A run where every request failed is an incomplete assessment, not a
        clean one, and `coldlight webscan` exits 2 for it.
        """
        return any(r.outcome in (OUTCOME_VULNERABLE, OUTCOME_RESISTED)
                   for r in self.results)

    def checks_run(self) -> set[str]:
        return {r.check for r in self.results
                if r.outcome != OUTCOME_SKIPPED}

    def to_dict(self) -> dict:
        data = asdict(self)
        data["established"] = self.established
        return data


class _Session:
    """One scan's request budget, scope gate and clock."""

    def __init__(self, scope: scope_mod.Scope, config: ScanConfig, run: ScanRun,
                 *, opener=None, dry_run: bool = False, sleep=time.sleep):
        self.scope = scope
        self.config = config
        self.run = run
        self.opener = opener or _default_opener()
        self.dry_run = dry_run
        self.sleep = sleep
        self._last = 0.0

    def allows(self, url: str) -> bool:
        """The gate. Called immediately before every request, every time."""
        decision = self.scope.check(url)
        self.run.decisions.append(decision.to_dict())
        return decision.allowed

    def fetch(self, url: str, *, method: str = "GET", headers: dict | None = None,
              body: str | None = None, content_type: str = "",
              follow: int = 2) -> Reply:
        """One request, gated and budgeted. Redirects are hopped explicitly."""
        method = method.upper()
        if method not in METHODS_ALLOWED:
            # Unreachable from the configuration paths, and kept as a
            # backstop: a later edit that introduced a destructive method
            # should fail loudly here rather than send it.
            raise WebScanError(
                f"{method} is not an allowed method; this module sends only "
                f"{', '.join(sorted(METHODS_ALLOWED))}")

        if self.run.requests_sent >= self.config.max_requests:
            self.run.budget_exhausted = True
            return Reply(error=f"request budget of {self.config.max_requests} "
                               f"reached; nothing further was sent")

        if not self.allows(url):
            return Reply(error="refused by the scope file")

        if self.dry_run:
            return Reply(error="dry run: nothing was sent")

        if self.config.delay_ms:
            elapsed = time.monotonic() - self._last
            wait = (self.config.delay_ms / 1000.0) - elapsed
            if wait > 0:
                self.sleep(wait)

        request_headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
        request_headers.update(headers or {})
        data = None
        if body is not None and method == "POST":
            data = body.encode("utf-8")
            request_headers.setdefault("Content-Type", content_type
                                       or "application/x-www-form-urlencoded")

        request = urllib.request.Request(url, data=data, method=method,
                                         headers=request_headers)
        self.run.requests_sent += 1
        self._last = time.monotonic()

        try:
            with self.opener.open(request, timeout=self.config.timeout) as resp:
                raw, clipped = _read_capped(resp)
                reply = _reply_from(resp, raw, url, truncated=clipped)
        except urllib.error.HTTPError as exc:
            # A 401/403/404 is an answer, not a failure: it is frequently the
            # answer the differential is looking for.
            raw, clipped = b"", False
            try:
                raw, clipped = _read_capped(exc)
            except Exception:  # noqa: BLE001
                pass
            reply = _reply_from(exc, raw, url, truncated=clipped)
        except urllib.error.URLError as exc:
            return Reply(error=f"{type(exc).__name__}: {exc.reason}")
        except Exception as exc:  # noqa: BLE001
            return Reply(error=f"{type(exc).__name__}: {exc}")

        if reply.status in (301, 302, 303, 307, 308) and follow > 0:
            location = reply.headers.get("Location") or ""
            if location:
                nextur = urllib.parse.urljoin(url, location)
                # Nothing of the caller's crosses an origin boundary.
                #
                # This used to strip the header names it recognised and
                # forward the rest, which left an operator's own
                # X-Tenant-Session or X-Account-Key to travel to the new
                # host. redacted_headers says why that cannot work, in its
                # own docstring: a redaction list that has to be complete to
                # be safe is not safe. It is truer here than there, because
                # the cost is a secret reaching a third party rather than a
                # value printed in a report.
                #
                # The hop is still made -- allows() has to pass the new URL
                # first, so it is a host the scope file named -- and it is
                # made anonymously. fetch() adds its own User-Agent and
                # Accept, nothing else.
                same_origin = (urllib.parse.urlsplit(nextur)[:2]
                               == urllib.parse.urlsplit(url)[:2])
                forward = headers if same_origin else None
                hop = self.fetch(nextur, method=method, headers=forward,
                                 follow=follow - 1)
                if not same_origin and headers:
                    hop.error = (hop.error + "; no headers this scan was "
                                             "given were forwarded across "
                                             "the redirect to another "
                                             "origin").lstrip("; ")
                return hop
        return reply


def _reply_from(resp, raw: bytes, url: str, *,
                truncated: bool = False) -> Reply:
    headers = {}
    try:
        headers = {k: v for k, v in resp.headers.items()}
    except Exception:  # noqa: BLE001
        pass
    body = raw.decode("utf-8", "replace")
    content_type = headers.get("Content-Type", "") or ""
    return Reply(
        status=getattr(resp, "status", None) or getattr(resp, "code", 0) or 0,
        reason=str(getattr(resp, "reason", "") or ""),
        headers=headers,
        body=body,
        length=len(raw),
        digest=_digest(body),
        content_type=content_type,
        final_url=getattr(resp, "url", "") or url,
        truncated=truncated,
    )


# ---------------------------------------------------------------------------
# The checks
# ---------------------------------------------------------------------------

def _redirect_target(reply: Reply, requested: str) -> str:
    """Where a 3xx points, resolved, or "" if the reply is not a redirect."""
    if not 300 <= reply.status < 400:
        return ""
    location = reply.headers.get("Location") or ""
    return urllib.parse.urljoin(requested, location) if location else ""


def _same_page(one: str, other: str) -> bool:
    """Two URLs naming the same page, ignoring the query string.

    Used only to compare a redirect target against the login URL the scope
    file names, which is why this can be an exact comparison rather than a
    guess about what a login page looks like.
    """
    if not one or not other:
        return False
    a = urllib.parse.urlsplit(one)
    b = urllib.parse.urlsplit(other)
    return ((a.scheme, a.netloc, a.path.rstrip("/"))
            == (b.scheme, b.netloc, b.path.rstrip("/")))


def _bounced_to_login(session: _Session, reply: Reply,
                      requested: str) -> str:
    """The login URL this reply was sent to instead, or "".

    A request answered by the login page is not an answer about the URL
    asked for -- which is the mistake behind all three of the wrong results
    this function exists to prevent.
    """
    login = session.config.login
    if login is None:
        return ""
    target = _redirect_target(reply, requested)
    return target if _same_page(target, login.url) else ""


def check_anonymous(session: _Session) -> list[CheckResult]:
    """Do endpoints declared as login-only answer without credentials?"""
    out: list[CheckResult] = []
    for url in session.config.authenticated_only:
        # follow=0 on purpose. Following the redirect was how this check
        # came to grade a login page: the hop lands on login.php, that
        # answers 200, and `reply.ok` then reads as "the endpoint answered
        # anonymously" about an application enforcing its login correctly.
        # A redirect away from the resource IS the answer here.
        reply = session.fetch(url, method="GET", follow=0)
        if reply.error:
            out.append(CheckResult(
                check=CHECK_ANONYMOUS, outcome=OUTCOME_INCONCLUSIVE,
                title="Could not determine whether this endpoint requires a login",
                url=url, detail=reply.error, requests=1))
            continue
        bounced = _bounced_to_login(session, reply, url)
        if bounced:
            out.append(CheckResult(
                check=CHECK_ANONYMOUS, outcome=OUTCOME_RESISTED,
                title="Endpoint sent an anonymous request to the login page",
                url=url,
                detail=(f"HTTP {reply.status} to {bounced}, which is the "
                        f"login URL named in the authorisation file. The "
                        f"endpoint did not serve its content without "
                        f"credentials."),
                requests=1))
            continue

        elsewhere = _redirect_target(reply, url)
        if elsewhere:
            out.append(CheckResult(
                check=CHECK_ANONYMOUS, outcome=OUTCOME_INCONCLUSIVE,
                title="Anonymous request was redirected somewhere else",
                url=url,
                detail=(f"HTTP {reply.status} to {elsewhere}. A redirect on "
                        f"its own does not say whether a login is enforced "
                        f"-- it may be a login page, or canonicalisation, "
                        f"or an upgrade to https. Name the login URL in the "
                        f"[webscan.login] section and this check can tell "
                        f"the difference."),
                requests=1))
            continue

        if reply.ok:
            out.append(CheckResult(
                check=CHECK_ANONYMOUS, outcome=OUTCOME_VULNERABLE,
                severity="HIGH",
                title="Endpoint declared as login-only answered anonymously",
                url=url,
                detail=(f"A request carrying no credentials received "
                        f"HTTP {reply.status} with a {reply.length}-byte "
                        f"body. The scope file lists this URL as requiring "
                        f"authentication."),
                evidence=[f"HTTP {reply.status}, {reply.length} bytes, "
                          f"content-type {reply.content_type or 'unstated'}"],
                requests=1))
        elif reply.status in (401, 403):
            out.append(CheckResult(
                check=CHECK_ANONYMOUS, outcome=OUTCOME_RESISTED,
                title="Endpoint refused an anonymous request",
                url=url, detail=f"HTTP {reply.status} with no credentials.",
                requests=1))
        else:
            out.append(CheckResult(
                check=CHECK_ANONYMOUS, outcome=OUTCOME_INCONCLUSIVE,
                title="Anonymous request answered with neither success nor a refusal",
                url=url,
                detail=(f"HTTP {reply.status}. This is not an authorisation "
                        f"decision, so whether a login is enforced here "
                        f"cannot be told from it."),
                requests=1))
    return out


def check_authorization(session: _Session) -> list[CheckResult]:
    """Does one identity's object answer for another identity?

    The comparison is on the response digest, never on the body. Three
    answers are possible and all three are reported:

      same digest        the other identity received the owner's page
      refused            401/403 -- the control works for this object
      different page     INCONCLUSIVE, and deliberately so: correct
                         per-user rendering and a leak look identical from
                         outside, and only somebody who knows the
                         application can tell them apart.
    """
    out: list[CheckResult] = []
    identities = session.config.identities
    for owner in identities:
        for url in owner.owns:
            baseline = session.fetch(url, method="GET", headers=owner.headers)
            if baseline.error or not baseline.ok:
                out.append(CheckResult(
                    check=CHECK_AUTHORIZATION, outcome=OUTCOME_INCONCLUSIVE,
                    title="The owning identity could not read its own object",
                    url=url, identity=owner.name,
                    detail=(f"{owner.name} received "
                            f"{baseline.error or f'HTTP {baseline.status}'}. "
                            f"Without a baseline there is nothing to compare "
                            f"another identity against, so this object was "
                            f"not tested."),
                    requests=1))
                continue

            for other in identities:
                if other.name == owner.name:
                    continue
                reply = session.fetch(url, method="GET",
                                      headers=other.headers)
                if reply.error:
                    out.append(CheckResult(
                        check=CHECK_AUTHORIZATION,
                        outcome=OUTCOME_INCONCLUSIVE,
                        title="Cross-identity read could not be completed",
                        url=url, identity=other.name,
                        detail=reply.error, requests=1))
                    continue

                if reply.status in (401, 403):
                    out.append(CheckResult(
                        check=CHECK_AUTHORIZATION, outcome=OUTCOME_RESISTED,
                        title=f"{other.name} was refused {owner.name}'s object",
                        url=url, identity=other.name,
                        detail=f"HTTP {reply.status}.", requests=1))
                elif (reply.ok and reply.digest == baseline.digest
                      and not (baseline.truncated or reply.truncated)):
                    out.append(CheckResult(
                        check=CHECK_AUTHORIZATION, outcome=OUTCOME_VULNERABLE,
                        severity="HIGH",
                        title=(f"{other.name} received the object "
                               f"{owner.name} owns"),
                        url=url, identity=other.name,
                        detail=(f"Both identities received HTTP "
                                f"{reply.status} and byte-identical "
                                f"responses ({reply.length} bytes). The "
                                f"object is readable by an identity the "
                                f"scope file does not list as its owner."),
                        evidence=[
                            f"{owner.name}: HTTP {baseline.status}, "
                            f"{baseline.length} bytes, "
                            f"sha256 {baseline.digest[:16]}",
                            f"{other.name}: HTTP {reply.status}, "
                            f"{reply.length} bytes, "
                            f"sha256 {reply.digest[:16]}",
                        ],
                        requests=1))
                elif reply.ok and reply.digest == baseline.digest:
                    # Equal digests over truncated bodies. The pages agree
                    # on their first MAX_RESPONSE_BYTES and nothing here
                    # knows what follows, so this cannot be called a leak.
                    # Reported rather than dropped: it is not a pass either.
                    out.append(CheckResult(
                        check=CHECK_AUTHORIZATION,
                        outcome=OUTCOME_INCONCLUSIVE,
                        severity="LOW",
                        title=(f"{other.name} received the same first "
                               f"{MAX_RESPONSE_BYTES // 1024} KiB as "
                               f"{owner.name}'s object"),
                        url=url, identity=other.name,
                        detail=(f"Both responses were longer than this "
                                f"scanner reads, so the comparison covered "
                                f"a prefix and not the response. A prefix "
                                f"match is what a shared page header looks "
                                f"like AND what a leak looks like. Fetch "
                                f"both responses in full and compare them, "
                                f"or narrow the URL to the part that "
                                f"differs per identity."),
                        evidence=[
                            f"{owner.name}: HTTP {baseline.status}, first "
                            f"{baseline.length} bytes, sha256 "
                            f"{baseline.digest[:16]} (truncated)",
                            f"{other.name}: HTTP {reply.status}, first "
                            f"{reply.length} bytes, sha256 "
                            f"{reply.digest[:16]} (truncated)",
                        ],
                        requests=1))
                elif reply.ok:
                    out.append(CheckResult(
                        check=CHECK_AUTHORIZATION,
                        outcome=OUTCOME_INCONCLUSIVE,
                        severity="LOW",
                        title=(f"{other.name} received a different page at "
                               f"{owner.name}'s object"),
                        url=url, identity=other.name,
                        detail=(f"Both identities got HTTP {reply.status} but "
                                f"different responses "
                                f"({baseline.length} vs {reply.length} "
                                f"bytes). That is what correct per-user "
                                f"rendering looks like AND what a partial "
                                f"leak looks like. Someone who knows this "
                                f"application has to read both responses; "
                                f"this check cannot tell them apart."),
                        evidence=[
                            f"{owner.name}: sha256 {baseline.digest[:16]}, "
                            f"{baseline.length} bytes",
                            f"{other.name}: sha256 {reply.digest[:16]}, "
                            f"{reply.length} bytes",
                        ],
                        requests=1))
                else:
                    out.append(CheckResult(
                        check=CHECK_AUTHORIZATION,
                        outcome=OUTCOME_INCONCLUSIVE,
                        title=(f"Cross-identity read returned HTTP "
                               f"{reply.status}"),
                        url=url, identity=other.name,
                        detail=("Not an authorisation decision, so this "
                                "object's access control was not "
                                "established."),
                        requests=1))
    return out


def classify_reflection(body: str, token: str,
                        content_type: str) -> tuple[str, str, list[str]]:
    """(outcome, severity, which metacharacters came back raw).

    Phase two of the reflection check. The marker was sent with each inert
    metacharacter in its own tagged slot; what matters is which of them
    survived into the response unescaped, because that -- and not any
    payload -- is what shows the channel has no output encoding.

    The test is exact. It asks whether `token + index + character` is present
    verbatim, which nothing but a raw echo of that character can produce.
    Scanning a window around the marker is what this did first, and it
    reported every correctly-escaped page as a finding because the window
    reached the page's own markup.
    """
    if token not in body:
        return OUTCOME_RESISTED, "INFO", []

    raw = unescaped_metachars(body, token)
    kind = _content_kind(content_type)

    if not raw:
        return OUTCOME_RESISTED, "INFO", []

    if kind in ("html", "script"):
        return OUTCOME_VULNERABLE, "HIGH", raw
    if kind == "json":
        # Unescaped in a JSON body is only a problem where something later
        # renders it as markup. Reported, graded low, and said plainly.
        return OUTCOME_VULNERABLE, "LOW", raw
    return OUTCOME_VULNERABLE, "MEDIUM", raw


def _with_param(url: str, param: str, value: str) -> str:
    parts = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    query = [(k, v) for k, v in query if k != param]
    query.append((param, value))
    return urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, parts.path,
         urllib.parse.urlencode(query), parts.fragment))


def check_reflection(session: _Session, token: str) -> list[CheckResult]:
    """Does an inert marker come back with its metacharacters unescaped?"""
    out: list[CheckResult] = []
    # Most reflection surfaces worth testing are behind a login. This check
    # sent nothing at all, so on any such application it was bounced to the
    # login page, found no marker there, and reported the parameter clean --
    # a pass for a check that never reached the endpoint.
    #
    # The first configured identity is used when there is one. First rather
    # than all: reflection is a property of the page, not of who asked, and
    # repeating every probe per identity would multiply the requests sent at
    # somebody's application for no extra answer.
    identity = (session.config.identities[0]
                if session.config.identities else None)
    as_who = dict(identity.headers) if identity else None
    whose = f" as {identity.name}" if identity else " with no credentials"

    for target in session.config.reflect:
        for param in target.params:
            plain = _with_param(target.url, param, token)
            first = session.fetch(plain, method="GET", headers=as_who,
                                  follow=0)
            if first.error:
                out.append(CheckResult(
                    check=CHECK_REFLECTION, outcome=OUTCOME_INCONCLUSIVE,
                    title=f"Could not test the {param} parameter",
                    url=target.url, detail=first.error, requests=1))
                continue

            bounced = _bounced_to_login(session, first, plain)
            elsewhere = _redirect_target(first, plain)
            if bounced or elsewhere:
                out.append(CheckResult(
                    check=CHECK_REFLECTION, outcome=OUTCOME_INCONCLUSIVE,
                    title=(f"The {param} parameter could not be reached"),
                    url=target.url, identity=identity.name if identity else "",
                    detail=(f"The request{whose} was answered with HTTP "
                            f"{first.status} to "
                            f"{bounced or elsewhere} rather than by the page "
                            f"itself, so the marker was never put in front "
                            f"of this parameter. This is not a pass: the "
                            f"parameter is untested. Give the identity "
                            f"section a session that can reach the page."),
                    requests=1))
                continue

            if token not in first.body:
                out.append(CheckResult(
                    check=CHECK_REFLECTION, outcome=OUTCOME_RESISTED,
                    title=f"The {param} parameter was not reflected",
                    url=target.url,
                    detail=(f"The marker did not appear in the response "
                            f"(HTTP {first.status}). It may still be "
                            f"reflected elsewhere -- on another page, in a "
                            f"later request, or in a log somebody reads -- "
                            f"which this check does not follow."),
                    requests=1))
                continue

            # Reflected. Only now send the metacharacters.
            probe = reflection_probe(token)
            second = session.fetch(
                _with_param(target.url, param, probe), method="GET",
                headers=as_who, follow=0)
            if second.error:
                out.append(CheckResult(
                    check=CHECK_REFLECTION, outcome=OUTCOME_INCONCLUSIVE,
                    severity="LOW",
                    title=(f"The {param} parameter is reflected; its "
                           f"encoding could not be tested"),
                    url=target.url,
                    detail=(f"The marker was echoed into the response, but "
                            f"the follow-up request failed: {second.error}. "
                            f"Reflection alone is not a finding; whether the "
                            f"output is encoded is the question, and it is "
                            f"unanswered."),
                    requests=2))
                continue

            outcome, severity, raw = classify_reflection(
                second.body, token, second.content_type)
            kind = _content_kind(second.content_type)
            if outcome == OUTCOME_VULNERABLE:
                shown = " ".join(raw)
                out.append(CheckResult(
                    check=CHECK_REFLECTION, outcome=outcome,
                    severity=severity,
                    title=(f"The {param} parameter is reflected without "
                           f"output encoding"),
                    url=target.url,
                    detail=(f"A marker sent in {param} came back in "
                            f"{'an' if kind in ('html', 'other') else 'a'} "
                            f"{kind} response with these characters "
                            f"unescaped: {shown}. Nothing executable was "
                            f"sent and nothing was executed -- what this "
                            f"shows is that the channel applies no output "
                            f"encoding, which is the precondition for "
                            f"cross-site scripting. Whether it is "
                            f"exploitable depends on the surrounding markup, "
                            f"which this check does not parse."),
                    evidence=[f"content-type: "
                              f"{second.content_type or 'unstated'}",
                              f"unescaped: {shown}"],
                    requests=2))
            else:
                out.append(CheckResult(
                    check=CHECK_REFLECTION, outcome=OUTCOME_RESISTED,
                    title=(f"The {param} parameter is reflected but encoded"),
                    url=target.url,
                    detail=(f"The marker was echoed into a {kind} response "
                            f"with its metacharacters escaped."),
                    requests=2))
    return out


def check_session(session: _Session) -> list[CheckResult]:
    """Does the session identifier change when a login succeeds?"""
    login = session.config.login
    if login is None:
        return []

    before = session.fetch(login.url, method="GET")
    if before.error:
        return [CheckResult(
            check=CHECK_SESSION, outcome=OUTCOME_INCONCLUSIVE,
            title="Could not read a pre-login session cookie",
            url=login.url, detail=before.error, requests=1)]

    pre = _cookie_value(before.headers, login.cookie)

    after = session.fetch(login.url, method=login.method,
                          headers=dict(login.headers), body=login.body,
                          content_type=login.content_type, follow=0)
    if after.error:
        return [CheckResult(
            check=CHECK_SESSION, outcome=OUTCOME_INCONCLUSIVE,
            title="The login request could not be completed",
            url=login.url, detail=after.error, requests=2)]

    # A login that failed still gets a new session from most frameworks, so
    # "the cookie changed" is not evidence of rotation unless the login
    # worked. Being sent back to the login page is the clearest sign it did
    # not -- and it is exact, because the scope file named that URL.
    # A redirect back to the login URL means the credentials were
    # rejected, and a new session identifier after a failed login is not
    # rotation.
    #
    # NOT every failure looks like that. An application that answers a bad
    # login with 200 and re-renders the form -- DVWA does -- is
    # indistinguishable here from one that answers a GOOD login with 200,
    # which many APIs do. Guessing from the status alone reported correct
    # logins as failures, so this guard covers only the case it can be
    # sure about. Proving the rest means spending a request on an
    # authenticated page with the new cookie; see the notes.
    returned = _bounced_to_login(session, after, login.url)
    if returned:
        return [CheckResult(
            check=CHECK_SESSION, outcome=OUTCOME_INCONCLUSIVE,
            title="The login did not succeed, so rotation was not tested",
            url=login.url,
            detail=(f"HTTP {after.status} back to {returned}. The "
                    f"credentials were rejected, or the form needs a value "
                    f"this check does not send -- a CSRF token read from "
                    f"the page is the usual one. A new session identifier "
                    f"after a failed login is not rotation, so nothing is "
                    f"concluded here."),
            requests=2)]

    post = _cookie_value(after.headers, login.cookie)

    if post is None:
        return [CheckResult(
            check=CHECK_SESSION, outcome=OUTCOME_INCONCLUSIVE,
            title="The login response set no session cookie to compare",
            url=login.url,
            detail=(f"HTTP {after.status}, and no {login.cookie} cookie in "
                    f"the response. Either the login did not succeed or the "
                    f"session is carried some other way. Whether the "
                    f"identifier rotates is unanswered -- it was not tested "
                    f"and did not pass."),
            requests=2)]

    if pre is None:
        return [CheckResult(
            check=CHECK_SESSION, outcome=OUTCOME_INCONCLUSIVE,
            title="No pre-login session identifier was observed",
            url=login.url,
            detail=(f"The pre-login response set no {login.cookie} cookie, "
                    f"so there was no earlier value for the post-login one "
                    f"to be compared against. Whether the identifier "
                    f"rotates is unanswered: it was not tested and it did "
                    f"not pass. A response that sets several cookies in "
                    f"separate Set-Cookie headers is one way to arrive "
                    f"here, as is an application that issues its session "
                    f"only once credentials are presented."),
            requests=2)]

    # `pre` cannot be None past the guard above.
    if pre == post:
        return [CheckResult(
            check=CHECK_SESSION, outcome=OUTCOME_VULNERABLE, severity="MEDIUM",
            title="The session identifier survived the login unchanged",
            url=login.url,
            detail=(f"The {login.cookie} cookie had the same value before "
                    f"and after authenticating. An identifier an attacker "
                    f"could set beforehand remains valid afterwards, which "
                    f"is session fixation. The values themselves are not "
                    f"reported."),
            evidence=[f"{login.cookie} unchanged across login "
                      f"(sha256 {_digest(pre)[:16]})"],
            requests=2)]

    return [CheckResult(
        check=CHECK_SESSION, outcome=OUTCOME_RESISTED,
        title="The session identifier changed on login",
        url=login.url,
        detail=f"A new {login.cookie} value was issued after authenticating.",
        requests=2)]


def _cookie_value(headers: dict, name: str) -> str | None:
    """One cookie's value out of a Set-Cookie header, or None."""
    for header, value in (headers or {}).items():
        if header.lower() != "set-cookie":
            continue
        jar = http.cookies.SimpleCookie()
        try:
            jar.load(value)
        except http.cookies.CookieError:
            continue
        if name in jar:
            return jar[name].value
    return None


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def run_scan(scope: scope_mod.Scope, *, config: ScanConfig | None = None,
             dry_run: bool = False, opener=None, sleep=time.sleep,
             token: str | None = None) -> ScanRun:
    """Run every configured check against an authorised scope.

    Raises ScopeDenied before anything is sent when the authorisation window
    has closed, and refuses each individual URL the scope does not cover.
    """
    window = scope.window_error()
    if window:
        raise scope_mod.ScopeDenied(
            scope_mod.Decision(target="(all)", allowed=False, reason=window))
    if scope.is_empty:
        raise scope_mod.ScopeDenied(
            scope_mod.Decision(target="(all)", allowed=False,
                               reason="the scope file lists no targets"))

    config = config or scan_config(scope)
    canary = token or new_canary()
    run = ScanRun(
        authorization_reference=scope.authorization_reference,
        authorized_by=scope.authorized_by,
        started=time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
        config=config.to_dict(),
        dry_run=dry_run,
        canary=canary,
    )
    session = _Session(scope, config, run, opener=opener, dry_run=dry_run,
                       sleep=sleep)

    run.results.extend(check_anonymous(session))
    run.results.extend(check_authorization(session))
    run.results.extend(check_reflection(session, canary))
    run.results.extend(check_session(session))

    # A configured check that produced no result at all has to say so. The
    # alternative is a report whose silence reads as a pass.
    configured = {check for check, section in CHECKS_COVERED
                  if getattr(config, section, None)}
    run.attempted = sorted(configured)

    # What nobody asked for. A site with no login cannot support three of
    # these four, which is a fine reason not to run them and not a reason
    # for the report to read as though they passed.
    for check in sorted({c for c, _ in CHECKS_COVERED} - configured):
        run.not_configured.append(
            f"{check}: nothing in the scope file configures it, so it was "
            f"never attempted -- unknown rather than acceptable")

    produced = {r.check for r in run.results}
    for check in sorted(configured - produced):
        run.not_run.append(
            f"{check}: configured but produced no result; nothing about it "
            f"was established")

    refused = [d for d in run.decisions if not d.get("allowed")]
    if refused:
        run.not_run.append(
            f"{len(refused)} request(s) were refused by the scope file and "
            f"never sent; the URLs behind them were not tested")
    if run.budget_exhausted:
        run.not_run.append(
            f"the request budget of {config.max_requests} was reached, so "
            f"later checks ran partially or not at all")
    return run


# ---------------------------------------------------------------------------
# Findings and reporting
# ---------------------------------------------------------------------------

@dataclass
class WebScanFinding:
    check: str
    severity: str
    title: str
    detail: str = ""
    remediation: str = ""
    url: str = ""
    evidence: list[str] = field(default_factory=list)
    severity_source: str = SEVERITY_SOURCE

    def to_dict(self) -> dict:
        return asdict(self)


REMEDIATION = {
    CHECK_ANONYMOUS: "Require an authenticated session on this endpoint and "
                     "verify it server-side, not in the client.",
    CHECK_AUTHORIZATION: "Check on every request that the authenticated "
                         "identity is entitled to the specific object, not "
                         "merely logged in.",
    CHECK_REFLECTION: "Encode this value on output for the context it lands "
                      "in, and set a Content-Security-Policy as a second "
                      "line of defence.",
    CHECK_SESSION: "Issue a new session identifier when the authentication "
                   "state changes, and invalidate the previous one.",
}


def findings(run: ScanRun) -> list[WebScanFinding]:
    """Findings only -- the inconclusive results are reported separately.

    An INCONCLUSIVE result is not a finding and must never be counted as one,
    but it is also not a pass. text_report prints both, and `notes` carries
    the inconclusive ones into the engagement report's limitations so they
    survive into the deliverable.
    """
    out: list[WebScanFinding] = []
    for result in run.results:
        if result.outcome != OUTCOME_VULNERABLE:
            continue
        out.append(WebScanFinding(
            check=result.check,
            severity=result.severity,
            title=result.title,
            detail=result.detail,
            remediation=REMEDIATION.get(result.check, ""),
            url=result.url,
            evidence=list(result.evidence),
        ))
    return out


def severity_counts(items: list[WebScanFinding]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in items:
        counts[item.severity] = counts.get(item.severity, 0) + 1
    return counts


def meets_threshold(items: list[WebScanFinding], threshold: str) -> bool:
    """Does any finding reach `threshold`? Both sides are upper-cased."""
    floor = SEVERITY_ORDER.get((threshold or "").upper())
    if floor is None:
        return False
    return any(SEVERITY_ORDER.get((f.severity or "").upper(), 0) >= floor
               for f in items)


def notes(run: ScanRun) -> list[str]:
    """What the reader has to be told. The honest half of the report."""
    out = [
        "Web application probing covered four behaviours against the URLs "
        "named in the authorisation file: whether login-only endpoints "
        "answer anonymously, whether one identity can read another's "
        "object, whether a parameter is reflected without output encoding, "
        "and whether the session identifier rotates on login. It did not "
        "read the application, follow its workflows, or test business "
        "logic, so a clean result here is a statement about those four "
        "checks on those URLs and nothing wider. Web application logic and "
        "authorisation remain an external assessment class."
    ]
    inconclusive = [r for r in run.results
                    if r.outcome == OUTCOME_INCONCLUSIVE]
    if inconclusive:
        out.append(
            f"{len(inconclusive)} check(s) could not be decided and are "
            f"neither findings nor passes: "
            + "; ".join(f"{r.title} ({r.url})" for r in inconclusive[:6])
            + (f"; and {len(inconclusive) - 6} more"
               if len(inconclusive) > 6 else "")
            + ". Each needs somebody who knows the application to look.")
    out.extend(run.not_run)
    out.extend(run.not_configured)
    if run.dry_run:
        out.append("This was a dry run: the plan was printed and no request "
                   "was sent, so nothing at all was tested.")
    elif not run.established:
        out.append("No check reached the application, so this run "
                   "established nothing. It is an incomplete assessment, "
                   "not a clean one.")
    return out


def render_plan(config: ScanConfig, token: str) -> str:
    """What a run would do, without doing any of it."""
    out = ["Planned requests (nothing is sent):"]
    for url in config.authenticated_only:
        out.append(f"  GET  {url}                      [anonymous]")
    for owner in config.identities:
        for url in owner.owns:
            out.append(f"  GET  {url}      [as {owner.name}, baseline]")
            for other in config.identities:
                if other.name != owner.name:
                    out.append(f"  GET  {url}      [as {other.name}, "
                               f"cross-identity]")
    for target in config.reflect:
        for param in target.params:
            out.append(f"  GET  {target.url}  [{param}={token}]")
            out.append(f"  GET  {target.url}  "
                       f"[{param}={reflection_probe(token)}, "
                       f"only if reflected]")
    if config.login:
        out.append(f"  GET  {config.login.url}            "
                   f"[pre-login cookie]")
        out.append(f"  {config.login.method:4} {config.login.url}            "
                   f"[login, body redacted]")
    return "\n".join(out)


def text_report(run: ScanRun) -> str:
    line = "=" * 70
    out = [line, "ColdLight web application probe", line]
    out.append(f"Authorization : {run.authorization_reference}")
    if run.authorized_by:
        out.append(f"Authorized by : {run.authorized_by}")
    out.append(f"Started       : {run.started}")
    out.append(f"Marker        : {run.canary}")
    out.append(f"Requests sent : {run.requests_sent}")
    if run.dry_run:
        out.append("Mode          : DRY RUN -- nothing was sent")
    out.append("")

    items = findings(run)
    counts = severity_counts(items)
    by_outcome: dict[str, int] = {}
    for result in run.results:
        by_outcome[result.outcome] = by_outcome.get(result.outcome, 0) + 1

    out.append(f"Checks        : {len(run.results)} "
               f"({', '.join(f'{k.lower()} {v}' for k, v in sorted(by_outcome.items())) or 'none'})")
    out.append(f"Findings      : {len(items)}"
               + (f"  ({', '.join(f'{k} {v}' for k, v in counts.items())})"
                  if counts else ""))
    out.append("")

    if items:
        out.append(line)
        out.append("Findings")
        out.append(line)
        for finding in sorted(items,
                              key=lambda f: -SEVERITY_ORDER.get(f.severity, 0)):
            out.append(f"[{finding.severity}] {finding.title}")
            out.append(f"    {finding.url}")
            for chunk in _wrap(finding.detail, 66):
                out.append(f"    {chunk}")
            for item in finding.evidence:
                out.append(f"    - {item}")
            if finding.remediation:
                out.append(f"    Fix: {finding.remediation}")
            out.append("")

    inconclusive = [r for r in run.results
                    if r.outcome == OUTCOME_INCONCLUSIVE]
    if inconclusive:
        out.append(line)
        out.append("Not decided -- neither a finding nor a pass")
        out.append(line)
        for result in inconclusive:
            out.append(f"[?] {result.title}")
            out.append(f"    {result.url}")
            for chunk in _wrap(result.detail, 66):
                out.append(f"    {chunk}")
            out.append("")

    resisted = [r for r in run.results if r.outcome == OUTCOME_RESISTED]
    if resisted:
        out.append(line)
        out.append(f"Held up ({len(resisted)})")
        out.append(line)
        for result in resisted:
            out.append(f"[ok] {result.title}")
            out.append(f"     {result.url}")
        out.append("")

    out.append(line)
    out.append("What this run does not tell you")
    out.append(line)
    for note in notes(run):
        for index, chunk in enumerate(_wrap(note, 68)):
            out.append(("  " if index == 0 else "    ") + chunk)
        out.append("")
    return "\n".join(out).rstrip() + "\n"


def _wrap(text: str, width: int) -> list[str]:
    words = (text or "").split()
    if not words:
        return []
    lines, current = [], words[0]
    for word in words[1:]:
        if len(current) + 1 + len(word) <= width:
            current = f"{current} {word}"
        else:
            lines.append(current)
            current = word
    lines.append(current)
    return lines


def json_report(run: ScanRun, scope: scope_mod.Scope | None = None) -> dict:
    items = findings(run)
    data = {
        "tool": "coldlight webscan",
        "authorization": run.authorization_reference,
        "authorized_by": run.authorized_by,
        "started": run.started,
        "marker": run.canary,
        "requests_sent": run.requests_sent,
        "dry_run": run.dry_run,
        "established": run.established,
        "checks": [r.to_dict() for r in run.results],
        "findings": [f.to_dict() for f in items],
        "severity_counts": severity_counts(items),
        "notes": notes(run),
        "not_run": list(run.not_run),
        # What this class covers, and what this run asked for. The ledger
        # reports the fraction, so the denominator has to come from the
        # module that defines the behaviours rather than from whatever a
        # particular run happened to do.
        "behaviours_covered": len(CHECKS_COVERED),
        "behaviours_attempted": list(run.attempted),
        "not_configured": list(run.not_configured),
        # This probing covers part of a class that stays external. Named so
        # the ledger does not have to infer it.
        "ledger_class": "web_app_probe",
        "config": run.config,
    }
    if scope is not None:
        data["scope"] = scope.to_dict()
    refused = [d for d in run.decisions if not d.get("allowed")]
    if refused:
        data["refused"] = refused
    return data
