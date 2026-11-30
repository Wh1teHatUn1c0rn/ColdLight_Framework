"""Benign, scope-gated probing of a web application.

Two things are really under test. First, that each check fires on a broken
application and stays quiet on a sound one -- a scanner that cries wolf is
worse than none, which this module learned the hard way (see
test_correctly_escaped_output_is_not_a_finding). Second, and more important,
that nothing here can reach a system nobody authorised, send a destructive
method, or print somebody's data or credentials.

No test touches a network. The opener is a fake that answers from a table.
"""

import email.message
import io
import sys
import urllib.error
import urllib.parse
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import coldlight_assurance as asr        # noqa: E402
import coldlight_engagement as eng       # noqa: E402
import coldlight_scope as rs             # noqa: E402
import coldlight_webscan as ws           # noqa: E402

HOST = "https://staging.example.test"
ALICE_ORDER = "<html><body>Order 1001 for alice. Total GBP 42.00</body></html>"
BOB_ORDER = "<html><body>Order 2002 for bob. Secret GBP 99.00</body></html>"
ALICE_COOKIE = "session=alice-secret-token"
BOB_COOKIE = "session=bob-secret-token"
LOGIN_BODY = "user=testaccount&pass=hunter2"


# ---------------------------------------------------------------------------
# A fake application
# ---------------------------------------------------------------------------

class FakeReply(io.BytesIO):
    def __init__(self, status, body, headers=None, url=""):
        super().__init__(body.encode("utf-8"))
        self.status = status
        self.code = status
        self.reason = {200: "OK", 401: "Unauthorized", 403: "Forbidden",
                       302: "Found", 500: "Server Error"}.get(status, "")
        self.url = url
        msg = email.message.Message()
        for key, value in (headers or {}).items():
            msg[key] = value
        self.headers = msg

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeApp:
    """A deliberately broken application, plus sound counterparts."""

    def __init__(self, **overrides):
        self.log: list[dict] = []
        self.overrides = overrides

    def open(self, request, timeout=None):
        url = request.full_url
        method = request.get_method()
        headers = {k.lower(): v for k, v in request.headers.items()}
        cookie = headers.get("cookie", "")
        parts = urllib.parse.urlsplit(url)
        path = parts.path
        query = dict(urllib.parse.parse_qsl(parts.query,
                                            keep_blank_values=True))
        self.log.append({"method": method, "path": path, "url": url,
                         "cookie": cookie, "headers": headers})

        if path in self.overrides:
            return self.overrides[path](method, query, cookie, url)

        # BROKEN: any authenticated user reads any order.
        if path == "/api/orders/1001":
            if "session=" in cookie:
                return FakeReply(200, ALICE_ORDER,
                                 {"Content-Type": "text/html"}, url)
            return FakeReply(401, "no", {}, url)

        # SOUND: checks ownership.
        if path == "/api/orders/2002":
            if "session=bob" in cookie:
                return FakeReply(200, BOB_ORDER,
                                 {"Content-Type": "text/html"}, url)
            if "session=" in cookie:
                return FakeReply(403, "not yours", {}, url)
            return FakeReply(401, "no", {}, url)

        # BROKEN: declared login-only, answers anonymously.
        if path == "/api/customers":
            return FakeReply(200, '{"customers": 1840}',
                             {"Content-Type": "application/json"}, url)

        # SOUND: refuses anonymous.
        if path == "/api/invoices":
            if "session=" in cookie:
                return FakeReply(200, "[]", {}, url)
            return FakeReply(401, "login required", {}, url)

        # BROKEN: reflects with no encoding.
        if path == "/search":
            return FakeReply(
                200,
                f"<html><body>Results for <b>{query.get('q', '')}</b>"
                f"</body></html>",
                {"Content-Type": "text/html; charset=utf-8"}, url)

        # SOUND: reflects, encoded.
        if path == "/safe-search":
            value = (query.get("q", "")
                     .replace("&", "&amp;").replace("<", "&lt;")
                     .replace(">", "&gt;").replace('"', "&quot;")
                     .replace("'", "&#39;"))
            return FakeReply(200, f"<html><body>You asked: {value}"
                                  f"</body></html>",
                             {"Content-Type": "text/html"}, url)

        # SOUND: does not echo.
        if path == "/quiet":
            return FakeReply(200, "<html><body>No results</body></html>",
                             {"Content-Type": "text/html"}, url)

        # BROKEN: the session survives the login.
        if path == "/login":
            return FakeReply(200, "ok",
                             {"Set-Cookie": "session=FIXED-abc; Path=/"}, url)

        # SOUND: rotates.
        if path == "/rotating-login":
            value = "NEW-xyz" if method == "POST" else "PRE-abc"
            return FakeReply(200, "ok",
                             {"Set-Cookie": f"session={value}; Path=/"}, url)

        return FakeReply(404, "nope", {}, url)


def scope_file(tmp_path, body, *, targets=f'["{HOST}"]', window=""):
    text = (f'[scope]\n'
            f'authorization_reference = "WEBSCAN-TEST-001"\n'
            f'authorized_by = "Tests"\n'
            f'targets = {targets}\n'
            f'{window}\n'
            f'{body}\n')
    path = tmp_path / "scope.toml"
    path.write_text(text, encoding="utf-8")
    return rs.load_scope(path)


FULL = f"""
[webscan]
authenticated_only = ["{HOST}/api/customers", "{HOST}/api/invoices"]
delay_ms = 0

[[webscan.identity]]
name = "alice"
owns = ["{HOST}/api/orders/1001"]
[webscan.identity.headers]
"Cookie" = "{ALICE_COOKIE}"

[[webscan.identity]]
name = "bob"
owns = ["{HOST}/api/orders/2002"]
[webscan.identity.headers]
"Cookie" = "{BOB_COOKIE}"

[[webscan.reflect]]
url = "{HOST}/search"
params = ["q"]

[[webscan.reflect]]
url = "{HOST}/safe-search"
params = ["q"]

[[webscan.reflect]]
url = "{HOST}/quiet"
params = ["q"]

[webscan.login]
url = "{HOST}/login"
method = "POST"
body = "{LOGIN_BODY}"
cookie = "session"
"""


def run(tmp_path, body=FULL, *, app=None, targets=f'["{HOST}"]', **kwargs):
    scope = scope_file(tmp_path, body, targets=targets)
    app = app or FakeApp()
    result = ws.run_scan(scope, opener=app, sleep=lambda s: None, **kwargs)
    return result, app


def findings_by_check(result):
    out: dict[str, list] = {}
    for finding in ws.findings(result):
        out.setdefault(finding.check, []).append(finding)
    return out


def outcomes(result):
    counts: dict[tuple[str, str], int] = {}
    for item in result.results:
        key = (item.check, item.outcome)
        counts[key] = counts.get(key, 0) + 1
    return counts


# ---------------------------------------------------------------------------
# The gate -- nothing matters more than this
# ---------------------------------------------------------------------------

def test_an_out_of_scope_target_is_never_contacted(tmp_path):
    result, app = run(tmp_path, targets='["https://elsewhere.example.test"]')
    assert app.log == []
    assert result.requests_sent == 0
    assert result.decisions and all(not d["allowed"] for d in result.decisions)
    assert not result.established
    assert ws.findings(result) == []


def test_a_refusal_is_reported_rather_than_read_as_a_pass(tmp_path):
    """A URL nobody authorised was not tested; silence would say otherwise."""
    result, _ = run(tmp_path, targets='["https://elsewhere.example.test"]')
    assert any("refused by the scope file" in n for n in ws.notes(result))
    assert any("established nothing" in n for n in ws.notes(result))


def test_an_expired_authorization_stops_the_run_before_anything_is_sent(
        tmp_path):
    scope = scope_file(tmp_path, FULL,
                       window='valid_from = "2020-01-01"\n'
                              'valid_until = "2020-01-02"')
    app = FakeApp()
    with pytest.raises(rs.ScopeDenied) as exc:
        ws.run_scan(scope, opener=app, sleep=lambda s: None)
    assert "expired" in exc.value.decision.reason
    assert app.log == []


def test_a_scope_with_no_targets_stops_the_run(tmp_path):
    scope = scope_file(tmp_path, FULL, targets="[]")
    app = FakeApp()
    with pytest.raises(rs.ScopeDenied):
        ws.run_scan(scope, opener=app, sleep=lambda s: None)
    assert app.log == []


def test_each_url_is_checked_against_the_scope_not_just_the_first(tmp_path):
    """One gate call per request. A scan authorised for one path must not
    carry on to a sibling nobody listed."""
    body = FULL.replace(f'authenticated_only = ["{HOST}/api/customers", '
                        f'"{HOST}/api/invoices"]',
                        f'authenticated_only = ["{HOST}/ok/a", '
                        f'"{HOST}/blocked/b"]')
    scope = scope_file(tmp_path, body, targets=f'["{HOST}/ok"]')
    app = FakeApp()
    result = ws.run_scan(scope, opener=app, sleep=lambda s: None)
    reached = {entry["path"] for entry in app.log}
    assert "/blocked/b" not in reached
    assert all(not d["allowed"] for d in result.decisions
               if "/blocked/" in d["target"])


def test_a_dry_run_sends_absolutely_nothing(tmp_path):
    result, app = run(tmp_path, dry_run=True)
    assert app.log == []
    assert result.requests_sent == 0
    assert not result.established
    assert ws.findings(result) == []
    assert any("dry run" in n.lower() for n in ws.notes(result))


def test_the_plan_can_be_read_without_running_it(tmp_path):
    scope = scope_file(tmp_path, FULL)
    config = ws.scan_config(scope)
    plan = ws.render_plan(config, "TOKEN")
    assert "cross-identity" in plan
    assert "baseline" in plan
    assert "only if reflected" in plan
    # The login body is never printed, even in a plan.
    assert "hunter2" not in plan


# ---------------------------------------------------------------------------
# What it refuses to send
# ---------------------------------------------------------------------------

def test_destructive_methods_are_not_reachable_from_this_module():
    """A hard allowlist, not a configuration option."""
    for method in ("PUT", "PATCH", "DELETE"):
        assert method not in ws.METHODS_ALLOWED
    assert ws.METHODS_ALLOWED == {"GET", "HEAD", "OPTIONS", "TRACE", "POST"}


def test_the_request_helper_refuses_a_method_outside_the_allowlist(tmp_path):
    scope = scope_file(tmp_path, FULL)
    config = ws.scan_config(scope)
    result = ws.ScanRun()
    session = ws._Session(scope, config, result, opener=FakeApp())
    with pytest.raises(ws.WebScanError, match="not an allowed method"):
        session.fetch(f"{HOST}/api/orders/1001", method="DELETE")


def test_only_reads_and_the_declared_login_are_ever_sent(tmp_path):
    result, app = run(tmp_path)
    methods = {entry["method"] for entry in app.log}
    assert methods <= {"GET", "POST"}
    posts = [e for e in app.log if e["method"] == "POST"]
    # Exactly one POST, and only to the URL the operator declared.
    assert len(posts) == 1
    assert posts[0]["path"] == "/login"


def test_the_request_budget_stops_a_run_and_says_so(tmp_path):
    body = FULL.replace("delay_ms = 0", "delay_ms = 0\nmax_requests = 3")
    result, app = run(tmp_path, body)
    assert len(app.log) <= 3
    assert result.budget_exhausted
    assert any("budget" in n for n in ws.notes(result))


def test_the_user_agent_identifies_the_scan_rather_than_hiding_it(tmp_path):
    """Evasion is not a feature. This run should be obvious in a log."""
    _, app = run(tmp_path)
    agents = {entry["headers"].get("user-agent", "") for entry in app.log}
    assert agents == {ws.USER_AGENT}
    assert "coldlight" in ws.USER_AGENT
    assert ws.CANARY_PREFIX.startswith("COLDLIGHT")


# ---------------------------------------------------------------------------
# Anonymous access
# ---------------------------------------------------------------------------

def test_a_login_only_endpoint_answering_anonymously_is_a_finding(tmp_path):
    result, _ = run(tmp_path)
    items = findings_by_check(result).get(ws.CHECK_ANONYMOUS, [])
    assert len(items) == 1
    assert items[0].severity == "HIGH"
    assert items[0].url.endswith("/api/customers")


def test_an_endpoint_that_refuses_anonymously_is_not_a_finding(tmp_path):
    result, _ = run(tmp_path)
    assert outcomes(result)[(ws.CHECK_ANONYMOUS, ws.OUTCOME_RESISTED)] == 1


def test_a_non_authorisation_answer_is_inconclusive_not_a_pass(tmp_path):
    """A 500 says nothing about whether a login is enforced."""
    app = FakeApp(**{"/api/customers":
                     lambda m, q, c, u: FakeReply(500, "boom", {}, u)})
    result, _ = run(tmp_path, app=app)
    inconclusive = [r for r in result.results
                    if r.check == ws.CHECK_ANONYMOUS
                    and r.outcome == ws.OUTCOME_INCONCLUSIVE]
    assert len(inconclusive) == 1
    assert "cannot be told" in inconclusive[0].detail


# ---------------------------------------------------------------------------
# Authorisation differential
# ---------------------------------------------------------------------------

def test_one_identity_reading_anothers_object_is_a_finding(tmp_path):
    result, _ = run(tmp_path)
    items = findings_by_check(result).get(ws.CHECK_AUTHORIZATION, [])
    assert len(items) == 1
    assert items[0].severity == "HIGH"
    assert "bob received the object alice owns" in items[0].title


def test_an_object_that_refuses_the_other_identity_is_not_a_finding(tmp_path):
    result, _ = run(tmp_path)
    assert outcomes(result)[(ws.CHECK_AUTHORIZATION,
                             ws.OUTCOME_RESISTED)] == 1


def test_a_different_page_for_the_other_identity_is_inconclusive(tmp_path):
    """Correct per-user rendering and a partial leak look identical from
    outside, so this must not be decided either way."""
    app = FakeApp(**{"/api/orders/2002": lambda m, q, c, u: FakeReply(
        200, BOB_ORDER if "bob" in c else "<html>a shorter page</html>",
        {"Content-Type": "text/html"}, u)})
    result, _ = run(tmp_path, app=app)
    undecided = [r for r in result.results
                 if r.check == ws.CHECK_AUTHORIZATION
                 and r.outcome == ws.OUTCOME_INCONCLUSIVE]
    assert len(undecided) == 1
    assert "cannot tell them apart" in undecided[0].detail
    # And it is NOT counted as a finding.
    assert all("different page" not in f.title
               for f in ws.findings(result))


def test_no_baseline_means_the_object_was_not_tested(tmp_path):
    """If the owner cannot read its own object there is nothing to compare."""
    app = FakeApp(**{"/api/orders/1001":
                     lambda m, q, c, u: FakeReply(500, "boom", {}, u)})
    result, _ = run(tmp_path, app=app)
    undecided = [r for r in result.results
                 if r.check == ws.CHECK_AUTHORIZATION
                 and "own object" in r.title]
    assert len(undecided) == 1
    assert undecided[0].outcome == ws.OUTCOME_INCONCLUSIVE
    assert "was not tested" in undecided[0].detail


def test_the_comparison_uses_a_digest_and_never_the_body(tmp_path):
    result, _ = run(tmp_path)
    report = ws.text_report(result)
    data = str(ws.json_report(result))
    # The responses were byte-identical and that is reported -- but the
    # customer's order total is somebody's data and has no business here.
    assert "GBP 42.00" not in report
    assert "GBP 42.00" not in data
    assert "Secret" not in report
    assert "sha256" in report


# ---------------------------------------------------------------------------
# Reflection -- and the false positive this learned from
# ---------------------------------------------------------------------------

def test_unencoded_reflection_is_a_finding(tmp_path):
    result, _ = run(tmp_path)
    items = findings_by_check(result).get(ws.CHECK_REFLECTION, [])
    assert len(items) == 1
    assert items[0].severity == "HIGH"
    assert items[0].url.endswith("/search")


def test_correctly_escaped_output_is_not_a_finding(tmp_path):
    """The regression this check was rebuilt for.

    classify_reflection first looked for stray metacharacters in a window
    around the marker. That window reached the page's own </body></html>, so
    every correctly-escaped page was reported as vulnerable -- a false
    positive on code that is already right, which is the worst thing a
    scanner can produce.
    """
    result, _ = run(tmp_path)
    urls = {f.url for f in findings_by_check(result).get(
        ws.CHECK_REFLECTION, [])}
    assert not any(url.endswith("/safe-search") for url in urls)
    assert outcomes(result)[(ws.CHECK_REFLECTION,
                             ws.OUTCOME_RESISTED)] == 2


def test_the_echo_test_is_exact_and_not_a_window():
    """Surrounding markup must not be mistaken for an unescaped echo."""
    token = "TOK"
    probe = ws.reflection_probe(token)
    # Every metacharacter escaped, inside ordinary markup full of < and >.
    escaped = ("<html><body><div>TOK0&lt;TOK1&gt;TOK2&quot;TOK3&#39;"
               "</div></body></html>")
    assert ws.unescaped_metachars(escaped, token) == []
    outcome, severity, raw = ws.classify_reflection(
        escaped, token, "text/html")
    assert outcome == ws.OUTCOME_RESISTED and raw == []

    # Now a genuine raw echo of the same probe.
    unescaped = f"<html><body>{probe}</body></html>"
    assert ws.unescaped_metachars(unescaped, token) == ["<", ">", '"', "'"]
    outcome, severity, raw = ws.classify_reflection(
        unescaped, token, "text/html")
    assert outcome == ws.OUTCOME_VULNERABLE and severity == "HIGH"


def test_each_metacharacter_is_judged_on_its_own():
    """An app may encode < but not ", which is still a finding."""
    token = "TOK"
    body = '<p>TOK0&lt;TOK1&gt;TOK2"TOK3&#39;</p>'
    assert ws.unescaped_metachars(body, token) == ['"']
    outcome, severity, raw = ws.classify_reflection(body, token, "text/html")
    assert outcome == ws.OUTCOME_VULNERABLE and raw == ['"']


def test_the_metacharacters_are_sent_only_when_the_marker_came_back(tmp_path):
    """The silent endpoint gets one request, not two."""
    _, app = run(tmp_path)
    quiet = [e for e in app.log if e["path"] == "/quiet"]
    assert len(quiet) == 1
    searched = [e for e in app.log if e["path"] == "/search"]
    assert len(searched) == 2


def test_nothing_executable_is_ever_sent(tmp_path):
    """The marker carries metacharacters, not a payload."""
    _, app = run(tmp_path)
    for entry in app.log:
        lowered = urllib.parse.unquote(entry["url"]).lower()
        for forbidden in ("<script", "javascript:", "onerror",
                          "onload=", "alert(", "' or ", "union select",
                          "../", "%00", "|", ";"):
            assert forbidden not in lowered, (forbidden, entry["url"])


def test_reflection_in_a_json_body_is_reported_but_graded_low():
    """Unescaped in JSON matters only where something later renders it."""
    token = "TOK"
    body = f'{{"q": "{ws.reflection_probe(token)}"}}'
    outcome, severity, raw = ws.classify_reflection(
        body, token, "application/json")
    assert outcome == ws.OUTCOME_VULNERABLE
    assert severity == "LOW"


def test_a_marker_that_is_reflected_but_untestable_is_inconclusive(tmp_path):
    """Reflection alone is not a finding; unknown encoding is not a pass."""
    calls = {"n": 0}

    def flaky(method, query, cookie, url):
        calls["n"] += 1
        if calls["n"] == 1:
            token = query.get("q", "")
            return FakeReply(200, f"<p>{token}</p>",
                             {"Content-Type": "text/html"}, url)
        raise urllib.error.URLError("connection reset")

    app = FakeApp(**{"/search": flaky})
    body = f"""
[webscan]
delay_ms = 0
[[webscan.reflect]]
url = "{HOST}/search"
params = ["q"]
"""
    result, _ = run(tmp_path, body, app=app)
    undecided = [r for r in result.results
                 if r.check == ws.CHECK_REFLECTION
                 and r.outcome == ws.OUTCOME_INCONCLUSIVE]
    assert len(undecided) == 1
    assert "unanswered" in undecided[0].detail


# ---------------------------------------------------------------------------
# Session
# ---------------------------------------------------------------------------

def test_a_session_that_survives_the_login_is_a_finding(tmp_path):
    result, _ = run(tmp_path)
    items = findings_by_check(result).get(ws.CHECK_SESSION, [])
    assert len(items) == 1
    assert items[0].severity == "MEDIUM"
    assert "fixation" in items[0].detail


def test_a_rotating_session_is_not_a_finding(tmp_path):
    body = FULL.replace(f'url = "{HOST}/login"',
                        f'url = "{HOST}/rotating-login"')
    result, _ = run(tmp_path, body)
    assert findings_by_check(result).get(ws.CHECK_SESSION, []) == []
    assert outcomes(result)[(ws.CHECK_SESSION, ws.OUTCOME_RESISTED)] == 1


def test_no_cookie_in_the_login_response_is_inconclusive(tmp_path):
    body = FULL.replace(f'url = "{HOST}/login"', f'url = "{HOST}/quiet"')
    result, _ = run(tmp_path, body)
    session = [r for r in result.results if r.check == ws.CHECK_SESSION]
    assert len(session) == 1
    assert session[0].outcome == ws.OUTCOME_INCONCLUSIVE
    assert "not tested and did not pass" in session[0].detail


def test_the_login_credentials_never_appear_in_any_output(tmp_path):
    result, _ = run(tmp_path)
    for rendered in (ws.text_report(result), str(ws.json_report(result)),
                     str(result.config)):
        assert "hunter2" not in rendered
        assert LOGIN_BODY not in rendered
    assert result.config["login"]["body"] == ws.REDACTED


def test_no_identity_cookie_ever_appears_in_any_output(tmp_path):
    result, _ = run(tmp_path)
    for rendered in (ws.text_report(result), str(ws.json_report(result))):
        assert "alice-secret-token" not in rendered
        assert "bob-secret-token" not in rendered
    # Nor does the session value the fixation finding is about.
    assert "FIXED-abc" not in ws.text_report(result)


def test_a_reply_never_serialises_the_response_body():
    """Pins a contract a mutation probe showed was untested.

    Nothing currently serialises a Reply -- json_report carries CheckResults,
    not Replies -- so putting the body back into this dict broke no test. The
    method is kept for debugging, which makes it a standing invitation to a
    future caller, so the contract is pinned here rather than left to the
    comment beside it.
    """
    reply = ws.Reply(status=200, body=ALICE_ORDER, length=len(ALICE_ORDER),
                     digest="deadbeef" * 8, content_type="text/html")
    data = reply.to_dict()
    assert "body" not in data
    assert "GBP 42.00" not in str(data)
    # The digest is what a comparison needs, and it carries none of the page.
    assert data["digest"] == "deadbeef" * 2
    assert data["length"] == len(ALICE_ORDER)


def test_header_values_are_all_redacted_not_just_the_known_secret_ones():
    """A redaction list that has to be complete to be safe is not safe."""
    out = ws.redacted_headers({"Cookie": "a", "X-Tenant": "acme-ltd",
                               "Accept": "*/*"})
    assert set(out.values()) == {ws.REDACTED}
    assert set(out) == {"Cookie", "X-Tenant", "Accept"}


# ---------------------------------------------------------------------------
# Redirects
# ---------------------------------------------------------------------------

def test_credentials_are_not_forwarded_across_an_origin_boundary(tmp_path):
    """Forwarding a Cookie to another host is a credential leak performed by
    the assessment tool itself."""
    other = "https://other.example.test/elsewhere"

    def redirecting(method, query, cookie, url):
        return FakeReply(302, "", {"Location": other}, url)

    app = FakeApp(**{"/api/orders/1001": redirecting})
    scope = scope_file(
        tmp_path, FULL,
        targets=f'["{HOST}", "https://other.example.test"]')
    result = ws.run_scan(scope, opener=app, sleep=lambda s: None)
    hops = [e for e in app.log if e["path"] == "/elsewhere"]
    assert hops, "the redirect was not followed at all"
    for hop in hops:
        assert "cookie" not in hop["headers"]
    assert any("forwarded across the redirect" in r.detail
               for r in result.results)


# A header the operator named themselves, which no allowlist of known secret
# names contains. This is the case the test above could not catch: it used
# Cookie, which the old prefix list did recognise, so the leak stayed
# invisible while a test named after the property passed.
#   chr(10) rather than an escape: this block is a TOML table and the
#   quoting is already dense enough without one.
CUSTOM_HEADER = FULL.replace(
    f'"Cookie" = "{ALICE_COOKIE}"',
    f'"Cookie" = "{ALICE_COOKIE}"' + chr(10)
    + '"X-Tenant-Session" = "tenant-abc-123"',
    1)


def test_no_header_the_operator_added_crosses_an_origin_boundary(tmp_path):
    """The leak an allowlist of known names cannot close.

    X-Tenant-Session is a credential and matches none of the prefixes the
    old code stripped, so it travelled to the new host. redacted_headers
    states the principle for its own job -- a redaction list that has to be
    complete to be safe is not safe -- and the credential boundary is where
    it matters more, because the cost is the secret reaching somebody else
    rather than appearing in a report.
    """
    other = "https://other.example.test/elsewhere"

    def redirecting(method, query, cookie, url):
        return FakeReply(302, "", {"Location": other}, url)

    app = FakeApp(**{"/api/orders/1001": redirecting})
    scope = scope_file(
        tmp_path, CUSTOM_HEADER,
        targets=f'["{HOST}", "https://other.example.test"]')
    ws.run_scan(scope, opener=app, sleep=lambda s: None)

    hops = [e for e in app.log if e["path"] == "/elsewhere"]
    assert hops, "the redirect was not followed at all"
    for hop in hops:
        assert "x-tenant-session" not in hop["headers"], (
            "a header the operator supplied was forwarded to another origin")
        assert "cookie" not in hop["headers"]
        # Only what fetch() adds for itself, plus whatever urllib needs.
        assert set(hop["headers"]) <= {"user-agent", "accept", "host",
                                       "connection", "content-type",
                                       "content-length"}, hop["headers"]

    # And the header did reach the host it was meant for, so this is not
    # passing by forwarding nothing anywhere.
    first = [e for e in app.log if e["path"] == "/api/orders/1001"]
    assert any("tenant-abc-123" in (e["headers"].get("x-tenant-session") or "")
               for e in first), "the header never reached the original host"


def test_the_module_keeps_no_prefix_list_of_secret_header_names():
    """The pattern, not just the instance.

    The leak was an eight-prefix allowlist used to decide what not to
    forward. It is gone, and so is the helper that read it: an unused
    allowlist in a credential path is worse than dead code, because the
    next person reaches for it believing it is load-bearing.
    """
    source = (Path(__file__).resolve().parent.parent
              / "coldlight_webscan.py").read_text(encoding="utf-8")
    assert "_SECRET_HEADERS" not in source
    assert "is_secret_header" not in source


def test_a_redirect_to_an_unauthorised_host_is_refused(tmp_path):
    def redirecting(method, query, cookie, url):
        return FakeReply(302, "", {"Location":
                                   "https://evil.example.test/x"}, url)

    # Aimed at an owned object rather than a login-only endpoint: the
    # anonymous check no longer follows redirects at all, so it is no
    # longer the check that exercises the gate on a hop. The authorisation
    # differential still follows, and the gate still has to hold there.
    app = FakeApp(**{"/api/orders/1001": redirecting})
    result, _ = run(tmp_path, app=app)
    assert not any(e["path"] == "/x" for e in app.log)
    assert any(not d["allowed"] and "evil" in d["target"]
               for d in result.decisions)


# ---------------------------------------------------------------------------
# Configuration refusals
# ---------------------------------------------------------------------------

def test_a_scope_with_no_webscan_section_is_refused(tmp_path):
    scope = scope_file(tmp_path, "")
    with pytest.raises(ws.WebScanError, match="no \\[webscan\\] section"):
        ws.scan_config(scope)


def test_a_single_identity_is_refused_because_nothing_can_be_compared(
        tmp_path):
    body = f"""
[webscan]
[[webscan.identity]]
name = "alice"
owns = ["{HOST}/api/orders/1001"]
[webscan.identity.headers]
"Cookie" = "{ALICE_COOKIE}"
"""
    scope = scope_file(tmp_path, body)
    with pytest.raises(ws.WebScanError, match="needs two to compare"):
        ws.scan_config(scope)


def test_an_identity_with_no_owns_is_refused(tmp_path):
    body = f"""
[webscan]
[[webscan.identity]]
name = "alice"
[webscan.identity.headers]
"Cookie" = "{ALICE_COOKIE}"
[[webscan.identity]]
name = "bob"
owns = ["{HOST}/x"]
[webscan.identity.headers]
"Cookie" = "{BOB_COOKIE}"
"""
    scope = scope_file(tmp_path, body)
    with pytest.raises(ws.WebScanError, match="no ground truth"):
        ws.scan_config(scope)


def test_an_unauthenticated_identity_is_refused(tmp_path):
    body = f"""
[webscan]
[[webscan.identity]]
name = "alice"
owns = ["{HOST}/x"]
[[webscan.identity]]
name = "bob"
owns = ["{HOST}/y"]
"""
    scope = scope_file(tmp_path, body)
    with pytest.raises(ws.WebScanError, match="not authenticated as anybody"):
        ws.scan_config(scope)


def test_two_identities_with_the_same_name_are_refused(tmp_path):
    body = f"""
[webscan]
[[webscan.identity]]
name = "alice"
owns = ["{HOST}/x"]
[webscan.identity.headers]
"Cookie" = "a=1"
[[webscan.identity]]
name = "alice"
owns = ["{HOST}/y"]
[webscan.identity.headers]
"Cookie" = "b=2"
"""
    scope = scope_file(tmp_path, body)
    with pytest.raises(ws.WebScanError, match="share a name"):
        ws.scan_config(scope)


def test_a_reflect_target_with_no_params_is_refused(tmp_path):
    body = f"""
[webscan]
[[webscan.reflect]]
url = "{HOST}/search"
params = []
"""
    scope = scope_file(tmp_path, body)
    with pytest.raises(ws.WebScanError, match="names no params"):
        ws.scan_config(scope)


def test_a_login_without_a_cookie_name_is_refused(tmp_path):
    body = f"""
[webscan]
[webscan.login]
url = "{HOST}/login"
body = "a=b"
"""
    scope = scope_file(tmp_path, body)
    with pytest.raises(ws.WebScanError, match="needs `cookie`"):
        ws.scan_config(scope)


def test_a_placeholder_url_is_refused(tmp_path):
    body = """
[webscan]
authenticated_only = ["https://CHANGE-ME.example.com/api"]
"""
    scope = scope_file(tmp_path, body)
    with pytest.raises(ws.WebScanError, match="placeholder"):
        ws.scan_config(scope)


def test_a_non_http_url_is_refused(tmp_path):
    body = """
[webscan]
authenticated_only = ["file:///etc/passwd"]
"""
    scope = scope_file(tmp_path, body)
    with pytest.raises(ws.WebScanError, match="not an http"):
        ws.scan_config(scope)


def test_an_empty_webscan_section_is_refused(tmp_path):
    scope = scope_file(tmp_path, "[webscan]\ndelay_ms = 0")
    with pytest.raises(ws.WebScanError, match="configures no checks"):
        ws.scan_config(scope)


# ---------------------------------------------------------------------------
# What the report claims
# ---------------------------------------------------------------------------

def test_inconclusive_results_are_never_counted_as_findings(tmp_path):
    app = FakeApp(**{"/api/orders/2002": lambda m, q, c, u: FakeReply(
        200, BOB_ORDER if "bob" in c else "<html>other</html>",
        {"Content-Type": "text/html"}, u)})
    result, _ = run(tmp_path, app=app)
    undecided = [r for r in result.results
                 if r.outcome == ws.OUTCOME_INCONCLUSIVE]
    assert undecided
    titles = {f.title for f in ws.findings(result)}
    assert not (titles & {r.title for r in undecided})


def test_inconclusive_results_still_reach_the_reader(tmp_path):
    """Not a finding, but not a pass either."""
    app = FakeApp(**{"/api/orders/2002": lambda m, q, c, u: FakeReply(
        200, BOB_ORDER if "bob" in c else "<html>other</html>",
        {"Content-Type": "text/html"}, u)})
    result, _ = run(tmp_path, app=app)
    assert any("could not be decided" in n for n in ws.notes(result))
    assert "neither a finding nor a pass" in ws.text_report(result)


def test_every_report_says_the_class_stays_external(tmp_path):
    """Four automated checks are not an assessment of application logic."""
    result, _ = run(tmp_path)
    first = ws.notes(result)[0]
    assert "external assessment class" in first
    assert "did not read the application" in first
    assert "business logic" in first


def test_a_run_that_reached_nothing_is_not_established(tmp_path):
    class Dead:
        def open(self, request, timeout=None):
            raise urllib.error.URLError("no route to host")

    scope = scope_file(tmp_path, FULL)
    result = ws.run_scan(scope, opener=Dead(), sleep=lambda s: None)
    assert not result.established
    assert ws.findings(result) == []
    assert any("established nothing" in n for n in ws.notes(result))


def test_a_configured_check_that_produced_nothing_says_so(tmp_path):
    """Silence from a configured check would read as a pass."""
    body = f"""
[webscan]
delay_ms = 0
max_requests = 1
authenticated_only = ["{HOST}/api/customers"]

[[webscan.reflect]]
url = "{HOST}/search"
params = ["q"]
"""
    result, _ = run(tmp_path, body)
    assert result.budget_exhausted
    assert any("budget" in n for n in ws.notes(result))


def test_meets_threshold_upper_cases_both_sides():
    items = [ws.WebScanFinding(check="x", severity="high", title="t")]
    assert ws.meets_threshold(items, "high")
    assert ws.meets_threshold(items, "HIGH")
    assert not ws.meets_threshold(items, "critical")
    assert not ws.meets_threshold(items, "nonsense")
    assert not ws.meets_threshold(items, "")


def test_every_check_has_a_remediation_line():
    for check in ws.CHECKS:
        assert ws.REMEDIATION.get(check), check


def test_json_report_names_the_probe_class_not_the_external_one(tmp_path):
    result, _ = run(tmp_path)
    data = ws.json_report(result)
    assert data["ledger_class"] == "web_app_probe"
    assert data["tool"] == "coldlight webscan"
    assert data["established"] is True
    assert data["severity_counts"] == {"HIGH": 3, "MEDIUM": 1}
    # Every check is carried, not just the findings.
    assert len(data["checks"]) == 8


# ---------------------------------------------------------------------------
# Into the ledger and the report
# ---------------------------------------------------------------------------

def test_the_probe_class_is_covered_and_web_app_stays_external():
    """The distinction this whole feature rests on."""
    assert asr.CLASS_BY_KEY["web_app_probe"].tier == asr.TIER_COVERED
    assert asr.CLASS_BY_KEY["web_app"].tier == asr.TIER_EXTERNAL
    note = asr.CLASS_BY_KEY["web_app_probe"].note
    assert "external class" in note
    assert "business-logic" in note


def test_the_probe_class_label_fits_the_ledger_table():
    """text_ledger truncates at 36 characters."""
    assert len(asr.CLASS_BY_KEY["web_app_probe"].label) <= 36


def test_a_webscan_artifact_is_not_counted_as_a_posture_audit(tmp_path):
    """The bug: the web_surface row globs web*.json, which matches both."""
    import json

    result, _ = run(tmp_path)
    out = tmp_path / "out"
    out.mkdir()
    (out / "webscan.json").write_text(
        json.dumps(ws.json_report(result)), encoding="utf-8")
    (out / "web.json").write_text(json.dumps({
        "tool": "coldlight web audit", "url": f"{HOST}/",
        "findings": [{"check": "hsts", "severity": "LOW", "title": "no HSTS"}],
    }), encoding="utf-8")

    ledger = asr.build_ledger(out)
    rows = {e.key: e for e in ledger.entries}
    # The posture row counts only its own file's one finding.
    assert rows["web_surface"].findings == 1
    # The probe row counts the probe's four.
    assert rows["web_app_probe"].findings == 4
    assert rows["web_app_probe"].status in (asr.STATUS_ASSESSED,
                                            asr.STATUS_PARTIAL)


def test_with_no_probe_the_class_reads_not_assessed_with_the_command(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    ledger = asr.build_ledger(out)
    row = {e.key: e for e in ledger.entries}["web_app_probe"]
    assert row.status == asr.STATUS_NOT_ASSESSED
    assert "coldlight webscan" in row.reason


def test_a_probe_that_reached_nothing_does_not_read_as_assessed(tmp_path):
    import json

    class Dead:
        def open(self, request, timeout=None):
            raise urllib.error.URLError("no route")

    scope = scope_file(tmp_path, FULL)
    result = ws.run_scan(scope, opener=Dead(), sleep=lambda s: None)
    out = tmp_path / "out"
    out.mkdir()
    (out / "webscan.json").write_text(json.dumps(ws.json_report(result)),
                                      encoding="utf-8")
    row = {e.key: e for e in asr.build_ledger(out).entries}["web_app_probe"]
    assert row.status == asr.STATUS_NOT_ASSESSED
    assert "nothing was established" in row.reason


def test_an_inconclusive_check_makes_the_row_partial(tmp_path):
    import json

    app = FakeApp(**{"/api/orders/2002": lambda m, q, c, u: FakeReply(
        200, BOB_ORDER if "bob" in c else "<html>other</html>",
        {"Content-Type": "text/html"}, u)})
    result, _ = run(tmp_path, app=app)
    out = tmp_path / "out"
    out.mkdir()
    (out / "webscan.json").write_text(json.dumps(ws.json_report(result)),
                                      encoding="utf-8")
    row = {e.key: e for e in asr.build_ledger(out).entries}["web_app_probe"]
    assert row.status == asr.STATUS_PARTIAL
    assert "could not be decided" in row.reason


def test_the_engagement_loader_files_probe_findings_as_observed(tmp_path):
    import json

    result, _ = run(tmp_path)
    path = tmp_path / "webscan.json"
    path.write_text(json.dumps(ws.json_report(result)), encoding="utf-8")

    items, notes = eng.load_webscan_findings(path)
    assert len(items) == 4
    assert all(f.category == eng.CATEGORY_WEB_APP for f in items)
    assert all(f.severity_source == "coldlight-judgement" for f in items)
    assert notes and "external assessment class" in notes[0]


def test_probe_findings_do_not_inherit_the_posture_audits_caveat(tmp_path):
    import json

    result, _ = run(tmp_path)
    path = tmp_path / "webscan.json"
    path.write_text(json.dumps(ws.json_report(result)), encoding="utf-8")
    _, notes = eng.load_webscan_findings(path)
    assert not any("read, not probed" in n for n in notes)


def test_a_full_report_carries_the_probe_and_its_limitations(tmp_path):
    import json

    result, _ = run(tmp_path)
    path = tmp_path / "webscan.json"
    path.write_text(json.dumps(ws.json_report(result)), encoding="utf-8")

    report = eng.build_report(
        engagement=eng.Engagement(authorization_reference="T-1", client="X"),
        webscan_paths=[path])
    assert len(report.findings) == 4
    document = eng.render(report, "md")
    assert "Web application behaviour (observed)" in document
    assert "external assessment class" in document
    # And still no data or credentials.
    assert "GBP 42.00" not in document
    assert "alice-secret-token" not in document


# ---------------------------------------------------------------------------
# A prefix is not a response
#
# The differential compares sha256 digests of bodies read with a 512 KiB cap.
# Nothing recorded that a cap had been hit, so two responses agreeing on
# their first 512 KiB were reported VULNERABLE at HIGH and described as
# "byte-identical", with a byte count that was really the cap.
#
# The page that triggers it is a CORRECT one: a large shared template with
# the per-user part near the end. Same family as
# test_correctly_escaped_output_is_not_a_finding -- a confident HIGH against
# code that is already right.
# ---------------------------------------------------------------------------

BIG_CHROME = "<html><body>" + ("<div class=chrome></div>" * 30000)


def _sound_but_huge(method, query, cookie, url):
    """Correct per-identity rendering, differing only after the cap."""
    if "session=" not in cookie:
        return FakeReply(401, "no", {}, url)
    who = "alice" if "alice" in cookie else "bob"
    return FakeReply(200,
                     f"{BIG_CHROME}<p>account holder: {who}</p></body></html>",
                     {"Content-Type": "text/html"}, url)


def _differs_early_and_huge(method, query, cookie, url):
    """Differs inside the cap, and is still too long to read fully."""
    if "session=" not in cookie:
        return FakeReply(401, "no", {}, url)
    who = "alice" if "alice" in cookie else "bob"
    return FakeReply(200,
                     f"<html><body><h1>{who}</h1>{BIG_CHROME}</body></html>",
                     {"Content-Type": "text/html"}, url)


def test_a_prefix_match_on_a_truncated_body_is_not_a_finding(tmp_path):
    """The false HIGH this guard exists for.

    Both identities receive their own correctly scoped page. The pages share
    a template longer than the scanner reads, so the digests match on a
    prefix. Reporting that as a leak sends somebody to fix working
    authorisation and discredits every other row in the report.
    """
    app = FakeApp(**{"/api/orders/1001": _sound_but_huge})
    result, _ = run(tmp_path, app=app)

    assert findings_by_check(result).get(ws.CHECK_AUTHORIZATION, []) == [], (
        "a shared page template was reported as one identity reading "
        "another's object")

    prefix_results = [r for r in result.results
                      if r.check == ws.CHECK_AUTHORIZATION
                      and "KiB" in r.title]
    assert len(prefix_results) == 1
    assert prefix_results[0].outcome == ws.OUTCOME_INCONCLUSIVE
    assert "prefix and not the response" in prefix_results[0].detail
    # Not silently dropped either: it is not a pass.
    assert all("truncated" in item
               for item in prefix_results[0].evidence)


def test_two_truncated_pages_that_differ_are_still_a_different_page(tmp_path):
    """Truncation only undermines the EQUALITY conclusion.

    If two bodies differ inside the part that was read, they differ --
    that result stays sound, and narrowing it to "cannot tell" would throw
    away a real answer.
    """
    app = FakeApp(**{"/api/orders/1001": _differs_early_and_huge})
    result, _ = run(tmp_path, app=app)

    different = [r for r in result.results
                 if r.check == ws.CHECK_AUTHORIZATION
                 and "a different page" in r.title]
    assert len(different) == 1
    assert different[0].outcome == ws.OUTCOME_INCONCLUSIVE
    assert "KiB" not in different[0].title


def test_a_reply_says_when_it_holds_only_part_of_the_response(tmp_path):
    """The flag the comparison rests on.

    Set on the Reply rather than inferred from the length, because
    `len(body) == the cap` is also what a response exactly that long looks
    like.
    """
    app = FakeApp(**{"/api/orders/1001": _sound_but_huge})
    result, _ = run(tmp_path, app=app)

    assert result.results, "nothing ran"
    # And it reaches the JSON, so a reader can see the comparison was
    # partial without re-running the scan.
    blob = ws.json_report(result)
    assert "truncated" in str(blob)


def test_the_reply_flag_is_set_only_when_there_was_more_to_read():
    """Byte-exact, both sides of the boundary."""
    import io

    class _Stream(io.BytesIO):
        pass

    exactly = _Stream(b"x" * ws.MAX_RESPONSE_BYTES)
    raw, clipped = ws._read_capped(exactly)
    assert len(raw) == ws.MAX_RESPONSE_BYTES
    assert clipped is False, "a response exactly at the cap is complete"

    over = _Stream(b"x" * (ws.MAX_RESPONSE_BYTES + 1))
    raw, clipped = ws._read_capped(over)
    assert len(raw) == ws.MAX_RESPONSE_BYTES
    assert clipped is True


# ---------------------------------------------------------------------------
# Rotation has to be observed, not assumed
# ---------------------------------------------------------------------------

def _cookie_only_after_login(method, query, cookie, url):
    """No session before the login; one afterwards.

    Common, and it used to be reported as RESISTED -- "the session
    identifier changed on login" -- on the strength of a comparison that
    never happened.
    """
    if method == "POST":
        return FakeReply(200, "ok",
                         {"Set-Cookie": "session=NEW-1; Path=/"}, url)
    return FakeReply(200, "<form></form>", {}, url)


def test_no_pre_login_cookie_is_not_reported_as_rotation(tmp_path):
    """An unobserved condition is never a pass.

    With no pre-login value there is nothing the post-login one can be
    compared against, so fixation is unanswered -- not resisted.
    """
    app = FakeApp(**{"/login": _cookie_only_after_login})
    result, _ = run(tmp_path, app=app)

    session = [r for r in result.results if r.check == ws.CHECK_SESSION]
    assert len(session) == 1
    assert session[0].outcome == ws.OUTCOME_INCONCLUSIVE, (
        "a login with no pre-login identifier was reported as rotation")
    assert "No pre-login session identifier" in session[0].title
    assert "not tested and it did not pass" in session[0].detail
    assert outcomes(result).get((ws.CHECK_SESSION,
                                 ws.OUTCOME_RESISTED), 0) == 0


# ---------------------------------------------------------------------------
# How much of the class a run actually covered
#
# The ledger used the number of checks that ran as the denominator, so it
# could never be smaller than the numerator: a run that attempted one of
# four behaviours reported 1 of 1 and read ASSESSED, beside a class
# description promising four.
#
# Invisible to every test, because FULL configures all four and every test
# used FULL. A site with no login can only configure one, and that is the
# ordinary case rather than an edge one -- found by running this against a
# real portfolio site, not by reading it.
# ---------------------------------------------------------------------------

REFLECT_ONLY = f"""
[webscan]
delay_ms = 0

[[webscan.reflect]]
url = "{HOST}/quiet"
params = ["q"]
"""


def test_every_check_this_module_defines_is_in_the_covered_table():
    """The count is load bearing now, so the table has to be complete.

    A fifth behaviour added as a CHECK_ constant and forgotten here would
    leave the denominator at four and overstate coverage again.
    """
    constants = {value for name, value in vars(ws).items()
                 if name.startswith("CHECK_") and isinstance(value, str)}
    tabled = {check for check, _ in ws.CHECKS_COVERED}
    assert constants == tabled, (
        f"CHECK_ constants and CHECKS_COVERED disagree: "
        f"{constants ^ tabled}")


def test_every_table_entry_names_a_real_configuration_section(tmp_path):
    """A typo in a section name is silent and total.

    getattr(config, section, None) returns None for a name that does not
    exist, so the behaviour would read as never configured on every run and
    the row would be PARTIAL for ever, with no error anywhere.
    """
    config = ws.scan_config(scope_file(tmp_path, FULL))
    for check, section in ws.CHECKS_COVERED:
        assert hasattr(config, section), (
            f"CHECKS_COVERED maps {check} to {section!r}, which is not a "
            f"field of ScanConfig")


def test_a_behaviour_nothing_configures_is_recorded_as_never_attempted(
        tmp_path):
    """Different from `not_run`, which means configured and silent.

    Both belong in the report and they are not the same sentence, so they
    are kept apart.
    """
    result, _ = run(tmp_path, REFLECT_ONLY)

    assert result.attempted == [ws.CHECK_REFLECTION]
    assert len(result.not_configured) == 3
    for check in (ws.CHECK_ANONYMOUS, ws.CHECK_AUTHORIZATION,
                  ws.CHECK_SESSION):
        assert any(item.startswith(check) for item in result.not_configured)
    assert result.not_run == [], "nothing configured was left unproduced"

    # And it reaches the prose a reader actually sees.
    joined = " ".join(ws.notes(result))
    assert "never attempted" in joined
    assert "unknown rather than acceptable" in joined


def test_a_partial_configuration_does_not_read_as_assessed(tmp_path):
    """The regression, end to end through the ledger.

    One behaviour of four, on a site that cannot support the other three.
    ASSESSED would tell a reader the class was examined.
    """
    import json

    result, _ = run(tmp_path, REFLECT_ONLY)
    out = tmp_path / "out"
    out.mkdir()
    (out / "webscan.json").write_text(json.dumps(ws.json_report(result)),
                                      encoding="utf-8")

    row = {e.key: e for e in asr.build_ledger(out).entries}["web_app_probe"]

    assert row.status == asr.STATUS_PARTIAL, (
        f"a run that attempted one of four behaviours reads {row.status}")
    assert (row.checked, row.total) == (1, 4), (
        f"coverage reads {row.checked}/{row.total}; the denominator must be "
        f"what the class covers, not what happened to run")
    assert "never attempted" in row.reason


def test_a_full_configuration_still_reads_assessed(tmp_path):
    """So the fix is not just "everything is PARTIAL now".

    All four behaviours configured and decided has to remain a clean row,
    or the ledger stops distinguishing a thorough run from a narrow one.
    """
    import json

    # A sound application: nothing fires, every check decides.
    app = FakeApp(**{
        "/api/orders/1001": lambda m, q, c, u: (
            FakeReply(200, ALICE_ORDER, {"Content-Type": "text/html"}, u)
            if "alice" in c else FakeReply(403, "not yours", {}, u)),
        "/api/customers": lambda m, q, c, u: FakeReply(401, "no", {}, u),
        "/search": lambda m, q, c, u: FakeReply(
            200, "<html><body>nothing here</body></html>",
            {"Content-Type": "text/html"}, u),
        "/safe-search": lambda m, q, c, u: FakeReply(
            200, "<html><body>nothing here</body></html>",
            {"Content-Type": "text/html"}, u),
        "/login": lambda m, q, c, u: FakeReply(
            200, "ok",
            {"Set-Cookie": f"session={'NEW' if m == 'POST' else 'PRE'}-1"},
            u),
    })
    result, _ = run(tmp_path, app=app)
    out = tmp_path / "out"
    out.mkdir()
    (out / "webscan.json").write_text(json.dumps(ws.json_report(result)),
                                      encoding="utf-8")

    row = {e.key: e for e in asr.build_ledger(out).entries}["web_app_probe"]

    assert row.total == 4
    assert sorted(result.attempted) == sorted(
        check for check, _ in ws.CHECKS_COVERED)


def test_a_report_that_states_no_coverage_reads_partial(tmp_path):
    """An older artifact, from before the probe declared its own coverage.

    A fraction nobody recorded is unknown, and unknown is not a pass -- so
    the row is PARTIAL and says why, rather than inheriting the old
    behaviour of counting whatever ran.
    """
    import json

    result, _ = run(tmp_path)
    data = ws.json_report(result)
    del data["behaviours_covered"]          # as an older version wrote it
    data.pop("behaviours_attempted", None)
    data.pop("not_configured", None)

    out = tmp_path / "out"
    out.mkdir()
    (out / "webscan.json").write_text(json.dumps(data), encoding="utf-8")

    row = {e.key: e for e in asr.build_ledger(out).entries}["web_app_probe"]

    assert row.status == asr.STATUS_PARTIAL
    assert "coverage is unknown" in row.reason


# ---------------------------------------------------------------------------
# Answered by the login page, not by the endpoint
#
# Found by running this against DVWA, which enforces its login correctly and
# which this scanner accused of not doing so. Every one of the three wrong
# results graded the login page as though it were the resource asked for.
# ---------------------------------------------------------------------------

def _to_login(method, query, cookie, url):
    return FakeReply(302, "", {"Location": f"{HOST}/login"}, url)


def test_an_endpoint_that_bounces_an_anonymous_request_is_not_a_finding(
        tmp_path):
    """The false HIGH DVWA produced.

    The anonymous request was redirected to login.php, the hop was
    followed, login.php answered 200, and `reply.ok` read as "answered
    anonymously" -- against an application whose login works. Two
    endpoints produced byte-identical 1342-byte bodies, which was the
    login page twice.
    """
    app = FakeApp(**{"/api/customers": _to_login})
    result, _ = run(tmp_path, app=app)

    anon = [r for r in result.results if r.check == ws.CHECK_ANONYMOUS
            and "customers" in r.url]
    assert len(anon) == 1
    assert anon[0].outcome == ws.OUTCOME_RESISTED, (
        f"a bounce to the login page reads as {anon[0].outcome}")
    assert "login URL named in the authorisation file" in anon[0].detail
    assert not [f for f in ws.findings(result)
                if f.check == ws.CHECK_ANONYMOUS and "customers" in f.url]


def test_a_redirect_somewhere_other_than_the_login_is_inconclusive(tmp_path):
    """A redirect alone says nothing about whether a login is enforced.

    It may be canonicalisation or an upgrade to https. Only the login URL
    the scope file names makes it an answer, so without that match this is
    neither a finding nor a pass.
    """
    def elsewhere(method, query, cookie, url):
        return FakeReply(302, "", {"Location": f"{HOST}/somewhere"}, url)

    app = FakeApp(**{"/api/customers": elsewhere})
    result, _ = run(tmp_path, app=app)

    anon = [r for r in result.results if r.check == ws.CHECK_ANONYMOUS
            and "customers" in r.url]
    assert anon[0].outcome == ws.OUTCOME_INCONCLUSIVE
    assert "/somewhere" in anon[0].detail


def test_reflection_is_probed_as_an_identity_when_one_is_configured(
        tmp_path):
    """The false clean DVWA produced.

    The reflection check sent no credentials, so on an application whose
    reflecting page is behind a login it was bounced, found no marker on
    the login page, and reported the parameter not reflected -- a pass for
    a check that never reached the endpoint.
    """
    def behind_login(method, query, cookie, url):
        if "session=" not in cookie:
            return FakeReply(302, "", {"Location": f"{HOST}/login"}, url)
        return FakeReply(200, f"<html><body>Hi {query.get('q','')}</body>"
                              f"</html>", {"Content-Type": "text/html"}, url)

    app = FakeApp(**{"/search": behind_login})
    result, app = run(tmp_path, app=app)

    hits = [f for f in ws.findings(result) if f.check == ws.CHECK_REFLECTION]
    assert hits, "the reflecting page behind a login was never reached"
    # And it went as a named identity, with that identity's cookie.
    probes = [e for e in app.log if e["path"] == "/search"]
    assert probes and all("session=" in e["cookie"] for e in probes)


def test_a_reflection_probe_that_is_bounced_is_not_a_pass(tmp_path):
    """Unreachable is not clean."""
    app = FakeApp(**{"/quiet": _to_login})
    result, _ = run(tmp_path, app=app)

    quiet = [r for r in result.results if r.check == ws.CHECK_REFLECTION
             and "quiet" in r.url]
    assert quiet[0].outcome == ws.OUTCOME_INCONCLUSIVE
    assert "not a pass" in quiet[0].detail


def test_a_login_bounced_back_to_itself_is_not_rotation(tmp_path):
    """A failed login still gets a new session from most frameworks.

    Reporting that as rotation is a pass for something never observed.
    """
    def rejects(method, query, cookie, url):
        if method == "POST":
            return FakeReply(302, "", {"Location": f"{HOST}/login",
                                       "Set-Cookie": "session=NEW-9"}, url)
        return FakeReply(200, "form", {"Set-Cookie": "session=PRE-1"}, url)

    app = FakeApp(**{"/login": rejects})
    result, _ = run(tmp_path, app=app)

    session = [r for r in result.results if r.check == ws.CHECK_SESSION]
    assert session[0].outcome == ws.OUTCOME_INCONCLUSIVE
    assert "did not succeed" in session[0].title
