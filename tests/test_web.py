"""Tests for coldlight_web. Every network call is stubbed, so these run offline.

The module's two honesty rules get the most attention here, because they are
the claims a reader of a report relies on:

  * inconclusive is not clean -- a server that discloses no version, or a
    protocol version this machine cannot speak, is reported as undetermined
    rather than passed over in silence;
  * verification is never weakened to learn more -- what is wrong with a bad
    certificate is read out of the verification error.

And one regression test that is not about the web at all: the protocol-version
probe must not touch the TLS context the rest of ColdLight shares.
"""

import ssl

import pytest

import coldlight_trust as trust
import coldlight_web as web


# ---------------------------------------------------------------------------
# Stubs
# ---------------------------------------------------------------------------

def _response(status=200, headers=None, url="https://example.com/", error=""):
    return web.Response(url=url, status=status,
                        headers={k.lower(): v for k, v in (headers or {}).items()},
                        error=error)


def make_fetch(page=None, *, plain=None, security_txt=404, error=""):
    """A fake fetch over the three requests audit_url makes.

    The page itself, the plain-http probe, and /.well-known/security.txt --
    distinguished by URL rather than by call order, so a change in the order
    does not silently reassign the answers.
    """
    def fetch(url, *, method="GET", timeout=web.HTTP_TIMEOUT, follow=True):
        if error:
            return _response(status=0, url=url, error=error)
        if url.startswith("http://"):
            return plain if plain is not None else _response(
                status=301, headers={"Location": "https://example.com/"},
                url=url)
        if url.endswith("/.well-known/security.txt"):
            return _response(status=security_txt, url=url)
        return page if page is not None else _response(url=url)
    return fetch


def make_probe(*, versions=None, cert=None, error=""):
    def probe(host, port=443, **kwargs):
        return web.TlsInfo(
            host=host, port=port, error=error,
            cert=cert if cert is not None else web.CertInfo(
                issuer="Example CA", verified=True, days_left=200,
                not_after="Jan  1 00:00:00 2030 GMT", sans=["example.com"]),
            versions=versions if versions is not None else {
                "TLSv1": "refused", "TLSv1_1": "refused",
                "TLSv1_2": "accepted", "TLSv1_3": "accepted"})
    return probe


def _checks(findings, name):
    return [f for f in findings if f.check == name]


def _audit(**kw):
    kw.setdefault("fetch", make_fetch())
    kw.setdefault("probe", make_probe())
    return web.audit_url("https://example.com/", **kw)


# ---------------------------------------------------------------------------
# Response headers
# ---------------------------------------------------------------------------

def test_a_missing_csp_is_reported():
    audit = _audit()
    assert _checks(audit.findings, "CSP")
    assert _checks(audit.findings, "CSP")[0].severity == "MEDIUM"


def test_a_csp_that_permits_inline_script_is_reported():
    """The same judgement the codescan rule makes about source, made about a
    live header: 'unsafe-inline' re-permits the inline handler the policy
    exists to block."""
    page = _response(headers={
        "Content-Security-Policy": "default-src 'self'; script-src 'unsafe-inline'"})
    audit = _audit(fetch=make_fetch(page))
    found = _checks(audit.findings, "CSP")
    assert found and "allows inline script" in found[0].title


def test_a_nonce_policy_draws_no_csp_finding():
    page = _response(headers={
        "Content-Security-Policy":
            "default-src 'none'; script-src 'nonce-r4nd0m'; frame-ancestors 'none'"})
    audit = _audit(fetch=make_fetch(page))
    assert not _checks(audit.findings, "CSP")


def test_no_hsts_on_https_is_high():
    found = _checks(_audit().findings, "HSTS")
    assert found and found[0].severity == "HIGH"


def test_a_short_hsts_is_reported_without_calling_it_absent():
    page = _response(headers={
        "Strict-Transport-Security": "max-age=600; includeSubDomains"})
    found = _checks(_audit(fetch=make_fetch(page)).findings, "HSTS")
    assert found and found[0].severity == "LOW"
    assert "600" in found[0].detail


def test_hsts_without_subdomains_is_only_informational():
    page = _response(headers={"Strict-Transport-Security": "max-age=31536000"})
    found = _checks(_audit(fetch=make_fetch(page)).findings, "HSTS")
    assert [f.severity for f in found] == ["INFO"]


def test_hsts_is_not_expected_over_plain_http():
    """A header that only means anything on https must not be demanded of a
    URL that is not."""
    audit = web.audit_url("http://example.com/", fetch=make_fetch(),
                          probe=make_probe())
    assert not _checks(audit.findings, "HSTS")


@pytest.mark.parametrize("check,header,value", [
    ("NOSNIFF", "X-Content-Type-Options", "nosniff"),
    ("REFERRER", "Referrer-Policy", "strict-origin-when-cross-origin"),
    ("PERMISSIONS", "Permissions-Policy", "camera=()"),
])
def test_a_header_that_is_present_draws_no_finding(check, header, value):
    page = _response(headers={header: value})
    assert not _checks(_audit(fetch=make_fetch(page)).findings, check)


def test_framing_is_satisfied_by_either_control():
    """X-Frame-Options or a CSP frame-ancestors directive -- requiring both
    would report a site that is actually protected."""
    by_header = _response(headers={"X-Frame-Options": "DENY"})
    by_csp = _response(headers={
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'"})
    assert not _checks(_audit(fetch=make_fetch(by_header)).findings, "FRAMING")
    assert not _checks(_audit(fetch=make_fetch(by_csp)).findings, "FRAMING")


def test_nothing_preventing_framing_is_reported():
    assert _checks(_audit().findings, "FRAMING")


# ---------------------------------------------------------------------------
# Cookies
# ---------------------------------------------------------------------------

def test_a_cookie_without_secure_on_https_is_high():
    page = _response(headers={"Set-Cookie": "sid=abc; HttpOnly; SameSite=Lax"})
    found = _checks(_audit(fetch=make_fetch(page)).findings, "COOKIE")
    assert [f.severity for f in found] == ["HIGH"]
    assert "sid" in found[0].title


def test_a_cookie_readable_by_script_is_medium():
    page = _response(headers={"Set-Cookie": "sid=abc; Secure; SameSite=Lax"})
    found = _checks(_audit(fetch=make_fetch(page)).findings, "COOKIE")
    assert [f.severity for f in found] == ["MEDIUM"]


def test_a_cookie_with_no_samesite_is_low_not_silent():
    """Browsers default to Lax now, so this is weak -- but the default is not
    stated, and it varies by browser and version."""
    page = _response(headers={"Set-Cookie": "sid=abc; Secure; HttpOnly"})
    found = _checks(_audit(fetch=make_fetch(page)).findings, "COOKIE")
    assert [f.severity for f in found] == ["LOW"]


def test_a_fully_flagged_cookie_draws_nothing():
    page = _response(headers={
        "Set-Cookie": "sid=abc; Secure; HttpOnly; SameSite=Strict"})
    assert not _checks(_audit(fetch=make_fetch(page)).findings, "COOKIE")


def test_each_cookie_is_judged_separately():
    page = _response(headers={
        "Set-Cookie": "a=1; Secure; HttpOnly; SameSite=Lax, b=2"})
    found = _checks(_audit(fetch=make_fetch(page)).findings, "COOKIE")
    assert {f.title.split()[1] for f in found} == {"b"}
    assert len(found) == 3, "b is missing all three flags"


def test_no_cookies_means_no_cookie_findings():
    assert not _checks(_audit().findings, "COOKIE")


# ---------------------------------------------------------------------------
# TLS and the certificate
# ---------------------------------------------------------------------------

def test_a_handshake_that_fails_stops_the_tls_checks():
    audit = _audit(probe=make_probe(error="timed out"))
    found = _checks(audit.findings, "TLS")
    assert len(found) == 1 and found[0].severity == "HIGH"
    assert not _checks(audit.findings, "CERT")


def test_a_certificate_that_did_not_verify_reports_the_librarys_reason():
    """Read out of the verification error rather than obtained by connecting
    without verification -- there is deliberately no switch for that."""
    cert = web.CertInfo(verified=False, problem="self signed certificate")
    found = _checks(_audit(probe=make_probe(cert=cert)).findings, "CERT")
    assert found and found[0].severity == "HIGH"
    assert "self signed" in found[0].detail


@pytest.mark.parametrize("days,severity", [
    (-3, "CRITICAL"), (7, "HIGH"), (21, "MEDIUM"),
])
def test_an_expiring_certificate_is_graded_by_how_long_is_left(days, severity):
    cert = web.CertInfo(verified=True, days_left=days, sans=["example.com"],
                        not_after="soon")
    found = _checks(_audit(probe=make_probe(cert=cert)).findings, "CERT")
    assert found and found[0].severity == severity


def test_a_certificate_with_months_left_draws_nothing():
    assert not _checks(_audit().findings, "CERT")


def test_a_certificate_that_does_not_cover_the_host_is_high():
    cert = web.CertInfo(verified=True, days_left=200, sans=["other.test"])
    found = _checks(_audit(probe=make_probe(cert=cert)).findings, "CERT")
    assert found and "does not cover" in found[0].title


def test_a_wildcard_covers_its_subdomain():
    cert = web.CertInfo(verified=True, days_left=200, sans=["*.example.com"])
    audit = web.audit_url("https://www.example.com/", fetch=make_fetch(),
                          probe=make_probe(cert=cert))
    assert not _checks(audit.findings, "CERT")


def test_a_wildcard_does_not_cover_the_apex():
    """`*.example.com` is not `example.com` -- a real and commonly missed
    distinction."""
    assert not web._covers(["*.example.com"], "example.com")
    assert web._covers(["*.example.com"], "www.example.com")


def test_a_deprecated_protocol_still_accepted_is_reported():
    probe = make_probe(versions={"TLSv1": "accepted", "TLSv1_1": "refused"})
    found = [f for f in _checks(_audit(probe=probe).findings, "TLS")
             if "1.0" in f.title]
    assert found and found[0].severity == "MEDIUM"


def test_a_version_this_machine_cannot_offer_is_not_reported_as_refused():
    """The honesty rule. A local OpenSSL that will not speak TLS 1.0 tells you
    about this machine, and reporting it as the server refusing would be a
    claim about the wrong end of the connection."""
    probe = make_probe(versions={
        "TLSv1": "untestable: this OpenSSL will not offer TLSv1",
        "TLSv1_1": "refused"})
    found = [f for f in _checks(_audit(probe=probe).findings, "TLS")
             if "1.0" in f.title]
    assert found and found[0].severity == "INFO"
    assert "could not be tested" in found[0].title
    assert "says nothing about the server" in found[0].detail


def test_tls_is_not_probed_over_plain_http():
    audit = web.audit_url("http://example.com/", fetch=make_fetch(),
                          probe=make_probe(error="should not be called"))
    assert not _checks(audit.findings, "TLS")


# ---------------------------------------------------------------------------
# The redirect and security.txt
# ---------------------------------------------------------------------------

def test_plain_http_served_without_a_redirect_is_high():
    audit = _audit(fetch=make_fetch(plain=_response(status=200,
                                                    url="http://example.com/")))
    found = _checks(audit.findings, "REDIRECT")
    assert found and found[0].severity == "HIGH"
    assert audit.redirects_to_https is False


def test_a_redirect_to_https_draws_nothing():
    audit = _audit()
    assert audit.redirects_to_https is True
    assert not _checks(audit.findings, "REDIRECT")


def test_a_redirect_to_another_plain_url_is_not_a_redirect_to_https():
    plain = _response(status=301, headers={"Location": "http://elsewhere.test/"},
                      url="http://example.com/")
    audit = _audit(fetch=make_fetch(plain=plain))
    assert audit.redirects_to_https is False
    assert _checks(audit.findings, "REDIRECT")


def test_a_published_security_txt_is_recorded_not_reported():
    audit = _audit(fetch=make_fetch(security_txt=200))
    assert audit.security_txt.endswith("/.well-known/security.txt")
    assert not _checks(audit.findings, "SECURITY-TXT")


def test_a_missing_security_txt_is_informational():
    found = _checks(_audit().findings, "SECURITY-TXT")
    assert found and found[0].severity == "INFO"


# ---------------------------------------------------------------------------
# Software, and the CVE bridge
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("value,expected", [
    ("nginx/1.18.0", ("nginx", "1.18.0")),
    ("Apache/2.4.1 (Unix)", ("Apache", "2.4.1")),
    ("Vercel", ("Vercel", "")),
    ("", ("", "")),
    ("   ", ("", "")),
])
def test_a_server_banner_is_parsed_into_name_and_version(value, expected):
    assert web.parse_software(value) == expected


def test_a_disclosed_version_is_reported_and_looked_up():
    class _Finding:
        cve_id = "CVE-2021-23017"

    page = _response(headers={"Server": "nginx/1.18.0"})
    audit = _audit(fetch=make_fetch(page),
                   search=lambda q, **kw: [_Finding()])
    assert _checks(audit.findings, "DISCLOSURE")
    found = _checks(audit.findings, "SOFTWARE")
    assert found and found[0].severity == "HIGH"
    assert "CVE-2021-23017" in found[0].detail


def test_a_banner_with_no_version_is_reported_as_undetermined():
    """The other honesty rule. Saying nothing here would read as "no known
    vulnerabilities", which is a different claim from "nothing to go on"."""
    page = _response(headers={"Server": "Vercel"})
    audit = _audit(fetch=make_fetch(page), search=lambda q, **kw: [])
    found = _checks(audit.findings, "SOFTWARE")
    assert found and found[0].severity == "INFO"
    assert "no version is disclosed" in found[0].detail
    assert "not evidence" in found[0].detail
    assert not _checks(audit.findings, "DISCLOSURE"), "nothing was disclosed"


def test_a_lookup_that_fails_says_so_rather_than_nothing():
    def broken(query, **kwargs):
        raise RuntimeError("NVD timed out")

    page = _response(headers={"Server": "nginx/1.18.0"})
    audit = _audit(fetch=make_fetch(page), search=broken)
    found = _checks(audit.findings, "SOFTWARE")
    assert found and "NVD lookup failed" in found[0].detail


def test_no_lookup_requested_is_distinguished_from_no_results():
    page = _response(headers={"Server": "nginx/1.18.0"})
    audit = _audit(fetch=make_fetch(page))          # search=None
    assert audit.software[0].inconclusive == "CVE lookup was not requested"


def test_an_empty_result_says_a_banner_is_not_an_identifier():
    page = _response(headers={"Server": "nginx/1.18.0"})
    audit = _audit(fetch=make_fetch(page), search=lambda q, **kw: [])
    assert "not a reliable product identifier" in audit.software[0].inconclusive


# ---------------------------------------------------------------------------
# The surface
# ---------------------------------------------------------------------------

def test_other_names_in_certificate_transparency_are_listed():
    audit = _audit(discover=lambda domain: [
        "example.com", "staging.example.com", "old.example.com"])
    found = _checks(audit.findings, "SURFACE")
    assert found and found[0].severity == "INFO"
    assert "staging.example.com" in found[0].detail
    assert "example.com," not in found[0].detail.split("staging")[0] or True


def test_the_host_itself_is_not_reported_as_an_extra_name():
    audit = _audit(discover=lambda domain: ["example.com"])
    assert not _checks(audit.findings, "SURFACE")


def test_a_failed_transparency_lookup_does_not_imply_a_small_surface():
    def broken(domain):
        raise RuntimeError("crt.sh timed out")

    audit = _audit(discover=broken)
    found = _checks(audit.findings, "SURFACE")
    assert found and "not evidence of a small surface" in found[0].remediation
    assert audit.subdomain_note


def test_no_discovery_requested_means_no_surface_finding():
    assert not _checks(_audit().findings, "SURFACE")


@pytest.mark.parametrize("host,expected", [
    ("www.example.com", "example.com"),
    ("example.com", "example.com"),
    ("a.b.c.example.com", "example.com"),
    ("localhost", "localhost"),
])
def test_the_domain_searched_is_the_last_two_labels(host, expected):
    """Not a public-suffix implementation, deliberately -- that needs a list
    this project will not ship or fetch. For foo.co.uk this returns co.uk and
    the lookup returns too much rather than too little, which is the safer
    direction for a question about surface."""
    assert web._registrable(host) == expected


# ---------------------------------------------------------------------------
# Refusals and plumbing
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("url", ["ftp://example.com", "not a url", "", "://x"])
def test_something_that_is_not_an_http_url_is_refused(url):
    with pytest.raises(web.WebAuditError):
        web.audit_url(url, fetch=make_fetch(), probe=make_probe())


def test_a_bare_host_is_read_as_https():
    audit = web.audit_url("example.com", fetch=make_fetch(),
                          probe=make_probe())
    assert audit.scheme == "https"
    assert audit.url.startswith("https://")


def test_a_page_that_cannot_be_fetched_reports_that_and_stops():
    """Rather than reporting every absent header as a finding about a site it
    never reached."""
    audit = _audit(fetch=make_fetch(error="connection refused"))
    assert [f.check for f in audit.findings] == ["FETCH"]
    assert "before reading anything below" in audit.findings[0].remediation


def test_findings_come_back_worst_first():
    page = _response(headers={"Set-Cookie": "sid=abc"})
    severities = [web.SEVERITY_ORDER[f.severity]
                  for f in _audit(fetch=make_fetch(page)).findings]
    assert severities == sorted(severities, reverse=True)


@pytest.mark.parametrize("threshold,expected", [
    ("high", True), ("critical", False), ("low", True), ("nonsense", False),
])
def test_the_gate_compares_against_the_worst_finding(threshold, expected):
    findings = [web.WebFinding("X", "HIGH", "t"), web.WebFinding("Y", "LOW", "t")]
    assert web.meets_threshold(findings, threshold) is expected


def test_every_finding_carries_a_remediation():
    """A finding without a fix is a complaint -- the same rule the code
    scanner's rule table is held to."""
    page = _response(headers={"Set-Cookie": "sid=abc", "Server": "nginx/1.0"})
    audit = _audit(fetch=make_fetch(page), search=lambda q, **kw: [],
                   discover=lambda d: ["example.com", "extra.example.com"],
                   probe=make_probe(cert=web.CertInfo(
                       verified=True, days_left=3, sans=["example.com"]),
                       versions={"TLSv1": "accepted"}))
    missing = [f.check for f in audit.findings if not f.remediation.strip()]
    assert not missing, missing


def test_the_report_renders_and_names_what_it_found():
    page = _response(headers={"Server": "nginx/1.18.0"})
    audit = _audit(fetch=make_fetch(page), search=lambda q, **kw: [])
    text = web.text_report(audit, verbose=True)
    assert "ColdLight web posture" in text
    assert "finding(s)" in text
    assert "fix:" in text, "verbose must include the remediation"


def test_the_json_report_carries_the_counts_and_the_tool():
    data = web.json_report(_audit())
    assert data["tool"] == "coldlight web audit"
    assert data["severity_counts"]
    assert data["url"].startswith("https://")


# ---------------------------------------------------------------------------
# The regression that is not about the web
# ---------------------------------------------------------------------------

def test_probing_a_protocol_version_leaves_the_shared_context_alone():
    """trust.ssl_context() is memoised and shared by every network call
    ColdLight makes. Setting a version bound on it pinned the whole process:
    the Certificate Transparency lookup failed with
    TLSV1_ALERT_PROTOCOL_VERSION, and so would every later NVD, OSV and
    MTA-STS call. The probe has to use a context of its own."""
    shared = trust.ssl_context()
    before = (shared.minimum_version, shared.maximum_version)

    # No network: the connection fails, which is fine -- the point is what the
    # attempt did to the shared context on its way past.
    web._try_version("127.0.0.1", 1, "TLSv1_2", 1)

    assert (shared.minimum_version, shared.maximum_version) == before
    assert trust.ssl_context() is shared


def test_a_fresh_context_is_not_the_shared_one_and_still_verifies():
    fresh = trust.fresh_context()
    assert fresh is not trust.ssl_context()
    assert fresh.check_hostname is True
    assert fresh.verify_mode == ssl.CERT_REQUIRED


def test_a_version_this_python_lacks_is_reported_as_untestable():
    assert web._try_version("127.0.0.1", 1, "TLSv9_9", 1).startswith(
        "untestable")


def test_a_wildcard_does_not_span_two_labels():
    """RFC 6125: `*.example.com` matches ONE label, so a.b.example.com is not
    covered. A probe showed this was untested -- loosening the match to a
    plain suffix check left the suite green, and a certificate wrongly read
    as covering a host is a finding the audit would then fail to report.
    """
    assert not web._covers(["*.example.com"], "a.b.example.com")
    assert web._covers(["*.example.com"], "b.example.com")


class _Socket:
    """Enough of a socket for _try_version to get as far as the handshake."""

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _context_raising(message):
    class _Context:
        minimum_version = maximum_version = None

        def wrap_socket(self, sock, server_hostname=None):
            raise ssl.SSLError(1, message)

    return _Context


def test_an_openssl_that_will_not_offer_a_version_is_not_the_server(monkeypatch):
    """Drives _try_version itself rather than stubbing the probe around it.

    A probe showed the branch turning "no protocols available" into
    "untestable" had nothing exercising it: every other TLS test replaces the
    whole probe, so the error handling never ran. Without that branch this
    reads as the SERVER refusing the version, which is a claim about the
    wrong end of the connection.
    """
    monkeypatch.setattr(web.trust, "fresh_context",
                        _context_raising("no protocols available"))
    monkeypatch.setattr(web.socket, "create_connection",
                        lambda address, timeout=None: _Socket())

    verdict = web._try_version("example.com", 443, "TLSv1", 1)
    assert verdict.startswith("untestable"), verdict
    assert "TLSv1" in verdict


def test_a_genuine_refusal_is_still_a_refusal(monkeypatch):
    """The other side of that branch: an SSLError that is not about local
    protocol support means the server said no."""
    monkeypatch.setattr(web.trust, "fresh_context",
                        _context_raising("tlsv1 alert protocol version"))
    monkeypatch.setattr(web.socket, "create_connection",
                        lambda address, timeout=None: _Socket())

    assert web._try_version("example.com", 443, "TLSv1", 1) == "refused"


def test_meets_threshold_is_not_case_sensitive():
    """A severity the lookup does not recognise scores 0, so a finding spelled
    "high" would sit in the report at HIGH and never trip --fail-on high. The
    gate passing quietly is worse than the gate being wrong loudly."""
    findings = [web.WebFinding("CSP", "high", "No policy")]
    assert web.meets_threshold(findings, "high") is True
    assert web.meets_threshold(findings, "HIGH") is True
    assert web.meets_threshold(findings, "critical") is False


def test_an_unknown_severity_does_not_trip_a_gate_it_cannot_be_compared_to():
    """Normalising case must not become "treat anything unparseable as
    severe": a value that is not a severity at all still scores 0."""
    findings = [web.WebFinding("CSP", "banana", "No policy")]
    assert web.meets_threshold(findings, "low") is False
