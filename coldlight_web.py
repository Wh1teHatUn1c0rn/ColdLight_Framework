#!/usr/bin/env python3
"""
Web-surface posture: what a browser can see about a site, and what that says.

    coldlight web audit https://example.com

SCOPE BOUNDARY: this observes, it does not probe. Every request here is one a
browser makes on an ordinary visit -- a GET, a redirect check, a TLS
handshake, a fetch of two well-known paths -- plus one lookup in a public
database. There are no payloads, no parameter fuzzing, no directory guessing
and no port scanning, because ColdLight identifies and reports rather than
exploits. A finding here is "this control is absent or weak", never "I got in".

Four groups of checks:

  * HTTP response headers and cookie flags -- the controls a browser enforces
    only if the server asks for them;
  * TLS: which protocol versions are still accepted, and what the certificate
    says;
  * two well-known paths: security.txt (RFC 9116), and the HTTP-to-HTTPS
    redirect;
  * the surface itself, from Certificate Transparency: every subdomain anyone
    has ever been issued a certificate for.

TWO HONESTY RULES SHAPE MOST OF THIS CODE.

First: inconclusive is not clean. A server that discloses no version cannot
be cross-referenced against NVD, and saying nothing about it would read as
"no known vulnerabilities". It is reported as not determined, with the reason.
The same goes for a TLS version this machine's OpenSSL refuses to speak: that
tells you about this machine, not about the server, so it is recorded as
untestable rather than as refused.

Second: verification is never weakened to learn more. coldlight_trust exists
precisely so every connection verifies, and there is no option here to turn
that off in order to inspect a bad certificate. What a failed handshake says
about the certificate is read out of the verification error instead -- which
is less detail than an unverified connection would give, and is the right
trade.
"""

from __future__ import annotations

import json
import re
import socket
import ssl
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit

import coldlight_trust as trust

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}

# Our judgement, not a published rating -- the same declaration coldlight_mail
# makes, and for the same reason: a report must be able to say where a
# severity came from.
SEVERITY_SOURCE = "coldlight-judgement"

HTTP_TIMEOUT = 20
TLS_TIMEOUT = 15
USER_AGENT = "coldlight-web-audit"

# Six months, the floor the HSTS preload list asks for.
HSTS_MIN_AGE = 15_768_000

CT_URL = "https://crt.sh/?q=%25.{domain}&output=json"
CT_TIMEOUT = 45
CT_MAX = 500

# A hostname, loosely. Loose on purpose -- localhost, an IPv6 literal and an
# internal single-label name are all legitimate targets -- but tight enough
# to refuse something that is not a host at all. Without this, `web audit
# "not a url"` became https://not a url and failed inside urllib with a
# message about the connection rather than about the input.
HOSTNAME_RE = re.compile(r"\A[A-Za-z0-9](?:[A-Za-z0-9._:-]*[A-Za-z0-9])?\Z")

# `Server: nginx/1.18.0` and friends. A bare product with no version is
# matched too, so the absence of a version can be REPORTED rather than
# silently skipped.
SOFTWARE_RE = re.compile(
    r"\A\s*(?P<name>[A-Za-z][A-Za-z0-9_.+-]*?)\s*(?:/\s*(?P<version>\d[\w.+-]*))?\s*(?:\(|$)")


class WebAuditError(RuntimeError):
    """The audit could not be performed at all."""


# ---------------------------------------------------------------------------
# What we observed
# ---------------------------------------------------------------------------

@dataclass
class Response:
    url: str = ""
    status: int = 0
    headers: dict[str, str] = field(default_factory=dict)
    error: str = ""

    def get(self, name: str) -> str:
        return self.headers.get(name.lower(), "")

    def has(self, name: str) -> bool:
        return name.lower() in self.headers


@dataclass
class CertInfo:
    subject: str = ""
    issuer: str = ""
    not_after: str = ""
    days_left: int | None = None
    sans: list[str] = field(default_factory=list)
    verified: bool = False
    # Why verification failed, in the library's own words. Read from the
    # error rather than obtained by connecting without verification.
    problem: str = ""


@dataclass
class TlsInfo:
    host: str = ""
    port: int = 443
    cert: CertInfo = field(default_factory=CertInfo)
    # version -> "accepted" | "refused" | "untestable: <reason>"
    versions: dict[str, str] = field(default_factory=dict)
    error: str = ""


@dataclass
class Software:
    header: str = ""
    name: str = ""
    version: str = ""
    cves: list[str] = field(default_factory=list)
    # Why no CVE list, when there is none. Never left blank to imply "clean".
    inconclusive: str = ""


@dataclass
class WebFinding:
    check: str
    severity: str
    title: str
    detail: str = ""
    remediation: str = ""
    severity_source: str = SEVERITY_SOURCE

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class WebAudit:
    url: str = ""
    host: str = ""
    scheme: str = ""
    response: Response = field(default_factory=Response)
    tls: TlsInfo = field(default_factory=TlsInfo)
    redirects_to_https: bool | None = None
    security_txt: str = ""
    software: list[Software] = field(default_factory=list)
    subdomains: list[str] = field(default_factory=list)
    subdomain_note: str = ""
    findings: list[WebFinding] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


# ---------------------------------------------------------------------------
# Network, each one injectable so the tests run offline
# ---------------------------------------------------------------------------

def http_fetch(url: str, *, method: str = "GET", timeout: int = HTTP_TIMEOUT,
               follow: bool = True) -> Response:
    """One request, as a browser would make it.

    A 4xx or 5xx is an ANSWER, not a failure: a 403 still carries the
    security headers we came to read, so the status is recorded and the
    headers kept.
    """
    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=trust.ssl_context()),
        *([] if follow else [_NoRedirect()]),
    )
    request = urllib.request.Request(
        url, method=method, headers={"User-Agent": USER_AGENT})
    try:
        with opener.open(request, timeout=timeout) as reply:  # nosec - urllib Request, not a path
            return Response(
                url=reply.geturl(), status=reply.status,
                headers={k.lower(): v for k, v in reply.headers.items()})
    except urllib.error.HTTPError as exc:
        return Response(url=url, status=exc.code,
                        headers={k.lower(): v for k, v in exc.headers.items()})
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return Response(url=url, error=f"{type(exc).__name__}: {exc}")


def _version_flags(name: str):
    """(minimum, maximum) for a single TLS version, or None if unsupported."""
    want = getattr(ssl.TLSVersion, name, None)
    return (want, want) if want is not None else None


def tls_probe(host: str, port: int = 443, *,
              timeout: int = TLS_TIMEOUT) -> TlsInfo:
    """Certificate and accepted protocol versions.

    The certificate is read from a VERIFYING connection. When verification
    fails, what is wrong with the certificate is taken from the error rather
    than by reconnecting without verification -- coldlight_trust has no
    switch for that, deliberately, and this module does not add one.
    """
    info = TlsInfo(host=host, port=port)
    context = trust.ssl_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                info.cert = _read_cert(tls.getpeercert())
                info.cert.verified = True
    except ssl.SSLCertVerificationError as exc:
        info.cert.problem = exc.verify_message or str(exc)
    except ssl.SSLError as exc:
        info.cert.problem = str(exc)
    except (OSError, socket.timeout) as exc:
        info.error = f"{type(exc).__name__}: {exc}"
        return info

    for name in ("TLSv1", "TLSv1_1", "TLSv1_2", "TLSv1_3"):
        info.versions[name] = _try_version(host, port, name, timeout)
    return info


def _try_version(host: str, port: int, name: str, timeout: int) -> str:
    """Whether the server accepts one protocol version.

    "untestable" is a distinct answer on purpose. A modern OpenSSL will often
    refuse to OFFER TLS 1.0 at all, and reporting that as the server refusing
    it would be a claim about the wrong end of the connection.
    """
    bounds = _version_flags(name)
    if bounds is None:
        return f"untestable: this Python has no {name}"
    # NOT trust.ssl_context(): that one is memoised and shared, so pinning a
    # version on it pins every later connection the process makes. This cost
    # a crt.sh lookup before it was noticed.
    context = trust.fresh_context()
    try:
        context.minimum_version, context.maximum_version = bounds
    except (ValueError, OSError) as exc:
        return f"untestable: this OpenSSL will not offer {name} ({exc})"
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host):
                return "accepted"
    except ssl.SSLError as exc:
        text = str(exc)
        if "no protocols available" in text or "unsupported protocol" in text:
            return f"untestable: this OpenSSL will not offer {name}"
        return "refused"
    except (OSError, socket.timeout):
        return "refused"


def _read_cert(cert: dict | None) -> CertInfo:
    info = CertInfo()
    if not cert:
        return info
    info.subject = _rdn(cert.get("subject"))
    info.issuer = _rdn(cert.get("issuer"))
    info.not_after = cert.get("notAfter", "")
    info.sans = [value for kind, value in cert.get("subjectAltName", ())
                 if kind.lower() == "dns"]
    if info.not_after:
        try:
            expires = datetime.strptime(
                info.not_after, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=timezone.utc)
            info.days_left = (expires - datetime.now(timezone.utc)).days
        except ValueError:
            info.days_left = None
    return info


def _rdn(parts) -> str:
    if not parts:
        return ""
    flat = []
    for rdn in parts:
        for key, value in rdn:
            if key in ("commonName", "organizationName"):
                flat.append(value)
    return ", ".join(flat)


def ct_lookup(domain: str, *, timeout: int = CT_TIMEOUT) -> list[str]:
    """Subdomains from Certificate Transparency.

    A public, append-only log of issued certificates. Reading it is not a
    scan of the domain -- nothing is sent to the domain at all -- which is
    why it can be done before any authorization question arises.
    """
    url = CT_URL.format(domain=domain)
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=trust.ssl_context()))
    with opener.open(request, timeout=timeout) as reply:  # nosec - urllib Request, not a path
        payload = json.loads(reply.read().decode("utf-8", "replace"))
    names: set[str] = set()
    for entry in payload:
        for name in str(entry.get("name_value", "")).splitlines():
            name = name.strip().lower().lstrip("*.")
            if name.endswith(domain.lower()):
                names.add(name)
    return sorted(names)[:CT_MAX]


# ---------------------------------------------------------------------------
# The checks
# ---------------------------------------------------------------------------

def parse_software(value: str) -> tuple[str, str]:
    """('nginx', '1.18.0') from a Server header, version possibly empty."""
    match = SOFTWARE_RE.match(value or "")
    if not match:
        return "", ""
    return match.group("name") or "", match.group("version") or ""


def check_headers(response: Response, *, https: bool) -> list[WebFinding]:
    out: list[WebFinding] = []
    csp = response.get("content-security-policy")

    if not csp:
        out.append(WebFinding(
            "CSP", "MEDIUM", "No Content-Security-Policy",
            "Nothing constrains what the page may load or execute, so an "
            "injected script runs with the page's full authority.",
            "Start from `default-src 'none'` and add only what the page "
            "needs. Prefer a per-response nonce to 'unsafe-inline'."))
    elif re.search(r"(?i)(?:default|script)-src[^;]*'unsafe-(?:inline|eval)'",
                   csp):
        out.append(WebFinding(
            "CSP", "MEDIUM", "Content-Security-Policy allows inline script",
            f"The policy carries 'unsafe-inline' or 'unsafe-eval': {csp[:160]}",
            "That keyword re-permits the inline handlers the policy exists to "
            "block, so an injected onerror= runs under a header that reads "
            "like a control. Serve a per-response nonce instead."))

    if https:
        hsts = response.get("strict-transport-security")
        if not hsts:
            out.append(WebFinding(
                "HSTS", "HIGH", "No Strict-Transport-Security",
                "A visitor's first request, or any typed http:// URL, can be "
                "intercepted and downgraded before the redirect happens.",
                "Send `Strict-Transport-Security: max-age=31536000; "
                "includeSubDomains`."))
        else:
            age = re.search(r"(?i)max-age\s*=\s*(\d+)", hsts)
            seconds = int(age.group(1)) if age else 0
            if seconds < HSTS_MIN_AGE:
                out.append(WebFinding(
                    "HSTS", "LOW", "Strict-Transport-Security expires soon",
                    f"max-age={seconds} is under the six months "
                    f"({HSTS_MIN_AGE}) the preload list asks for.",
                    "Raise max-age to 31536000 once you are confident."))
            if "includesubdomains" not in hsts.lower():
                out.append(WebFinding(
                    "HSTS", "INFO", "HSTS does not cover subdomains",
                    f"includeSubDomains is absent: {hsts}",
                    "Add includeSubDomains once every subdomain serves "
                    "HTTPS."))

    if response.get("x-content-type-options").lower() != "nosniff":
        out.append(WebFinding(
            "NOSNIFF", "LOW", "No X-Content-Type-Options: nosniff",
            "Browsers may second-guess a declared content type and execute an "
            "upload that was meant to be data.",
            "Send `X-Content-Type-Options: nosniff`."))

    framing = response.get("x-frame-options")
    if not framing and "frame-ancestors" not in csp.lower():
        out.append(WebFinding(
            "FRAMING", "MEDIUM", "Nothing prevents the page being framed",
            "Neither X-Frame-Options nor a CSP frame-ancestors directive is "
            "set, so the page can be loaded invisibly over another site.",
            "Send `Content-Security-Policy: frame-ancestors 'none'`, and "
            "X-Frame-Options: DENY for older browsers."))

    if not response.has("referrer-policy"):
        out.append(WebFinding(
            "REFERRER", "LOW", "No Referrer-Policy",
            "Full URLs, including anything in the path or query, are sent to "
            "third-party sites the page links to or loads from.",
            "Send `Referrer-Policy: strict-origin-when-cross-origin`."))

    if not response.has("permissions-policy"):
        out.append(WebFinding(
            "PERMISSIONS", "INFO", "No Permissions-Policy",
            "Camera, microphone, geolocation and similar remain available to "
            "any embedded frame that asks.",
            "Send a Permissions-Policy denying what the page does not use."))

    return out


def check_cookies(response: Response, *, https: bool) -> list[WebFinding]:
    """Flags on every Set-Cookie. One finding per cookie per missing flag."""
    out: list[WebFinding] = []
    raw = response.get("set-cookie")
    if not raw:
        return out
    for cookie in [c for c in re.split(r",(?=\s*[A-Za-z0-9!#$%&'*+\-.^_`|~]+=)",
                                       raw) if c.strip()]:
        name = cookie.split("=", 1)[0].strip()
        lower = cookie.lower()
        if https and "secure" not in lower:
            out.append(WebFinding(
                "COOKIE", "HIGH", f"Cookie {name} is not marked Secure",
                "It will be sent over plain HTTP, where anyone on the path "
                "can read it.",
                "Add the Secure attribute."))
        if "httponly" not in lower:
            out.append(WebFinding(
                "COOKIE", "MEDIUM", f"Cookie {name} is readable by script",
                "Without HttpOnly, injected JavaScript can read it -- which "
                "is how a session cookie leaves the browser.",
                "Add the HttpOnly attribute unless a script must read it."))
        if "samesite" not in lower:
            out.append(WebFinding(
                "COOKIE", "LOW", f"Cookie {name} has no SameSite",
                "Browsers now default to Lax, but the default is not stated, "
                "so behaviour varies by browser and version.",
                "State SameSite=Lax or SameSite=Strict explicitly."))
    return out


def check_tls(tls: TlsInfo) -> list[WebFinding]:
    out: list[WebFinding] = []
    if tls.error:
        out.append(WebFinding(
            "TLS", "HIGH", "Could not complete a TLS handshake",
            tls.error,
            "Confirm the host serves HTTPS on this port and is reachable."))
        return out

    if not tls.cert.verified:
        out.append(WebFinding(
            "CERT", "HIGH", "Certificate did not verify",
            tls.cert.problem or "the chain could not be validated",
            "Serve a certificate from a trusted CA whose chain is complete "
            "and whose names cover this host."))
    elif tls.cert.days_left is not None:
        if tls.cert.days_left < 0:
            out.append(WebFinding(
                "CERT", "CRITICAL", "Certificate has expired",
                f"expired {abs(tls.cert.days_left)} day(s) ago "
                f"({tls.cert.not_after})",
                "Renew it now; browsers are refusing the site."))
        elif tls.cert.days_left <= 14:
            out.append(WebFinding(
                "CERT", "HIGH", "Certificate expires within two weeks",
                f"{tls.cert.days_left} day(s) left ({tls.cert.not_after})",
                "Renew it, and check that automated renewal is working."))
        elif tls.cert.days_left <= 30:
            out.append(WebFinding(
                "CERT", "MEDIUM", "Certificate expires within a month",
                f"{tls.cert.days_left} day(s) left ({tls.cert.not_after})",
                "Confirm renewal is automated and will run in time."))

    for name, label in (("TLSv1", "TLS 1.0"), ("TLSv1_1", "TLS 1.1")):
        state = tls.versions.get(name, "")
        if state == "accepted":
            out.append(WebFinding(
                "TLS", "MEDIUM", f"{label} is still accepted",
                f"{label} has been deprecated since 2021 (RFC 8996).",
                f"Disable {label} and require TLS 1.2 or better."))
        elif state.startswith("untestable"):
            out.append(WebFinding(
                "TLS", "INFO", f"{label} could not be tested",
                f"{state} -- this says nothing about the server.",
                "Test from a machine whose OpenSSL still offers it, or "
                "consult the server configuration directly."))
    return out


def check_software(response: Response, *, search=None) -> list[Software]:
    """Named software, and any CVEs for it -- or why there are none listed."""
    out: list[Software] = []
    for header in ("server", "x-powered-by"):
        value = response.get(header)
        if not value:
            continue
        name, version = parse_software(value)
        if not name:
            continue
        item = Software(header=header, name=name, version=version)
        if not version:
            item.inconclusive = (
                "no version is disclosed, so nothing can be cross-referenced "
                "-- this is not evidence that it is current")
        elif search is None:
            item.inconclusive = "CVE lookup was not requested"
        else:
            try:
                findings = search(f"{name} {version}", limit=10, exact=False)
            except Exception as exc:                      # noqa: BLE001
                item.inconclusive = f"NVD lookup failed: {exc}"
            else:
                item.cves = [f.cve_id for f in findings if
                             getattr(f, "cve_id", "")]
                if not item.cves:
                    item.inconclusive = (
                        "NVD returned no match for this name and version; a "
                        "banner is not a reliable product identifier")
        out.append(item)
    return out


def software_findings(items: list[Software]) -> list[WebFinding]:
    out: list[WebFinding] = []
    for item in items:
        if item.version:
            out.append(WebFinding(
                "DISCLOSURE", "LOW",
                f"{item.header} discloses a version",
                f"{item.name} {item.version}",
                "Suppress the version in the response header; it tells an "
                "attacker which exploits to try first."))
        if item.cves:
            out.append(WebFinding(
                "SOFTWARE", "HIGH",
                f"NVD records vulnerabilities for {item.name} {item.version}",
                ", ".join(item.cves[:10]),
                "Confirm the running version, then upgrade. A banner can be "
                "wrong or deliberately misleading, so treat this as a lead."))
        elif item.inconclusive:
            out.append(WebFinding(
                "SOFTWARE", "INFO",
                f"No CVE list for {item.name or item.header}",
                item.inconclusive,
                "Identify the version another way if this matters."))
    return out


# ---------------------------------------------------------------------------
# Assembly
# ---------------------------------------------------------------------------

def audit_url(url: str, *, fetch=http_fetch, probe=tls_probe,
              discover=None, search=None) -> WebAudit:
    """Audit one URL. Every network call is injected, so tests run offline."""
    parts = urlsplit(url if "://" in url else f"https://{url}")
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise WebAuditError(f"not an http(s) URL: {url}")
    if not HOSTNAME_RE.match(parts.hostname):
        raise WebAuditError(f"not a hostname: {parts.hostname!r} (from {url})")

    audit = WebAudit(url=urlunsplit(parts), host=parts.hostname,
                     scheme=parts.scheme)
    https = parts.scheme == "https"

    audit.response = fetch(audit.url)
    if audit.response.error:
        audit.findings.append(WebFinding(
            "FETCH", "HIGH", "Could not fetch the page",
            audit.response.error,
            "Confirm the URL is reachable from here before reading anything "
            "below as a result."))
        return audit

    audit.findings += check_headers(audit.response, https=https)
    audit.findings += check_cookies(audit.response, https=https)

    if https:
        audit.tls = probe(parts.hostname, parts.port or 443)
        audit.findings += check_tls(audit.tls)
        if (audit.tls.cert.sans
                and not _covers(audit.tls.cert.sans, parts.hostname)):
            audit.findings.append(WebFinding(
                "CERT", "HIGH", "Certificate does not cover this host",
                f"{parts.hostname} is not in {', '.join(audit.tls.cert.sans[:6])}",
                "Reissue the certificate with this hostname in the SAN list."))

        plain = urlunsplit(("http", parts.netloc, parts.path or "/", "", ""))
        reply = fetch(plain, follow=False)
        location = reply.get("location")
        audit.redirects_to_https = bool(
            300 <= reply.status < 400 and location.lower().startswith("https:"))
        if reply.status and not audit.redirects_to_https:
            audit.findings.append(WebFinding(
                "REDIRECT", "HIGH", "Plain HTTP is served without a redirect",
                f"http:// answered {reply.status} and did not redirect to "
                f"https (Location: {location or 'none'})",
                "Redirect every http:// request to https:// with a 301, then "
                "add HSTS."))

    well_known = urlunsplit((parts.scheme, parts.netloc,
                             "/.well-known/security.txt", "", ""))
    security = fetch(well_known)
    if security.status == 200:
        audit.security_txt = well_known
    else:
        audit.findings.append(WebFinding(
            "SECURITY-TXT", "INFO", "No security.txt",
            f"{well_known} answered {security.status or security.error}",
            "Publish /.well-known/security.txt (RFC 9116) so somebody with a "
            "finding knows where to send it."))

    audit.software = check_software(audit.response, search=search)
    audit.findings += software_findings(audit.software)

    if discover is not None:
        try:
            audit.subdomains = discover(_registrable(parts.hostname))
        except Exception as exc:                          # noqa: BLE001
            audit.subdomain_note = f"Certificate Transparency lookup failed: {exc}"
            audit.findings.append(WebFinding(
                "SURFACE", "INFO", "Could not read Certificate Transparency",
                audit.subdomain_note,
                "Retry, or search crt.sh by hand. Absence of a list is not "
                "evidence of a small surface."))
        else:
            extra = [name for name in audit.subdomains
                     if name != parts.hostname]
            if extra:
                audit.findings.append(WebFinding(
                    "SURFACE", "INFO",
                    f"{len(extra)} other name(s) in Certificate Transparency",
                    ", ".join(extra[:25])
                    + ("..." if len(extra) > 25 else ""),
                    "Each one is a host somebody was issued a certificate "
                    "for. Check that every one is meant to exist, is "
                    "patched, and is in scope before it is tested."))

    audit.findings.sort(key=lambda f: -SEVERITY_ORDER.get(f.severity, 0))
    return audit


def _covers(sans: list[str], host: str) -> bool:
    host = host.lower()
    for name in sans:
        name = name.lower()
        if name == host:
            return True
        if name.startswith("*.") and host.split(".", 1)[-1] == name[2:]:
            return True
    return False


def _registrable(host: str) -> str:
    """The domain to search CT for. Two labels, which is right for most TLDs.

    Deliberately not a public-suffix implementation: that needs a list this
    project will not ship or fetch. For `foo.co.uk` this returns `co.uk` and
    the lookup returns too much rather than too little, which is the safer
    direction for a surface question.
    """
    parts = host.lower().strip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def severity_counts(findings: list[WebFinding]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in findings:
        counts[item.severity] = counts.get(item.severity, 0) + 1
    return counts


def meets_threshold(findings: list[WebFinding], threshold: str) -> bool:
    """Does any finding reach `threshold`? Used by --fail-on.

    Both sides are upper-cased before comparison. Every WebFinding this module
    builds already carries an uppercase severity, but that is a convention
    rather than a guarantee, and an unrecognised severity scores 0 -- so one
    written "high" by a later rule would sit in the report at HIGH and never
    trip the gate. A gate that silently does not fire is the worst failure
    available here: the build goes green and nothing says why.
    """
    floor = SEVERITY_ORDER.get((threshold or "").upper())
    if floor is None:
        return False
    return any(SEVERITY_ORDER.get((f.severity or "").upper(), 0) >= floor
               for f in findings)


def text_report(audit: WebAudit, *, verbose: bool = False) -> str:
    line = "=" * 70
    out = [line, f"ColdLight web posture: {audit.url}", line]

    response = audit.response
    out.append(f"HTTP          : {response.status or response.error or '-'}")
    for label, header in (
            ("CSP", "content-security-policy"),
            ("HSTS", "strict-transport-security"),
            ("X-Content-Type", "x-content-type-options"),
            ("X-Frame-Options", "x-frame-options"),
            ("Referrer-Policy", "referrer-policy"),
            ("Permissions", "permissions-policy")):
        out.append(f"{label:14}: {response.get(header) or 'absent'}")

    if audit.scheme == "https":
        cert = audit.tls.cert
        out.append(f"{'Certificate':14}: "
                   + (f"{cert.issuer or 'unknown issuer'}, "
                      f"{cert.days_left} day(s) left" if cert.verified
                      else f"NOT VERIFIED -- {cert.problem or 'unknown'}"))
        offered = ", ".join(f"{k}={v}" for k, v in audit.tls.versions.items())
        out.append(f"{'TLS versions':14}: {offered or '-'}")
        out.append(f"{'http redirect':14}: "
                   + ("to https" if audit.redirects_to_https else "NO"))
    out.append(f"{'security.txt':14}: {audit.security_txt or 'absent'}")
    for item in audit.software:
        detail = item.inconclusive or ", ".join(item.cves) or "-"
        version = item.version or "(no version)"
        out.append(f"{'software':14}: {item.name} {version} -- {detail}")
    if audit.subdomains:
        out.append(f"{'CT names':14}: {len(audit.subdomains)}")
    elif audit.subdomain_note:
        out.append(f"{'CT names':14}: {audit.subdomain_note}")

    counts = severity_counts(audit.findings)
    out.append("")
    if counts:
        breakdown = ", ".join(
            f"{name.lower()}={total}" for name, total in sorted(
                counts.items(),
                key=lambda kv: -SEVERITY_ORDER.get(kv[0], 0)))
        out.append(f"{len(audit.findings)} finding(s): {breakdown}")
    else:
        # Reached only when every check was performed and none objected --
        # which is different from an audit that could not run, and that one
        # already appended a FETCH finding above.
        out.append("0 finding(s)")
    out.append("")
    for item in audit.findings:
        out.append(f"{item.severity:<9} [{item.check}] {item.title}")
        if item.detail:
            out.append(f"          {item.detail}")
        if verbose and item.remediation:
            out.append(f"          fix: {item.remediation}")
    if not verbose and audit.findings:
        out.append("")
        out.append("Run with --verbose for the remediation of each finding.")
    return "\n".join(out)


def json_report(audit: WebAudit) -> dict:
    data = audit.to_dict()
    data["severity_counts"] = severity_counts(audit.findings)
    data["tool"] = "coldlight web audit"
    return data
