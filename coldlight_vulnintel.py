#!/usr/bin/env python3
"""
ColdLight vulnerability intelligence: pull KNOWN vulnerabilities for software and
dependencies from official, authoritative feeds.

Sources (all public, free, documented APIs -- no scraping, no API key required):
  * NVD 2.0   (NIST / MITRE CVE)  -- CVE records, CVSS scores, CWE classes
  * OSV.dev   (Google)            -- open-source dependency advisories
  * CISA KEV                      -- CVEs KNOWN to be exploited in the wild

SCOPE BOUNDARY: this module IDENTIFIES and REPORTS vulnerabilities so they can
be prioritised and fixed. It does not fetch, generate, or run exploit code.
Exploit-DB appears only as reference *links* already carried in the upstream
advisory records -- ColdLight never downloads or executes an exploit body.

Stdlib only. If `certifi` happens to be installed it is used for a current CA
bundle, because some systems carry an expired cross-signed root that breaks
verification against NVD. TLS verification is always ON -- there is
deliberately no switch to turn it off.
"""

from __future__ import annotations

import json
import os
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path

from coldlight_trust import ca_bundle, ssl_context  # noqa: F401 (re-export)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Generic client identifier. Deliberately carries no operator or org identity.
USER_AGENT = "ColdLight-VulnIntel/1.0"

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_API = "https://api.osv.dev/v1/query"
KEV_FEED = ("https://www.cisa.gov/sites/default/files/feeds/"
            "known_exploited_vulnerabilities.json")

EXPLOITDB_HOST = "exploit-db.com"

DEFAULT_TIMEOUT = 25
CACHE_TTL_HOURS = 24
MAX_ENRICH_LOOKUPS = 25  # cap NVD round-trips so a big scan can't hang for hours

SEVERITY_ORDER = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MODERATE": 2,
    "MEDIUM": 2,
    "LOW": 1,
    "UNKNOWN": 0,
    "": 0,
}

# ---------------------------------------------------------------------------
# Severity provenance
# ---------------------------------------------------------------------------
# Severities in this framework come from several different kinds of authority,
# and a report that prints "4 critical" without saying which is which invites
# the reader to treat our opinion as a measurement. These values record where
# each severity actually came from.
#
# coldlight_codescan, coldlight_mail and coldlight_ioc set their own values as
# literals rather than importing this module; a test asserts those literals are
# members of this set, so the two cannot drift apart.

SEV_SRC_NVD = "nvd-cvss"          # NIST CVSS base severity -- measured
SEV_SRC_OSV = "osv-database"      # the advisory database's own rating (e.g. GHSA)
SEV_SRC_KEV = "cisa-kev"          # raised by us because CISA lists it exploited
SEV_SRC_RULE = "coldlight-rule"      # our code-scanner rule table -- our judgement
SEV_SRC_JUDGEMENT = "coldlight-judgement"   # our assessment (email, awareness)
# A third-party indicator pack's own tier, mapped onto our severity words by
# coldlight_ioc. Deliberately distinct from SEV_SRC_JUDGEMENT because we did
# not make the call: the pack author graded the indicator and is named in the
# finding. A reader who distrusts that author has to be able to see which
# severities came from them.
SEV_SRC_PACK = "indicator-pack"
# Another scanner's own rating, carried in by coldlight_webimport. Distinct
# from SEV_SRC_PACK only in who graded it, and absent from MEASURED_SOURCES
# for the same reason: a DAST tool's "High" is that tool's opinion, not a
# CVSS score, and the reader has to be able to tell which severities in a
# report came from a tool nobody here can question.
SEV_SRC_SCANNER = "external-scanner"
SEV_SRC_UNSCORED = "unscored"     # no authority supplied a severity

SEVERITY_SOURCES = (SEV_SRC_NVD, SEV_SRC_OSV, SEV_SRC_KEV, SEV_SRC_RULE,
                    SEV_SRC_JUDGEMENT, SEV_SRC_PACK, SEV_SRC_SCANNER,
                    SEV_SRC_UNSCORED)

# Which sources are an external measurement rather than a ColdLight opinion.
# SEV_SRC_PACK is deliberately absent: a pack's tier is someone else's
# judgement, which is neither our opinion nor a measurement. Counting it as
# measured would let an unverified third-party grade be reported with the
# authority of a CVSS score.
MEASURED_SOURCES = frozenset({SEV_SRC_NVD, SEV_SRC_OSV})

SEVERITY_SOURCE_LABELS = {
    SEV_SRC_NVD: "NVD CVSS base score",
    SEV_SRC_OSV: "advisory database rating",
    SEV_SRC_KEV: "raised by ColdLight: listed in CISA KEV",
    SEV_SRC_RULE: "ColdLight rule table",
    SEV_SRC_JUDGEMENT: "ColdLight assessment",
    SEV_SRC_PACK: "indicator pack's own tier",
    SEV_SRC_SCANNER: "external scanner's own rating",
    SEV_SRC_UNSCORED: "no severity published",
}


def is_measured(source: str) -> bool:
    """True when the severity came from an external authority, not from us."""
    return (source or "") in MEASURED_SOURCES


class VulnIntelError(RuntimeError):
    """Network/API problem talking to an upstream feed."""


# ---------------------------------------------------------------------------
# Finding model
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    """One known vulnerability affecting one thing we found."""

    identifier: str                                   # CVE-2021-44228 / GHSA-xxxx
    source: str = "osv"                               # osv | nvd
    severity: str = "UNKNOWN"
    # Where `severity` came from -- see SEVERITY_SOURCES. Without this, a
    # NIST CVSS 9.8 and our own opinion look identical in a report.
    severity_source: str = SEV_SRC_UNSCORED
    cvss_score: float | None = None
    cvss_vector: str = ""
    cwe: str = ""
    cwe_name: str = ""              # resolved from the bundled CWE catalogue
    summary: str = ""
    # The full advisory writeup. `summary` stays a one-line headline; this is
    # the technical detail -- what the flaw is and often how it was fixed --
    # which was previously truncated to 400 characters and thrown away.
    details: str = ""
    package: str = ""
    ecosystem: str = ""
    installed_version: str = ""
    fixed_versions: list[str] = field(default_factory=list)
    aliases: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    # References grouped by what they ARE: {"patch": [...], "exploit": [...]}.
    # NVD tags each reference ("Patch", "Exploit", "Vendor Advisory") and OSV
    # types them ("FIX", "ADVISORY", "REPORT"). Flattening both into a bare URL
    # list -- as this did -- made the commit that fixes the issue
    # indistinguishable from a blog post.
    reference_kinds: dict[str, list[str]] = field(default_factory=dict)
    exploitdb_refs: list[str] = field(default_factory=list)
    # Exploitation intelligence, attached by coldlight_exploitintel.
    epss_score: float | None = None
    epss_percentile: float | None = None
    exploits: list[dict] = field(default_factory=list)
    kev: bool = False                                 # in CISA Known Exploited catalog
    kev_due_date: str = ""
    ransomware: bool = False
    published: str = ""
    location: str = ""                                # manifest the package came from

    def to_dict(self) -> dict:
        return asdict(self)

    @property
    def rank(self) -> tuple:
        """Sort key: KEV first, then severity, then CVSS, then id."""
        return (
            0 if self.kev else 1,
            -SEVERITY_ORDER.get((self.severity or "").upper(), 0),
            -(self.cvss_score or 0.0),
            self.identifier,
        )


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: f.rank)


# ---------------------------------------------------------------------------
# Reference classification
# ---------------------------------------------------------------------------

KIND_PATCH = "patch"                 # the database said so
KIND_PATCH_LIKELY = "patch_likely"   # inferred from the URL, not asserted
KIND_EXPLOIT = "exploit"
KIND_MITIGATION = "mitigation"
KIND_ADVISORY = "advisory"
# Recognised from the URL, not asserted by the database -- the same standing
# as patch_likely, and reported with the same "(inferred from the URL)" note.
KIND_ADVISORY_LIKELY = "advisory_likely"
KIND_REPORT = "report"
KIND_OTHER = "other"

# Highest-value kind wins when a reference carries several tags.
KIND_PRIORITY = (KIND_PATCH, KIND_PATCH_LIKELY, KIND_EXPLOIT, KIND_MITIGATION,
                 KIND_ADVISORY, KIND_ADVISORY_LIKELY, KIND_REPORT, KIND_OTHER)

# URL shapes that usually point at the change that fixed the issue. Needed
# because GHSA advisories in OSV only ever use ADVISORY/WEB/PACKAGE -- they
# never emit FIX -- so for Maven, npm and NuGet the explicit label is absent
# and the fix commit would otherwise sit anonymously among 70 "WEB" links.
# Anything matched this way is labelled patch_likely, never patch: it is our
# inference, not the database's statement.
_PATCH_URL_MARKERS = ("/commit/", "/commits/", "/pull/", "/pull-request/",
                      "/merge_requests/", "/releases/tag/", "/compare/",
                      "/changeset/", "/-/commit/", "/patch/")

# These hosts/repos match the shapes above but are NOT the project's fix --
# a pull request against an advisory database is a change to the advisory,
# not to the vulnerable code.
_NOT_A_PROJECT_FIX = (
    "github.com/github/advisory-database",
    "github.com/advisories",
    "github.com/pypa/advisory-database",
    "github.com/golang/vulndb",
    "github.com/rustsec/advisory-db",
    "gitlab.com/gitlab-org/advisories",
    "github.com/CVEProject",
    "github.com/distributedweaknessfiling",
)


def infer_patch_reference(url: str) -> bool:
    """True when a URL looks like the upstream change that fixed the issue."""
    lowered = (url or "").lower()
    if not any(marker in lowered for marker in _PATCH_URL_MARKERS):
        return False
    return not any(repo.lower() in lowered for repo in _NOT_A_PROJECT_FIX)


# GitHub advisory pages. GHSA records in OSV type these as WEB, never
# ADVISORY, so the one page a reader actually wants arrived unlabelled and
# sorted below the commits. Only GitHub's two shapes are listed because they
# are the only ones measured; other hosts stay unrecognised rather than
# guessed at.
_ADVISORY_URL_MARKERS = ("/security/advisories/", "github.com/advisories/")

# An identifier shorter than this is not a vulnerability id, and a short
# string would match far too much of a URL.
_MIN_IDENTIFIER = 8


def infer_advisory_reference(url: str, identifiers=()) -> bool:
    """True when a URL is the advisory page for THIS finding.

    Both halves are required. The shape alone is not enough: a finding's
    reference list routinely carries advisories for other projects, and
    labelling one of those "Advisory" would point the reader at the wrong
    component. Naming the finding's own identifier -- its id or one of its
    aliases -- is what makes the page this finding's own.
    """
    lowered = (url or "").lower()
    if not any(marker in lowered for marker in _ADVISORY_URL_MARKERS):
        return False
    return any(str(i).lower() in lowered for i in (identifiers or ())
               if len(str(i)) >= _MIN_IDENTIFIER)

# OSV reference types -> our kinds. "FIX" is the one that matters most: it is
# the commit or release that resolved the issue.
_OSV_REF_KIND = {
    "FIX": KIND_PATCH,
    "GIT": KIND_PATCH,
    "ADVISORY": KIND_ADVISORY,
    "ARTICLE": KIND_ADVISORY,
    "DETECTION": KIND_REPORT,
    "REPORT": KIND_REPORT,
    "EVIDENCE": KIND_EXPLOIT,
    "WEB": KIND_OTHER,
    "PACKAGE": KIND_OTHER,
    "DISCUSSION": KIND_REPORT,
}


def classify_nvd_tags(tags) -> str:
    """Map NVD's reference tags onto one kind."""
    lowered = {str(t).strip().lower() for t in (tags or [])}
    if "patch" in lowered:
        return KIND_PATCH
    if "exploit" in lowered:
        return KIND_EXPLOIT
    if "mitigation" in lowered:
        return KIND_MITIGATION
    if any("advisory" in tag for tag in lowered):
        return KIND_ADVISORY
    if {"issue tracking", "mailing list", "vdb entry"} & lowered:
        return KIND_REPORT
    return KIND_OTHER


def classify_osv_type(reference_type: str) -> str:
    return _OSV_REF_KIND.get((reference_type or "").strip().upper(), KIND_OTHER)


def _group_references(pairs, identifiers=()) -> dict[str, list[str]]:
    """pairs: iterable of (url, kind). Returns kinds in priority order.

    A reference the database left unlabelled is promoted to patch_likely when
    its URL has the shape of an upstream fix, or to advisory_likely when it is
    this finding's own advisory page -- never to patch or advisory, which are
    reserved for what the database actually stated.

    `identifiers` is the finding's id and aliases, used only by the advisory
    check: without them nothing is promoted to advisory_likely.
    """
    grouped: dict[str, list[str]] = {}
    for url, kind in pairs:
        if not url:
            continue
        kind = kind or KIND_OTHER
        if kind in (KIND_OTHER, KIND_REPORT) and infer_patch_reference(url):
            kind = KIND_PATCH_LIKELY
        elif (kind in (KIND_OTHER, KIND_REPORT)
                and infer_advisory_reference(url, identifiers)):
            kind = KIND_ADVISORY_LIKELY
        bucket = grouped.setdefault(kind, [])
        if url not in bucket:
            bucket.append(url)
    return {k: grouped[k] for k in KIND_PRIORITY if k in grouped}


def _merge_reference_kinds(target: dict[str, list[str]],
                           incoming: dict[str, list[str]]) -> dict[str, list[str]]:
    combined = {k: list(v) for k, v in (target or {}).items()}
    for kind, urls in (incoming or {}).items():
        bucket = combined.setdefault(kind, [])
        for url in urls:
            if url not in bucket:
                bucket.append(url)
    return {k: combined[k] for k in KIND_PRIORITY if k in combined}


def _cwe_name(cwe: str) -> str:
    """Resolve a CWE id to its MITRE name, if we have it bundled."""
    if not cwe:
        return ""
    try:
        from coldlight_cwe import describe
        weakness = describe(cwe)
        return weakness.name if weakness else ""
    except Exception:  # noqa: BLE001 - enrichment must never break a scan
        return ""


def merge_findings(findings: list[Finding]) -> list[Finding]:
    """Collapse records describing the same vulnerability in the same package.

    OSV routinely returns SEVERAL advisories for one CVE -- a GHSA record and
    a PYSEC record, say. Both carry the same CVE alias, so both normalise to
    the same identifier. Without merging, every such CVE is counted twice and
    the thinner record (often with no severity at all) sits alongside the
    richer one, inflating counts and manufacturing an "unknown severity"
    bucket out of nothing.

    Merging keeps the best of each: the highest severity, any CVSS score, and
    the union of aliases, fixes and references.
    """
    merged: dict[tuple, Finding] = {}
    order: list[tuple] = []

    for finding in findings:
        key = (
            finding.identifier.upper(),
            finding.ecosystem,
            finding.package.lower(),
            finding.installed_version,
        )
        existing = merged.get(key)
        if existing is None:
            merged[key] = finding
            order.append(key)
            continue

        incoming_rank = SEVERITY_ORDER.get((finding.severity or "").upper(), 0)
        existing_rank = SEVERITY_ORDER.get((existing.severity or "").upper(), 0)
        if incoming_rank > existing_rank:
            existing.severity = finding.severity
            existing.severity_source = finding.severity_source

        if existing.cvss_score is None and finding.cvss_score is not None:
            existing.cvss_score = finding.cvss_score
        if not existing.cvss_vector:
            existing.cvss_vector = finding.cvss_vector
        if not existing.cwe:
            existing.cwe = finding.cwe
            existing.cwe_name = finding.cwe_name
        if not existing.cwe_name:
            existing.cwe_name = _cwe_name(existing.cwe)
        if not existing.published:
            existing.published = finding.published
        existing.kev = existing.kev or finding.kev

        # Keep the FULLER writeup: unlike the one-line summary, more detail is
        # better here, and the two databases often describe the same issue at
        # different lengths.
        if len(finding.details or "") > len(existing.details or ""):
            existing.details = finding.details

        existing.reference_kinds = _merge_reference_kinds(
            existing.reference_kinds, finding.reference_kinds)

        if existing.epss_score is None and finding.epss_score is not None:
            existing.epss_score = finding.epss_score
            existing.epss_percentile = finding.epss_percentile
        for exploit in finding.exploits:
            if exploit not in existing.exploits:
                existing.exploits.append(exploit)

        # OSV's `summary` is a one-liner and `details` a long blob, so the
        # shorter non-empty text is the better headline. Deterministic.
        if finding.summary and (
            not existing.summary or len(finding.summary) < len(existing.summary)
        ):
            existing.summary = finding.summary

        for attribute in ("aliases", "fixed_versions", "references",
                          "exploitdb_refs"):
            target = getattr(existing, attribute)
            for item in getattr(finding, attribute):
                if item not in target:
                    target.append(item)

    for key in order:
        merged[key].aliases.sort()
        merged[key].fixed_versions.sort()

    return [merged[key] for key in order]


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------

# The trust store lives in `coldlight_trust` so that every module making a
# network call shares it. It used to be implemented here, which quietly made
# it vuln-intel's private property: `coldlight_mail` never imported this module,
# so `mail audit` used the system trust store while these lookups used the
# configured one. `ca_bundle` and `ssl_context` are re-exported because they
# are part of this module's published surface.
#
# Note there is deliberately no `_ssl_ctx` here any more. Leaving a dead copy
# of the cache behind would mean anything resetting it had no effect while
# appearing to -- exactly the failure mode this change removes. Use
# `coldlight_trust.reset()`.


def _http_json(url: str, *, payload: dict | None = None,
               headers: dict | None = None, timeout: int = DEFAULT_TIMEOUT,
               retries: int = 3) -> dict:
    """GET (or POST, if payload given) a JSON document, with polite retries."""
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if data is not None:
        hdrs["Content-Type"] = "application/json"
    if headers:
        hdrs.update(headers)

    last_err: Exception | None = None
    for attempt in range(retries):
        req = urllib.request.Request(url, data=data, headers=hdrs)
        try:
            with urllib.request.urlopen(req, timeout=timeout,
                                        context=ssl_context()) as resp:
                return json.loads(resp.read().decode("utf-8", "replace"))
        except urllib.error.HTTPError as exc:
            last_err = exc
            if exc.code in (429, 503, 504) and attempt < retries - 1:
                time.sleep(2 ** attempt * 2)
                continue
            raise VulnIntelError(
                f"{urllib.parse.urlsplit(url).netloc} returned HTTP {exc.code}"
            ) from exc
        except urllib.error.URLError as exc:
            last_err = exc
            host = urllib.parse.urlsplit(url).netloc
            if isinstance(exc.reason, ssl.SSLCertVerificationError):
                # Retrying will not help a trust-store problem. Say what to do.
                detail = getattr(exc.reason, "verify_message", None) or exc.reason
                raise VulnIntelError(
                    f"TLS verification failed for {host}: {detail}. "
                    "This is usually a stale CA bundle on this machine, not a bad "
                    "server. Point ColdLight at a current one with "
                    "COLDLIGHT_CA_BUNDLE=/path/to/cacert.pem (or `pip install certifi`). "
                    "Do not disable certificate verification."
                ) from exc
            if attempt < retries - 1:
                time.sleep(2 ** attempt)
                continue
            raise VulnIntelError(f"cannot reach {host}: {exc.reason}") from exc
    raise VulnIntelError(str(last_err))


def cache_dir() -> Path:
    base = os.environ.get("COLDLIGHT_CACHE") or (Path.home() / ".coldlight" / "cache")
    path = Path(base)
    path.mkdir(parents=True, exist_ok=True)
    return path


# ---------------------------------------------------------------------------
# CISA KEV -- "is this actually being exploited right now?"
# ---------------------------------------------------------------------------

def load_kev(*, refresh: bool = False, ttl_hours: int = CACHE_TTL_HOURS) -> dict:
    """Fetch the CISA Known Exploited Vulnerabilities catalog (cached)."""
    path = cache_dir() / "cisa_kev.json"
    if path.is_file() and not refresh:
        age = time.time() - path.stat().st_mtime
        if age < ttl_hours * 3600:
            try:
                return json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                pass

    data = _http_json(KEV_FEED)
    try:
        path.write_text(json.dumps(data), encoding="utf-8")
    except OSError:
        pass  # cache is an optimisation, not a requirement
    return data


def kev_index(data: dict | None = None) -> dict[str, dict]:
    """Map CVE id -> KEV entry."""
    if data is None:
        data = load_kev()
    out: dict[str, dict] = {}
    for entry in data.get("vulnerabilities", []) or []:
        cve = (entry.get("cveID") or "").upper()
        if cve:
            out[cve] = entry
    return out


def apply_kev(findings: list[Finding], index: dict[str, dict]) -> list[Finding]:
    """Flag findings that appear in the KEV catalog. This is the signal that
    turns a long CVE list into a prioritised one."""
    for f in findings:
        candidates = [f.identifier.upper()] + [a.upper() for a in f.aliases]
        for cid in candidates:
            entry = index.get(cid)
            if entry:
                f.kev = True
                f.kev_due_date = entry.get("dueDate", "") or ""
                f.ransomware = (
                    (entry.get("knownRansomwareCampaignUse") or "").lower() == "known"
                )
                if not f.severity or f.severity == "UNKNOWN":
                    # Our call, not a published rating: nothing scored this,
                    # but CISA confirms it is being exploited. Record that the
                    # severity is ours so it is never read as a CVSS score.
                    f.severity = "CRITICAL"
                    f.severity_source = SEV_SRC_KEV
                break
    return findings


# ---------------------------------------------------------------------------
# NVD (NIST / MITRE CVE)
# ---------------------------------------------------------------------------

_nvd_last_call = 0.0


def nvd_api_key() -> str:
    """Optional. Without a key NVD allows ~5 requests/30s; with one, ~50/30s."""
    return os.environ.get("NVD_API_KEY", "").strip()


def _nvd_throttle() -> None:
    global _nvd_last_call
    min_gap = 0.7 if nvd_api_key() else 6.5
    delta = time.monotonic() - _nvd_last_call
    if delta < min_gap:
        time.sleep(min_gap - delta)
    _nvd_last_call = time.monotonic()


def _nvd_get(params: dict) -> dict:
    _nvd_throttle()
    url = f"{NVD_API}?{urllib.parse.urlencode(params)}"
    key = nvd_api_key()
    return _http_json(url, headers={"apiKey": key} if key else None)


def _pick_cvss(metrics: dict) -> tuple[float | None, str, str]:
    """Return (base_score, vector, severity) preferring the newest CVSS version."""
    for bucket in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(bucket) or []
        if not entries:
            continue
        primary = next(
            (e for e in entries if (e.get("type") or "").upper() == "PRIMARY"), entries[0]
        )
        data = primary.get("cvssData", {}) or {}
        score = data.get("baseScore")
        vector = data.get("vectorString", "") or ""
        severity = (
            data.get("baseSeverity")
            or primary.get("baseSeverity")
            or ""
        ).upper()
        if score is not None:
            return float(score), vector, severity
    return None, "", ""


def parse_nvd_cve(obj: dict) -> Finding:
    """Turn one NVD `cve` object into a Finding."""
    cve = obj.get("cve", obj) or {}

    descriptions = cve.get("descriptions", []) or []
    summary = next(
        (d.get("value", "") for d in descriptions if d.get("lang") == "en"),
        descriptions[0].get("value", "") if descriptions else "",
    )

    score, vector, severity = _pick_cvss(cve.get("metrics", {}) or {})

    cwe = ""
    for weakness in cve.get("weaknesses", []) or []:
        for desc in weakness.get("description", []) or []:
            value = desc.get("value", "") or ""
            if value.upper().startswith("CWE-"):
                cwe = value
                break
        if cwe:
            break

    raw_refs = cve.get("references", []) or []
    refs = [r.get("url", "") for r in raw_refs if r.get("url")]
    # NVD labels each reference; keep those labels instead of discarding them.
    kinds = _group_references(
        ((r.get("url", ""), classify_nvd_tags(r.get("tags")))
         for r in raw_refs),
        identifiers=[cve.get("id", "") or ""],
    )
    edb = [u for u in refs if EXPLOITDB_HOST in u.lower()]

    return Finding(
        identifier=cve.get("id", "") or "",
        source="nvd",
        severity=severity or "UNKNOWN",
        severity_source=(SEV_SRC_NVD if severity else SEV_SRC_UNSCORED),
        cvss_score=score,
        cvss_vector=vector,
        cwe=cwe,
        cwe_name=_cwe_name(cwe),
        summary=summary.strip(),
        details=summary.strip(),
        references=refs,
        reference_kinds=kinds,
        exploitdb_refs=edb,
        published=(cve.get("published", "") or "")[:10],
    )


_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def is_cve_id(value: str) -> bool:
    return bool(_CVE_RE.match((value or "").strip()))


def nvd_lookup(cve_id: str) -> Finding | None:
    """Fetch a single CVE record from NVD."""
    if not is_cve_id(cve_id):
        raise ValueError(f"not a CVE id: {cve_id!r} (expected CVE-YYYY-NNNNN)")
    data = _nvd_get({"cveId": cve_id.upper()})
    items = data.get("vulnerabilities", []) or []
    return parse_nvd_cve(items[0]) if items else None


def nvd_search(keywords: str, *, limit: int = 20,
               exact: bool = False) -> list[Finding]:
    """Keyword-search NVD, e.g. 'apache struts' or 'openssh 9.1'."""
    params = {
        "keywordSearch": keywords,
        "resultsPerPage": max(1, min(int(limit), 100)),
    }
    if exact:
        params["keywordExactMatch"] = ""
    data = _nvd_get(params)
    return [parse_nvd_cve(v) for v in (data.get("vulnerabilities", []) or [])]


# ---------------------------------------------------------------------------
# OSV.dev -- dependency advisories
# ---------------------------------------------------------------------------

def osv_query(name: str, version: str, ecosystem: str) -> list[dict]:
    """Ask OSV which advisories affect this exact package version."""
    body = {"package": {"name": name, "ecosystem": ecosystem}, "version": version}
    data = _http_json(OSV_API, payload=body)
    return (data or {}).get("vulns", []) or []


def parse_osv_vuln(vuln: dict, *, package: str, ecosystem: str,
                   version: str, location: str = "") -> Finding:
    """Turn one OSV advisory into a Finding."""
    osv_id = vuln.get("id", "") or ""
    aliases = [a for a in (vuln.get("aliases", []) or []) if a]

    # Prefer the CVE id for display -- it's what defenders and KEV key on.
    cve = next((a for a in aliases if a.upper().startswith("CVE-")), "")
    identifier = cve or osv_id
    other = [a for a in aliases if a != identifier]
    if osv_id and osv_id != identifier:
        other.append(osv_id)

    severity = ""
    vector = ""
    for sev in vuln.get("severity", []) or []:
        score = sev.get("score", "") or ""
        if score.upper().startswith("CVSS:"):
            vector = score
            break
    db = vuln.get("database_specific", {}) or {}
    severity = (db.get("severity") or "").upper()

    fixed: list[str] = []
    for affected in vuln.get("affected", []) or []:
        pkg = affected.get("package", {}) or {}
        if package and pkg.get("name") and pkg["name"].lower() != package.lower():
            continue
        if not severity:
            adb = affected.get("database_specific", {}) or {}
            severity = (adb.get("severity") or "").upper()
        for rng in affected.get("ranges", []) or []:
            # GIT ranges give commit hashes, not versions. A 40-char SHA in
            # "upgrade to ..." advice is noise -- keep ECOSYSTEM/SEMVER only.
            if (rng.get("type") or "").upper() == "GIT":
                continue
            for event in rng.get("events", []) or []:
                if event.get("fixed"):
                    fixed.append(event["fixed"])

    raw_refs = vuln.get("references", []) or []
    refs = [r.get("url", "") for r in raw_refs if r.get("url")]
    # OSV types each reference; "FIX" is the commit that resolved the issue.
    kinds = _group_references(
        ((r.get("url", ""), classify_osv_type(r.get("type")))
         for r in raw_refs),
        identifiers=[identifier, *other],
    )
    edb = [u for u in refs if EXPLOITDB_HOST in u.lower()]

    # `summary` is the one-line headline; `details` is the full writeup and is
    # NOT truncated -- it is the best "what exactly is this" text available,
    # and clipping it to 400 characters threw that away.
    headline = (vuln.get("summary") or "").strip()
    body = (vuln.get("details") or "").strip()
    summary = headline or body
    if not headline and len(summary) > 400:
        summary = summary[:397].rstrip() + "..."
    details = body or headline

    return Finding(
        identifier=identifier,
        source="osv",
        severity=severity or "UNKNOWN",
        severity_source=(SEV_SRC_OSV if severity else SEV_SRC_UNSCORED),
        cvss_vector=vector,
        summary=summary,
        details=details,
        package=package,
        ecosystem=ecosystem,
        installed_version=version,
        fixed_versions=sorted(set(fixed)),
        aliases=sorted(set(other)),
        references=refs,
        reference_kinds=kinds,
        exploitdb_refs=edb,
        published=(vuln.get("published", "") or "")[:10],
        location=location,
    )


# ---------------------------------------------------------------------------
# Manifest parsers -- what is actually installed?
# ---------------------------------------------------------------------------

# What a parser could not use: (component name, why, in one short phrase).
# Every parser takes this list and appends to it; one that drops nothing
# leaves it alone. The uniform signature is the point. A parser is the only
# thing that knows what it threw away, so asking all of them is what stops
# the next format's losses from going unmentioned the way these did.
Skipped = list[tuple[str, str]]

# One reason for every "the manifest does not say which version is installed"
# case: a range, a tag, a VCS URL, a workspace link. From the reader's side
# the cause is identical and there is nothing to look up, so they count
# together on one line rather than splitting one problem across four
# near-identical ones.
NO_PINNED_VERSION = "no exact version in the manifest to look up"

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "venv", ".venv", "env",
    "__pycache__", "dist", "build", ".tox", ".nox", ".mypy_cache",
    ".pytest_cache", "site-packages", ".idea", ".vscode", "vendor",
}

_REQ_RE = re.compile(
    r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*==\s*"
    r"(?P<version>[A-Za-z0-9][A-Za-z0-9.!+*-]*)"
)


# Loose enough to recognise that a line names a package at all. Used only
# to tell "a dependency this parser cannot pin" apart from a blank line or a
# pip flag, so that the first is reported and the second is not.
_REQ_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*")


def parse_requirements(text: str,
                       skipped: Skipped | None = None) -> list[tuple[str, str]]:
    """requirements.txt -> [(name, version)] for `==` pins only.

    A line that names a package without pinning it exactly is reported
    through `skipped` rather than dropped. `requests>=2.0` is a dependency
    nobody checked, and saying nothing about it reads as a clean result.
    """
    out: list[tuple[str, str]] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        line = line.split(";", 1)[0].strip()  # drop environment markers
        match = _REQ_RE.match(line)
        if match:
            # Normalised for the same reason the lockfile parsers normalise:
            # OSV answers on the PEP 503 spelling, so `Flask_SQLAlchemy==1.0`
            # asked for verbatim comes back with no advisories and reads as a
            # clean package.
            out.append((_normalise_pypi(match.group("name")),
                        match.group("version")))
        elif skipped is not None:
            named = _REQ_NAME_RE.match(line)
            if named:
                skipped.append((_normalise_pypi(named.group(0)),
                                NO_PINNED_VERSION))
    return out


def parse_package_lock(text: str,
                       skipped: Skipped | None = None) -> list[tuple[str, str]]:
    """package-lock.json (v1, v2 and v3 layouts)."""
    data = json.loads(text)
    out: list[tuple[str, str]] = []

    packages = data.get("packages")
    if isinstance(packages, dict):  # lockfileVersion 2/3
        for path, meta in packages.items():
            if not path or not isinstance(meta, dict):
                continue  # "" is the root project itself
            name = meta.get("name") or path.split("node_modules/")[-1]
            version = meta.get("version")
            if name and version:
                out.append((name, version))
            elif name and skipped is not None:
                # A workspace or `"link": true` entry points at a folder in
                # this repository and carries no registry version.
                skipped.append((name, NO_PINNED_VERSION))

    if not out:  # lockfileVersion 1
        def walk(deps: dict) -> None:
            for name, meta in (deps or {}).items():
                if isinstance(meta, dict):
                    if meta.get("version"):
                        out.append((name, meta["version"]))
                    elif skipped is not None:
                        skipped.append((name, NO_PINNED_VERSION))
                    walk(meta.get("dependencies", {}))
        walk(data.get("dependencies", {}))

    return out


_SEMVER_PREFIX = re.compile(r"^[\^~>=<\s v]*")


def parse_package_json(text: str,
                       skipped: Skipped | None = None) -> list[tuple[str, str]]:
    """package.json -- ranges stripped to their base version (approximate).

    A spec with no comparable release behind it is reported through
    `skipped`: a bare major (`^18`), a tag (`latest`), a workspace link, a
    git URL. These are not exotic. On the first real repository measured,
    eight of twenty declared dependencies were bare majors, and all eight
    left no trace -- which is most of how a 20-package project reported 12
    checked and nothing skipped.
    """
    data = json.loads(text)
    out: list[tuple[str, str]] = []
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, spec in (data.get(section) or {}).items():
            if not isinstance(spec, str):
                if skipped is not None:
                    skipped.append((name, NO_PINNED_VERSION))
                continue
            version = _SEMVER_PREFIX.sub("", spec).split(" ")[0].strip()
            if re.match(r"^\d+\.\d+", version):
                out.append((name, version))
            elif skipped is not None:
                skipped.append((name, NO_PINNED_VERSION))
    return out


def parse_go_mod(text: str,
                 skipped: Skipped | None = None) -> list[tuple[str, str]]:
    """go.mod -- both `require (...)` blocks and single-line requires."""
    out: list[tuple[str, str]] = []
    in_block = False
    for raw in text.splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        if line.startswith("require "):
            line = line[len("require "):].strip()
        elif not in_block:
            continue
        parts = line.split()
        if len(parts) >= 2 and parts[1].startswith("v"):
            out.append((parts[0], parts[1].lstrip("v")))
        elif parts and skipped is not None:
            skipped.append((parts[0], NO_PINNED_VERSION))
    return out


def parse_cargo_lock(text: str,
                     skipped: Skipped | None = None) -> list[tuple[str, str]]:
    """Cargo.lock -- [[package]] entries."""
    import tomllib

    data = tomllib.loads(text)
    out: list[tuple[str, str]] = []
    for pkg in data.get("package", []) or []:
        name, version = pkg.get("name"), pkg.get("version")
        if name and version:
            out.append((name, version))
        elif name and skipped is not None:
            skipped.append((name, NO_PINNED_VERSION))
    return out


def _normalise_pypi(name: str) -> str:
    """PEP 503 normalisation. OSV keys PyPI on the normalised name.

    `Flask_SQLAlchemy`, `Flask.SQLAlchemy` and `flask-sqlalchemy` are one
    project to PyPI and three different strings to a dict. OSV answers on the
    normalised spelling, so a lockfile that writes it any other way would come
    back with no advisories and read as clean.
    """
    return re.sub(r"[-_.]+", "-", name).lower()


# A lockfile entry whose source is not the package index describes something
# OSV cannot be asked about: a local path, a git revision, a direct URL, a
# workspace member. It carries a version, but that version is the project's
# own rather than an index release -- so a lookup would either miss, or match
# an unrelated release that happens to share the name. The second is worse:
# it would attach somebody else's advisories to your code.
#
# "legacy" is deliberately absent. In poetry.lock that means an alternate
# index (a company mirror), and the release there is a real PyPI-named
# version that OSV can answer about.
_PYPI_OFF_INDEX = frozenset({
    "editable", "virtual", "directory", "path", "git", "url", "file",
})


def _pypi_toml_packages(text: str, skipped: Skipped | None,
                        *, off_index) -> list[tuple[str, str]]:
    """The `[[package]]` shape shared by uv.lock, poetry.lock and pdm.lock.

    They agree on `name` and `version` and disagree only on how a non-index
    source is spelled, so `off_index` is the one part each format supplies.
    """
    import tomllib

    data = tomllib.loads(text)
    out: list[tuple[str, str]] = []
    for pkg in data.get("package", []) or []:
        if not isinstance(pkg, dict):
            continue
        name = pkg.get("name")
        if not name:
            continue
        version = pkg.get("version")
        if version and not off_index(pkg):
            out.append((_normalise_pypi(str(name)), str(version)))
        elif skipped is not None:
            skipped.append((_normalise_pypi(str(name)), NO_PINNED_VERSION))
    return out


def parse_uv_lock(text: str,
                  skipped: Skipped | None = None) -> list[tuple[str, str]]:
    """uv.lock -- `[[package]]` with an inline `source` table.

    uv names the source by key: `registry` for the index, and `editable`,
    `virtual`, `directory`, `git` or `url` for everything else. A package
    stating no source at all is an index package.

    The root project appears here too, as `virtual` or `editable`, which is
    why the source has to be read rather than every entry taken.
    """
    def off_index(pkg):
        source = pkg.get("source")
        if not isinstance(source, dict):
            return False
        return any(key in _PYPI_OFF_INDEX for key in source)

    return _pypi_toml_packages(text, skipped, off_index=off_index)


def parse_poetry_lock(text: str,
                      skipped: Skipped | None = None) -> list[tuple[str, str]]:
    """poetry.lock -- `[[package]]`, with `[package.source]` naming any
    non-index origin by `type`."""
    def off_index(pkg):
        source = pkg.get("source")
        if not isinstance(source, dict):
            return False
        return str(source.get("type", "")).lower() in _PYPI_OFF_INDEX

    return _pypi_toml_packages(text, skipped, off_index=off_index)


def parse_pdm_lock(text: str,
                   skipped: Skipped | None = None) -> list[tuple[str, str]]:
    """pdm.lock -- `[[package]]`, with a non-index origin stated as a
    top-level `git`, `url` or `path` key on the entry itself."""
    def off_index(pkg):
        return any(key in _PYPI_OFF_INDEX for key in pkg)

    return _pypi_toml_packages(text, skipped, off_index=off_index)


def parse_pipfile_lock(text: str,
                       skipped: Skipped | None = None,
                       ) -> list[tuple[str, str]]:
    """Pipfile.lock -- the `default` and `develop` sections.

    Versions are written with the operator attached (`"==2.25.1"`), and only
    `==` is a pin. An entry resolved from git or a URL carries a `ref` and no
    `version` at all, so the same rule covers it: nothing to look up, and it
    is reported rather than dropped.
    """
    data = json.loads(text)
    out: list[tuple[str, str]] = []
    for section in ("default", "develop"):
        entries = data.get(section)
        if not isinstance(entries, dict):
            continue
        for name, spec in entries.items():
            if not name or not isinstance(spec, dict):
                continue
            raw = str(spec.get("version", "") or "").strip()
            version = raw[2:].strip() if raw.startswith("==") else ""
            if version:
                out.append((_normalise_pypi(name), version))
            elif skipped is not None:
                skipped.append((_normalise_pypi(name), NO_PINNED_VERSION))
    return out


def parse_composer_lock(text: str,
                        skipped: Skipped | None = None,
                        ) -> list[tuple[str, str]]:
    """composer.lock -- the `packages` and `packages-dev` arrays.

    Names are already `vendor/package`, which is what OSV's Packagist
    ecosystem keys on. Versions are passed through verbatim: `v6.5.0` and
    `6.5.0` both resolve at OSV (checked -- 14 advisories either way), so
    rewriting them would add a way to be wrong for no gain.

    A `dev-` version is a branch alias rather than a release. There is no
    such version to look up, so it is reported instead.
    """
    data = json.loads(text)
    out: list[tuple[str, str]] = []
    for section in ("packages", "packages-dev"):
        entries = data.get(section)
        if not isinstance(entries, list):
            continue
        for pkg in entries:
            if not isinstance(pkg, dict):
                continue
            name = str(pkg.get("name", "") or "")
            version = str(pkg.get("version", "") or "")
            if not name:
                continue
            if version and not version.lower().startswith("dev-"):
                out.append((name, version))
            elif skipped is not None:
                skipped.append((name, NO_PINNED_VERSION))
    return out


def parse_nuget_lock(text: str,
                     skipped: Skipped | None = None) -> list[tuple[str, str]]:
    """packages.lock.json -- NuGet's resolved lock, keyed by framework.

    `resolved` is the version actually restored; `requested` is the range
    that was asked for, and looking that up would answer a question nobody
    has. An entry of type `Project` is a reference to a sibling project in
    the same solution, not a package on nuget.org, so it is left out
    entirely rather than reported as unchecked -- there is nothing on the
    index it could ever have matched.
    """
    data = json.loads(text)
    out: list[tuple[str, str]] = []
    frameworks = data.get("dependencies")
    if not isinstance(frameworks, dict):
        return out
    for packages in frameworks.values():
        if not isinstance(packages, dict):
            continue
        for name, spec in packages.items():
            if not name or not isinstance(spec, dict):
                continue
            if str(spec.get("type", "")).lower() == "project":
                continue
            resolved = str(spec.get("resolved", "") or "")
            if resolved:
                out.append((name, resolved))
            elif skipped is not None:
                skipped.append((name, NO_PINNED_VERSION))
    return out


def _swift_package_name(url: str) -> str:
    """OSV's SwiftURL name for a repository URL.

    Checked against the API rather than inferred: `github.com/apple/swift-nio`
    answers with three advisories, while the same URL with its scheme, or with
    `.git` on the end, answers with none. An empty advisory list is
    indistinguishable from a clean package, so the wrong spelling here would
    have reported every Swift dependency as carrying nothing known.
    """
    name = str(url or "").strip()
    name = re.sub(r"^[A-Za-z][A-Za-z0-9+.-]*://", "", name)
    # `git@github.com:apple/swift-nio.git` -- the scp-style form SPM accepts,
    # and the same step drops any `user@` left over from an https URL.
    if "@" in name and "/" not in name.split("@", 1)[0]:
        name = name.split("@", 1)[1].replace(":", "/", 1)
    if name.lower().endswith(".git"):
        name = name[:-4]
    return name.strip("/")


def parse_swift_resolved(text: str,
                         skipped: Skipped | None = None,
                         ) -> list[tuple[str, str]]:
    """Package.resolved -- Swift Package Manager, versions 1 through 3.

    Version 1 nests the list under `object.pins` and names the repository
    `repositoryURL`; 2 and 3 put `pins` at the top level and call it
    `location`. Both are read, because a project's file version depends on
    which Xcode last touched it.

    A pin on a branch or a bare revision carries no `version`, so there is no
    release to ask about and it is reported as such.
    """
    data = json.loads(text)
    pins = data.get("pins")
    if not isinstance(pins, list):
        obj = data.get("object")
        pins = obj.get("pins") if isinstance(obj, dict) else None
    if not isinstance(pins, list):
        return []

    out: list[tuple[str, str]] = []
    for pin in pins:
        if not isinstance(pin, dict):
            continue
        url = pin.get("location") or pin.get("repositoryURL") or ""
        name = _swift_package_name(url)
        if not name:
            # No URL at all: `identity` alone is not what OSV keys on, and
            # guessing a host would invent the package.
            if skipped is not None and pin.get("identity"):
                skipped.append((str(pin["identity"]), NO_PINNED_VERSION))
            continue
        state = pin.get("state")
        version = ""
        if isinstance(state, dict):
            version = str(state.get("version", "") or "")
        if version:
            out.append((name, version))
        elif skipped is not None:
            skipped.append((name, NO_PINNED_VERSION))
    return out


def parse_gradle_lockfile(text: str,
                          skipped: Skipped | None = None,
                          ) -> list[tuple[str, str]]:
    """gradle.lockfile -- one `group:artifact:version=configurations` a line.

    OSV's Maven ecosystem keys on `group:artifact`, which is the first two
    fields. The trailing `empty=conf1,conf2` line lists configurations that
    resolved to nothing and names no dependency, so it is not a package and
    not an unchecked one either.
    """
    out: list[tuple[str, str]] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        spec = line.split("=", 1)[0].strip()
        parts = spec.split(":")
        if len(parts) != 3:
            continue
        group, artifact, version = (p.strip() for p in parts)
        if not (group and artifact):
            continue
        if version:
            out.append((f"{group}:{artifact}", version))
        elif skipped is not None:
            skipped.append((f"{group}:{artifact}", NO_PINNED_VERSION))
    return out


# A pnpm or yarn key ends in a version only if what follows the separator
# starts like one. `example@file:../thing` and `app@workspace:.` are local
# links with no registry release behind them.
_VERSIONISH = re.compile(r"^\d")


def _npm_name_and_version(spec: str) -> tuple[str, str]:
    """Split `name@version` where the name may itself begin with `@`.

    The split is on the FIRST `@`, or the second when the name is scoped and
    so starts with one. Not the last: a yarn berry descriptor can carry more
    `@` in its protocol and range, and

        left-pad@patch:left-pad@1.3.0#./p.patch

    split from the right yields the name `left-pad@patch:left-pad` and the
    version `1.3.0#./p.patch`, neither of which is a real thing. A version
    never contains `@`, so the first one is always the separator.
    """
    spec = spec.strip().strip('"').strip("'")
    at = spec.find("@", 1 if spec.startswith("@") else 0)
    if at <= 0:
        return spec, ""
    return spec[:at], spec[at + 1:]


def parse_pnpm_lock(text: str,
                    skipped: Skipped | None = None) -> list[tuple[str, str]]:
    """pnpm-lock.yaml -- the keys of the `packages:` block.

    Read line-wise rather than with a YAML parser, because the runtime is
    stdlib-only and pyyaml at runtime would be this project's first
    dependency. Only the `packages:` keys are needed, and across every
    lockfile version pnpm has shipped they are one indented line each:

        /react/17.0.2:                     lockfileVersion 5
        /react@17.0.2:                     lockfileVersion 6
        react@18.2.0:                      lockfileVersion 9
        /react-dom@18.2.0(react@18.2.0):   peer suffix, v6
        /react-dom/18.2.0_react@17.0.2:    peer suffix, v5

    The peer suffix identifies a build of the same release, not a different
    version, so it is cut. A key whose version does not start with a digit is
    a `file:`, `link:` or `workspace:` reference with no registry release
    behind it, and is reported rather than guessed at.

    The limitation worth knowing: this reads the one block it understands. A
    future lockfile layout would yield nothing here, and the caller reports a
    manifest that yielded nothing as unread rather than as empty.
    """
    out: list[tuple[str, str]] = []
    in_packages = False
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        stripped = raw.strip()
        if not raw[:1].isspace():
            in_packages = stripped.rstrip(":") == "packages"
            continue
        if not in_packages or not stripped.endswith(":"):
            continue
        key = stripped[:-1].strip().strip("'").strip('"')
        if not key:
            continue
        # Peer-dependency suffixes: `(react@18.2.0)` in v6+, `_react@17.0.2`
        # in v5. Both name a build of one release.
        key = key.split("(", 1)[0]
        if "_" in key and "/" in key:
            key = key.split("_", 1)[0]
        if key.startswith("/"):
            key = key[1:]
            # v5 spelled the separator as a slash: `@scope/name/1.0.0`.
            if "@" not in key[1:]:
                head, _, version = key.rpartition("/")
                if head and _VERSIONISH.match(version):
                    out.append((head, version))
                    continue
        name, version = _npm_name_and_version(key)
        if name and version and _VERSIONISH.match(version):
            out.append((name, version))
        elif name and skipped is not None:
            skipped.append((name, NO_PINNED_VERSION))
    return out


def parse_yarn_lock(text: str,
                    skipped: Skipped | None = None) -> list[tuple[str, str]]:
    """yarn.lock -- classic (v1) and berry (v2+).

    Both are entry blocks: an unindented header naming one or more specs,
    then indented fields. Only `version` is needed, and the two spell it
    `version "7.12.11"` and `version: 7.12.11`.

    Berry specs carry a protocol -- `@babel/core@npm:^7.0.0`. Anything other
    than `npm:` is a workspace, patch, file or portal reference with no
    registry release, so it is reported rather than looked up. A patched
    package is deliberately among those: its resolved version is the upstream
    one, but what is installed is not that release, and attaching upstream
    advisories to patched code would be a claim about code nobody read.
    """
    out: list[tuple[str, str]] = []
    name = ""
    local = False
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if not raw[:1].isspace():
            header = raw.strip().rstrip(":")
            first = header.split(",")[0].strip().strip('"').strip("'")
            name, spec = _npm_name_and_version(first)
            # Berry protocols. `npm:` is the registry; the rest are local.
            local = bool(spec) and ":" in spec and not spec.startswith("npm:")
            continue
        if not name:
            continue
        field = raw.strip()
        if not (field.startswith("version ") or field.startswith("version:")):
            continue
        version = field.split(":", 1)[1] if field.startswith("version:") \
            else field[len("version "):]
        version = version.strip().strip('"').strip("'")
        if version and not local:
            out.append((name, version))
        elif skipped is not None:
            skipped.append((name, NO_PINNED_VERSION))
        name = ""
    return out


def parse_pom_xml(text: str,
                  skipped: Skipped | None = None) -> list[tuple[str, str]]:
    """pom.xml -- `<dependencies>`, excluding `<dependencyManagement>`.

    REFUSES A DOCUMENT CARRYING A DOCTYPE, which is what stands in for
    defusedxml here. defusedxml is the right answer and cannot be used: it is
    a third-party package, and a stdlib-only runtime is worth more than this
    parser. So the attack surface is removed instead of hardened against.

    Every entity attack on `xml.etree` -- billion laughs, quadratic blowup,
    and XXE if it resolved external entities, which it does not -- needs
    `<!ENTITY>` declarations, and those can only appear inside a DOCTYPE. No
    DOCTYPE, no entities to expand. The file comes out of a repository
    somebody else wrote, and a scanner that can be hung by a file it was
    pointed at is a scanner that will be pointed at that file.

    Nesting depth is capped for the same reason: the walk below is recursive,
    and a few thousand nested elements would otherwise raise RecursionError
    from inside the scan.

    `<dependencyManagement>` is skipped because it declares versions for
    dependencies that may never be used. Counting those would invent
    dependencies; so the version a managed dependency actually resolves to is
    simply not in this file, and it is reported as unpinned.

    That is the common case rather than the exception -- a module inheriting
    from a Spring Boot parent states almost no versions of its own -- and
    reporting those as NOT CHECKED is the honest reading. The alternative is
    resolving the parent, which means fetching POMs from a repository, and a
    read-only scanner does not reach out to build a dependency graph.
    """
    import xml.etree.ElementTree as ET

    if "<!DOCTYPE" in text:
        raise VulnIntelError(
            "pom.xml carries a DOCTYPE and was not parsed: entity expansion "
            "in a file from the tree under assessment could hang the scan, "
            "and this tool has no hardened XML parser available")

    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise VulnIntelError(f"pom.xml is not well-formed XML: {exc}") from exc

    def tag(element) -> str:
        return element.tag.rsplit("}", 1)[-1]

    def child(element, name) -> str:
        for sub in element:
            if tag(sub) == name:
                return (sub.text or "").strip()
        return ""

    out: list[tuple[str, str]] = []

    def walk(element, managed: bool, depth: int = 0) -> None:
        # A pom is a handful of levels deep. The cap exists so a file built
        # to be deep cannot turn this recursion into a RecursionError.
        if depth > 40:
            return
        for sub in element:
            name = tag(sub)
            if name == "dependencyManagement":
                walk(sub, True, depth + 1)
                continue
            if name == "dependency":
                group = child(sub, "groupId")
                artifact = child(sub, "artifactId")
                version = child(sub, "version")
                if not (group and artifact):
                    continue
                coordinate = f"{group}:{artifact}"
                # A ${property} is not a version, and resolving it can need
                # the parent POM as well as this file's own properties.
                unresolved = (not version) or version.startswith("${")
                if managed or unresolved:
                    if skipped is not None:
                        skipped.append((coordinate, NO_PINNED_VERSION))
                else:
                    out.append((coordinate, version))
                continue
            walk(sub, managed, depth + 1)

    walk(root, False)
    return out


# OSV's ecosystem identifiers, spelled as the API expects them, verified
# against the OSV schema's own ecosystem table. A name is easy to get subtly
# wrong -- "NPM", "PyPi", "Swift" -- and OSV validates this string, returning
# HTTP 400 for one it does not recognise, so a single misspelt entry turns
# every package in that ecosystem into a lookup error instead of a result.
# Both manifest tables draw their values from here, so a format added to
# either cannot invent a spelling.
OSV_ECOSYSTEMS = frozenset({
    "crates.io", "Go", "Hex", "Maven", "npm", "NuGet", "Packagist", "Pub",
    "PyPI", "RubyGems", "SwiftURL",
})


# filename -> (OSV ecosystem, parser, precedence) -- higher precedence wins
# when two manifests in the same folder describe the same thing.
MANIFESTS: dict[str, tuple[str, object, int]] = {
    # npm, highest first. npm's own rule, in npm's words: "If both
    # package-lock.json and npm-shrinkwrap.json are present in a package
    # root, npm-shrinkwrap.json will be preferred over the package-lock.json
    # file." The same page states shrinkwrap "is identical to
    # package-lock.json", which is why one parser serves both.
    "npm-shrinkwrap.json": ("npm", parse_package_lock, 3),
    "package-lock.json": ("npm", parse_package_lock, 2),
    "package.json": ("npm", parse_package_json, 1),
    "go.mod": ("Go", parse_go_mod, 2),
    "Cargo.lock": ("crates.io", parse_cargo_lock, 2),
    # One per ecosystem, so no precedence contest: each is the only file of
    # its kind its tool writes.
    "composer.lock": ("Packagist", parse_composer_lock, 2),
    "packages.lock.json": ("NuGet", parse_nuget_lock, 2),
    "Package.resolved": ("SwiftURL", parse_swift_resolved, 2),
    "gradle.lockfile": ("Maven", parse_gradle_lockfile, 2),
    # pom.xml sits BELOW gradle.lockfile, the one place a precedence between
    # two Maven files is genuinely meaningful: the lockfile states resolved
    # versions, while a pom inherits most of its own from a parent that is
    # not in the file.
    "pom.xml": ("Maven", parse_pom_xml, 1),
    #
    # npm, continued -- and unlike the Python lockfiles these have to be in
    # this table. Outside it they would not supersede package.json, so a
    # repository with a lockfile and a package.json would have every pinned
    # dependency checked from the lockfile AND reported as unchecked from
    # package.json's ranges: a PARTIAL row for a fully read tree.
    #
    # Above package-lock.json on a real asymmetry. yarn.lock and
    # pnpm-lock.yaml exist only because someone ran yarn or pnpm, while
    # package-lock.json also appears as a side effect of one accidental
    # `npm install` in a project that does not use npm. The tool-specific
    # file is the stronger statement about which tool resolves this tree.
    #
    # Between yarn and pnpm there is no such asymmetry; a repository
    # carrying both is a configuration error either way, and whichever is
    # read resolves the whole tree rather than part of it. `result.manifests`
    # names the file that was read, so the choice is visible in the report.
    "pnpm-lock.yaml": ("npm", parse_pnpm_lock, 4),
    "yarn.lock": ("npm", parse_yarn_lock, 5),
}


# Python lockfiles, recognised by `_manifest_for` and deliberately NOT in
# MANIFESTS. They are four tools' answers to the same question, and no one of
# them resolves the tree more precisely than another -- which is the only
# thing the precedence column is allowed to express. Ranking them would
# silently drop whichever lost, and during a migration that is as likely to
# be the authoritative file as the stale one.
#
# Out of that table they never contend, so a folder holding two is read
# twice; `scan_components` de-duplicates on (ecosystem, name, version), so an
# overlapping pin counts once and a pin they disagree about is checked at
# both versions -- both of which are genuinely declared in the tree.
PYPI_LOCKFILES: dict[str, object] = {
    "uv.lock": parse_uv_lock,
    "poetry.lock": parse_poetry_lock,
    "pdm.lock": parse_pdm_lock,
    "Pipfile.lock": parse_pipfile_lock,
}


# Dependency files with no parser here, mapped to the ecosystem they would
# have belonged to. Being on this list is what makes a format say "nobody
# read me" instead of disappearing, so adding an entry is useful even with no
# intention of ever parsing it -- and is the honest alternative to writing a
# fragile parser for a format we do not control.
#
# Only files whose sole purpose is to declare dependencies are listed.
# pyproject.toml, Cargo.toml and build.gradle are left out deliberately: they
# frequently hold nothing but build or tool configuration, and a NOT READ
# line for a file with no dependencies in it would spend the one warning
# people are supposed to trust. go.sum is left out for the same reason --
# it holds checksums for the go.mod that was read, not an inventory of its
# own.
UNPARSED_MANIFESTS: dict[str, str] = {
    "bun.lockb": "npm",
    "Gemfile.lock": "RubyGems",
    "mix.lock": "Hex",
    "pubspec.lock": "Pub",
}


@dataclass
class ManifestScan:
    """One walk of a tree: the dependency files that can be read, and the
    ones recognised but not.

    Both come out of the same walk on purpose. The first version returned
    only the readable ones and dropped the rest on the floor, so a repository
    whose real dependency tree lived in a lockfile nobody had written a
    parser for reported "0 not checked" -- the report's single claim about
    its own blind spots, made without looking. Returning both together is
    what makes that claim answerable.
    """
    found: list[tuple[Path, str, object]] = field(default_factory=list)
    # (path, the ecosystem it would have belonged to)
    not_read: list[tuple[Path, str]] = field(default_factory=list)


def discover_manifests(root: str | Path) -> ManifestScan:
    """Walk a tree for dependency manifests: the ones worth scanning, and the
    ones recognised but unreadable."""
    root = Path(root)
    scan = ManifestScan()

    if root.is_file():
        eco_parser = _manifest_for(root)
        if eco_parser:
            scan.found.append((root, *eco_parser))
        elif root.name in UNPARSED_MANIFESTS:
            scan.not_read.append((root, UNPARSED_MANIFESTS[root.name]))
        return scan

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        here = Path(dirpath)

        names = _superseded(filenames)

        for name in sorted(names):
            entry = _manifest_for(here / name)
            if entry:
                scan.found.append((here / name, *entry))
            elif name in UNPARSED_MANIFESTS:
                # Reported even when a readable manifest sits beside it.
                # A package.json lists the direct dependencies at approximate
                # versions; a lockfile next to it resolves the whole tree.
                # Reading one is not reading the other, and letting the
                # readable file stand as cover for the unreadable one is how
                # twelve packages came to be reported in place of four
                # hundred and forty-four. That particular file --
                # npm-shrinkwrap.json -- is parsed now and has moved to
                # MANIFESTS; the fifteen still listed below have not, and
                # the principle is theirs now.
                #
                # This is NOT the precedence rule above. That one drops a
                # file because a better reading of the SAME tree was taken
                # in its place, which is silent because nothing was lost.
                # This one fires because nothing read the file at all.
                scan.not_read.append((here / name, UNPARSED_MANIFESTS[name]))

    return scan


def _superseded(names) -> set[str]:
    """The filenames to read, with any a better file in the same folder
    supersedes left out.

    This is what the precedence column in MANIFESTS is for. It sat there
    unread from the day the table was written -- `_manifest_for` unpacks it
    as `_` -- while the actual rule was one hardcoded line dropping a
    package.json whenever a package-lock.json sat beside it.

    Grouped BY ECOSYSTEM, which the hardcoded line never had to think about:
    go.mod sits at precedence 2 and a package.json at 1, so a global maximum
    would read the go.mod in a polyglot folder and silently drop the
    package.json. Precedence only ever orders alternative spellings of the
    same answer.

    A file outside MANIFESTS is never a candidate, which is what keeps
    requirements*.txt safe -- and it must be, for a different reason than
    npm's: two requirements files are ADDITIVE, not alternatives, and
    dropping one would lose real dependencies rather than duplicate ones.

    PYPI_LOCKFILES is outside it for a third reason. Those four ARE
    alternatives, but nothing ranks them: uv.lock does not resolve the tree
    more precisely than poetry.lock, so neither can supersede the other, and
    a silent drop would be a coin toss over which file was authoritative.
    Both are read instead, and scan_components de-duplicates the overlap.

    A superseded file is dropped silently and is NOT reported as unread. It
    was not skipped for want of a parser; a file resolving the same tree
    more precisely was read in its place. A NOT READ line for it would spend
    the one warning a reader is meant to trust.
    """
    best: dict[str, int] = {}
    for name in names:
        entry = MANIFESTS.get(name)
        if entry:
            best[entry[0]] = max(best.get(entry[0], 0), entry[2])
    keep = set()
    for name in names:
        entry = MANIFESTS.get(name)
        if entry is None or entry[2] >= best[entry[0]]:
            keep.add(name)
    return keep


def _manifest_for(path: Path) -> tuple[str, object] | None:
    name = path.name
    if name in MANIFESTS:
        eco, parser, _ = MANIFESTS[name]
        return eco, parser
    if name in PYPI_LOCKFILES:
        return "PyPI", PYPI_LOCKFILES[name]
    if name == "requirements.txt" or (
        name.startswith("requirements") and name.endswith(".txt")
    ):
        return "PyPI", parse_requirements
    return None


# ---------------------------------------------------------------------------
# Dependency scan
# ---------------------------------------------------------------------------

@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    manifests: list[str] = field(default_factory=list)
    packages_checked: int = 0
    errors: list[str] = field(default_factory=list)
    # Where the inventory came from, e.g. "SBOM: CycloneDX 1.5 via syft".
    source_label: str = ""
    # Components present in the inventory that could NOT be checked. These are
    # reported as unknown, never as clean.
    not_checked: int = 0
    not_checked_reasons: dict[str, int] = field(default_factory=dict)
    # Dependency files found and NOT read, because no parser covers the
    # format: (path, ecosystem). Counted as files and deliberately kept out
    # of `not_checked`, because how many components one holds is unknown
    # until something parses it -- which is the gap itself. Folding a file
    # count into a component count would make "N of M components" false in a
    # new way while fixing the old one.
    manifests_not_read: list[tuple[str, str]] = field(default_factory=list)


def scan_dependencies(root: str | Path, *, workers: int = 8,
                      progress=None) -> ScanResult:
    """Find dependency manifests under `root` and check every pinned package
    against OSV. Pure lookup: nothing is installed, executed or modified."""
    result = ScanResult()
    scan = discover_manifests(root)
    # Recorded before the early return. A tree holding nothing but a
    # pnpm-lock.yaml has no readable manifest, and reporting that as an empty
    # scan rather than an unread one is the whole of the bug.
    result.manifests_not_read = [(str(path), eco) for path, eco in scan.not_read]
    if not scan.found:
        return result

    jobs: list[tuple[str, str, str, str]] = []  # name, version, ecosystem, location
    # (ecosystem, lowercased name) -> why it could not be checked. Keyed, so
    # these are de-duplicated the same way checked packages are and the two
    # halves of "N of M" are counted alike: one unpinned `react` across ten
    # package.json files is one unknown, not ten.
    unknown: dict[tuple[str, str], str] = {}
    for path, ecosystem, parser in scan.found:
        skipped: Skipped = []
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
            packages = parser(text, skipped)
        except Exception as exc:  # noqa: BLE001 - one bad manifest must not kill the scan
            result.errors.append(f"{path}: {exc}")
            continue

        result.manifests.append(str(path))
        rel = str(path)
        for name, version in packages:
            jobs.append((name, version, ecosystem, rel))
        for name, reason in skipped:
            # Not cross-checked against `jobs`. A component pinned in one
            # folder and left as a range in another is still unchecked at
            # whatever version the second folder resolves to -- and that
            # version being unknown is the entire reason it is here.
            unknown.setdefault((ecosystem, name.lower()), reason)

    result.not_checked += len(unknown)
    for reason in unknown.values():
        result.not_checked_reasons[reason] = (
            result.not_checked_reasons.get(reason, 0) + 1)

    return scan_components(jobs, workers=workers, progress=progress,
                           result=result)


def scan_components(jobs, *, workers: int = 8, progress=None,
                    result: ScanResult | None = None) -> ScanResult:
    """Check a list of (name, version, ecosystem, location) against OSV.

    Shared by the manifest scanner and the SBOM scanner, so both get identical
    de-duplication, parallelism and error handling.
    """
    result = result if result is not None else ScanResult()

    # De-duplicate identical (package, version, ecosystem) across sources.
    seen: set[tuple[str, str, str]] = set()
    unique_jobs = []
    for name, version, eco, loc in jobs:
        key = (eco, name.lower(), version)
        if key in seen:
            continue
        seen.add(key)
        unique_jobs.append((name, version, eco, loc))

    result.packages_checked = len(unique_jobs)
    if not unique_jobs:
        return result

    def probe(job):
        name, version, eco, loc = job
        try:
            vulns = osv_query(name, version, eco)
        except VulnIntelError as exc:
            return [], f"{name}=={version}: {exc}"
        return [
            parse_osv_vuln(v, package=name, ecosystem=eco, version=version, location=loc)
            for v in vulns
        ], None

    done = 0
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        for findings, error in pool.map(probe, unique_jobs):
            done += 1
            if progress:
                progress(done, len(unique_jobs))
            if error:
                result.errors.append(error)
            result.findings.extend(findings)

    # Merge before sorting: OSV returns multiple advisories per CVE.
    result.findings = sort_findings(merge_findings(result.findings))
    return result


def scan_sbom(path, *, workers: int = 8, progress=None):
    """Scan the components listed in a CycloneDX or SPDX SBOM.

    Returns (ScanResult, Sbom). Components the SBOM lists but that cannot be
    mapped to an OSV ecosystem are carried on the result as `not_checked` --
    they are unknown, not clean.
    """
    import coldlight_sbom

    sbom = coldlight_sbom.load_sbom(path)

    result = ScanResult()
    result.source_label = f"SBOM: {sbom.label}"
    result.manifests = [sbom.path or str(path)]
    result.not_checked = len(sbom.skipped)
    result.not_checked_reasons = sbom.skip_summary()

    scan_components(coldlight_sbom.to_jobs(sbom), workers=workers,
                    progress=progress, result=result)
    return result, sbom


def enrich_with_nvd(findings: list[Finding], *,
                    limit: int = MAX_ENRICH_LOOKUPS) -> int:
    """Fill in CVSS score / CWE from NVD for findings that lack them.

    Rate-limited by NVD, so this is capped and opt-in. Returns how many
    findings were enriched.
    """
    enriched = 0
    for finding in findings:
        if enriched >= limit:
            break
        if finding.cvss_score is not None or not is_cve_id(finding.identifier):
            continue
        try:
            detail = nvd_lookup(finding.identifier)
        except (VulnIntelError, ValueError):
            continue
        if not detail:
            continue
        finding.cvss_score = detail.cvss_score
        finding.cvss_vector = finding.cvss_vector or detail.cvss_vector
        finding.cwe = finding.cwe or detail.cwe
        if (not finding.severity or finding.severity == "UNKNOWN") and detail.severity:
            finding.severity = detail.severity
            finding.severity_source = SEV_SRC_NVD
        if not finding.summary:
            finding.summary = detail.summary
        for url in detail.exploitdb_refs:
            if url not in finding.exploitdb_refs:
                finding.exploitdb_refs.append(url)
        enriched += 1
    return enriched


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for f in findings:
        key = (f.severity or "UNKNOWN").upper()
        counts[key] = counts.get(key, 0) + 1
    return counts


def meets_threshold(findings: list[Finding], threshold: str) -> bool:
    """True if any finding is at or above `threshold` (for CI gating)."""
    floor = SEVERITY_ORDER.get((threshold or "").upper())
    if floor is None:
        raise ValueError(f"unknown severity threshold: {threshold!r}")
    return any(
        SEVERITY_ORDER.get((f.severity or "UNKNOWN").upper(), 0) >= floor
        for f in findings
    )


def format_finding(f: Finding, *, verbose: bool = False) -> str:
    flag = "[KEV] " if f.kev else ""
    head = f"{flag}{(f.severity or 'UNKNOWN').upper():<8} {f.identifier}"
    if f.package:
        head += f"  {f.package} {f.installed_version} ({f.ecosystem})"

    lines = [head]
    if f.summary:
        lines.append(f"    {f.summary}")

    bits = []
    if f.cvss_score is not None:
        bits.append(f"cvss {f.cvss_score}")
    if f.epss_score is not None:
        from coldlight_exploitintel import epss_band
        bits.append(f"epss {f.epss_score:.3f} ({epss_band(f.epss_score)})")
    if f.cwe:
        bits.append(f"{f.cwe} {f.cwe_name}".strip() if f.cwe_name else f.cwe)
    if f.fixed_versions:
        bits.append("fixed in " + ", ".join(f.fixed_versions[:4]))
    if f.published:
        bits.append(f"published {f.published}")
    if bits:
        lines.append("    " + "  |  ".join(bits))

    if f.exploits:
        verified = sum(1 for e in f.exploits if e.get("verified"))
        earliest = min((e.get("date", "") for e in f.exploits if e.get("date")),
                       default="")
        note = (f"    PUBLIC EXPLOIT: {len(f.exploits)} listed on Exploit-DB"
                + (f", {verified} verified" if verified else "")
                + (f", earliest {earliest}" if earliest else ""))
        lines.append(note)
        lead = f.exploits[0]
        lines.append(f"        EDB-{lead.get('edb_id', '?')} "
                     f"({lead.get('type', '?')}/{lead.get('platform', '?')}) "
                     f"{lead.get('url', '')}")

    # The patch is the actionable reference; show it ahead of everything else,
    # and distinguish what the database stated from what we inferred.
    for url in (f.reference_kinds.get(KIND_PATCH) or [])[:2]:
        lines.append(f"    patch: {url}")
    for url in (f.reference_kinds.get(KIND_PATCH_LIKELY) or [])[:2]:
        lines.append(f"    likely patch: {url}")
    for url in (f.reference_kinds.get(KIND_MITIGATION) or [])[:1]:
        lines.append(f"    mitigation: {url}")

    if f.kev:
        note = "    KNOWN EXPLOITED (CISA KEV)"
        if f.kev_due_date:
            note += f" -- federal remediation due {f.kev_due_date}"
        if f.ransomware:
            note += "  [used in ransomware campaigns]"
        lines.append(note)

    if f.exploitdb_refs:
        lines.append(f"    public exploit referenced: {f.exploitdb_refs[0]}")

    if verbose:
        if f.cvss_vector:
            lines.append(f"    vector: {f.cvss_vector}")
        if f.details and f.details != f.summary:
            lines.append("    detail:")
            for line in f.details.strip().splitlines():
                lines.append(f"      {line}")
        if f.cwe:
            try:
                from coldlight_cwe import describe
                weakness = describe(f.cwe)
            except Exception:  # noqa: BLE001
                weakness = None
            if weakness:
                lines.append(f"    weakness: {weakness.name}")
                lines.append(f"      {weakness.description}")
                for mitigation in weakness.mitigations:
                    lines.append(f"      fix: {mitigation}")
        if f.aliases:
            lines.append(f"    aliases: {', '.join(f.aliases[:6])}")
        if f.location:
            lines.append(f"    from: {f.location}")
        for url in f.references[:5]:
            lines.append(f"    ref: {url}")

    return "\n".join(lines)


def text_report(result: ScanResult, *, verbose: bool = False) -> str:
    out: list[str] = []
    counts = severity_counts(result.findings)
    kev_count = sum(1 for f in result.findings if f.kev)

    out.append("=" * 68)
    out.append("ColdLight dependency vulnerability scan")
    out.append("=" * 68)
    if result.source_label:
        out.append(f"source            : {result.source_label}")
        out.append(f"inventory         : {result.manifests[0]}"
                   if result.manifests else "")
    else:
        out.append(f"manifests scanned : {len(result.manifests)}")
    out.append(f"packages checked  : {result.packages_checked}")
    out.append(f"vulnerabilities   : {len(result.findings)}")
    if counts:
        ordered = sorted(
            counts.items(), key=lambda kv: -SEVERITY_ORDER.get(kv[0], 0)
        )
        out.append("  by severity     : " +
                   ", ".join(f"{k.lower()}={v}" for k, v in ordered))
    if kev_count:
        out.append(f"  KNOWN EXPLOITED : {kev_count}  <-- fix these first")

    if result.not_checked:
        out.append("")
        out.append(f"!! {result.not_checked} component(s) in the inventory were "
                   f"NOT CHECKED.")
        out.append("   Treat these as UNKNOWN, not as clean:")
        for reason, count in result.not_checked_reasons.items():
            out.append(f"     {count:>5}  {reason}")

    if result.manifests_not_read:
        out.append("")
        out.append(f"!! {len(result.manifests_not_read)} dependency file(s) "
                   f"were NOT READ -- no parser for the format.")
        out.append("   Whatever they list is UNKNOWN, not clean:")
        for not_read_path, not_read_eco in result.manifests_not_read:
            out.append(f"     {not_read_path}  ({not_read_eco})")

    if result.findings:
        out.append("")
        for finding in result.findings:
            out.append(format_finding(finding, verbose=verbose))
            out.append("")

    if result.errors:
        out.append(f"{len(result.errors)} lookup error(s):")
        for err in result.errors[:10]:
            out.append(f"  - {err}")

    # Only when nothing was recognised at all. "No dependency manifests
    # found" printed beside a NOT READ list says two opposite things.
    if not result.manifests and not result.manifests_not_read:
        out.append("")
        out.append("No dependency manifests found. Supported: requirements*.txt, "
                   "package-lock.json, package.json, go.mod, Cargo.lock")

    return "\n".join(out)


def json_report(result: ScanResult) -> dict:
    return {
        "tool": "coldlight vulnintel",
        "sources": ["osv.dev", "nvd.nist.gov", "cisa.gov/kev"],
        "inventory_source": result.source_label or "dependency manifests",
        "manifests": result.manifests,
        "packages_checked": result.packages_checked,
        "not_checked": result.not_checked,
        "not_checked_reasons": result.not_checked_reasons,
        "manifests_not_read": [{"path": p, "ecosystem": e}
                               for p, e in result.manifests_not_read],
        "severity_counts": severity_counts(result.findings),
        "known_exploited": sum(1 for f in result.findings if f.kev),
        "findings": [f.to_dict() for f in result.findings],
        "errors": result.errors,
    }
