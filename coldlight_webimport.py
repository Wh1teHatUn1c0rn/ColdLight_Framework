"""Carry another web scanner's findings into a ColdLight report.

WHY THIS EXISTS. ColdLight reads a site's posture (coldlight_web) and probes
a narrow set of application behaviours against an authorised scope
(coldlight_webscan). Neither is a web application assessment. That work is
usually done with ZAP, Nuclei, Burp or a human, and without this module its
output lives in a different file -- so the ColdLight deliverable reads as
though nobody tested the application at all.

WHAT THIS IS NOT. An importer, not a scanner. Nothing here sends a request.
Every finding keeps the name of the tool that produced it, every severity is
attributed to that tool rather than to us, and the ledger row for web
application logic reads ELSEWHERE -- never ASSESSED. ColdLight did not do
this work and does not claim it.

WHAT IT CANNOT TELL YOU. It reads what the other tool wrote down. It cannot
know what that tool was pointed at, what it was allowed to reach, whether it
authenticated, or which of its own checks it skipped. A scan of one page and
a scan of a whole application produce the same shape of file. The target and
scope recorded here are the ones the report states, and the report says so.

Formats, by what the file looks like rather than by its extension:

    zap      OWASP ZAP's JSON report ({"site": [{"alerts": [...]}]})
    nuclei   Nuclei's JSONL output, or a JSON array of the same objects
    sarif    SARIF 2.1.0, which several scanners emit

Severity is mapped onto ColdLight's five words. The mapping is per tool and
spelled out in SEVERITY_MAPS; a value no map covers is carried as INFO and
named in `unmapped`, because a severity this module invented would be worse
than one it admits it could not read.
"""

from __future__ import annotations

import datetime
import json
import re
from dataclasses import asdict, dataclass, field
from html.parser import HTMLParser
from pathlib import Path

# Our five words, and the order --fail-on compares against.
SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}

# The severity on an imported finding is the other tool's grade, not ours and
# not a measurement. This mirrors coldlight_vulnintel.SEV_SRC_PACK, which
# exists for the same reason: a reader who distrusts the scanner has to be
# able to see which severities came from it. The literal is repeated rather
# than imported so this module stays free of that one; a test holds the two
# together.
SEV_SRC_SCANNER = "external-scanner"

FORMAT_ZAP = "zap"
FORMAT_NUCLEI = "nuclei"
FORMAT_SARIF = "sarif"
FORMATS = (FORMAT_ZAP, FORMAT_NUCLEI, FORMAT_SARIF)

TOOL_LABELS = {
    FORMAT_ZAP: "OWASP ZAP",
    FORMAT_NUCLEI: "Nuclei",
    FORMAT_SARIF: "SARIF scanner",
}

# How high each format's severity WORDS can go -- the pessimistic reading, and
# the floor for a scan that says nothing more. A --fail-on threshold above a
# scan's effective ceiling can never fire however bad the application is:
# ZAP's scale simply has no CRITICAL. A gate that cannot fire is the worst
# failure available here, so text_report says this out loud and
# `ceiling_note` is lifted into the engagement report's limitations.
#
# SARIF sits at HIGH because its four levels stop at error. Its optional
# security-severity score does reach CRITICAL, so parse_sarif raises the
# ceiling for a file that actually carries one. Declaring CRITICAL here
# instead would have let --fail-on CRITICAL pass silently on every
# score-less SARIF file -- which is how this rule was found.
SEVERITY_CEILING = {
    FORMAT_ZAP: "HIGH",
    FORMAT_NUCLEI: "CRITICAL",
    FORMAT_SARIF: "HIGH",
}

# Per-tool severity words. Keys are lower-cased before lookup.
SEVERITY_MAPS: dict[str, dict[str, str]] = {
    # ZAP grades by riskcode 0-3. There is no fourth level.
    FORMAT_ZAP: {
        "0": "INFO", "1": "LOW", "2": "MEDIUM", "3": "HIGH",
        # riskdesc words, for a report that omitted riskcode.
        "informational": "INFO", "info": "INFO",
        "low": "LOW", "medium": "MEDIUM", "high": "HIGH",
    },
    FORMAT_NUCLEI: {
        "info": "INFO", "unknown": "INFO",
        "low": "LOW", "medium": "MEDIUM", "high": "HIGH",
        "critical": "CRITICAL",
    },
    FORMAT_SARIF: {
        # SARIF's own four levels. "none" is a result that is not a problem
        # at all; it still arrives, because a rule that ran and passed is
        # worth counting even when it says nothing.
        "none": "INFO", "note": "INFO", "warning": "MEDIUM", "error": "HIGH",
    },
}

# SARIF carries an optional security-severity, a CVSS-like number. When a
# result has one it is a finer grade than the four levels, so it wins -- the
# same precedence coldlight_sarif applies in the other direction.
SARIF_SCORE_BANDS = ((9.0, "CRITICAL"), (7.0, "HIGH"), (4.0, "MEDIUM"),
                     (0.1, "LOW"))

MAX_DETAIL = 1200
MAX_INSTANCES = 10
MAX_REFERENCES = 6

_CWE_RE = re.compile(r"(?:CWE[-_ ]?)?(\d{1,5})", re.IGNORECASE)
_URL_RE = re.compile(r"https?://[^\s<>\"')]+")


class WebImportError(ValueError):
    """The file could not be read as any web scanner report we know."""


# ---------------------------------------------------------------------------
# HTML, because ZAP writes its prose in it
# ---------------------------------------------------------------------------

class _Stripper(HTMLParser):
    """Tags out, text kept, entities resolved.

    A regex would do most of this, and would also quietly eat anything
    angle-bracketed inside a finding's evidence -- which in a web report is
    frequently the payload itself. HTMLParser keeps the text and drops only
    real markup.
    """

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []

    def handle_data(self, data: str) -> None:
        self.parts.append(data)

    def handle_starttag(self, tag, attrs) -> None:
        if tag in ("p", "br", "li", "div", "tr"):
            self.parts.append("\n")

    def text(self) -> str:
        joined = "".join(self.parts)
        collapsed = re.sub(r"[ \t]+", " ", joined)
        return re.sub(r"\n{2,}", "\n", collapsed).strip()


def strip_html(value: str) -> str:
    """ZAP's desc/solution/reference fields, as readable text."""
    if not value:
        return ""
    if "<" not in value and "&" not in value:
        return value.strip()
    parser = _Stripper()
    try:
        parser.feed(value)
        parser.close()
    except Exception:  # noqa: BLE001 - malformed markup is still data
        # Never lose the text over a broken tag: fall back to the raw value
        # with the brackets left in, which is ugly but complete.
        return value.strip()
    return parser.text()


def _clip(value: str, limit: int = MAX_DETAIL) -> str:
    value = (value or "").strip()
    if len(value) <= limit:
        return value
    return value[:limit].rstrip() + " [...]"


def _urls(value: str, limit: int = MAX_REFERENCES) -> list[str]:
    seen: list[str] = []
    for match in _URL_RE.findall(value or ""):
        cleaned = match.rstrip(".,;")
        if cleaned not in seen:
            seen.append(cleaned)
        if len(seen) >= limit:
            break
    return seen


def _cwe(value) -> str:
    """"79", "CWE-79", "cwe-79" and ["cwe-79"] all mean CWE-79.

    Returns "" for ZAP's "-1" and for anything with no number in it. ZAP
    writes -1 where it has no mapping, and a finding labelled CWE--1 in a
    client report is worse than one labelled with nothing.
    """
    if isinstance(value, (list, tuple)):
        value = value[0] if value else ""
    text = str(value or "").strip()
    if not text or text.startswith("-"):
        return ""
    match = _CWE_RE.search(text)
    if not match:
        return ""
    number = match.group(1).lstrip("0") or "0"
    if number == "0":
        return ""
    return f"CWE-{number}"


# ---------------------------------------------------------------------------
# What an import produces
# ---------------------------------------------------------------------------

@dataclass
class ImportedFinding:
    """One finding, as the other tool reported it."""

    title: str
    severity: str
    tool: str
    detail: str = ""
    remediation: str = ""
    rule_id: str = ""
    cwe: str = ""
    confidence: str = ""
    instances: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    count: int = 1
    # The tool's own word for this severity, kept verbatim. A reader comparing
    # against the original report needs to find the same row.
    raw_severity: str = ""
    severity_source: str = SEV_SRC_SCANNER

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ImportedScan:
    """Somebody else's scan, read."""

    source_format: str = ""
    tool: str = ""
    tool_version: str = ""
    scan_date: str = ""
    targets: list[str] = field(default_factory=list)
    findings: list[ImportedFinding] = field(default_factory=list)
    # Severities no map covered, as "value (n findings)". Carried as INFO.
    unmapped: list[str] = field(default_factory=list)
    # Raised above SEVERITY_CEILING[format] only when this file proves it can
    # grade higher -- a SARIF run carrying security-severity scores. Left
    # empty means "the format's word map is all there was".
    severity_ceiling: str = ""
    # Why the ceiling is what it is, in the reader's words.
    ceiling_reason: str = ""
    # Entries that were not findings at all and were left out.
    skipped: list[str] = field(default_factory=list)
    source_file: str = ""

    @property
    def ceiling(self) -> str:
        """The highest severity this particular report could ever express."""
        return (self.severity_ceiling
                or SEVERITY_CEILING.get(self.source_format, "CRITICAL"))

    def ceiling_note(self) -> str:
        """Why --fail-on above this report's ceiling can never fire, or ""."""
        top = self.ceiling
        if top == "CRITICAL":
            return ""
        who = self.tool or TOOL_LABELS.get(self.source_format, "the tool")
        why = self.ceiling_reason or f"{who} grades no higher than {top}"
        return (f"{why}: a --fail-on threshold above {top} cannot fire on "
                f"this report however severe the application's problems "
                f"are.")

    def provenance(self) -> str:
        """One line naming whose work this is."""
        bits = [self.tool or TOOL_LABELS.get(self.source_format, "an external scanner")]
        if self.tool_version:
            bits.append(f"version {self.tool_version}")
        if self.scan_date:
            bits.append(f"run {self.scan_date}")
        return ", ".join(bits)

    def to_dict(self) -> dict:
        return asdict(self)


# ---------------------------------------------------------------------------
# Severity
# ---------------------------------------------------------------------------

def map_severity(source_format: str, raw) -> tuple[str, bool]:
    """(our word, was it mapped).

    An unrecognised value returns ("INFO", False). The caller records it in
    `unmapped` rather than discarding it: a finding that silently became
    informational is how a HIGH disappears from a report.
    """
    table = SEVERITY_MAPS.get(source_format, {})
    key = str(raw if raw is not None else "").strip().lower()
    if not key:
        return "INFO", False
    mapped = table.get(key)
    if mapped:
        return mapped, True
    return "INFO", False


def _sarif_severity(result: dict, rule: dict) -> tuple[str, str, bool]:
    """(our word, the tool's own word, was it mapped) for one SARIF result."""
    props = result.get("properties")
    if not isinstance(props, dict):
        props = {}
    rule_props = rule.get("properties") if isinstance(rule, dict) else None
    if not isinstance(rule_props, dict):
        rule_props = {}

    score = props.get("security-severity",
                      rule_props.get("security-severity"))
    if score is not None:
        try:
            number = float(score)
        except (TypeError, ValueError):
            number = None
        if number is not None:
            for floor, word in SARIF_SCORE_BANDS:
                if number >= floor:
                    return word, f"security-severity {score}", True
            return "INFO", f"security-severity {score}", True

    level = result.get("level")
    if level is None and isinstance(rule, dict):
        config = rule.get("defaultConfiguration")
        if isinstance(config, dict):
            level = config.get("level")
    # SARIF's own default when a result states no level and its rule states
    # no default. Spelled here rather than left to map_severity's empty-string
    # path, so the value is the standard's and not an accident.
    if level is None:
        level = "warning"
    word, ok = map_severity(FORMAT_SARIF, level)
    return word, str(level), ok


# ---------------------------------------------------------------------------
# Format detection
# ---------------------------------------------------------------------------

def detect_format(text: str) -> str:
    """Which scanner wrote this, by its shape.

    Shape rather than extension: every one of these formats is written to
    .json by somebody. Raises WebImportError when nothing matches, naming
    what was looked for -- "unsupported" with no detail sends the reader to
    the source.
    """
    stripped = (text or "").lstrip()
    if not stripped:
        raise WebImportError("the file is empty")

    if stripped[0] == "{":
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError:
            # A single malformed object is not a format question. But JSONL
            # also starts with "{", so try that before giving up.
            data = None
        if isinstance(data, dict):
            if "site" in data or "@version" in data:
                return FORMAT_ZAP
            if "runs" in data:
                return FORMAT_SARIF
            if "template-id" in data or "templateID" in data:
                return FORMAT_NUCLEI
        # Nuclei JSONL: many objects, one per line.
        first = stripped.splitlines()[0]
        try:
            line = json.loads(first)
        except json.JSONDecodeError as exc:
            raise WebImportError(
                f"not valid JSON and not JSON lines: {exc}") from exc
        if isinstance(line, dict) and ("template-id" in line
                                       or "templateID" in line
                                       or "template" in line):
            return FORMAT_NUCLEI
        raise WebImportError(
            "a JSON object, but not one this reads. Expected OWASP ZAP "
            "(a 'site' key), SARIF (a 'runs' key) or Nuclei (a "
            "'template-id' key).")

    if stripped[0] == "[":
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise WebImportError(f"not valid JSON: {exc}") from exc
        if isinstance(data, list) and data and isinstance(data[0], dict) \
                and ("template-id" in data[0] or "templateID" in data[0]):
            return FORMAT_NUCLEI
        raise WebImportError(
            "a JSON array, but not Nuclei output. Expected objects with a "
            "'template-id' key.")

    raise WebImportError(
        "not JSON. Expected an OWASP ZAP JSON report, Nuclei JSON/JSONL, or "
        "a SARIF 2.1.0 file.")


# ---------------------------------------------------------------------------
# ZAP
# ---------------------------------------------------------------------------

def _zap_date(value: str) -> str:
    """ZAP's '@generated' as YYYY-MM-DD, or "" when it cannot be read.

    ZAP writes RFC 1123 ("Mon, 1 Jan 2026 00:00:00"). Guessing at an
    unparseable date would put a wrong run date on a client's coverage row,
    so an unreadable value becomes no value.
    """
    text = (value or "").strip()
    if not text:
        return ""
    for fmt in ("%a, %d %b %Y %H:%M:%S", "%a, %d %b %Y", "%Y-%m-%d"):
        try:
            return datetime.datetime.strptime(text, fmt).date().isoformat()
        except ValueError:
            continue
    match = re.search(r"(\d{4})-(\d{2})-(\d{2})", text)
    if match:
        return match.group(0)
    return ""


def parse_zap(data: dict, *, source_file: str = "") -> ImportedScan:
    """An OWASP ZAP JSON report."""
    if not isinstance(data, dict):
        raise WebImportError("a ZAP report is a JSON object")

    version = str(data.get("@version", "") or "").strip()
    scan = ImportedScan(
        source_format=FORMAT_ZAP,
        tool="OWASP ZAP",
        tool_version=version,
        scan_date=_zap_date(str(data.get("@generated", "") or "")),
        source_file=source_file,
    )

    sites = data.get("site")
    if isinstance(sites, dict):          # one site, unwrapped
        sites = [sites]
    if not isinstance(sites, list):
        raise WebImportError(
            "a ZAP report needs a 'site' list; this file has "
            f"{type(data.get('site')).__name__}")

    unmapped: dict[str, int] = {}
    for site in sites:
        if not isinstance(site, dict):
            scan.skipped.append("a 'site' entry that was not an object")
            continue
        name = str(site.get("@name", "") or site.get("@host", "") or "").strip()
        if name and name not in scan.targets:
            scan.targets.append(name)

        alerts = site.get("alerts")
        if isinstance(alerts, dict):
            alerts = [alerts]
        if not isinstance(alerts, list):
            # A site with no alerts list is a site ZAP reported nothing for.
            # Not an error, but worth recording: "no alerts" and "the key was
            # missing" are different claims.
            scan.skipped.append(f"{name or 'a site'} carried no 'alerts' list")
            continue

        for alert in alerts:
            if not isinstance(alert, dict):
                scan.skipped.append("an 'alerts' entry that was not an object")
                continue

            raw_risk = alert.get("riskcode")
            if raw_risk is None or str(raw_risk).strip() == "":
                # Fall back to the word in riskdesc ("Medium (High)").
                raw_risk = str(alert.get("riskdesc", "") or "").split("(")[0]
            severity, mapped = map_severity(FORMAT_ZAP, raw_risk)
            raw_word = str(raw_risk).strip()
            if not mapped and raw_word:
                unmapped[raw_word] = unmapped.get(raw_word, 0) + 1

            instances: list[str] = []
            raw_instances = alert.get("instances")
            if isinstance(raw_instances, dict):
                raw_instances = [raw_instances]
            for item in (raw_instances or [])[:MAX_INSTANCES]:
                if not isinstance(item, dict):
                    continue
                uri = str(item.get("uri", "") or "").strip()
                method = str(item.get("method", "") or "").strip()
                param = str(item.get("param", "") or "").strip()
                bits = [b for b in (method, uri) if b]
                line = " ".join(bits) or uri
                if param:
                    line = f"{line} (parameter: {param})"
                if line:
                    instances.append(line)

            try:
                count = int(str(alert.get("count", "1") or "1"))
            except ValueError:
                count = max(1, len(instances))

            title = str(alert.get("alert", "") or alert.get("name", "")
                        or "").strip()
            if not title:
                scan.skipped.append("a ZAP alert with no name")
                continue

            references = _urls(str(alert.get("reference", "") or ""))
            confidence = str(alert.get("confidence", "") or "").strip()
            # ZAP's confidence is 0-3; the words make it readable.
            confidence = {"0": "false positive", "1": "low", "2": "medium",
                          "3": "high"}.get(confidence, confidence)

            scan.findings.append(ImportedFinding(
                title=title,
                severity=severity,
                tool="OWASP ZAP",
                detail=_clip(strip_html(str(alert.get("desc", "") or ""))),
                remediation=_clip(strip_html(
                    str(alert.get("solution", "") or ""))),
                rule_id=str(alert.get("pluginid", "")
                            or alert.get("alertRef", "") or "").strip(),
                cwe=_cwe(alert.get("cweid")),
                confidence=confidence,
                instances=instances,
                references=references,
                count=count,
                raw_severity=str(alert.get("riskdesc", "") or raw_word),
            ))

    scan.unmapped = [f"{word} ({n} finding{'s' if n != 1 else ''})"
                     for word, n in sorted(unmapped.items())]
    return scan


# ---------------------------------------------------------------------------
# Nuclei
# ---------------------------------------------------------------------------

def parse_nuclei(entries: list, *, source_file: str = "") -> ImportedScan:
    """Nuclei results, already decoded into a list of objects."""
    scan = ImportedScan(
        source_format=FORMAT_NUCLEI,
        tool="Nuclei",
        source_file=source_file,
    )

    unmapped: dict[str, int] = {}
    # One finding per template, with its matches gathered. Nuclei emits a
    # line per match, so a template that fired on forty URLs would otherwise
    # become forty findings that say the same thing.
    by_template: dict[str, ImportedFinding] = {}
    dates: list[str] = []

    for entry in entries:
        if not isinstance(entry, dict):
            scan.skipped.append("a result that was not an object")
            continue

        info = entry.get("info")
        if not isinstance(info, dict):
            info = {}

        template = str(entry.get("template-id", "")
                       or entry.get("templateID", "")
                       or entry.get("template", "") or "").strip()
        title = str(info.get("name", "") or template).strip()
        if not title:
            scan.skipped.append("a result with no template id or name")
            continue

        raw_sev = info.get("severity")
        severity, mapped = map_severity(FORMAT_NUCLEI, raw_sev)
        raw_word = str(raw_sev or "").strip()
        if not mapped and raw_word:
            unmapped[raw_word] = unmapped.get(raw_word, 0) + 1

        host = str(entry.get("host", "") or "").strip()
        if host and host not in scan.targets:
            scan.targets.append(host)

        stamp = str(entry.get("timestamp", "") or "")[:10]
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", stamp):
            dates.append(stamp)

        matched = str(entry.get("matched-at", "")
                      or entry.get("matched", "") or host).strip()
        method = str(entry.get("type", "") or "").strip()
        where = f"{method} {matched}".strip() if method else matched

        version = str(entry.get("nuclei-version", "") or "").strip()
        if version and not scan.tool_version:
            scan.tool_version = version

        classification = info.get("classification")
        if not isinstance(classification, dict):
            classification = {}

        key = template or title
        existing = by_template.get(key)
        if existing is not None:
            existing.count += 1
            if where and where not in existing.instances \
                    and len(existing.instances) < MAX_INSTANCES:
                existing.instances.append(where)
            continue

        references = info.get("reference")
        if isinstance(references, str):
            references = _urls(references)
        elif isinstance(references, list):
            references = [str(r).strip() for r in references
                          if str(r or "").strip()][:MAX_REFERENCES]
        else:
            references = []

        finding = ImportedFinding(
            title=title,
            severity=severity,
            tool="Nuclei",
            detail=_clip(str(info.get("description", "") or "")),
            remediation=_clip(str(info.get("remediation", "") or "")),
            rule_id=template,
            cwe=_cwe(classification.get("cwe-id")),
            instances=[where] if where else [],
            references=references,
            count=1,
            raw_severity=raw_word,
        )
        by_template[key] = finding
        scan.findings.append(finding)

    if dates:
        # The span, when a scan ran across a date boundary. One date claimed
        # for a two-day scan would be wrong half the time.
        low, high = min(dates), max(dates)
        scan.scan_date = low if low == high else f"{low}..{high}"

    scan.unmapped = [f"{word} ({n} finding{'s' if n != 1 else ''})"
                     for word, n in sorted(unmapped.items())]
    return scan


# ---------------------------------------------------------------------------
# SARIF
# ---------------------------------------------------------------------------

def parse_sarif(data: dict, *, source_file: str = "") -> ImportedScan:
    """SARIF 2.1.0, as several scanners emit it."""
    if not isinstance(data, dict):
        raise WebImportError("a SARIF file is a JSON object")
    runs = data.get("runs")
    if not isinstance(runs, list):
        raise WebImportError("a SARIF file needs a 'runs' list")

    scan = ImportedScan(source_format=FORMAT_SARIF, source_file=source_file)
    unmapped: dict[str, int] = {}
    tools: list[str] = []
    # Whether anything in this file carried a security-severity score. Only
    # that path can express CRITICAL, so only it raises the ceiling.
    scored = False

    for run in runs:
        if not isinstance(run, dict):
            scan.skipped.append("a 'runs' entry that was not an object")
            continue

        driver = {}
        tool = run.get("tool")
        if isinstance(tool, dict) and isinstance(tool.get("driver"), dict):
            driver = tool["driver"]
        name = str(driver.get("name", "") or "").strip()
        if name and name not in tools:
            tools.append(name)
        version = str(driver.get("semanticVersion", "")
                      or driver.get("version", "") or "").strip()
        if version and not scan.tool_version:
            scan.tool_version = version

        rules: dict[str, dict] = {}
        for rule in driver.get("rules") or []:
            if isinstance(rule, dict) and rule.get("id"):
                rules[str(rule["id"])] = rule

        invocations = run.get("invocations")
        if isinstance(invocations, list) and invocations \
                and isinstance(invocations[0], dict):
            stamp = str(invocations[0].get("endTimeUtc", "")
                        or invocations[0].get("startTimeUtc", ""))[:10]
            if re.fullmatch(r"\d{4}-\d{2}-\d{2}", stamp) and not scan.scan_date:
                scan.scan_date = stamp

        for result in run.get("results") or []:
            if not isinstance(result, dict):
                scan.skipped.append("a 'results' entry that was not an object")
                continue

            rule_id = str(result.get("ruleId", "") or "").strip()
            rule = rules.get(rule_id, {})
            severity, raw_word, mapped = _sarif_severity(result, rule)
            if raw_word.startswith("security-severity"):
                scored = True
            if not mapped and raw_word:
                unmapped[raw_word] = unmapped.get(raw_word, 0) + 1

            message = result.get("message")
            text = ""
            if isinstance(message, dict):
                text = str(message.get("text", "") or "")
            elif isinstance(message, str):
                text = message

            title = ""
            if isinstance(rule.get("shortDescription"), dict):
                title = str(rule["shortDescription"].get("text", "") or "")
            title = title.strip() or str(rule.get("name", "") or "").strip() \
                or text.strip().split("\n")[0] or rule_id
            if not title:
                scan.skipped.append("a SARIF result with no rule id or message")
                continue

            instances: list[str] = []
            for location in (result.get("locations") or [])[:MAX_INSTANCES]:
                if not isinstance(location, dict):
                    continue
                physical = location.get("physicalLocation")
                if not isinstance(physical, dict):
                    continue
                artifact = physical.get("artifactLocation")
                if not isinstance(artifact, dict):
                    continue
                uri = str(artifact.get("uri", "") or "").strip()
                if not uri:
                    continue
                region = physical.get("region")
                if isinstance(region, dict) and region.get("startLine"):
                    uri = f"{uri}:{region['startLine']}"
                if uri not in instances:
                    instances.append(uri)
                if uri and uri.startswith("http"):
                    host = uri.split("/")[2] if uri.count("/") >= 2 else ""
                    base = f"{uri.split('://')[0]}://{host}" if host else ""
                    if base and base not in scan.targets:
                        scan.targets.append(base)

            help_text = ""
            if isinstance(rule.get("help"), dict):
                help_text = str(rule["help"].get("text", "") or "")
            full = ""
            if isinstance(rule.get("fullDescription"), dict):
                full = str(rule["fullDescription"].get("text", "") or "")

            references: list[str] = []
            uri = str(rule.get("helpUri", "") or "").strip()
            if uri:
                references.append(uri)

            tags = []
            props = rule.get("properties")
            if isinstance(props, dict) and isinstance(props.get("tags"), list):
                tags = [str(t) for t in props["tags"]]
            cwe = ""
            for tag in tags:
                if "cwe" in tag.lower():
                    cwe = _cwe(tag)
                    if cwe:
                        break

            scan.findings.append(ImportedFinding(
                title=title,
                severity=severity,
                tool=name or "SARIF scanner",
                detail=_clip(text or full),
                remediation=_clip(help_text),
                rule_id=rule_id,
                cwe=cwe,
                instances=instances,
                references=references,
                count=1,
                raw_severity=raw_word,
            ))

    scan.tool = ", ".join(tools) if tools else "SARIF scanner"
    if scored:
        # At least one result graded itself numerically, so this file can
        # express the whole range.
        scan.severity_ceiling = "CRITICAL"
    else:
        scan.severity_ceiling = "HIGH"
        scan.ceiling_reason = (
            "this SARIF file states only SARIF levels, whose highest value "
            "(error) maps to HIGH; no result carried a security-severity "
            "score, which is the only part of SARIF that can express "
            "CRITICAL")
    scan.unmapped = [f"{word} ({n} finding{'s' if n != 1 else ''})"
                     for word, n in sorted(unmapped.items())]
    return scan


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------

def load_findings(path: str | Path) -> ImportedScan:
    """Read a web scanner's report. Nothing is sent anywhere."""
    file_path = Path(path)
    if not file_path.is_file():
        raise WebImportError(f"no such file: {file_path}")
    try:
        text = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise WebImportError(f"cannot read {file_path}: {exc}") from exc

    source_format = detect_format(text)

    if source_format == FORMAT_NUCLEI:
        entries = _nuclei_entries(text)
        return parse_nuclei(entries, source_file=str(file_path))

    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise WebImportError(f"{file_path} is not valid JSON: {exc}") from exc

    if source_format == FORMAT_ZAP:
        return parse_zap(data, source_file=str(file_path))
    return parse_sarif(data, source_file=str(file_path))


def _nuclei_entries(text: str) -> list:
    """Nuclei's output, whether it came as JSONL or a JSON array."""
    stripped = text.lstrip()
    if stripped.startswith("["):
        data = json.loads(stripped)
        if not isinstance(data, list):
            raise WebImportError("expected a JSON array of Nuclei results")
        return data

    entries: list = []
    bad = 0
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            entries.append(json.loads(line))
        except json.JSONDecodeError:
            bad += 1
    if not entries:
        raise WebImportError(
            "no readable Nuclei results: every line failed to parse")
    if bad:
        # Not fatal, but it must not pass in silence -- a truncated file is
        # the common cause, and "fewer findings than the tool reported" is
        # exactly the failure this project refuses to hide.
        raise WebImportError(
            f"{bad} line(s) in this Nuclei file are not valid JSON while "
            f"{len(entries)} parsed. A partly-readable file would import a "
            f"partial finding list that looks complete; fix or trim the file "
            f"and run the import again.")
    return entries


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def severity_counts(findings: list[ImportedFinding]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in findings:
        counts[item.severity] = counts.get(item.severity, 0) + 1
    return counts


def meets_threshold(findings: list[ImportedFinding], threshold: str) -> bool:
    """Does any finding reach `threshold`? Used by --fail-on.

    Both sides are upper-cased, as in coldlight_web.meets_threshold and for
    the same reason: a severity that arrived lower-cased would sit in the
    report at HIGH and never trip the gate.
    """
    floor = SEVERITY_ORDER.get((threshold or "").upper())
    if floor is None:
        return False
    return any(SEVERITY_ORDER.get((f.severity or "").upper(), 0) >= floor
               for f in findings)


def notes(scan: ImportedScan) -> list[str]:
    """What the reader has to be told about this import.

    Every line here is a limitation of the import itself, not of the
    application. They are lifted into the engagement report rather than left
    in this module's own output, because the deliverable is where somebody
    decides what the scan proved.
    """
    out = [
        f"Web application findings were imported from {scan.provenance()}, "
        f"not produced by ColdLight. The severities are that tool's own "
        f"grades. ColdLight did not run the scan and cannot confirm what it "
        f"covered: the target, the authentication state and the checks that "
        f"were skipped are whatever the tool was configured with."
    ]
    ceiling = scan.ceiling_note()
    if ceiling:
        out.append(ceiling)
    if scan.unmapped:
        out.append(
            f"Severity values this import could not map, carried as INFO: "
            f"{'; '.join(scan.unmapped)}. Check them against the original "
            f"report before treating the counts as final.")
    if scan.skipped:
        shown = scan.skipped[:5]
        more = (f" and {len(scan.skipped) - 5} more"
                if len(scan.skipped) > 5 else "")
        out.append(
            f"Entries left out of the import: {'; '.join(shown)}{more}.")
    if not scan.findings:
        out.append(
            "The imported report contained no findings. That is the other "
            "tool reporting nothing, which is not the same as the "
            "application having nothing wrong with it.")
    return out


def attribution(scan: ImportedScan, *, reference: str = "") -> dict:
    """The ledger row for this import: ELSEWHERE, with the tool named.

    Deliberately ELSEWHERE rather than a status of its own. ColdLight has
    read this file, which is more than the hand-written evidence path can
    say -- but the defining fact is unchanged: the testing was not ours. A
    rank above ELSEWHERE would also be wrong in substance, since an
    automated scan is weaker coverage than the human assessment an evidence
    row often records, and --no-worse-than compares those ranks.
    """
    # The file's name, never its path: this row is rendered into a client's
    # coverage statement, and an operator's home directory has no business
    # in one.
    basename = Path(scan.source_file).name if scan.source_file else ""
    return {
        "assessor": scan.tool or TOOL_LABELS.get(scan.source_format,
                                                 "external scanner"),
        "reference": reference or basename or scan.source_format,
        "date": scan.scan_date.split("..")[0] if scan.scan_date else "",
        # Always "partial", never "assessed". An automated scan does not
        # cover application logic or authorisation decisions -- the things
        # this ledger class is named for -- however many findings it
        # produced. "assessed" here would be the overclaim the class exists
        # to prevent.
        "status": "partial",
        "findings": len(scan.findings),
        # Only what this note alone knows. "ColdLight did not run the
        # scan" belongs to evidence_reason, which says it for every
        # imported row -- repeating it here put it twice in one sentence.
        "note": f"Imported from {scan.provenance()}",
    }


def text_report(scan: ImportedScan, *, verbose: bool = False) -> str:
    line = "=" * 70
    out = [line, "ColdLight imported web application findings", line]
    out.append(f"Source file   : {scan.source_file or '(stdin)'}")
    out.append(f"Format        : {scan.source_format}")
    out.append(f"Tool          : {scan.provenance()}")
    out.append(f"Targets       : {', '.join(scan.targets) or '(not stated)'}")
    out.append(f"Findings      : {len(scan.findings)}")
    out.append("")
    out.append("This is somebody else's scan. ColdLight read the file and "
               "nothing more:")
    out.append("it sent no request and cannot confirm what the scan covered.")

    ceiling = scan.ceiling_note()
    if ceiling:
        out.append("")
        out.append(f"NOTE: {ceiling}")

    counts = severity_counts(scan.findings)
    if counts:
        out.append("")
        out.append("By the tool's own severity:")
        for word in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            if counts.get(word):
                out.append(f"  {word:9} {counts[word]}")

    if scan.unmapped:
        out.append("")
        out.append("Severities this import could not map (carried as INFO):")
        for item in scan.unmapped:
            out.append(f"  {item}")

    if scan.skipped:
        out.append("")
        out.append(f"Left out of the import ({len(scan.skipped)}):")
        for item in scan.skipped[:10]:
            out.append(f"  {item}")
        if len(scan.skipped) > 10:
            out.append(f"  ... and {len(scan.skipped) - 10} more")

    ranked = sorted(scan.findings,
                    key=lambda f: -SEVERITY_ORDER.get(f.severity, 0))
    shown = ranked if verbose else ranked[:15]
    if shown:
        out.append("")
        out.append(line)
        out.append("Findings" if verbose else "Findings (highest first)")
        out.append(line)
        for finding in shown:
            head = f"[{finding.severity}] {finding.title}"
            if finding.count > 1:
                head += f"  ({finding.count} instances)"
            out.append(head)
            bits = [b for b in (finding.rule_id, finding.cwe) if b]
            if finding.confidence:
                bits.append(f"confidence: {finding.confidence}")
            if bits:
                out.append(f"    {'  '.join(bits)}")
            for instance in finding.instances[:3]:
                out.append(f"    at {instance}")
            if verbose and finding.detail:
                out.append(f"    {finding.detail.splitlines()[0]}")
            out.append("")
        if not verbose and len(ranked) > len(shown):
            out.append(f"... and {len(ranked) - len(shown)} more "
                       f"(-v shows all)")

    if not scan.findings:
        out.append("")
        out.append("The report held no findings. That is the other tool "
                   "saying nothing, which")
        out.append("is not the same as the application being sound.")

    return "\n".join(out)


def json_report(scan: ImportedScan) -> dict:
    data = scan.to_dict()
    data["severity_counts"] = severity_counts(scan.findings)
    data["tool"] = "coldlight web import"
    data["imported_from"] = scan.tool
    data["notes"] = notes(scan)
    data["attribution"] = attribution(scan)
    # The ledger class these belong to. Named here so the engagement loader
    # does not have to infer it from the file's shape.
    data["ledger_class"] = "web_app"
    return data
