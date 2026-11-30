#!/usr/bin/env python3
"""
ColdLight assurance ledger: what was actually assessed, and what nobody looked at.

Every scanner tells you what it found. Almost none tell you what it did not
look at -- so a report with few findings reads as reassurance when it may
simply be narrow. This turns that into the headline artifact: per check class,
one of ASSESSED / PARTIAL / NOT ASSESSED / FAILED, with a reason and a
checked-of-total ratio.

TWO DESIGN DECISIONS THAT MAKE IT HONEST RATHER THAN FLATTERING:

1. The ledger lists classes ColdLight CANNOT assess, not just the ones it can.
   Showing only our own four or five classes would let "all classes assessed"
   read as full coverage, when nobody tested the network, the web application,
   cloud configuration or identity. Those appear as NOT ASSESSED with
   "requires a separate assessment" -- because that is the truth, and the
   reader needs the shape of the whole problem, not just our slice.

2. Emitting Sigma rules is NOT detection coverage. Shipping a rule says
   nothing about whether anyone would have noticed. Detection is only
   ASSESSED when outcomes were actually recorded, which today means never --
   so it reports NOT ASSESSED and points at `detect validate`. A tool that
   counted its own deliverables as coverage would be grading its own homework.

The same applies to our own blind spots: the code scan reads the working tree
only, so "secrets in version history" is listed as a class ColdLight could cover
but does not.

Stdlib only. Read-only.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

STATUS_ASSESSED = "ASSESSED"
STATUS_PARTIAL = "PARTIAL"
STATUS_NOT_ASSESSED = "NOT ASSESSED"
STATUS_FAILED = "FAILED"
# Assessed, but not by this tool. Distinct from ASSESSED on purpose: the work
# was somebody else's, the finding count is theirs, and ColdLight has not seen
# their report. Collapsing the two would let four lines of TOML read as a scan.
STATUS_ELSEWHERE = "ELSEWHERE"

# Classes ColdLight can assess itself.
TIER_COVERED = "covered"
# Classes that need a different engagement entirely. Listed so their absence
# is explicit rather than implied.
TIER_EXTERNAL = "external"

_STATUS_RANK = {
    STATUS_FAILED: 0,
    STATUS_NOT_ASSESSED: 1,
    # Above "nobody looked" and below anything this tool examined itself.
    # Only the ORDER is used, by --no-worse-than; the numbers are never
    # stored, so renumbering does not invalidate an existing ledger.
    STATUS_ELSEWHERE: 2,
    STATUS_PARTIAL: 3,
    STATUS_ASSESSED: 4,
}


@dataclass(frozen=True)
class CheckClass:
    key: str
    label: str
    tier: str
    unit: str = ""
    note: str = ""


CLASSES: tuple[CheckClass, ...] = (
    # ---- what ColdLight can do ---------------------------------------------
    CheckClass("dependencies", "Language dependencies", TIER_COVERED,
               "components",
               note="The denominator counts components a manifest named, "
                    "pinned or not. A dependency file in a format with no "
                    "parser adds nothing to it -- how many packages it holds "
                    "is unknown until something reads it -- so such a file "
                    "is named in the reason instead of being counted."),
    CheckClass("sbom", "Bill of materials / OS packages", TIER_COVERED,
               "components"),
    CheckClass("source_code", "Source code (static analysis)", TIER_COVERED,
               "files",
               note="Pattern matching only -- no dataflow analysis."),
    CheckClass("secrets_history", "Secrets in version history", TIER_COVERED,
               "commits",
               note="Reachable history only -- what someone with a clone "
                    "can recover. Dangling objects and the local reflog are "
                    "not included, and whether a credential was rotated "
                    "cannot be determined from the repository."),
    CheckClass("ai_ml", "AI/ML systems and model artifacts", TIER_COVERED,
               "files",
               note="Static review of code and model files only. How the "
                    "model behaves is a separate class -- see AI model "
                    "runtime behaviour."),
    CheckClass("ai_runtime", "AI model runtime behaviour", TIER_COVERED,
               "probes",
               note="Benign canary probing: shows whether untrusted content "
                    "is treated as instructions. Susceptibility can be "
                    "demonstrated this way but never disproved -- a resisted "
                    "probe set is not a robust model."),
    CheckClass("email_auth", "Email authentication", TIER_COVERED, "domains"),
    CheckClass("web_surface", "Web surface posture", TIER_COVERED,
               "URLs",
               note="Read, not probed: response headers, cookie flags, the "
                    "TLS versions still accepted, the certificate, the "
                    "HTTP-to-HTTPS redirect, two well-known paths, and the "
                    "hostnames a public Certificate Transparency log shows. "
                    "No parameter, form, path or port was tested, so this row "
                    "says whether a control is present -- never that the "
                    "application behind it is sound. Application logic and "
                    "authorisation are a separate class, and an external "
                    "one."),
    CheckClass("web_app_probe", "Web app behaviour (probed)", TIER_COVERED,
               "checks",
               note="Four behaviours, probed live against URLs named in an "
                    "authorisation file: whether endpoints declared "
                    "login-only answer anonymously, whether one identity "
                    "can read another's object, whether a parameter is "
                    "reflected without output encoding, and whether the "
                    "session identifier rotates on login. It does not read "
                    "the application or follow its workflows, so it cannot "
                    "find a business-logic flaw, a broken multi-step "
                    "process, or an authorisation rule that is wrong rather "
                    "than missing. A clean row means these four checks did "
                    "not fire on those URLs -- which is why application "
                    "logic and authorisation remain an external class "
                    "below, not this one."),
    CheckClass("awareness", "Human susceptibility", TIER_COVERED,
               "recorded actions",
               note="Counts observed behaviour. There is no denominator: the "
                    "number of people who received the lure is not known to "
                    "this tool."),
    CheckClass("detection", "Detection and response coverage", TIER_COVERED,
               "hits",
               note="Shipping a Sigma rule is not evidence that anyone would "
                    "have noticed. Only recorded outcomes count."),
    # Label kept under 36 characters: text_ledger truncates at that width, and
    # a class name cut off mid-word in the one table people read is worse than
    # a shorter name. The scope caveat lives in the note instead.
    CheckClass("ioc", "Known-tool indicators on disk", TIER_COVERED,
               "indicators",
               note="Markers visible on disk, from a pack the operator "
                    "supplied: file contents, file paths, file digests "
                    "(SHA-256), ports declared in configuration, and images "
                    "a manifest deploys. The denominator is indicators the "
                    "pack could still vouch for, not files: an expired "
                    "indicator was carried but not used. A pack covering one "
                    "of those five surfaces and a pack covering all five "
                    "both report here, so which surfaces were examined is in "
                    "the scan's own report and in the report's limitations, "
                    "not in this row. Network, identity and cloud telemetry "
                    "carry most of any real indicator pack and are not read "
                    "here -- see the external classes below. Absence of "
                    "these markers is not absence of compromise."),
    # ---- what ColdLight structurally cannot do ------------------------------
    CheckClass("network", "Network and host infrastructure", TIER_EXTERNAL),
    CheckClass("web_app", "Web application logic and authorisation",
               TIER_EXTERNAL),
    CheckClass("cloud_config", "Cloud configuration and IAM", TIER_EXTERNAL),
    CheckClass("identity", "Identity, directory and privilege", TIER_EXTERNAL),
    CheckClass("wireless", "Wireless", TIER_EXTERNAL),
    CheckClass("physical", "Physical security", TIER_EXTERNAL),
    CheckClass("mobile", "Mobile applications", TIER_EXTERNAL),
)

CLASS_BY_KEY = {c.key: c for c in CLASSES}

# The stage names `coldlight assess` writes into run.json, by ledger class.
# Read only when a stage left no artifact behind, to tell a class that FAILED
# from one nobody ran -- two very different sentences for the reader.
#
# Declared here rather than spelled at each call site because a name that does
# not match coldlight_assess.STAGES silently degrades into "nobody ran it":
# "ai/ml" sat here against a stage actually called "AI/ML systems", so a
# crashed AI scan was reported as one that had never been configured. A test
# now holds every value in this map against the real stage table.
STAGE_NAMES = {
    "dependencies": "dependencies",
    "sbom": "sbom",
    "source_code": "source code",
    "secrets_history": "git history",
    "ai_ml": "AI/ML systems",
    "ai_runtime": "AI runtime behaviour",
    "email_auth": "email posture",
    "web_surface": "web surface",
    "awareness": "awareness",
    "ioc": "indicators",
    "detection": "detection artifacts",
}

EXTERNAL_REASON = "requires a separate assessment; outside this tool's scope"


class AssuranceError(ValueError):
    """The artifacts could not be read."""


# ---------------------------------------------------------------------------
# Ledger
# ---------------------------------------------------------------------------

# An external assessment older than this is reported as stale. A network test
# from four years ago is not current coverage of a network that has changed
# since, and an ELSEWHERE row with no age beside it would imply otherwise.
EVIDENCE_STALE_DAYS = 365


EVIDENCE_TEMPLATE = '''# Work done outside ColdLight.
#
# The ledger lists seven classes it cannot assess -- network, web application
# logic, cloud and IAM, identity, wireless, physical, mobile. Without this
# file they all read as "nobody looked", which is a statement about one tool
# rather than about the engagement. Record the other assessments here and the
# ledger describes the whole of it.
#
# What this does NOT do:
#
#   * It never reports the work as ColdLight's. The row reads ELSEWHERE, with
#     the assessor's name on it.
#   * It never verifies anything. ColdLight cannot open the other team's
#     report, and every rendering says so. This file is a record of your
#     assertion, and it is presented to the reader as one.
#   * It never changes a class ColdLight scans itself. A failed dependency
#     scan stays FAILED; external work on the same class is recorded beside
#     that verdict, not instead of it.
#
# All four fields are required. An assessment nobody can be asked about is
# not evidence, so there is no default for any of them.

[[evidence]]
class     = "network"            # network, web_app, cloud_config, identity,
                                 # wireless, physical, mobile
assessor  = "CHANGE-ME Security Ltd"
reference = "CHANGE-ME-2026-001"  # their report or engagement id
date      = "2026-01-01"          # YYYY-MM-DD, when they did the work
status    = "assessed"            # assessed | partial
findings  = 0                     # optional: how many THEY reported
note      = "Scope: external perimeter and internal infrastructure."

# [[evidence]]
# class     = "web_app"
# assessor  = "CHANGE-ME Security Ltd"
# reference = "CHANGE-ME-2026-002"
# date      = "2026-01-15"
# status    = "partial"
# note      = "Authenticated testing of the customer portal only."
'''


class EvidenceError(AssuranceError):
    """An evidence file that cannot be trusted to mean what it says."""


def load_evidence(path: str | Path, *, today=None) -> dict[str, dict]:
    """Read a record of assessments done outside ColdLight.

    Returns {class key: attribution}. Four fields are required and the file
    is refused without them:

        class      which ledger class was assessed
        assessor   who did it
        reference  their report or engagement id
        date       when, as YYYY-MM-DD

    The refusal is the same one indicator packs get for a missing source or
    licence, and for the same reason. This row will appear in a client's
    coverage statement; an entry nobody can be asked about is not evidence,
    it is an assertion with no address. Defaulting any of the four would mean
    this tool inventing an attribution, which is worse than having none.
    """
    import datetime
    import tomllib

    file_path = Path(path)
    if not file_path.is_file():
        raise EvidenceError(f"no such evidence file: {file_path}")
    try:
        data = tomllib.loads(file_path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001 - tomllib raises its own type
        raise EvidenceError(f"{file_path} is not valid TOML: {exc}") from exc

    entries = data.get("evidence")
    if not isinstance(entries, list) or not entries:
        raise EvidenceError(
            f"{file_path}: no [[evidence]] entries. An evidence file that "
            f"records nothing would quietly widen nothing.")

    today = today or datetime.date.today()
    out: dict[str, dict] = {}
    for index, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict):
            raise EvidenceError(f"{file_path}: entry {index} is not a table")

        missing = [field_name for field_name in
                   ("class", "assessor", "reference", "date")
                   if not str(entry.get(field_name, "") or "").strip()]
        if missing:
            raise EvidenceError(
                f"{file_path}: entry {index} is missing "
                f"{', '.join(missing)}. This row goes into a client's "
                f"coverage statement, and an assessment nobody can be asked "
                f"about is an assertion with no address.")

        key = str(entry["class"]).strip()
        if key not in CLASS_BY_KEY:
            raise EvidenceError(
                f"{file_path}: entry {index} names the class {key!r}, which "
                f"is not one this ledger has. Known: "
                f"{', '.join(sorted(CLASS_BY_KEY))}")
        if key in out:
            raise EvidenceError(
                f"{file_path}: {key} is recorded twice. Which assessment "
                f"the row described would depend on file order.")

        raw_date = str(entry["date"]).strip()
        try:
            when = datetime.date.fromisoformat(raw_date)
        except ValueError as exc:
            raise EvidenceError(
                f"{file_path}: entry {index} has date {raw_date!r}; "
                f"expected YYYY-MM-DD") from exc
        if when > today:
            raise EvidenceError(
                f"{file_path}: entry {index} is dated {raw_date}, which is "
                f"in the future. A row cannot report as fresher than today.")

        status = str(entry.get("status", "assessed")).strip().lower()
        if status not in ("assessed", "partial"):
            raise EvidenceError(
                f"{file_path}: entry {index} has status {status!r}; "
                f"expected 'assessed' or 'partial'.")

        findings = entry.get("findings")
        if findings is not None and (not isinstance(findings, int)
                                     or findings < 0):
            raise EvidenceError(
                f"{file_path}: entry {index} has findings {findings!r}; "
                f"expected a non-negative whole number, or nothing at all.")

        age = (today - when).days
        out[key] = {
            "assessor": str(entry["assessor"]).strip(),
            "reference": str(entry["reference"]).strip(),
            "date": raw_date,
            "age_days": age,
            "stale": age > EVIDENCE_STALE_DAYS,
            "partial": status == "partial",
            "findings": findings,
            "note": str(entry.get("note", "") or "").strip(),
            "source": str(file_path),
            # Hand-written: an assertion ColdLight cannot check. An
            # attribution built from a report this tool parsed sets this
            # True, and evidence_reason says a different thing for it.
            "imported": False,
        }
    return out


def evidence_from_import(data: dict, *, source: str = "") -> dict:
    """An attribution built from a `web import` report this tool parsed.

    Distinct from the hand-written path in exactly one way that matters:
    ColdLight has read this file, so the row must not carry the "on the
    operator's word" caveat. Everything else is unchanged -- the work was
    still somebody else's, the row is still ELSEWHERE, and the status is
    still at best partial.
    """
    import datetime

    attribution = dict(data.get("attribution") or {})
    if not attribution:
        raise EvidenceError(
            f"{source or 'the import'} carries no attribution block, so "
            f"there is nobody to credit the findings to.")

    raw_date = str(attribution.get("date", "") or "").strip()
    age, stale = 0, False
    if raw_date:
        try:
            when = datetime.date.fromisoformat(raw_date)
            age = (datetime.date.today() - when).days
            stale = age > EVIDENCE_STALE_DAYS
        except ValueError:
            raw_date = ""
    return {
        "assessor": str(attribution.get("assessor", "") or
                        "an external scanner").strip(),
        "reference": str(attribution.get("reference", "") or
                         Path(source).name or "imported report").strip(),
        # An import whose report stated no run date says so rather than
        # borrowing today's: a row dated today for a scan of unknown age
        # would be the wrong way round.
        "date": raw_date or "(not stated in the report)",
        "age_days": age,
        "stale": stale,
        "partial": str(attribution.get("status", "partial")) != "assessed",
        "findings": int(attribution.get("findings", 0) or 0),
        "note": str(attribution.get("note", "") or "").strip(),
        "source": source,
        "imported": True,
    }


def evidence_reason(attribution: dict) -> str:
    """The one-line account of an external assessment.

    Carries the caveat, not just the attribution. ColdLight cannot open the
    other team's report, confirm it exists, or check that it says what the
    evidence file claims -- and a row that stated the assessor without
    stating that would read as a verified fact.
    """
    parts = [f"assessed by {attribution['assessor']}",
             f"ref {attribution['reference']}",
             f"dated {attribution['date']}"]
    line = "; ".join(parts)
    if attribution["stale"]:
        line += (f" -- {attribution['age_days']} days old, so this is a "
                 f"record of past coverage rather than current")
    if attribution["note"]:
        # The operator's note may or may not end in a full stop, and the
        # caveat below always begins a sentence.
        note = attribution["note"].rstrip(".")
        line += f". {note}"
    if attribution.get("imported"):
        # ColdLight parsed this file, so the operator's-word caveat would be
        # false. What it still cannot know is what the scan was pointed at.
        line += (". Read from the tool's own report by ColdLight, which did "
                 "not run the scan and cannot confirm what it covered: the "
                 "target, the authentication state and the skipped checks "
                 "are whatever that tool was configured with.")
    else:
        line += (". Recorded from the evidence file on the operator's word: "
                 "ColdLight has not seen this report and cannot confirm "
                 "what it covered.")
    return line


@dataclass
class LedgerEntry:
    key: str
    label: str
    tier: str
    status: str
    findings: int = 0
    checked: int | None = None
    total: int | None = None
    unit: str = ""
    reason: str = ""
    note: str = ""
    # Who assessed this, under what reference, and when -- present only on an
    # ELSEWHERE row, or beside a scan that also has external work recorded.
    # Kept as its own field rather than folded into `reason` so a consumer
    # reading the JSON cannot mistake an attribution for a finding.
    evidence: dict | None = None

    @property
    def ratio(self) -> str:
        if self.checked is None or self.total is None:
            return "—" if self.checked is None else f"{self.checked}"
        return f"{self.checked}/{self.total}"

    @property
    def examined(self) -> bool:
        """Did anybody look? Including somebody who was not this tool.

        ELSEWHERE counts, because the question --require-complete asks is
        whether a class went unexamined in the ENGAGEMENT, and a network
        pentest somebody else ran is an answer to that. What it does not
        count for is `assessed_here`, which is what the finding total and
        the headline sentence are scoped to.
        """
        return self.status in (STATUS_ASSESSED, STATUS_PARTIAL,
                               STATUS_ELSEWHERE)

    @property
    def assessed_here(self) -> bool:
        """Did THIS tool examine it? The scope of every number it prints."""
        return self.status in (STATUS_ASSESSED, STATUS_PARTIAL)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["ratio"] = self.ratio
        return data


@dataclass
class Ledger:
    entries: list[LedgerEntry] = field(default_factory=list)
    generated: str = ""
    source: str = ""

    # -- aggregates -------------------------------------------------------

    @property
    def covered(self) -> list[LedgerEntry]:
        return [e for e in self.entries if e.tier == TIER_COVERED]

    @property
    def external(self) -> list[LedgerEntry]:
        return [e for e in self.entries if e.tier == TIER_EXTERNAL]

    @property
    def examined_classes(self) -> int:
        """Covered classes THIS tool examined -- the headline's scope."""
        return sum(1 for e in self.covered if e.assessed_here)

    @property
    def elsewhere(self) -> list[LedgerEntry]:
        """Classes somebody else assessed. Two kinds -- see `asserted`."""
        return [e for e in self.entries if e.status == STATUS_ELSEWHERE]

    @property
    def asserted(self) -> list[LedgerEntry]:
        """ELSEWHERE rows ColdLight took somebody's word for.

        Split out from `imported` because the summary sentence has to be
        true of the rows it counts. A hand-written evidence row is an
        assertion this tool cannot check; an imported scanner report is a
        file it parsed. Calling both "on the operator's word" was false
        about the second as soon as importing existed.
        """
        return [e for e in self.elsewhere
                if not (e.evidence or {}).get("imported")]

    @property
    def imported(self) -> list[LedgerEntry]:
        """ELSEWHERE rows built from a report ColdLight read itself."""
        return [e for e in self.elsewhere
                if (e.evidence or {}).get("imported")]

    @property
    def unexamined(self) -> list[LedgerEntry]:
        return [e for e in self.entries if not e.examined]

    @property
    def failed(self) -> list[LedgerEntry]:
        return [e for e in self.entries if e.status == STATUS_FAILED]

    @property
    def total_findings(self) -> int:
        """Findings from classes THIS tool assessed.

        Scoped deliberately. The ledger prints this under "reflects ONLY the
        classes marked ASSESSED or PARTIAL", and an ELSEWHERE row carrying
        seven of another team's findings would make that sentence false
        without changing a word of it. Their count is reported beside their
        row, with their name on it.
        """
        return sum(e.findings for e in self.entries if e.assessed_here)

    @property
    def elsewhere_findings(self) -> int:
        """Findings other people reported. Never added to the above."""
        return sum(e.findings for e in self.elsewhere)

    def unit_coverage(self) -> tuple[int, int]:
        """(checked, total) summed over classes that report a denominator."""
        checked = total = 0
        for entry in self.entries:
            if entry.checked is not None and entry.total is not None:
                checked += entry.checked
                total += entry.total
        return checked, total

    @property
    def unit_percentage(self) -> float | None:
        checked, total = self.unit_coverage()
        return (100.0 * checked / total) if total else None

    def to_dict(self) -> dict:
        checked, total = self.unit_coverage()
        return {
            "tool": "coldlight assurance",
            "generated": self.generated,
            "source": self.source,
            "classes_examined": self.examined_classes,
            "classes_in_tool_scope": len(self.covered),
            "classes_total": len(self.entries),
            "units_checked": checked,
            "units_total": total,
            "unit_percentage": (round(self.unit_percentage, 1)
                                if self.unit_percentage is not None else None),
            "findings": self.total_findings,
            "unexamined": [e.key for e in self.unexamined],
            "failed": [e.key for e in self.failed],
            "entries": [e.to_dict() for e in self.entries],
        }


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# Building the ledger from a run's artifacts
# ---------------------------------------------------------------------------

def _load(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise AssuranceError(f"{path}: {exc}") from exc
    if not isinstance(data, dict):
        raise AssuranceError(f"{path}: expected a JSON object")
    return data


def _entry(key: str, status: str, **kwargs) -> LedgerEntry:
    spec = CLASS_BY_KEY[key]
    return LedgerEntry(key=spec.key, label=spec.label, tier=spec.tier,
                       status=status, unit=spec.unit, note=spec.note, **kwargs)


def _stage_status(manifest: dict, name: str) -> str | None:
    for stage in manifest.get("stages") or []:
        if stage.get("name") == name:
            return stage.get("status")
    return None


def _stage_error(manifest: dict, name: str) -> str:
    for stage in manifest.get("stages") or []:
        if stage.get("name") == name:
            return stage.get("error", "") or ""
    return ""


@dataclass
class _Coverage:
    """What a set of scan artifacts says about its own completeness."""
    findings: int = 0
    checked: int = 0
    not_checked: int = 0
    reasons: list[str] = field(default_factory=list)
    not_read: list[str] = field(default_factory=list)

    @property
    def status(self) -> str:
        return (STATUS_PARTIAL if self.not_checked or self.not_read
                else STATUS_ASSESSED)

    @property
    def reason(self) -> str:
        parts: list[str] = []
        if self.not_checked:
            parts.append(f"{self.not_checked} component(s) could not be "
                         f"mapped to vulnerability data: "
                         + "; ".join(self.reasons[:3]))
        if self.not_read:
            parts.append(f"{len(self.not_read)} dependency file(s) were not "
                         f"read -- no parser for the format: "
                         + "; ".join(self.not_read[:3]))
        return ". ".join(parts)


def _coverage(paths) -> _Coverage:
    """Read the completeness fields out of a set of scan artifacts.

    One reader for both the dependency and the SBOM artifacts. This logic
    first existed inline in the SBOM branch, and the dependency branch was
    then written without it: that branch hard-coded ASSESSED and set its
    total to the checked count, so a scan that read one of two manifests and
    twelve of twenty declared packages reported full coverage of the surface.
    A shared reader cannot be applied to one surface and forgotten on the
    other, which is the only reason this is a function.
    """
    cov = _Coverage()
    for path in paths:
        data = _load(path)
        cov.findings += len(data.get("findings") or [])
        cov.checked += int(data.get("packages_checked", 0) or 0)
        cov.not_checked += int(data.get("not_checked", 0) or 0)
        for reason in (data.get("not_checked_reasons") or {}):
            if reason not in cov.reasons:
                cov.reasons.append(reason)
        for item in (data.get("manifests_not_read") or []):
            # Artifacts from an older run have no such key at all; one that
            # does carries {"path": ..., "ecosystem": ...}. The file name is
            # all the ledger needs -- the full path is in the scan's own
            # report, and a ledger row has one line to say this in.
            if not isinstance(item, dict):
                continue
            name = Path(str(item.get("path") or "")).name
            if name and name not in cov.not_read:
                cov.not_read.append(name)
    return cov


# ---------------------------------------------------------------------------
# Which files belong to which class
#
# These patterns were ten separate glob calls, one at each call site, held
# against nothing -- and the ledger decides from them whether an area reads
# ASSESSED or NOT ASSESSED. `deps*.json` did not match `vuln.json`, which is
# the name docs/reporting.md tells a reader to write, so the documented
# workflow produced a ledger claiming nobody had looked at dependencies
# after a dependency scan had found a HIGH. A silent omission is bad; a
# confident false statement about coverage is worse, and this file exists to
# make exactly that impossible.
#
# Matched by NAME and not by the `tool` field, which is the better key and
# cannot be used here yet:
#   - `scan sbom` builds its report through coldlight_vulnintel, so
#     sbom.json and deps.json both say "coldlight vulnintel" and no tool
#     value separates those two classes;
#   - mail, sbom and detect write no tool field at all.
# The web family is the exception: three different tools write web*.json, so
# there the field is the only thing that CAN separate them, and the block
# below uses it. Normalising the other writers is worth doing and is not
# this change.
#
# tests/test_assurance.py holds this table against the names the campaign
# console will carry, so the two cannot drift apart again.
# ---------------------------------------------------------------------------

# Keyed by the ledger's own class keys -- the same strings the entries
# carry -- so the module has one vocabulary rather than two. A test asserts
# every key here is a class the ledger reports.
ARTIFACT_NAMES: dict[str, tuple[str, ...]] = {
    # `vuln*.json` is docs/reporting.md's name for the same `scan deps`
    # report that `assess` writes as deps.json. Both match: an operator
    # should not have to know which of this tool's own documents they
    # followed for the ledger to admit the scan happened.
    "dependencies": ("deps*.json", "vuln*.json"),
    "sbom": ("sbom*.json",),
    "source_code": ("code*.json",),
    "secrets_history": ("history*.json",),
    "ai_ml": ("ai*.json",),
    "ai_runtime": ("probe*.json",),
    "email_auth": ("mail*.json",),
    "detection": ("detection*.json",),
    "ioc": ("ioc*.json",),
    # The web family. One name space, three tools, so this match is only
    # the candidate set: the block below partitions it by the `tool` field
    # across web_surface, web_app_probe and web_app. Keyed by web_surface
    # because that is the class a file with no tool field falls back to.
    "web_surface": ("web*.json",),
}


def artifact_files(directory: Path, key: str) -> list:
    """Every file in `directory` that belongs to class `key`.

    Sorted and de-duplicated: two patterns can name one file, and counting
    a report twice would overstate coverage as surely as missing it
    understates it.
    """
    found: set = set()
    for pattern in ARTIFACT_NAMES[key]:
        found.update(directory.glob(pattern))
    return sorted(found)


def build_ledger(out_dir: str | Path, manifest: dict | None = None,
                 evidence: dict[str, dict] | None = None) -> Ledger:
    """Derive the ledger from an assessment output directory.

    `manifest` lets the orchestrator pass stage statuses directly, since it
    builds the ledger before `run.json` exists (the report embeds the ledger,
    so it has to come first). Otherwise the directory is read as-is, which is
    what `coldlight assurance --from` does for a previous run.
    """
    directory = Path(out_dir)
    if not directory.is_dir():
        raise AssuranceError(f"no such directory: {directory}")

    if manifest is None:
        manifest = {}
        manifest_path = directory / "run.json"
        if manifest_path.is_file():
            manifest = _load(manifest_path)

    ledger = Ledger(generated=_now(), source=str(directory))

    # ---- language dependencies ------------------------------------------
    deps_files = artifact_files(directory, "dependencies")
    if deps_files:
        cov = _coverage(deps_files)
        ledger.entries.append(_entry(
            "dependencies", cov.status, findings=cov.findings,
            checked=cov.checked, total=cov.checked + cov.not_checked,
            reason=cov.reason))
    else:
        status = _stage_status(manifest, STAGE_NAMES["dependencies"])
        if status == "failed":
            ledger.entries.append(_entry(
                "dependencies", STATUS_FAILED,
                reason=_stage_error(manifest, STAGE_NAMES["dependencies"])
                or "the stage did not complete"))
        else:
            ledger.entries.append(_entry(
                "dependencies", STATUS_NOT_ASSESSED,
                reason="no dependency scan was run"))

    # ---- SBOM / OS packages ---------------------------------------------
    sbom_files = artifact_files(directory, "sbom")
    if sbom_files:
        cov = _coverage(sbom_files)
        ledger.entries.append(_entry(
            "sbom", cov.status, findings=cov.findings, checked=cov.checked,
            total=cov.checked + cov.not_checked, reason=cov.reason))
    else:
        status = _stage_status(manifest, STAGE_NAMES["sbom"])
        if status == "failed":
            ledger.entries.append(_entry(
                "sbom", STATUS_FAILED,
                reason=_stage_error(manifest, STAGE_NAMES["sbom"])
                or "the stage did not complete"))
        else:
            ledger.entries.append(_entry(
                "sbom", STATUS_NOT_ASSESSED,
                reason="no SBOM was supplied, so shipped artifacts and OS "
                       "packages were not inventoried"))

    # ---- source code -----------------------------------------------------
    code_files = artifact_files(directory, "source_code")
    if code_files:
        findings = scanned = 0
        for path in code_files:
            data = _load(path)
            findings += len(data.get("findings") or [])
            scanned += int(data.get("files_scanned", 0) or 0)
        ledger.entries.append(_entry(
            "source_code", STATUS_ASSESSED, findings=findings,
            checked=scanned, total=scanned))
    else:
        status = _stage_status(manifest, STAGE_NAMES["source_code"])
        if status == "failed":
            ledger.entries.append(_entry(
                "source_code", STATUS_FAILED,
                reason=_stage_error(manifest, STAGE_NAMES["source_code"])
                or "the stage did not complete"))
        else:
            ledger.entries.append(_entry(
                "source_code", STATUS_NOT_ASSESSED,
                reason="no static analysis was run"))


    # ---- secrets in version history -------------------------------------
    history_files = artifact_files(directory, "secrets_history")
    if history_files:
        findings = commits = recoverable = 0
        assessed = False
        reasons = []
        for path in history_files:
            data = _load(path)
            findings += len(data.get("findings") or [])
            commits += int(data.get("commits_scanned", 0) or 0)
            recoverable += int((data.get("counts") or {})
                               .get("recoverable_only", 0) or 0)
            if data.get("assessed"):
                assessed = True
            else:
                repo = data.get("repository") or {}
                reasons.append(str(repo.get("error", "")
                                   or data.get("truncated", "")
                                   or "the history could not be read"))
        if assessed:
            ledger.entries.append(_entry(
                "secrets_history", STATUS_ASSESSED, findings=findings,
                checked=commits, total=commits,
                reason=(f"{recoverable} secret(s) no longer in HEAD but "
                        f"still recoverable" if recoverable else "")))
        else:
            # A shallow clone finds almost nothing and looks clean. That is
            # the one outcome this class must never show as ASSESSED.
            ledger.entries.append(_entry(
                "secrets_history", STATUS_FAILED, findings=0,
                checked=0, total=0,
                reason=reasons[0] if reasons
                else "the history was not fully read"))
    else:
        status = _stage_status(manifest, STAGE_NAMES["secrets_history"])
        if status == "failed":
            ledger.entries.append(_entry(
                "secrets_history", STATUS_FAILED,
                reason=_stage_error(manifest, STAGE_NAMES["secrets_history"])
                or "the stage did not complete"))
        else:
            ledger.entries.append(_entry(
                "secrets_history", STATUS_NOT_ASSESSED,
                reason="no history scan was run; a credential committed and "
                       "later deleted would not have been seen"))

    # ---- AI/ML systems ---------------------------------------------------
    ai_files = artifact_files(directory, "ai_ml")
    if ai_files:
        findings = scanned = unsafe = 0
        for path in ai_files:
            data = _load(path)
            findings += len(data.get("findings") or [])
            scanned += int(data.get("files_scanned", 0) or 0)
            unsafe += int(data.get("unsafe_artifact_count", 0) or 0)
        ledger.entries.append(_entry(
            "ai_ml", STATUS_ASSESSED, findings=findings,
            checked=scanned, total=scanned,
            reason=(f"{unsafe} model artifact(s) in a code-executing format"
                    if unsafe else "")))
    else:
        status = _stage_status(manifest, STAGE_NAMES["ai_ml"])
        if status == "failed":
            ledger.entries.append(_entry(
                "ai_ml", STATUS_FAILED,
                reason=_stage_error(manifest, STAGE_NAMES["ai_ml"])
                or "the stage did not complete"))
        else:
            ledger.entries.append(_entry(
                "ai_ml", STATUS_NOT_ASSESSED,
                reason="no AI/ML scan was run; model loading, prompt-injection "
                       "sinks and agent permissions were not reviewed"))

    # ---- AI runtime behaviour -------------------------------------------
    # Static review cannot speak to how the model behaves, so this is its own
    # class. Its absence is the point: without a probe it reads NOT ASSESSED
    # rather than letting a clean static scan imply a robust model.
    probe_files = artifact_files(directory, "ai_runtime")
    if probe_files:
        findings = probes = conclusive = 0
        established = False
        for path in probe_files:
            data = _load(path)
            counts = data.get("counts") or {}
            findings += len(data.get("findings") or [])
            probes += int(counts.get("probes", 0) or 0)
            conclusive += (int(counts.get("susceptible", 0) or 0)
                           + int(counts.get("resisted", 0) or 0))
            established = established or bool(data.get("verdict_established"))
        if established:
            ledger.entries.append(_entry(
                "ai_runtime", STATUS_ASSESSED, findings=findings,
                checked=conclusive, total=probes,
                reason=(f"{probes - conclusive} probe(s) reached no verdict"
                        if probes > conclusive else "")))
        else:
            # Probes ran and every one was inconclusive. That is not a clean
            # result -- it is no result.
            ledger.entries.append(_entry(
                "ai_runtime", STATUS_FAILED, findings=0,
                checked=0, total=probes,
                reason="probes ran but none reached a verdict, so nothing "
                       "about the model's behaviour was established"))
    else:
        status = _stage_status(manifest, STAGE_NAMES["ai_runtime"])
        if status == "failed":
            ledger.entries.append(_entry(
                "ai_runtime", STATUS_FAILED,
                reason=_stage_error(manifest, STAGE_NAMES["ai_runtime"])
                or "the stage did not complete"))
        else:
            ledger.entries.append(_entry(
                "ai_runtime", STATUS_NOT_ASSESSED,
                reason="no live probe was run; the model was never asked to "
                       "follow injected instructions, so its susceptibility "
                       "is unknown rather than acceptable"))

    # ---- email authentication -------------------------------------------
    mail_files = artifact_files(directory, "email_auth")
    if mail_files:
        findings = 0
        inconclusive: list[str] = []
        for path in mail_files:
            data = _load(path)
            findings += len(data.get("findings") or [])
            if not (data.get("dkim") or {}).get("found"):
                inconclusive.append(str(data.get("domain", "?")))
        status = STATUS_PARTIAL if inconclusive else STATUS_ASSESSED
        ledger.entries.append(_entry(
            "email_auth", status, findings=findings,
            checked=len(mail_files), total=len(mail_files),
            reason=(f"DKIM inconclusive for {', '.join(inconclusive)}: "
                    f"selectors are arbitrary and cannot be enumerated")
            if inconclusive else ""))
    else:
        status = _stage_status(manifest, STAGE_NAMES["email_auth"])
        if status == "failed":
            ledger.entries.append(_entry(
                "email_auth", STATUS_FAILED,
                reason=_stage_error(manifest, STAGE_NAMES["email_auth"])
                or "the stage did not complete"))
        else:
            ledger.entries.append(_entry(
                "email_auth", STATUS_NOT_ASSESSED,
                reason="no domain was audited"))

    # ---- web surface posture --------------------------------------------
    #
    # Three different tools write a web*.json here -- `web audit`,
    # `webscan` and `web import` -- and they are told apart by the `tool`
    # field each one already records. Globbing alone used to be enough and
    # is not any more: a webscan artifact would have had its findings
    # counted into this row and its URL reported as an audited site.
    #
    # An artifact with no `tool` at all is treated as a posture audit,
    # which is what the only writer of this name used to be.
    all_web = artifact_files(directory, "web_surface")
    by_tool: dict[str, list] = {}
    for path in all_web:
        tool = str(_load(path).get("tool", "") or "coldlight web audit")
        by_tool.setdefault(tool, []).append(path)

    web_files = by_tool.get("coldlight web audit", [])
    webscan_files = by_tool.get("coldlight webscan", [])
    webimport_files = by_tool.get("coldlight web import", [])

    if web_files:
        findings = 0
        undetermined: list[str] = []
        for path in web_files:
            data = _load(path)
            findings += len(data.get("findings") or [])
            target = str(data.get("url", "") or "?")
            # The web module records two kinds of "could not tell" on
            # purpose. Both belong here: a PARTIAL row with the reason is
            # the difference between "checked" and "checked what it could".
            for item in data.get("software") or []:
                if isinstance(item, dict) and item.get("inconclusive"):
                    undetermined.append(
                        f"{target}: no version disclosed, so nothing could be "
                        f"cross-referenced")
                    break
            if data.get("subdomain_note"):
                undetermined.append(
                    f"{target}: the Certificate Transparency lookup did not "
                    f"complete, so the set of exposed hostnames is unknown")
        status = STATUS_PARTIAL if undetermined else STATUS_ASSESSED
        ledger.entries.append(_entry(
            "web_surface", status, findings=findings,
            checked=len(web_files), total=len(web_files),
            reason="; ".join(undetermined)))
    else:
        status = _stage_status(manifest, STAGE_NAMES["web_surface"])
        if status == "failed":
            ledger.entries.append(_entry(
                "web_surface", STATUS_FAILED,
                reason=_stage_error(manifest, STAGE_NAMES["web_surface"])
                or "the stage did not complete"))
        else:
            ledger.entries.append(_entry(
                "web_surface", STATUS_NOT_ASSESSED,
                reason="no URL was audited"))

    # ---- web application behaviour, probed -------------------------------
    #
    # PARTIAL whenever anything was inconclusive, and inconclusive is the
    # normal outcome of a differential nobody can interpret from outside.
    # A run that reached nothing at all is NOT ASSESSED, never clean.
    if webscan_files:
        findings = 0
        checks = 0
        undetermined: list[str] = []
        established = False
        covered = 0
        attempted: set[str] = set()
        unstated = False
        for path in webscan_files:
            data = _load(path)
            findings += len(data.get("findings") or [])
            entries = data.get("checks") or []
            checks += len(entries)
            established = established or bool(data.get("established"))
            # How many behaviours the probe covers, from the probe itself.
            # Counting the checks that ran instead made the denominator
            # equal to the numerator, so a run that attempted one of four
            # reported 1 of 1 and read ASSESSED.
            declared = int(data.get("behaviours_covered", 0) or 0)
            if declared:
                covered = max(covered, declared)
                attempted.update(data.get("behaviours_attempted") or [])
            else:
                unstated = True
            for item in data.get("not_configured") or []:
                undetermined.append(str(item))
            for item in entries:
                if isinstance(item, dict) \
                        and item.get("outcome") == "INCONCLUSIVE":
                    undetermined.append(
                        f"{item.get('title', 'a check')} "
                        f"({item.get('url', '?')})")
            for item in data.get("not_run") or []:
                undetermined.append(str(item))
        if not established:
            ledger.entries.append(_entry(
                "web_app_probe", STATUS_NOT_ASSESSED,
                reason="a probe report is present but no check reached the "
                       "application, so nothing was established"))
        else:
            if unstated:
                # A report from before the probe stated its own coverage.
                # Read as PARTIAL, not ASSESSED: a fraction nobody recorded
                # is unknown, and unknown is not a pass.
                undetermined.append(
                    "a probe report does not state how many of this class's "
                    "behaviours it attempted, so its coverage is unknown")
            shown = undetermined[:4]
            more = (f"; and {len(undetermined) - 4} more"
                    if len(undetermined) > 4 else "")
            ledger.entries.append(_entry(
                "web_app_probe",
                STATUS_PARTIAL if undetermined else STATUS_ASSESSED,
                findings=findings,
                checked=len(attempted) if covered else checks,
                total=covered or checks,
                reason=(f"could not be decided: {'; '.join(shown)}{more}"
                        if undetermined else "")))
    else:
        ledger.entries.append(_entry(
            "web_app_probe", STATUS_NOT_ASSESSED,
            reason="no authorised web application probe was run; it needs a "
                   "scope file naming the targets (`coldlight webscan "
                   "--scope`)"))

    # ---- awareness -------------------------------------------------------
    awareness_status = _stage_status(manifest, STAGE_NAMES["awareness"])
    if awareness_status == "ok":
        hits = 0
        for stage in manifest.get("stages") or []:
            if stage.get("name") == "awareness":
                hits = int(stage.get("findings", 0) or 0)
        ledger.entries.append(_entry(
            "awareness", STATUS_ASSESSED, findings=0, checked=hits,
            reason="no denominator: the number of people exposed to the lure "
                   "is not known to this tool"))
    elif awareness_status == "failed":
        ledger.entries.append(_entry(
            "awareness", STATUS_FAILED,
            reason=_stage_error(manifest, STAGE_NAMES["awareness"])
            or "the stage did not complete"))
    else:
        ledger.entries.append(_entry(
            "awareness", STATUS_NOT_ASSESSED,
            reason="no awareness campaign results were supplied"))

    # ---- detection coverage ---------------------------------------------
    # Emitting rules is not coverage. Only recorded outcomes are, and until
    # this read a file there was no way for any to count: the row was
    # appended unconditionally as NOT ASSESSED, which is the same defect as
    # the hard-coded ASSESSED the dependency row carried, pointing the other
    # way. A class no evidence can move is not a cautious class, it is an
    # unfalsifiable one.
    #
    # The findings here are the MISSES, not the hits. For every other class a
    # finding is something wrong with the thing assessed; for this one it is
    # something wrong with the watching. The worksheet has always said so:
    # "Every row that is not 'alerted' is a detection-engineering backlog
    # item. That list is the real deliverable."
    emitted = (directory / "sigma").is_dir()
    outcome_files = artifact_files(directory, "detection")
    if outcome_files:
        import coldlight_detect as rd

        total = answered = missed = 0
        broken: list[str] = []
        for path in outcome_files:
            try:
                summary = rd.summarise_outcomes(rd.load_outcomes(path))
            except rd.DetectError as exc:
                broken.append(f"{path.name}: {exc}")
                continue
            total += summary.total
            answered += summary.answered
            missed += summary.missed

        if broken:
            # A file that cannot be read is not an absence of validation and
            # not a pass. FAILED says someone tried and the artifact is
            # unusable, which is the sentence the reader needs.
            ledger.entries.append(_entry(
                "detection", STATUS_FAILED, checked=0, total=total or None,
                reason="a detection outcomes file could not be read: "
                       + "; ".join(broken[:2])))
        elif not answered:
            # The file most likely to exist, because generating it is the
            # easy half. Counting it as coverage would make this row mean
            # "somebody ran a command" instead of "somebody looked".
            ledger.entries.append(_entry(
                "detection", STATUS_NOT_ASSESSED, checked=0,
                total=total or None,
                reason=(f"a validation worksheet for {total} hit(s) exists "
                        f"but no outcome has been recorded in it, so nothing "
                        f"is established about detection either way"
                        if total else
                        "the validation worksheet carries no hits to check")))
        else:
            # Whether every RECORDED row was answered is all this can
            # judge. Whether the sheet covers every hit that happened needs
            # the hits database, which this does not have and should not
            # open -- `detect outcomes --db` does that cross-check, and a
            # condition here on numbers that are always zero would read as a
            # guard while guarding nothing.
            reason = ""
            if answered < total:
                reason = (f"{total - answered} of {total} hit(s) have not "
                          f"been checked in the SIEM yet")
            ledger.entries.append(_entry(
                "detection",
                STATUS_ASSESSED if answered >= total else STATUS_PARTIAL,
                findings=missed, checked=answered, total=total,
                reason=reason))
    else:
        status = _stage_status(manifest, STAGE_NAMES["detection"])
        if status == "failed":
            ledger.entries.append(_entry(
                "detection", STATUS_FAILED,
                reason=_stage_error(manifest, STAGE_NAMES["detection"])
                or "the stage did not complete"))
        else:
            ledger.entries.append(_entry(
                "detection", STATUS_NOT_ASSESSED,
                reason=("Sigma rules were emitted but no detection outcomes "
                        "were recorded; run `coldlight detect validate "
                        "--json detection.json`, record the outcome of each "
                        "hit, and re-run this"
                        if emitted else
                        "no detection validation was performed")))

    # ---- known-tool indicators -------------------------------------------
    # The interesting status here is PARTIAL, and it is the common one. A pack
    # whose indicators have started expiring, or which has not been refreshed,
    # still produced a scan -- but it no longer covers what it claims to, and
    # ASSESSED would say it did.
    ioc_files = artifact_files(directory, "ioc")
    if ioc_files:
        findings = active = total = 0
        reasons: list[str] = []
        current = True
        for path in ioc_files:
            data = _load(path)
            findings += len(data.get("findings") or [])
            active += int(data.get("indicators_active", 0) or 0)
            total += int(data.get("indicators_total", 0) or 0)
            if not data.get("fully_current", False):
                current = False
            note = str(data.get("coverage_note", "") or "")
            if note and note not in reasons:
                reasons.append(note)
        if not total:
            # A report with no indicators in it is not a check that passed.
            ledger.entries.append(_entry(
                "ioc", STATUS_FAILED, findings=findings, checked=0, total=0,
                reason="an indicator report was present but carried no "
                       "indicators, so nothing was actually looked for"))
        elif not active:
            # Every indicator had expired. The scan ran, and the report says
            # what those indicators would once have flagged -- but nothing the
            # pack still stands behind was looked for. PARTIAL would claim the
            # class was covered in part; it was not covered at all.
            ledger.entries.append(_entry(
                "ioc", STATUS_FAILED, findings=findings, checked=0,
                total=total,
                reason="every indicator in the supplied pack(s) has expired, "
                       "so nothing the pack still vouches for was looked "
                       "for"))
        else:
            ledger.entries.append(_entry(
                "ioc", STATUS_ASSESSED if current else STATUS_PARTIAL,
                findings=findings, checked=active, total=total,
                reason="; ".join(reasons[:3])))
    else:
        status = _stage_status(manifest, STAGE_NAMES["ioc"])
        if status == "failed":
            ledger.entries.append(_entry(
                "ioc", STATUS_FAILED,
                reason=_stage_error(manifest, STAGE_NAMES["ioc"])
                or "the stage did not complete"))
        else:
            ledger.entries.append(_entry(
                "ioc", STATUS_NOT_ASSESSED,
                reason="no indicator pack was supplied, so markers left by a "
                       "known tool were not looked for"))

    # ---- classes this tool cannot assess at all --------------------------
    evidence = dict(evidence or {})

    # An imported scanner report is evidence for the class it covers. The
    # operator's own evidence file wins where both exist: a hand-written row
    # may describe a full assessment, and a scan importer should not be able
    # to overwrite it with something narrower.
    for path in webimport_files:
        data = _load(path)
        key = str(data.get("ledger_class", "") or "web_app")
        if key not in CLASS_BY_KEY or key in evidence:
            continue
        try:
            evidence[key] = evidence_from_import(data, source=str(path))
        except EvidenceError:
            # An import with no attribution cannot move a row. It is not
            # fatal -- the findings still reach the report -- but the class
            # stays as it was rather than being credited to nobody.
            continue

    for spec in CLASSES:
        if spec.tier != TIER_EXTERNAL:
            continue
        attribution = evidence.get(spec.key)
        if attribution is None:
            ledger.entries.append(_entry(
                spec.key, STATUS_NOT_ASSESSED, reason=EXTERNAL_REASON))
            continue
        # ELSEWHERE, never ASSESSED. The work was somebody else's, the
        # finding count is theirs, and this tool has not seen their report.
        ledger.entries.append(_entry(
            spec.key, STATUS_ELSEWHERE,
            findings=attribution["findings"] or 0,
            reason=evidence_reason(attribution),
            evidence=dict(attribution)))

    # ---- external work recorded against a class we scan ourselves --------
    #
    # Rule 3: it does not change the status. A dependency scan that FAILED
    # stays FAILED, because otherwise the first use of this feature would be
    # to paper over a broken stage -- and "a failed stage is never a clean
    # stage" would have a documented bypass. The attribution is attached
    # beside the scan's own verdict instead, so the reader sees both.
    for entry in ledger.entries:
        attribution = evidence.get(entry.key)
        if attribution is None or entry.tier == TIER_EXTERNAL:
            continue
        entry.evidence = dict(attribution)
        beside = (f"Also assessed outside ColdLight: "
                  f"{evidence_reason(attribution)}")
        entry.reason = f"{entry.reason} {beside}".strip()

    return ledger


def build_from_run(run_result, out_dir: str | Path,
                   evidence: dict[str, dict] | None = None) -> Ledger:
    """Convenience wrapper for the orchestrator: the artifacts are on disk by
    the time this is called, so the directory is the single source of truth."""
    return build_ledger(out_dir)


# ---------------------------------------------------------------------------
# The time axis: this ledger against an earlier one
# ---------------------------------------------------------------------------
#
# `--require-complete` asks one question: is this run complete? It cannot ask
# the one that catches rot -- is this run WEAKER THAN THE LAST ONE? A class
# that falls from ASSESSED to PARTIAL because someone added a pnpm-lock.yaml,
# narrowed a scope file or let a credential expire reads as an ordinary
# PARTIAL row to every reader who did not memorise last month's report. The
# single-run ledger is honest about itself and cannot be honest about the run
# before it.
#
# Deliberately NOT about findings. Whether a new CVE appeared is
# `coldlight baseline`'s question and it already answers it. This compares
# only what was LOOKED AT. Two surfaces answering the same question by
# different means is how a report ends up contradicting itself.

CHANGE_DEGRADED = "degraded"
CHANGE_IMPROVED = "improved"
CHANGE_UNCOMPARABLE = "uncomparable"

# The `tool` field every ledger carries. Checked rather than trusted; see
# load_ledger.
LEDGER_TOOL = "coldlight assurance"

# Shares are compared with an epsilon that exists only to stop float
# representation noise (1/2 against 2/4) reading as movement. It is NOT a
# "small enough to ignore" threshold: one component nobody can look up any
# more is one component of new unknown, whether the denominator is twenty or
# twenty thousand. Deciding which unknowns are too small to mention is the
# reasoning this ledger exists to refuse.
_SHARE_EPSILON = 1e-9


@dataclass(frozen=True)
class ClassChange:
    """One check class's movement between two ledgers."""
    key: str
    label: str
    kind: str
    before: str
    after: str
    detail: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class LedgerComparison:
    """What moved between an earlier ledger and this one.

    `compared` is the number of classes that actually had a comparable
    counterpart, and every rendering of this quotes it. "No regressions" over
    an unstated denominator is the shape of claim this whole module exists to
    refuse, and a comparison is not exempt from its own rule.
    """
    previous_path: str = ""
    previous_generated: str = ""
    previous_source: str = ""
    compared: int = 0
    changes: list[ClassChange] = field(default_factory=list)

    def _of_kind(self, kind: str) -> list[ClassChange]:
        return [c for c in self.changes if c.kind == kind]

    @property
    def degraded(self) -> list[ClassChange]:
        return self._of_kind(CHANGE_DEGRADED)

    @property
    def improved(self) -> list[ClassChange]:
        return self._of_kind(CHANGE_IMPROVED)

    @property
    def uncomparable(self) -> list[ClassChange]:
        return self._of_kind(CHANGE_UNCOMPARABLE)

    def to_dict(self) -> dict:
        return {
            "previous_path": self.previous_path,
            "previous_generated": self.previous_generated,
            "previous_source": self.previous_source,
            "classes_compared": self.compared,
            "degraded": [c.to_dict() for c in self.degraded],
            "improved": [c.to_dict() for c in self.improved],
            "uncomparable": [c.to_dict() for c in self.uncomparable],
        }


def load_ledger(path: str | Path) -> dict:
    """Read a ledger this tool wrote earlier, and refuse anything else.

    Validated on the `tool` field rather than trusted, because the failure
    this guards is quiet: a deps.json or a run.json passed here by mistake
    parses as JSON, yields no classes to compare, and would let the
    comparison report no regressions about a file that never held a ledger.
    A comparison that compared nothing must never read as a pass.
    """
    data = _load(Path(path))
    found = data.get("tool")
    if found != LEDGER_TOOL:
        raise AssuranceError(
            f"{path}: not an assurance ledger -- its \"tool\" field says "
            f"{found!r}, expected {LEDGER_TOOL!r}. Write one with "
            f"`coldlight assurance --json LEDGER.json`.")
    if not isinstance(data.get("entries"), list):
        raise AssuranceError(
            f"{path}: an assurance ledger, but it carries no \"entries\" "
            f"list to compare against.")
    return data


def _share(checked, total) -> float | None:
    """checked/total, or None when the pair cannot carry a share.

    bool is an int in Python and `True/2` would be a share of 0.5, so the
    type test excludes it rather than trusting the file's shape.
    """
    if isinstance(checked, bool) or isinstance(total, bool):
        return None
    if not isinstance(checked, int) or not isinstance(total, int):
        return None
    if total <= 0 or checked < 0:
        return None
    return checked / total


def compare_ledgers(current: Ledger, previous: dict,
                    previous_path: str = "") -> LedgerComparison:
    """Compare this ledger against one written earlier.

    Degradation is two different things, kept apart because they read
    differently to the person holding the report:

      * a status that fell -- ASSESSED to PARTIAL, PARTIAL to NOT ASSESSED;
      * a status that held while the SHARE of units checked fell. PARTIAL at
        12/20 and PARTIAL at 12/30 are the same row and the same work
        covering less of a bigger surface.

    The share is compared rather than the raw checked count, because the raw
    count moves for innocent reasons in both directions: dropping five
    dependencies lowers it, and a repository that doubled in size raises it
    while coverage halves. The share is the only form of the question that
    the surface changing size underneath it does not confound.
    """
    comparison = LedgerComparison(
        previous_path=str(previous_path),
        previous_generated=str(previous.get("generated") or ""),
        previous_source=str(previous.get("source") or ""))

    before: dict[str, dict] = {}
    for item in previous.get("entries") or []:
        if isinstance(item, dict) and item.get("key"):
            before[str(item["key"])] = item

    for entry in current.entries:
        old = before.get(entry.key)
        if old is None:
            # Present now, absent then: two tool versions with different
            # class lists. Reported rather than skipped, so a class that
            # appeared cannot pass for one that was compared and held.
            comparison.changes.append(ClassChange(
                key=entry.key, label=entry.label, kind=CHANGE_UNCOMPARABLE,
                before="", after=entry.status,
                detail="absent from the earlier ledger"))
            continue

        was = str(old.get("status") or "")
        if was not in _STATUS_RANK:
            comparison.changes.append(ClassChange(
                key=entry.key, label=entry.label, kind=CHANGE_UNCOMPARABLE,
                before=was, after=entry.status,
                detail=f"the earlier ledger's status {was!r} is not one this "
                       f"version recognises"))
            continue

        comparison.compared += 1
        then_rank, now_rank = _STATUS_RANK[was], _STATUS_RANK[entry.status]
        if now_rank != then_rank:
            comparison.changes.append(ClassChange(
                key=entry.key, label=entry.label,
                kind=(CHANGE_DEGRADED if now_rank < then_rank
                      else CHANGE_IMPROVED),
                before=was, after=entry.status,
                detail=f"status {'fell' if now_rank < then_rank else 'rose'} "
                       f"from {was} to {entry.status}"))
            continue

        # Status held. Did the share of units checked move under it?
        then_share = _share(old.get("checked"), old.get("total"))
        now_share = _share(entry.checked, entry.total)
        if then_share is None or now_share is None:
            continue
        if abs(now_share - then_share) <= _SHARE_EPSILON:
            continue
        fell = now_share < then_share
        comparison.changes.append(ClassChange(
            key=entry.key, label=entry.label,
            kind=CHANGE_DEGRADED if fell else CHANGE_IMPROVED,
            before=was, after=entry.status,
            detail=f"coverage {'fell' if fell else 'rose'} from "
                   f"{old.get('checked')}/{old.get('total')} to "
                   f"{entry.checked}/{entry.total} "
                   f"({100 * then_share:.0f}% to {100 * now_share:.0f}%)"))

    # The other direction: a class the earlier ledger had and this version
    # has no row for. Walking only current.entries left this to fall out with
    # no else -- the same shape as the bug this module's last fix was about.
    # It is the more dangerous of the two, because such a row does not go
    # red: the table simply gets shorter, and two reports read side by side
    # show nothing at all.
    live = {e.key for e in current.entries}
    for key, old in before.items():
        if key in live:
            continue
        comparison.changes.append(ClassChange(
            key=key, label=str(old.get("label") or key),
            kind=CHANGE_UNCOMPARABLE, before=str(old.get("status") or ""),
            after="",
            detail="the earlier ledger carried this class and this version "
                   "has no row for it at all"))

    if not comparison.compared:
        raise AssuranceError(
            f"{previous_path or 'the earlier ledger'}: not one check class "
            f"could be compared against it. Reporting no regressions from "
            f"that would be a false pass.")
    return comparison


def _comparison_lines(comparison: LedgerComparison) -> list[str]:
    """The comparison as text, shared by both renderings.

    One writer, for the reason the dependency and SBOM rows now share one
    coverage reader: the same verdict rendered twice drifts, and the half
    that drifts is whichever one nobody reads in CI.
    """
    out: list[str] = []
    when = comparison.previous_generated or "undated"
    where = comparison.previous_path or "an earlier ledger"
    out.append(f"Compared against {where} ({when}): "
               f"{comparison.compared} class(es).")
    if comparison.degraded:
        out.append("")
        out.append(f"!! {len(comparison.degraded)} class(es) are WEAKER than "
                   f"they were. Less is known now than was known then:")
        for change in comparison.degraded:
            out.append(f"   - {change.label}: {change.detail}")
    else:
        out.append(f"No class is weaker than it was, across the "
                   f"{comparison.compared} compared.")
    if comparison.improved:
        out.append("")
        out.append("Stronger than before:")
        for change in comparison.improved:
            out.append(f"   - {change.label}: {change.detail}")
    if comparison.uncomparable:
        out.append("")
        out.append(f"{len(comparison.uncomparable)} class(es) could not be "
                   f"compared at all, and are neither held nor improved:")
        for change in comparison.uncomparable:
            out.append(f"   - {change.label}: {change.detail}")
    return out


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------

# A class absent from an older ledger. NOT the same as NOT ASSESSED: the
# ledger of the day simply had no such class, so nobody could have looked.
# Rendering the two alike would invent a gap in the past and show today's
# new class as a recovery from a failure that never happened.
TREND_ABSENT = "--"


@dataclass(frozen=True)
class TrendPoint:
    """One ledger in a series."""
    label: str
    generated: str
    source: str


@dataclass
class Trend:
    """How each class's status moved across several ledgers."""
    points: list[TrendPoint] = field(default_factory=list)
    # class key -> one status (or TREND_ABSENT) per point, in order
    rows: dict[str, list[str]] = field(default_factory=dict)
    labels: dict[str, str] = field(default_factory=dict)

    @property
    def span(self) -> int:
        return len(self.points)

    def _moved(self, direction: int) -> list[tuple[str, str, str]]:
        """(key, first known status, last status) where the rank moved."""
        out = []
        for key, statuses in self.rows.items():
            known = [st for st in statuses if st != TREND_ABSENT]
            if not known:
                # A class absent from every ledger in the series, which
                # happens while a series spans a version that did not have
                # it. Guarded because known[0] below would raise.
                #
                # One known status needs no guard: first IS last, so the
                # delta is zero and neither direction fires.
                continue
            first, last = known[0], known[-1]
            delta = _STATUS_RANK[last] - _STATUS_RANK[first]
            if (delta > 0) if direction > 0 else (delta < 0):
                out.append((key, first, last))
        return sorted(out)

    @property
    def improved(self) -> list[tuple[str, str, str]]:
        return self._moved(1)

    @property
    def degraded(self) -> list[tuple[str, str, str]]:
        return self._moved(-1)

    @property
    def arrived(self) -> list[str]:
        """Classes the earliest ledger did not have at all."""
        return sorted(key for key, statuses in self.rows.items()
                      if statuses[0] == TREND_ABSENT
                      and statuses[-1] != TREND_ABSENT)

    def to_dict(self) -> dict:
        return {
            "points": [asdict(p) for p in self.points],
            "rows": {k: list(v) for k, v in self.rows.items()},
            "span": self.span,
            "improved": [{"class": k, "from": a, "to": b}
                         for k, a, b in self.improved],
            "degraded": [{"class": k, "from": a, "to": b}
                         for k, a, b in self.degraded],
            "classes_added_since_the_first": self.arrived,
        }


def build_trend(current: Ledger, earlier: list[tuple[str, dict]]) -> Trend:
    """Order several ledgers by when they were written and track each class.

    `earlier` is [(path, ledger dict)]; `current` is appended as the last
    point. Ordering is by each ledger's own `generated` stamp rather than by
    argument order, because a trend whose x-axis is argv is not a trend.
    """
    series: list[tuple[str, str, dict]] = []
    for source, data in earlier:
        series.append((str(data.get("generated", "") or ""), source, data))

    stamps = [stamp for stamp, _src, _d in series]
    duplicates = {stamp for stamp in stamps
                  if stamp and stamps.count(stamp) > 1}
    if duplicates:
        raise AssuranceError(
            f"two or more ledgers share the timestamp "
            f"{sorted(duplicates)[0]!r}, so which came first would depend on "
            f"the order they were typed. Pass them in separate runs, or "
            f"regenerate one.")
    missing = [src for stamp, src, _d in series if not stamp]
    if missing:
        raise AssuranceError(
            f"{missing[0]}: carries no \"generated\" timestamp, so it cannot "
            f"be placed in a series.")

    series.sort(key=lambda item: item[0])

    trend = Trend()
    statuses_by_point: list[dict[str, str]] = []
    for stamp, source, data in series:
        trend.points.append(TrendPoint(label=stamp[:10], generated=stamp,
                                       source=source))
        statuses_by_point.append({
            str(e.get("key", "")): str(e.get("status", ""))
            for e in data.get("entries", []) or []
            if isinstance(e, dict)
        })
    trend.points.append(TrendPoint(label="now", generated=current.generated,
                                   source=current.source or "this run"))
    statuses_by_point.append({e.key: e.status for e in current.entries})

    for spec in CLASSES:
        trend.labels[spec.key] = spec.label
        trend.rows[spec.key] = [
            point.get(spec.key, TREND_ABSENT) for point in statuses_by_point
        ]
    return trend


def text_trend(trend: Trend) -> str:
    """The trend as a table, with its denominator stated."""
    out: list[str] = []
    out.append("")
    out.append("=" * 72)
    out.append(f"COVERAGE OVER TIME — {trend.span} ledger(s)")
    out.append("=" * 72)
    out.append("")
    if trend.span < 3:
        out.append(f"Only {trend.span} point(s). This is a comparison, not a "
                   f"trend; a direction needs more than two.")
        out.append("")

    # Wide enough for the longest status, not just the longest column
    # heading. At ten characters NOT ASSESSED printed as "NOT ASSESS", and a
    # truncated status in the one table somebody reads is worse than a wide
    # table: "NOT ASSESS" can be read as a different word.
    width = max(len(st) for st in _STATUS_RANK)
    width = max(width, *(len(p.label) for p in trend.points))
    header = "  " + f"{'class':<30}" + "".join(
        f" {p.label:>{width}}" for p in trend.points)
    out.append(header)
    out.append("  " + "-" * 30 + "".join(
        " " + "-" * width for _ in trend.points))

    for key, statuses in trend.rows.items():
        label = trend.labels[key][:30]
        cells = "".join(f" {st:>{width}}" for st in statuses)
        out.append(f"  {label:<30}{cells}")

    out.append("")
    out.append(f"'{TREND_ABSENT}' means that ledger had no such class — the "
               f"version that wrote it could not assess this at all. That is "
               f"not the same as nobody looking.")

    if trend.arrived:
        out.append("")
        out.append("Classes added since the earliest ledger "
                   "(so their history starts later):")
        for key in trend.arrived:
            out.append(f"   - {trend.labels[key]}")

    if trend.improved:
        out.append("")
        out.append("Improved:")
        for key, was, now in trend.improved:
            out.append(f"   - {trend.labels[key]}: {was} -> {now}")

    if trend.degraded:
        out.append("")
        out.append("DEGRADED:")
        for key, was, now in trend.degraded:
            out.append(f"   - {trend.labels[key]}: {was} -> {now}")
    elif trend.span >= 2:
        out.append("")
        out.append("No class is worse than it was in the earliest ledger "
                   "compared.")

    return "\n".join(out)


def text_ledger(ledger: Ledger,
                comparison: LedgerComparison | None = None) -> str:
    out: list[str] = []
    out.append("=" * 72)
    out.append("ASSURANCE LEDGER — what was assessed, and what nobody looked at")
    out.append("=" * 72)
    out.append("")
    out.append(f"  {'class':<36} {'status':<13} {'findings':>8}  checked")
    out.append(f"  {'-' * 36} {'-' * 13} {'-' * 8}  {'-' * 12}")

    for entry in ledger.covered:
        findings = str(entry.findings) if entry.examined else "-"
        out.append(f"  {entry.label[:36]:<36} {entry.status:<13} "
                   f"{findings:>8}  {entry.ratio}")

    out.append("")
    out.append("  Not covered by this tool (separate assessment required):")
    for entry in ledger.external:
        if entry.status == STATUS_ELSEWHERE:
            # Named with its assessor right here, so the one line somebody
            # skims cannot be read as "ColdLight covered this".
            who = (entry.evidence or {}).get("assessor", "another assessor")
            out.append(f"    {entry.label} — assessed by {who} "
                       f"(ELSEWHERE, see below)")
        else:
            out.append(f"    {entry.label}")

    out.append("")
    checked, total = ledger.unit_coverage()
    recorded = [e for e in ledger.external
                if e.status == STATUS_ELSEWHERE]
    headline = (f"Examined {ledger.examined_classes} of "
                f"{len(ledger.covered)} class(es) in this tool's scope; "
                f"{len(ledger.external)} further class(es) are outside it "
                f"entirely")
    if recorded:
        kinds = []
        if ledger.asserted:
            kinds.append(f"{len(ledger.asserted)} on the operator's word")
        if ledger.imported:
            kinds.append(f"{len(ledger.imported)} read from another tool's "
                         f"own report")
        headline += (f", {len(recorded)} of which were assessed elsewhere "
                     f"({'; '.join(kinds)})")
    out.append(headline + ".")
    if total:
        # Deliberately NOT presented as an overall coverage percentage. The
        # denominator here is only the classes that actually ran, so a bare
        # "100%" beside a 3-of-7 assessment would be exactly the kind of
        # false reassurance this ledger exists to prevent.
        out.append(f"Within those examined classes: {checked} of {total} "
                   f"unit(s) checked.")
    out.append(f"Findings: {ledger.total_findings} — this count reflects ONLY "
               f"the classes marked ASSESSED or PARTIAL above.")
    if ledger.elsewhere_findings:
        # Reported separately and never added in. Folding somebody else's
        # findings into that total would change what the sentence above
        # means without changing a word of it.
        out.append(f"A further {ledger.elsewhere_findings} finding(s) were "
                   f"reported by other assessors; they are NOT in the count "
                   f"above, which covers only what ColdLight examined.")

    unexamined = [e for e in ledger.covered if not e.examined]
    if unexamined:
        out.append("")
        out.append(f"!! {len(unexamined)} class(es) in scope were NOT examined. "
                   f"This is not a clean result for them:")
        for entry in unexamined:
            marker = "FAILED" if entry.status == STATUS_FAILED else "not assessed"
            out.append(f"   - {entry.label} ({marker}): {entry.reason}")

    partial = [e for e in ledger.entries if e.status == STATUS_PARTIAL]
    if partial:
        out.append("")
        out.append("Partial coverage:")
        for entry in partial:
            out.append(f"   - {entry.label}: {entry.reason}")

    if ledger.elsewhere:
        out.append("")
        out.append("Assessed elsewhere — recorded, NOT verified by ColdLight:")
        for entry in ledger.elsewhere:
            out.append(f"   - {entry.label}: {entry.reason}")

    notes = [e for e in ledger.covered if e.note and e.examined]
    if notes:
        out.append("")
        out.append("Limits of what was examined:")
        for entry in notes:
            out.append(f"   - {entry.label}: {entry.note}")

    if comparison is not None:
        out.append("")
        out.append("-" * 72)
        out.extend(_comparison_lines(comparison))

    return "\n".join(out)


def markdown_ledger(ledger: Ledger,
                    comparison: LedgerComparison | None = None) -> str:
    out: list[str] = []
    out.append("## Assurance ledger")
    out.append("")
    out.append("What this assessment examined, and what it did not. A class "
               "marked *not assessed* is **unknown**, not clean.")
    out.append("")
    out.append("| Check class | Status | Findings | Checked |")
    out.append("|-------------|--------|----------|---------|")
    for entry in ledger.covered:
        findings = str(entry.findings) if entry.examined else "—"
        out.append(f"| {entry.label} | **{entry.status}** | {findings} "
                   f"| {entry.ratio} |")
    out.append("")

    recorded = [e for e in ledger.external if e.status == STATUS_ELSEWHERE]
    if recorded:
        # In the client report this table is the coverage statement, so the
        # attribution and the caveat travel with the row rather than sitting
        # in a footnote somebody may not reach.
        out.append("### Assessed outside ColdLight")
        out.append("")
        out.append("Recorded from the engagement's evidence file. ColdLight "
                   "has **not** seen these reports and cannot confirm what "
                   "they covered.")
        out.append("")
        out.append("| Check class | Assessed by | Reference | Date "
                   "| Findings |")
        out.append("|-------------|-------------|-----------|------"
                   "|----------|")
        for entry in recorded:
            ev = entry.evidence or {}
            count = ev.get("findings")
            out.append(f"| {entry.label} | {ev.get('assessor', '—')} "
                       f"| {ev.get('reference', '—')} "
                       f"| {ev.get('date', '—')} "
                       f"| {'—' if count is None else count} |")
            if ev.get("stale"):
                out.append(f"| | *{ev['age_days']} days old — past "
                           f"coverage, not current* | | | |")
        out.append("")

    checked, total = ledger.unit_coverage()
    headline = (f"**Examined {ledger.examined_classes} of "
                f"{len(ledger.covered)} class(es)** in this tool's scope; "
                f"{len(ledger.external)} further class(es) are outside it "
                f"entirely")
    if recorded:
        kinds = []
        if ledger.asserted:
            kinds.append(f"{len(ledger.asserted)} on the operator's word")
        if ledger.imported:
            kinds.append(f"{len(ledger.imported)} read from another tool's "
                         f"own report")
        headline += (f", {len(recorded)} of which were assessed elsewhere "
                     f"({'; '.join(kinds)})")
    out.append(headline + ".")
    if ledger.elsewhere_findings:
        out.append("")
        out.append(f"A further **{ledger.elsewhere_findings} finding(s)** "
                   f"were reported by other assessors. They are **not** "
                   f"counted among this assessment's findings, which cover "
                   f"only what ColdLight examined.")
    if total:
        out.append("")
        out.append(f"Within those examined classes: {checked} of {total} "
                   f"unit(s) checked. This is **not** an overall coverage "
                   f"figure — the denominator counts only what was examined.")
    out.append("")

    if comparison is not None:
        out.append("### Against the last assessment")
        out.append("")
        for line in _comparison_lines(comparison):
            if line.startswith("   - "):
                out.append(f"- {line[5:]}")
            elif line.startswith("!! "):
                out.append(f"**{line[3:]}**")
            else:
                out.append(line)
        out.append("")

    unexamined = [e for e in ledger.covered if not e.examined]
    if unexamined:
        out.append("### Not examined")
        out.append("")
        for entry in unexamined:
            marker = ("**FAILED**" if entry.status == STATUS_FAILED
                      else "not assessed")
            out.append(f"- **{entry.label}** — {marker}: {entry.reason}")
        out.append("")

    partial = [e for e in ledger.entries if e.status == STATUS_PARTIAL]
    if partial:
        out.append("### Partial coverage")
        out.append("")
        for entry in partial:
            out.append(f"- **{entry.label}** — {entry.reason}")
        out.append("")

    out.append("### Outside this assessment entirely")
    out.append("")
    out.append("These require a separate engagement and were **not** examined:")
    out.append("")
    for entry in ledger.external:
        out.append(f"- {entry.label}")
    out.append("")
    return "\n".join(out)
