"""SARIF 2.1.0 output, so findings reach the tools people already read.

A scan nobody looks at has found nothing. SARIF is how a security tool gets
into GitHub's Security tab and onto the pull request that introduced the
problem, annotated at the line, and that is worth more adoption than any
amount of prose in a README.

The whole module is a translation layer. Nothing here decides anything: the
findings, their severities and their remediations all arrive already made.

----------------------------------------------------------------------------
THE PART THAT IS NOT A TRANSLATION
----------------------------------------------------------------------------

SARIF carries findings. It has no field for what was not examined, and that
is this project's whole argument -- so uploading findings alone would hand a
consumer a clean Security tab for a scan that read one of two lockfiles.

Two things prevent that:

  * Coverage notes travel as `invocations[0].toolExecutionNotifications`,
    which every conformant viewer surfaces. An unparsed manifest, an
    unmappable SBOM component, a surface no pack covered -- each is a
    notification, so "nobody read this" arrives with the findings instead of
    being dropped on the way.

  * `exitCodeDescription` and `executionSuccessful` state plainly when the
    scan did not finish. A SARIF upload from a failed scan that claimed
    success would be the worst artifact this project could produce: a green
    tab asserting an assessment that did not happen.

SEVERITY PROVENANCE SURVIVES TOO. Every finding in this framework records
where its severity came from -- a NIST base score, a database curator, a
pack author, or ColdLight's own rule table -- and the report prints the split
rather than one total. SARIF has no field for it, so each result carries
`properties.severitySource`, and the rule's own tags carry it as well. A
`security-severity` of 9.0 that came from our rule table and one that came
from NVD must not be indistinguishable once they are in somebody's dashboard.
"""
from __future__ import annotations

SARIF_VERSION = "2.1.0"
SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI = "https://github.com/Wh1teHatUn1c0rn/ColdLight_Framework"

# SARIF has four levels and this framework has five severities, so two of
# ours share one. The mapping is deliberately not "info -> none": `none`
# tells a viewer the result is not a problem at all, and an INFO finding here
# is usually something that could not be determined, which is the one thing
# that must not disappear.
LEVELS = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}

# GitHub code scanning sorts and filters on `security-severity`, a CVSS-like
# number, and ignores `level` for that purpose. Without it every finding
# lands in one undifferentiated pile.
#
# These are floors for the band, used only when the finding carries no
# measured score of its own. A real CVSS always wins: inventing 9.0 for a
# finding NVD scored 9.8 would be replacing a measurement with a guess.
SECURITY_SEVERITY = {
    "CRITICAL": "9.0",
    "HIGH": "7.0",
    "MEDIUM": "5.0",
    "LOW": "3.0",
    "INFO": "1.0",
}


def _text(value) -> str:
    return "" if value is None else str(value)


def _severity(finding) -> str:
    return _text(getattr(finding, "severity", "")).upper() or "INFO"


def _rule_id(finding) -> str:
    """The stable identifier a viewer groups by.

    Order matters. A code rule has `rule_id`; a vulnerability has an
    `identifier` (CVE-...); an indicator has `indicator_id`. Falling through
    to the title would group two unrelated findings that happen to be
    phrased alike, and split one rule across every wording it ever had.
    """
    for attribute in ("rule_id", "identifier", "indicator_id"):
        value = _text(getattr(finding, attribute, ""))
        if value:
            return value
    return _text(getattr(finding, "title", "")) or "coldlight"


def _message(finding) -> str:
    for attribute in ("title", "summary"):
        value = _text(getattr(finding, attribute, ""))
        if value:
            break
    else:
        value = _rule_id(finding)

    package = _text(getattr(finding, "package", ""))
    installed = _text(getattr(finding, "installed_version", ""))
    if package:
        value = f"{value} — {package} {installed}".rstrip()
    fixed = getattr(finding, "fixed_versions", None)
    if fixed:
        value = f"{value}. Fixed in {', '.join(str(f) for f in fixed)}"
    return value


def _location(finding) -> dict | None:
    """A physical location, when the finding has one.

    `None` rather than a placeholder when it does not. SARIF treats a result
    with no location as a project-level finding, which is exactly what a
    vulnerable transitive dependency is; pointing it at line 1 of a file it
    was not found on would put a marker on innocent code.
    """
    path = _text(getattr(finding, "file", "")) or \
        _text(getattr(finding, "location", ""))
    if not path:
        return None
    artifact = {"uri": path.replace("\\", "/")}
    physical: dict = {"artifactLocation": artifact}
    line = getattr(finding, "line", None)
    if isinstance(line, int) and line > 0:
        physical["region"] = {"startLine": line}
    return {"physicalLocation": physical}


def _tags(finding) -> list[str]:
    tags = ["security"]
    cwe = _text(getattr(finding, "cwe", ""))
    if cwe:
        tags.append(f"CWE-{cwe}" if cwe.isdigit() else cwe)
    owasp = _text(getattr(finding, "owasp", ""))
    if owasp:
        tags.append(owasp)
    atlas = _text(getattr(finding, "atlas", ""))
    if atlas:
        tags.append(atlas)
    if getattr(finding, "kev", False):
        tags.append("known-exploited")
    source = _text(getattr(finding, "severity_source", ""))
    if source:
        # Carried as a tag as well as a property, because a tag is the part
        # a viewer shows without being asked.
        tags.append(f"severity-source/{source}")
    return tags


def _security_severity(finding) -> str:
    """A measured score where one exists, the band's floor otherwise."""
    score = getattr(finding, "cvss_score", None)
    try:
        if score is not None and float(score) > 0:
            return f"{float(score):.1f}"
    except (TypeError, ValueError):
        pass
    return SECURITY_SEVERITY.get(_severity(finding), "1.0")


def _rule(finding) -> dict:
    rule_id = _rule_id(finding)
    title = _text(getattr(finding, "title", "")) or rule_id
    detail = (_text(getattr(finding, "summary", ""))
              or _text(getattr(finding, "details", ""))
              or _text(getattr(finding, "cwe_name", ""))
              or title)
    rule: dict = {
        "id": rule_id,
        "name": rule_id,
        "shortDescription": {"text": title},
        "fullDescription": {"text": detail},
        "defaultConfiguration": {"level": LEVELS.get(_severity(finding),
                                                     "note")},
        "properties": {
            "tags": _tags(finding),
            "security-severity": _security_severity(finding),
        },
    }
    remediation = _text(getattr(finding, "remediation", ""))
    if remediation:
        rule["help"] = {"text": remediation}
    return rule


def _fingerprint(source: str, finding, *, root=None, domain="") -> str:
    """The baseline fingerprint, so a viewer can follow one finding.

    Without `partialFingerprints`, GitHub re-keys results on file and line
    and reports every finding below an edit as newly introduced. The
    fingerprints already exist for exactly this reason -- they deliberately
    exclude the line number -- so the same identity is reused rather than a
    second one invented.
    """
    try:
        import coldlight_baseline as bl

        return bl.fingerprint_for(source, finding, root=root, domain=domain)
    except Exception:  # noqa: BLE001 - a missing fingerprint is not fatal
        return ""


def sarif_report(findings, *, source: str = "code", tool_version: str = "",
                 notes=(), root=None, domain: str = "",
                 successful: bool = True,
                 exit_description: str = "") -> dict:
    """One SARIF 2.1.0 run for a list of findings.

    `notes` is the coverage statement -- unparsed manifests, unmappable
    components, surfaces nobody covered. It is not decoration: without it an
    upload says "here is what we found" and lets a reader infer "and we
    looked everywhere", which is the inference this framework exists to
    refuse.
    """
    rules: list[dict] = []
    rule_index: dict[str, int] = {}
    results: list[dict] = []

    for finding in findings:
        rule_id = _rule_id(finding)
        if rule_id not in rule_index:
            rule_index[rule_id] = len(rules)
            rules.append(_rule(finding))

        result: dict = {
            "ruleId": rule_id,
            "ruleIndex": rule_index[rule_id],
            "level": LEVELS.get(_severity(finding), "note"),
            "message": {"text": _message(finding)},
            "properties": {
                "severity": _severity(finding),
                "severitySource": _text(
                    getattr(finding, "severity_source", "")),
            },
        }
        location = _location(finding)
        # SARIF wants the key absent rather than an empty list: an empty
        # `locations` is a result that claims a location and has none.
        if location is not None:
            result["locations"] = [location]
        fingerprint = _fingerprint(source, finding, root=root, domain=domain)
        if fingerprint:
            result["partialFingerprints"] = {"coldlight/v1": fingerprint}
        snippet = _text(getattr(finding, "snippet", ""))
        if snippet:
            result["properties"]["snippet"] = snippet
        results.append(result)

    invocation: dict = {"executionSuccessful": bool(successful)}
    if exit_description:
        invocation["exitCodeDescription"] = exit_description
    notifications = [
        {"level": "note", "message": {"text": _text(note)}}
        for note in notes if _text(note)
    ]
    if notifications:
        invocation["toolExecutionNotifications"] = notifications

    return {
        "$schema": SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {"driver": {
                "name": "ColdLight",
                "version": tool_version or "unknown",
                "informationUri": INFORMATION_URI,
                "rules": rules,
            }},
            "invocations": [invocation],
            "results": results,
        }],
    }
