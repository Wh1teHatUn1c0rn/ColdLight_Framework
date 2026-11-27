"""Tests for coldlight_sarif and the GitHub Action.

SARIF is the format other people's tools read, so the risks here are not
crashes. They are a result that lands on innocent code because a finding with
no location was given one, a severity that arrives in a dashboard with no
record of whether anyone measured it, and -- the one that matters most -- an
upload that carries the findings and drops the statement about what nobody
read, leaving a clean Security tab standing for a partial scan.
"""

import json
import subprocess
import sys
from pathlib import Path

import pytest

import coldlight
import coldlight_sarif as sf

ROOT = Path(__file__).resolve().parent.parent


class Code:
    """A code finding, duck-typed the way the real ones are shaped."""

    def __init__(self, rule_id="CMD-OS-SYSTEM", severity="HIGH", file="a.py",
                 line=29, title="Command injection sink", cwe="78",
                 remediation="Use a list argv.", severity_source="coldlight-rule",
                 snippet="os.system(cmd)"):
        self.rule_id = rule_id
        self.severity = severity
        self.file = file
        self.line = line
        self.title = title
        self.cwe = cwe
        self.remediation = remediation
        self.severity_source = severity_source
        self.snippet = snippet


class Vuln:
    """A dependency finding: no file, no line, and a measured score."""

    def __init__(self, identifier="CVE-2021-44228", severity="CRITICAL",
                 cvss_score=10.0, package="log4j-core",
                 installed_version="2.14.1", fixed_versions=("2.17.1",),
                 severity_source="nvd-cvss", kev=True):
        self.identifier = identifier
        self.severity = severity
        self.cvss_score = cvss_score
        self.package = package
        self.installed_version = installed_version
        self.fixed_versions = list(fixed_versions)
        self.severity_source = severity_source
        self.kev = kev
        self.summary = "Remote code injection in Log4j"
        self.ecosystem = "Maven"


# ---------------------------------------------------------------------------
# The envelope
# ---------------------------------------------------------------------------

def test_the_envelope_is_sarif_2_1_0():
    report = sf.sarif_report([Code()], tool_version="1.5.0")
    assert report["version"] == "2.1.0"
    assert report["$schema"].endswith("sarif-2.1.0.json")
    assert len(report["runs"]) == 1
    driver = report["runs"][0]["tool"]["driver"]
    assert driver["name"] == "ColdLight"
    assert driver["version"] == "1.5.0"


def test_one_rule_per_rule_id_however_many_findings():
    """A viewer groups by rule. Emitting a rule per finding would give
    twenty entries for one pattern found twenty times."""
    report = sf.sarif_report([Code(file="a.py"), Code(file="b.py"),
                              Code(rule_id="SQL-FSTRING")])
    rules = report["runs"][0]["tool"]["driver"]["rules"]
    assert [r["id"] for r in rules] == ["CMD-OS-SYSTEM", "SQL-FSTRING"]
    results = report["runs"][0]["results"]
    assert [r["ruleIndex"] for r in results] == [0, 0, 1]


@pytest.mark.parametrize("severity,level", [
    ("CRITICAL", "error"), ("HIGH", "error"), ("MEDIUM", "warning"),
    ("LOW", "note"), ("INFO", "note"),
])
def test_severity_maps_onto_a_sarif_level(severity, level):
    report = sf.sarif_report([Code(severity=severity)])
    assert report["runs"][0]["results"][0]["level"] == level


def test_info_is_a_note_and_never_none():
    """`none` tells a viewer the result is not a problem, and an INFO finding
    here is usually something that could not be determined -- the one thing
    that must not disappear."""
    assert sf.LEVELS["INFO"] == "note"
    assert "none" not in set(sf.LEVELS.values())


# ---------------------------------------------------------------------------
# Severity: the number, and where it came from
# ---------------------------------------------------------------------------

def test_a_measured_score_is_used_rather_than_the_band_floor():
    """GitHub sorts on security-severity. Replacing a NIST base score with
    our own band floor would substitute a guess for a measurement."""
    report = sf.sarif_report([Vuln(cvss_score=9.8)])
    rule = report["runs"][0]["tool"]["driver"]["rules"][0]
    assert rule["properties"]["security-severity"] == "9.8"


def test_an_unscored_finding_falls_back_to_its_band():
    report = sf.sarif_report([Code(severity="MEDIUM")])
    rule = report["runs"][0]["tool"]["driver"]["rules"][0]
    assert rule["properties"]["security-severity"] == "5.0"


def test_severity_provenance_survives_as_a_property_and_a_tag():
    """Every severity in this framework records its authority, and the report
    prints the split rather than one total. SARIF has no field for it, so a
    9.0 from our rule table and a 9.0 from NVD would otherwise be
    indistinguishable in somebody's dashboard."""
    report = sf.sarif_report([Code(severity_source="coldlight-rule"),
                              Vuln(severity_source="nvd-cvss")])
    run = report["runs"][0]
    assert run["results"][0]["properties"]["severitySource"] == "coldlight-rule"
    assert run["results"][1]["properties"]["severitySource"] == "nvd-cvss"
    tags = run["tool"]["driver"]["rules"][0]["properties"]["tags"]
    assert "severity-source/coldlight-rule" in tags


def test_a_known_exploited_finding_is_tagged():
    report = sf.sarif_report([Vuln(kev=True)])
    tags = report["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["tags"]
    assert "known-exploited" in tags


# ---------------------------------------------------------------------------
# Locations
# ---------------------------------------------------------------------------

def test_a_file_finding_carries_its_line():
    report = sf.sarif_report([Code(file="src/app.py", line=29)])
    location = report["runs"][0]["results"][0]["locations"][0]
    assert location["physicalLocation"]["artifactLocation"]["uri"] == "src/app.py"
    assert location["physicalLocation"]["region"]["startLine"] == 29


def test_a_finding_with_no_file_has_no_location_at_all():
    """SARIF reads a result with no location as project-level, which is what
    a vulnerable transitive dependency is. Pointing it at line 1 of some file
    would put a marker on innocent code, and an empty `locations` list is a
    result that claims a location and has none."""
    result = sf.sarif_report([Vuln()])["runs"][0]["results"][0]
    assert "locations" not in result


def test_a_windows_path_is_written_with_forward_slashes():
    """SARIF URIs are URIs. A backslash path does not resolve to a file in
    the repository, so the annotation lands nowhere."""
    report = sf.sarif_report([Code(file=r"src\\pkg\\app.py")])
    uri = (report["runs"][0]["results"][0]["locations"][0]
           ["physicalLocation"]["artifactLocation"]["uri"])
    assert "\\" not in uri
    assert uri.endswith("app.py")


def test_a_finding_with_no_line_still_gets_its_file():
    report = sf.sarif_report([Code(line=None)])
    physical = (report["runs"][0]["results"][0]["locations"][0]
                ["physicalLocation"])
    assert physical["artifactLocation"]["uri"] == "a.py"
    assert "region" not in physical


# ---------------------------------------------------------------------------
# Identity
# ---------------------------------------------------------------------------

def test_the_rule_id_prefers_a_real_identifier_over_the_title():
    """Falling through to the title would group two unrelated findings that
    happen to be phrased alike, and split one rule across every wording it
    ever had."""
    assert sf._rule_id(Code(rule_id="X-1")) == "X-1"
    assert sf._rule_id(Vuln(identifier="CVE-2024-1")) == "CVE-2024-1"


def test_fingerprints_come_from_the_baseline_module():
    """Without partialFingerprints GitHub re-keys results on file and line
    and reports every finding below an edit as newly introduced. The
    baseline fingerprints already exclude the line number for exactly that
    reason, so the same identity is reused rather than a second invented."""
    import coldlight_baseline as bl

    finding = Code(file="src/app.py", line=29)
    report = sf.sarif_report([finding], source="code")
    printed = report["runs"][0]["results"][0]["partialFingerprints"]
    assert printed["coldlight/v1"] == bl.fingerprint_for("code", finding)


def test_the_same_finding_keeps_its_fingerprint_when_lines_shift():
    moved = Code(file="src/app.py", line=29)
    later = Code(file="src/app.py", line=142)
    first = sf.sarif_report([moved])["runs"][0]["results"][0]
    second = sf.sarif_report([later])["runs"][0]["results"][0]
    assert first["partialFingerprints"] == second["partialFingerprints"]


# ---------------------------------------------------------------------------
# The coverage statement -- the part SARIF has no field for
# ---------------------------------------------------------------------------

def test_coverage_notes_become_tool_execution_notifications():
    """SARIF carries findings and nothing about what nobody read. Without
    these an upload says "here is what we found" and lets a reader infer
    "and we looked everywhere"."""
    report = sf.sarif_report([], notes=[
        "NOT READ: yarn.lock has no parser",
        "NOT CHECKED: 8 component(s) -- no exact version",
    ])
    invocation = report["runs"][0]["invocations"][0]
    texts = [n["message"]["text"]
             for n in invocation["toolExecutionNotifications"]]
    assert texts == ["NOT READ: yarn.lock has no parser",
                     "NOT CHECKED: 8 component(s) -- no exact version"]


def test_a_scan_that_did_not_assess_its_target_says_so():
    """A green Security tab asserting an assessment that did not happen is
    the worst artifact this project could produce."""
    report = sf.sarif_report([], successful=False,
                             exit_description="shallow clone; not assessed")
    invocation = report["runs"][0]["invocations"][0]
    assert invocation["executionSuccessful"] is False
    assert "not assessed" in invocation["exitCodeDescription"]


def test_a_successful_scan_with_nothing_to_say_carries_no_notifications():
    """An empty notification list would be noise in every viewer."""
    invocation = sf.sarif_report([Code()])["runs"][0]["invocations"][0]
    assert invocation["executionSuccessful"] is True
    assert "toolExecutionNotifications" not in invocation


def test_empty_notes_are_dropped_rather_than_emitted_blank():
    report = sf.sarif_report([], notes=["", None, "real"])
    notifications = (report["runs"][0]["invocations"][0]
                     ["toolExecutionNotifications"])
    assert [n["message"]["text"] for n in notifications] == ["real"]


# ---------------------------------------------------------------------------
# The CLI wiring
# ---------------------------------------------------------------------------

def _leaf_parsers():
    import argparse

    found = {}

    def walk(parser, prefix=()):
        subs = [a for a in parser._actions
                if isinstance(a, argparse._SubParsersAction)]
        if not subs:
            found[" ".join(prefix)] = parser
            return
        for action in subs:
            for name, sub in action.choices.items():
                walk(sub, prefix + (name,))

    walk(coldlight.build_parser())
    return found


@pytest.mark.parametrize("command", [
    "scan code", "scan deps", "scan ai", "scan history", "scan sbom",
    "scan ioc",
])
def test_every_scan_accepts_sarif(command):
    parser = _leaf_parsers()[command]
    flags = {o for a in parser._actions for o in a.option_strings}
    assert "--sarif" in flags, f"{command} cannot write SARIF"


def test_scan_code_writes_a_sarif_file_a_viewer_could_read(tmp_path):
    if not (ROOT / "coldlight.py").is_file():
        pytest.skip("no coldlight.py beside tests/: not from a checkout")
    # Deliberately vulnerable fixture TEXT, written to a temp file so
    # `scan code` has something real to find. It is never imported or
    # executed -- CI excludes tests/ from the project's own self-scan
    # for exactly this reason.
    target = tmp_path / "app.py"
    target.write_text('import os\nos.system(cmd)\n', encoding="utf-8")
    out = tmp_path / "out.sarif"

    proc = subprocess.run(
        [sys.executable, str(ROOT / "coldlight.py"), "scan", "code",
         str(tmp_path), "--sarif", str(out)],
        capture_output=True, text=True, cwd=ROOT)
    assert proc.returncode == 0, proc.stdout + proc.stderr

    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["version"] == "2.1.0"
    assert report["runs"][0]["results"], "a real finding produced no result"
    assert report["runs"][0]["tool"]["driver"]["version"] == coldlight.__version__


def test_the_notes_helper_reads_what_a_scan_recorded():
    class Result:
        findings = []
        manifests_not_read = [("/repo/yarn.lock", "npm")]
        not_checked_reasons = {"no exact version in the manifest": 8}
        notes = ["a note the module wrote"]

    notes = coldlight._sarif_notes(Result())
    joined = " ".join(notes)
    assert "NOT READ" in joined and "yarn.lock" in joined
    assert "NOT CHECKED" in joined and "8 component(s)" in joined
    assert "a note the module wrote" in notes


def test_a_refused_scan_is_reported_as_unsuccessful(tmp_path):
    """`assessed = False` is how a scan says it could not cover its target.
    That has to reach the SARIF, or the upload claims a completed scan."""
    class Refused:
        findings = []
        assessed = False

    out = tmp_path / "r.sarif"
    coldlight._write_sarif(str(out), "history", Refused())
    report = json.loads(out.read_text(encoding="utf-8"))
    invocation = report["runs"][0]["invocations"][0]
    assert invocation["executionSuccessful"] is False
    assert "incomplete" in invocation["exitCodeDescription"]
    assert any("NOT ASSESSED" in n["message"]["text"]
               for n in invocation["toolExecutionNotifications"])


# ---------------------------------------------------------------------------
# The GitHub Action
# ---------------------------------------------------------------------------

def _action():
    """The composite action, or skip.

    Two reasons to skip, and both are ordinary. pyyaml is a dev dependency,
    because the runtime is stdlib-only. And action.yml is not a module, so it
    is not embedded in the single-file build -- whose extracted sources the
    suite is also run against. Same convention as the example-pack and
    repo-metadata tests.
    """
    yaml = pytest.importorskip("yaml")
    path = ROOT / "action.yml"
    if not path.is_file():
        pytest.skip("no action.yml: not running from a checkout")
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def test_the_action_is_a_valid_composite_action():
    action = _action()
    assert action["runs"]["using"] == "composite"
    assert action["name"] and action["description"]


def test_every_scan_the_action_offers_is_a_real_subcommand():
    """The default and the documented list both have to exist, or the action
    fails at run time on somebody else's repository."""
    action = _action()
    described = action["inputs"]["scan"]["description"]
    offered = {word.strip(" ,.")
               for word in described.replace("\n", " ").split()
               if word.strip(" ,.") in _leaf_parsers()
               or f"scan {word.strip(' ,.')}" in _leaf_parsers()}
    assert offered, "the action documents no scans"
    for name in offered:
        assert f"scan {name}" in _leaf_parsers()
    assert f"scan {action['inputs']['scan']['default']}" in _leaf_parsers()


def test_the_action_publishes_even_when_the_scan_failed():
    """A scan that tripped its gate, or refused a shallow history, is exactly
    when somebody needs to see the result. The SARIF records the refusal as
    executionSuccessful: false, so publishing it is honest."""
    action = _action()
    upload = [s for s in action["runs"]["steps"]
              if "upload-sarif" in str(s.get("uses", ""))]
    assert len(upload) == 1
    assert "always()" in upload[0]["if"]


def test_the_action_installs_the_version_it_was_pinned_to():
    """Installing from PyPI would let a pinned action run unpinned code."""
    action = _action()
    install = [s for s in action["runs"]["steps"]
               if "pip install" in str(s.get("run", ""))]
    assert len(install) == 1
    assert "github.action_path" in install[0]["run"]
