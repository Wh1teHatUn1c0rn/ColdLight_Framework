"""Importing another web scanner's findings.

The thing under test is not really the parsing -- it is whether an imported
finding can ever be mistaken for one ColdLight produced. Most of these tests
are about attribution, severity provenance and the gates that cannot fire.
"""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import coldlight_engagement as eng          # noqa: E402
import coldlight_vulnintel as vi            # noqa: E402
import coldlight_webimport as wi            # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures, shaped on the real tools' output
# ---------------------------------------------------------------------------

ZAP = {
    "@version": "2.15.0",
    "@generated": "Mon, 24 Nov 2026 11:02:13",
    "site": [{
        "@name": "https://shop.example.com",
        "@host": "shop.example.com",
        "alerts": [
            {
                "pluginid": "40018",
                "alert": "SQL Injection",
                "riskcode": "3",
                "confidence": "2",
                "riskdesc": "High (Medium)",
                "desc": "<p>Injection may be possible.</p>"
                        "<p>The <b>id</b> parameter.</p>",
                "solution": "<p>Use parameterised queries.</p>",
                "reference": "<p>https://owasp.org/sqli</p>",
                "cweid": "89",
                "count": "3",
                "instances": [
                    {"uri": "https://shop.example.com/item?id=1",
                     "method": "GET", "param": "id"},
                    {"uri": "https://shop.example.com/search",
                     "method": "POST", "param": "q"},
                ],
            },
            {
                "pluginid": "10038",
                "alert": "CSP Header Not Set",
                "riskcode": "2",
                "confidence": "3",
                "riskdesc": "Medium (High)",
                "desc": "<p>No CSP.</p>",
                "cweid": "-1",
                "count": "1",
                "instances": [{"uri": "https://shop.example.com/",
                               "method": "GET", "param": ""}],
            },
        ],
    }],
}

NUCLEI = [
    {"template-id": "CVE-2024-1234", "nuclei-version": "3.3.2",
     "info": {"name": "Acme CMS RCE", "severity": "critical",
              "description": "Unauthenticated RCE.",
              "reference": ["https://nvd.nist.gov/vuln/detail/CVE-2024-1234"],
              "classification": {"cwe-id": ["cwe-94"]}},
     "type": "http", "host": "https://shop.example.com",
     "matched-at": "https://shop.example.com/plugin.php",
     "timestamp": "2026-11-24T11:40:02Z"},
    {"template-id": "tech-detect",
     "info": {"name": "Nginx detected", "severity": "info"},
     "type": "http", "host": "https://shop.example.com",
     "matched-at": "https://shop.example.com/",
     "timestamp": "2026-11-24T11:40:03Z"},
    {"template-id": "tech-detect",
     "info": {"name": "Nginx detected", "severity": "info"},
     "type": "http", "host": "https://shop.example.com",
     "matched-at": "https://shop.example.com/admin",
     "timestamp": "2026-11-25T11:40:04Z"},
]

SARIF = {
    "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
    "version": "2.1.0",
    "runs": [{
        "tool": {"driver": {
            "name": "Burp Suite DAST", "semanticVersion": "2026.8.1",
            "rules": [
                {"id": "xss-reflected",
                 "shortDescription": {"text": "Reflected cross-site scripting"},
                 "help": {"text": "Encode on output."},
                 "helpUri": "https://portswigger.net/kb/issues/00200300",
                 "properties": {"tags": ["security", "external/cwe/cwe-79"],
                                "security-severity": "7.4"}},
                {"id": "verbose-error",
                 "shortDescription": {"text": "Verbose error message"},
                 "defaultConfiguration": {"level": "note"}},
            ],
        }},
        "invocations": [{"endTimeUtc": "2026-11-24T10:14:00Z"}],
        "results": [
            {"ruleId": "xss-reflected", "level": "error",
             "message": {"text": "q is reflected unencoded."},
             "locations": [{"physicalLocation": {"artifactLocation": {
                 "uri": "https://shop.example.com/search?q=1"}}}]},
            {"ruleId": "verbose-error",
             "message": {"text": "Stack trace disclosed."},
             "locations": [{"physicalLocation": {"artifactLocation": {
                 "uri": "https://shop.example.com/err"}}}]},
        ],
    }],
}


def _write(tmp_path, name, payload):
    path = tmp_path / name
    if isinstance(payload, str):
        path.write_text(payload, encoding="utf-8")
    elif name.endswith(".jsonl"):
        path.write_text("\n".join(json.dumps(x) for x in payload) + "\n",
                        encoding="utf-8")
    else:
        path.write_text(json.dumps(payload), encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# Format detection
# ---------------------------------------------------------------------------

def test_each_format_is_detected_by_shape_not_extension(tmp_path):
    """All three tools write to .json; the content has to decide."""
    assert wi.load_findings(
        _write(tmp_path, "a.json", ZAP)).source_format == wi.FORMAT_ZAP
    assert wi.load_findings(
        _write(tmp_path, "b.json", SARIF)).source_format == wi.FORMAT_SARIF
    assert wi.load_findings(
        _write(tmp_path, "c.jsonl", NUCLEI)).source_format == wi.FORMAT_NUCLEI
    # Nuclei also ships a JSON array, under a .json name.
    assert wi.load_findings(
        _write(tmp_path, "d.json", NUCLEI)).source_format == wi.FORMAT_NUCLEI


@pytest.mark.parametrize("text", [
    "",
    "hello",
    '{"nope": 1}',
    "[1, 2, 3]",
    "<?xml version='1.0'?><report/>",
])
def test_an_unreadable_file_is_refused_with_a_reason(tmp_path, text):
    path = _write(tmp_path, "junk", text)
    with pytest.raises(wi.WebImportError) as exc:
        wi.load_findings(path)
    # The message has to say something about this file, not just that it was
    # rejected: "unsupported format" sends the reader to the source code.
    message = str(exc.value).lower()
    assert any(word in message for word in
               ("empty", "json", "zap", "sarif", "nuclei")), message


def test_a_missing_file_is_refused(tmp_path):
    with pytest.raises(wi.WebImportError, match="no such file"):
        wi.load_findings(tmp_path / "absent.json")


def test_a_partly_torn_nuclei_file_is_refused_rather_than_imported(tmp_path):
    """A truncated JSONL file would import a partial list that looks whole."""
    path = _write(tmp_path, "torn.jsonl",
                  json.dumps(NUCLEI[0]) + '\n{"template-id": "half')
    with pytest.raises(wi.WebImportError, match="not valid JSON"):
        wi.load_findings(path)


# ---------------------------------------------------------------------------
# ZAP
# ---------------------------------------------------------------------------

def test_zap_findings_carry_the_tools_grade_and_its_own_words(tmp_path):
    scan = wi.load_findings(_write(tmp_path, "zap.json", ZAP))
    assert scan.tool == "OWASP ZAP"
    assert scan.tool_version == "2.15.0"
    assert scan.scan_date == "2026-11-24"
    assert scan.targets == ["https://shop.example.com"]

    sqli = scan.findings[0]
    assert sqli.severity == "HIGH"
    # The tool's own phrasing survives, so a reader can find the same row in
    # the original report.
    assert sqli.raw_severity == "High (Medium)"
    assert sqli.severity_source == wi.SEV_SRC_SCANNER


def test_zap_html_prose_becomes_readable_text(tmp_path):
    scan = wi.load_findings(_write(tmp_path, "zap.json", ZAP))
    detail = scan.findings[0].detail
    assert "<p>" not in detail and "<b>" not in detail
    assert "Injection may be possible" in detail
    assert "id" in detail


def test_html_stripping_keeps_angle_bracketed_payloads():
    """A web finding's evidence is frequently the payload itself."""
    text = wi.strip_html("Reflected: &lt;script&gt;alert(1)&lt;/script&gt;")
    assert "<script>alert(1)</script>" in text


def test_zap_cwe_minus_one_becomes_no_cwe(tmp_path):
    """ZAP writes -1 where it has no mapping. CWE--1 in a report is worse."""
    scan = wi.load_findings(_write(tmp_path, "zap.json", ZAP))
    assert scan.findings[0].cwe == "CWE-89"
    assert scan.findings[1].cwe == ""


def test_zap_numeric_confidence_becomes_a_word(tmp_path):
    scan = wi.load_findings(_write(tmp_path, "zap.json", ZAP))
    assert scan.findings[0].confidence == "medium"
    assert scan.findings[1].confidence == "high"


def test_zap_instance_count_survives_being_grouped(tmp_path):
    """ZAP reports a count that can exceed the instances it lists."""
    scan = wi.load_findings(_write(tmp_path, "zap.json", ZAP))
    assert scan.findings[0].count == 3
    assert len(scan.findings[0].instances) == 2


def test_an_unreadable_zap_date_becomes_no_date_not_a_guess():
    """A wrong run date lands on a client's coverage row."""
    assert wi._zap_date("not a date at all") == ""
    assert wi._zap_date("") == ""
    assert wi._zap_date("Mon, 24 Nov 2026 11:02:13") == "2026-11-24"


def test_a_zap_site_with_no_alerts_list_is_recorded_not_silently_empty(
        tmp_path):
    """"No alerts" and "the key was missing" are different claims."""
    payload = {"@version": "2.15.0",
               "site": [{"@name": "https://x.example.com"}]}
    scan = wi.load_findings(_write(tmp_path, "zap.json", payload))
    assert scan.findings == []
    assert any("no 'alerts' list" in s for s in scan.skipped)


# ---------------------------------------------------------------------------
# Nuclei
# ---------------------------------------------------------------------------

def test_nuclei_matches_group_into_one_finding_per_template(tmp_path):
    """Nuclei emits a line per match; forty matches are not forty findings."""
    scan = wi.load_findings(_write(tmp_path, "n.jsonl", NUCLEI))
    assert len(scan.findings) == 2
    grouped = scan.findings[1]
    assert grouped.count == 2
    assert len(grouped.instances) == 2


def test_nuclei_reports_a_date_span_when_the_scan_crossed_midnight(tmp_path):
    """One date claimed for a two-day scan would be wrong half the time."""
    scan = wi.load_findings(_write(tmp_path, "n.jsonl", NUCLEI))
    assert scan.scan_date == "2026-11-24..2026-11-25"


def test_nuclei_single_day_scan_reports_one_date(tmp_path):
    scan = wi.load_findings(_write(tmp_path, "n.jsonl", NUCLEI[:2]))
    assert scan.scan_date == "2026-11-24"


def test_an_unmappable_severity_is_carried_as_info_and_named(tmp_path):
    """A severity that silently became INFO is how a HIGH disappears."""
    odd = dict(NUCLEI[0])
    odd["info"] = dict(odd["info"], severity="catastrophic")
    scan = wi.load_findings(_write(tmp_path, "n.jsonl", [odd]))
    assert scan.findings[0].severity == "INFO"
    assert scan.unmapped == ["catastrophic (1 finding)"]
    # And the reader is told, in the notes that reach the report.
    assert any("could not map" in n for n in wi.notes(scan))
    # The tool's own word is still on the finding.
    assert scan.findings[0].raw_severity == "catastrophic"


# ---------------------------------------------------------------------------
# SARIF
# ---------------------------------------------------------------------------

def test_sarif_security_severity_outranks_the_level(tmp_path):
    """A numeric score is a finer grade than the four levels.

    The fixture's score and level must DISAGREE, or this passes whether or
    not the precedence works: in the main SARIF fixture the score is 7.4 and
    the level is error, and both land on HIGH. Here the level says note
    (INFO) and the score says 9.5 (CRITICAL), so only the score's winning
    produces the expected answer.
    """
    disagreeing = {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Some DAST", "rules": [
                {"id": "r1", "shortDescription": {"text": "Auth bypass"},
                 "properties": {"security-severity": "9.5"}}]}},
            "results": [{"ruleId": "r1", "level": "note",
                         "message": {"text": "found"}}],
        }],
    }
    scan = wi.load_findings(_write(tmp_path, "d.sarif", disagreeing))
    assert scan.findings[0].severity == "CRITICAL"
    assert "9.5" in scan.findings[0].raw_severity


def test_sarif_score_is_attributed_so_the_grade_can_be_traced(tmp_path):
    scan = wi.load_findings(_write(tmp_path, "s.sarif", SARIF))
    xss = scan.findings[0]
    assert xss.severity == "HIGH"
    assert "security-severity" in xss.raw_severity


def test_sarif_score_bands_map_the_whole_range():
    for score, want in ((9.8, "CRITICAL"), (9.0, "CRITICAL"), (7.0, "HIGH"),
                        (6.9, "MEDIUM"), (4.0, "MEDIUM"), (3.9, "LOW"),
                        (0.1, "LOW"), (0.0, "INFO")):
        word, _, mapped = wi._sarif_severity(
            {"properties": {"security-severity": str(score)}}, {})
        assert word == want, f"{score} -> {word}, want {want}"
        assert mapped


def test_sarif_falls_back_to_the_rules_default_level(tmp_path):
    scan = wi.load_findings(_write(tmp_path, "s.sarif", SARIF))
    assert scan.findings[1].severity == "INFO"      # note, from the rule


def test_sarif_with_no_level_anywhere_uses_the_standards_default():
    """SARIF says a result with no stated level is a warning."""
    word, raw, mapped = wi._sarif_severity({"ruleId": "x"}, {})
    assert word == "MEDIUM" and raw == "warning" and mapped


def test_sarif_names_the_tool_that_produced_it(tmp_path):
    scan = wi.load_findings(_write(tmp_path, "s.sarif", SARIF))
    assert scan.tool == "Burp Suite DAST"
    assert scan.tool_version == "2026.8.1"
    assert all(f.tool == "Burp Suite DAST" for f in scan.findings)


def test_sarif_cwe_is_read_from_the_rule_tags(tmp_path):
    scan = wi.load_findings(_write(tmp_path, "s.sarif", SARIF))
    assert scan.findings[0].cwe == "CWE-79"


def test_sarif_without_runs_is_refused(tmp_path):
    with pytest.raises(wi.WebImportError, match="runs"):
        wi.parse_sarif({"version": "2.1.0"})


# ---------------------------------------------------------------------------
# The gate that cannot fire
# ---------------------------------------------------------------------------

def test_zaps_scale_has_no_critical_and_the_report_says_so(tmp_path):
    """A --fail-on above a tool's ceiling would pass on every run."""
    scan = wi.load_findings(_write(tmp_path, "zap.json", ZAP))
    assert scan.ceiling == "HIGH"
    note = scan.ceiling_note()
    assert "HIGH" in note and "cannot fire" in note
    assert note in wi.notes(scan)
    assert note in wi.text_report(scan)
    # And no ZAP finding can reach CRITICAL, whatever the alerts said.
    assert not wi.meets_threshold(scan.findings, "CRITICAL")


def test_a_tool_that_does_grade_critical_carries_no_ceiling_note(tmp_path):
    scan = wi.load_findings(_write(tmp_path, "n.jsonl", NUCLEI))
    assert scan.ceiling == "CRITICAL"
    assert scan.ceiling_note() == ""
    assert wi.meets_threshold(scan.findings, "CRITICAL")


def test_a_sarif_file_with_scores_can_reach_critical(tmp_path):
    """security-severity is the only part of SARIF that expresses CRITICAL."""
    scan = wi.load_findings(_write(tmp_path, "s.sarif", SARIF))
    assert scan.severity_ceiling == "CRITICAL"
    assert scan.ceiling_note() == ""


def test_a_sarif_file_with_only_levels_tops_out_at_high(tmp_path):
    """Found by the ceiling invariant: SARIF's four levels stop at error.

    Declaring CRITICAL for every SARIF file would let --fail-on CRITICAL pass
    on every run against a scanner that emits levels and no scores.
    """
    levels_only = {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Some DAST", "rules": [
                {"id": "r1", "shortDescription": {"text": "A problem"}}]}},
            "results": [{"ruleId": "r1", "level": "error",
                         "message": {"text": "found"}}],
        }],
    }
    scan = wi.load_findings(_write(tmp_path, "lv.sarif", levels_only))
    assert scan.ceiling == "HIGH"
    note = scan.ceiling_note()
    assert "security-severity" in note and "cannot fire" in note
    assert not wi.meets_threshold(scan.findings, "CRITICAL")
    assert wi.meets_threshold(scan.findings, "HIGH")


def test_meets_threshold_upper_cases_both_sides():
    """A lower-cased severity must not slip past --fail-on."""
    findings = [wi.ImportedFinding(title="x", severity="high", tool="t")]
    assert wi.meets_threshold(findings, "high")
    assert wi.meets_threshold(findings, "HIGH")
    assert wi.meets_threshold(findings, "medium")
    assert not wi.meets_threshold(findings, "critical")


def test_an_unknown_threshold_does_not_pass_everything():
    findings = [wi.ImportedFinding(title="x", severity="CRITICAL", tool="t")]
    assert not wi.meets_threshold(findings, "catastrophic")
    assert not wi.meets_threshold(findings, "")


# ---------------------------------------------------------------------------
# Attribution -- the part that keeps this honest
# ---------------------------------------------------------------------------

def test_the_ledger_row_is_never_assessed(tmp_path):
    """An automated scan does not cover application logic, however many
    findings it produced."""
    import coldlight_assurance as ca

    scan = wi.load_findings(_write(tmp_path, "zap.json", ZAP))
    row = wi.attribution(scan)
    assert row["status"] == "partial"
    assert row["assessor"] == "OWASP ZAP"
    assert "OWASP ZAP" in row["note"]
    # "ColdLight did not run the scan" lives in evidence_reason, which says
    # it for every imported row -- having it here too put it twice in one
    # rendered sentence. What matters is that the reader still gets it.
    reason = ca.evidence_reason(
        ca.evidence_from_import(wi.json_report(scan), source="zap.json"))
    assert "did not run the scan" in reason


def test_the_ledger_row_carries_no_local_path(tmp_path):
    """This row is rendered into a client's coverage statement."""
    scan = wi.load_findings(_write(tmp_path, "zap.json", ZAP))
    row = wi.attribution(scan)
    assert row["reference"] == "zap.json"
    assert str(tmp_path) not in json.dumps(row)


def test_the_row_satisfies_the_evidence_loaders_required_fields(tmp_path):
    """attribution() output has to be usable as an evidence entry."""
    import tomllib

    import coldlight_assurance as ca

    scan = wi.load_findings(_write(tmp_path, "zap.json", ZAP))
    row = wi.attribution(scan)
    for field_name in ("assessor", "reference", "date"):
        assert str(row.get(field_name, "")).strip(), field_name

    toml = tmp_path / "evidence.toml"
    toml.write_text(
        "[[evidence]]\n"
        'class = "web_app"\n'
        + "".join(f'{k} = {json.dumps(v)}\n' for k, v in row.items()),
        encoding="utf-8")
    # Round-trips through the real loader rather than being asserted by shape.
    tomllib.loads(toml.read_text(encoding="utf-8"))
    loaded = ca.load_evidence(toml)
    assert "web_app" in loaded


def test_an_imported_report_moves_web_app_to_elsewhere(tmp_path):
    """The class stays external; the row stops reading "nobody looked"."""
    import coldlight_assurance as ca

    scan = wi.load_findings(_write(tmp_path, "zap.json", ZAP))
    out = tmp_path / "out"
    out.mkdir()
    (out / "webimport.json").write_text(json.dumps(wi.json_report(scan)),
                                        encoding="utf-8")
    row = {e.key: e for e in ca.build_ledger(out).entries}["web_app"]
    assert row.tier == ca.TIER_EXTERNAL
    assert row.status == ca.STATUS_ELSEWHERE
    assert row.findings == 2
    assert "OWASP ZAP" in row.reason


def test_the_imported_row_does_not_claim_coldlight_took_someones_word(
        tmp_path):
    """Found by a mutation probe: the `imported` branch was untested.

    ColdLight parsed this file, so the hand-written path's "on the operator's
    word" caveat would be a false statement about what it did.
    """
    import coldlight_assurance as ca

    scan = wi.load_findings(_write(tmp_path, "zap.json", ZAP))
    attribution = ca.evidence_from_import(wi.json_report(scan),
                                          source=str(tmp_path / "zap.json"))
    assert attribution["imported"] is True
    reason = ca.evidence_reason(attribution)
    assert "on the operator's word" not in reason
    assert "Read from the tool's own report" in reason
    # What it still cannot know is said plainly.
    assert "cannot confirm what it covered" in reason


def test_a_hand_written_row_still_carries_the_operators_word_caveat(tmp_path):
    """The import's wording must not have widened to the asserted path."""
    import coldlight_assurance as ca

    path = tmp_path / "evidence.toml"
    path.write_text(
        '[[evidence]]\nclass = "network"\nassessor = "Some Ltd"\n'
        'reference = "R-1"\ndate = "2026-01-01"\n', encoding="utf-8")
    attribution = ca.load_evidence(path)["network"]
    assert attribution["imported"] is False
    assert "on the operator's word" in ca.evidence_reason(attribution)


def test_an_operators_own_evidence_outranks_an_import(tmp_path):
    """A hand-written row may describe a full assessment; a scan importer
    must not be able to replace it with something narrower."""
    import coldlight_assurance as ca

    scan = wi.load_findings(_write(tmp_path, "zap.json", ZAP))
    out = tmp_path / "out"
    out.mkdir()
    (out / "webimport.json").write_text(json.dumps(wi.json_report(scan)),
                                        encoding="utf-8")
    evidence = {"web_app": {
        "assessor": "Humans Ltd", "reference": "PT-2026-9", "partial": False,
        "date": "2026-11-01", "age_days": 29, "stale": False, "findings": 11,
        "note": "Authenticated testing of the whole portal.",
        "source": "evidence.toml", "imported": False}}
    row = {e.key: e for e in
           ca.build_ledger(out, evidence=evidence).entries}["web_app"]
    assert "Humans Ltd" in row.reason
    assert "OWASP ZAP" not in row.reason
    assert row.findings == 11


def test_an_import_with_no_attribution_cannot_move_a_row(tmp_path):
    """Findings still reach the report, but nobody is credited falsely."""
    import coldlight_assurance as ca

    out = tmp_path / "out"
    out.mkdir()
    (out / "webimport.json").write_text(json.dumps({
        "tool": "coldlight web import", "ledger_class": "web_app",
        "findings": [{"title": "x", "severity": "HIGH"}],
    }), encoding="utf-8")
    row = {e.key: e for e in ca.build_ledger(out).entries}["web_app"]
    assert row.status == ca.STATUS_NOT_ASSESSED
    with pytest.raises(ca.EvidenceError, match="nobody to credit"):
        ca.evidence_from_import({}, source="x.json")


def test_an_import_whose_report_stated_no_date_says_so(tmp_path):
    """Borrowing today's date for a scan of unknown age is the wrong way
    round: it would make stale coverage read as current."""
    import coldlight_assurance as ca

    payload = {"site": [{"@name": "https://x.test", "alerts": [
        {"pluginid": "1", "alert": "A", "riskcode": "2", "count": "1"}]}]}
    scan = wi.load_findings(_write(tmp_path, "zap.json", payload))
    assert scan.scan_date == ""
    attribution = ca.evidence_from_import(wi.json_report(scan))
    assert attribution["date"] == "(not stated in the report)"
    assert attribution["stale"] is False


def test_every_import_says_whose_work_it_was(tmp_path):
    for name, payload in (("zap.json", ZAP), ("n.jsonl", NUCLEI),
                          ("s.sarif", SARIF)):
        scan = wi.load_findings(_write(tmp_path, name, payload))
        first = wi.notes(scan)[0]
        assert "not produced by ColdLight" in first
        assert "did not run the scan" in first
        report = wi.text_report(scan)
        assert "somebody else's scan" in report


def test_an_empty_report_is_not_reported_as_a_clean_application(tmp_path):
    payload = {"@version": "2.15.0", "site": [{"@name": "https://x.test",
                                               "alerts": []}]}
    scan = wi.load_findings(_write(tmp_path, "zap.json", payload))
    assert scan.findings == []
    assert any("not the same as the application" in n for n in wi.notes(scan))
    assert "not the same as the application being sound" in wi.text_report(scan)


def test_json_report_names_the_ledger_class_it_belongs_to(tmp_path):
    scan = wi.load_findings(_write(tmp_path, "zap.json", ZAP))
    data = wi.json_report(scan)
    assert data["ledger_class"] == "web_app"
    assert data["imported_from"] == "OWASP ZAP"
    assert data["severity_counts"] == {"HIGH": 1, "MEDIUM": 1}


# ---------------------------------------------------------------------------
# Invariants across modules
# ---------------------------------------------------------------------------

def test_the_scanner_severity_source_is_the_canonical_one():
    """This module repeats the literal rather than importing vulnintel."""
    assert wi.SEV_SRC_SCANNER == vi.SEV_SRC_SCANNER
    assert wi.SEV_SRC_SCANNER in vi.SEVERITY_SOURCES


def test_an_imported_grade_is_never_counted_as_measured_or_as_ours():
    """It is a third party's opinion -- the same bucket as a pack's tier."""
    assert not vi.is_measured(wi.SEV_SRC_SCANNER)
    assert not eng.is_measured(wi.SEV_SRC_SCANNER)
    assert eng.is_third_party(wi.SEV_SRC_SCANNER)
    assert eng.severity_source_label(wi.SEV_SRC_SCANNER) != "unrecorded"


def test_every_format_has_a_map_a_ceiling_and_a_label():
    """A format added without one of these degrades silently."""
    for name in wi.FORMATS:
        assert name in wi.SEVERITY_MAPS, name
        assert name in wi.SEVERITY_CEILING, name
        assert name in wi.TOOL_LABELS, name
        assert wi.SEVERITY_CEILING[name] in wi.SEVERITY_ORDER, name


def test_every_severity_map_only_produces_our_five_words():
    for name, table in wi.SEVERITY_MAPS.items():
        for raw, word in table.items():
            assert word in wi.SEVERITY_ORDER, f"{name}: {raw} -> {word}"


def test_no_map_promises_a_severity_above_its_tools_ceiling():
    """The ceiling is what --fail-on is checked against; it must be real."""
    for name, table in wi.SEVERITY_MAPS.items():
        top = max(wi.SEVERITY_ORDER[w] for w in table.values())
        declared = wi.SEVERITY_ORDER[wi.SEVERITY_CEILING[name]]
        assert top == declared, (
            f"{name}: map reaches {top}, ceiling declares {declared}")


# ---------------------------------------------------------------------------
# Into the report
# ---------------------------------------------------------------------------

def test_the_engagement_loader_keeps_the_attribution(tmp_path):
    scan = wi.load_findings(_write(tmp_path, "zap.json", ZAP))
    path = tmp_path / "imported.json"
    path.write_text(json.dumps(wi.json_report(scan)), encoding="utf-8")

    findings, notes = eng.load_webimport_findings(path)
    assert len(findings) == 2
    assert all(f.severity_source == wi.SEV_SRC_SCANNER for f in findings)
    assert all(f.category == eng.CATEGORY_WEB_IMPORTED for f in findings)
    # The tool's grade is in the prose, not only in a field: the sentence has
    # to survive being copied into a slide.
    assert "OWASP ZAP graded this High (Medium)" in findings[0].description
    assert notes and "not produced by ColdLight" in notes[0]


def test_imported_findings_are_not_given_the_posture_audits_caveat(tmp_path):
    """`read, not probed` is true of a posture audit and false of a DAST scan."""
    scan = wi.load_findings(_write(tmp_path, "zap.json", ZAP))
    path = tmp_path / "imported.json"
    path.write_text(json.dumps(wi.json_report(scan)), encoding="utf-8")
    _, notes = eng.load_webimport_findings(path)
    assert not any("read, not probed" in n for n in notes)


def test_a_report_of_imported_findings_claims_none_of_them(tmp_path):
    """End to end: the provenance table must credit ColdLight with zero."""
    scan = wi.load_findings(_write(tmp_path, "zap.json", ZAP))
    path = tmp_path / "imported.json"
    path.write_text(json.dumps(wi.json_report(scan)), encoding="utf-8")

    report = eng.build_report(
        engagement=eng.Engagement(authorization_reference="TEST-1",
                                  client="X"),
        web_import_paths=[path])
    assert report.third_party_count == len(report.findings) == 2
    assert report.assessed_count == 0
    assert report.measured_count == 0
    document = eng.render(report, "md")
    assert "third party's own grade" in document


def test_the_summary_does_not_claim_the_operators_word_for_an_import(
        tmp_path):
    """Found by an end-to-end run, not by a unit test.

    evidence_reason already told the two kinds of ELSEWHERE row apart, but
    both renderers' summary sentences said every one of them was "recorded
    on the operator's word" -- and that sentence is the one a reader skims.
    """
    import coldlight_assurance as ca

    scan = wi.load_findings(_write(tmp_path, "zap.json", ZAP))
    out = tmp_path / "out"
    out.mkdir()
    (out / "webimport.json").write_text(json.dumps(wi.json_report(scan)),
                                        encoding="utf-8")
    ledger = ca.build_ledger(out)
    assert len(ledger.imported) == 1
    assert ledger.asserted == []

    for rendered in (ca.text_ledger(ledger), ca.markdown_ledger(ledger)):
        headline = [line for line in rendered.splitlines()
                    if "assessed elsewhere" in line and "class(es)" in line]
        assert headline, rendered
        assert "operator's word" not in headline[0], headline[0]
        assert "another tool's own report" in headline[0]


def test_a_mixed_ledger_counts_both_kinds_separately(tmp_path):
    import coldlight_assurance as ca

    scan = wi.load_findings(_write(tmp_path, "zap.json", ZAP))
    out = tmp_path / "out"
    out.mkdir()
    (out / "webimport.json").write_text(json.dumps(wi.json_report(scan)),
                                        encoding="utf-8")
    evidence = {"network": {
        "assessor": "Humans Ltd", "reference": "PT-9", "date": "2026-11-01",
        "age_days": 29, "stale": False, "partial": False, "findings": 4,
        "note": "", "source": "evidence.toml", "imported": False}}
    ledger = ca.build_ledger(out, evidence=evidence)
    assert len(ledger.asserted) == 1 and len(ledger.imported) == 1
    headline = [line for line in ca.text_ledger(ledger).splitlines()
                if "assessed elsewhere" in line][0]
    assert "1 on the operator's word" in headline
    assert "1 read from another tool's own report" in headline


def test_the_imported_row_does_not_say_the_same_thing_twice(tmp_path):
    """The note and evidence_reason's caveat used to overlap."""
    import coldlight_assurance as ca

    scan = wi.load_findings(_write(tmp_path, "zap.json", ZAP))
    reason = ca.evidence_reason(
        ca.evidence_from_import(wi.json_report(scan), source="zap.json"))
    assert reason.count("did not run the scan") == 1
