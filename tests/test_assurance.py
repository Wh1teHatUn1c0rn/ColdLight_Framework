"""Tests for coldlight_assurance (the coverage ledger).

The ledger's value is entirely in its honesty, so most of these assert that it
refuses to flatter: classes it cannot assess are listed, emitted Sigma rules
do not count as detection coverage, and no figure can be read as overall
coverage when it isn't.
"""

import json

import pytest

import coldlight_assurance as asr

from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent


def artifacts(tmp_path, **files):
    out = tmp_path / "out"
    out.mkdir(exist_ok=True)
    for name, payload in files.items():
        path = out / f"{name}.json"
        path.write_text(json.dumps(payload), encoding="utf-8")
    return out


def entry_for(ledger, key):
    return next(e for e in ledger.entries if e.key == key)


def deps_payload(findings=3, checked=10, not_checked=0, reasons=None,
                 not_read=()):
    return {"findings": [{"identifier": f"CVE-{i}"} for i in range(findings)],
            "packages_checked": checked,
            "not_checked": not_checked,
            "not_checked_reasons": reasons or {},
            "manifests_not_read": [{"path": f"/repo/{name}",
                                    "ecosystem": "npm"} for name in not_read]}


def code_payload(findings=2, scanned=8):
    return {"findings": [{"rule_id": f"R{i}"} for i in range(findings)],
            "files_scanned": scanned}


def mail_payload(domain="example.com", findings=3, dkim_found=True):
    return {"domain": domain,
            "findings": [{"check": "DMARC"} for _ in range(findings)],
            "dkim": {"found": dkim_found}}


def sbom_payload(findings=5, checked=20, not_checked=0, reasons=None):
    return {"findings": [{"identifier": f"CVE-{i}"} for i in range(findings)],
            "packages_checked": checked,
            "not_checked": not_checked,
            "not_checked_reasons": reasons or {}}


# ---------------------------------------------------------------------------
# Dependency coverage: the row that used to grade its own homework
#
# The branch that built this row hard-coded ASSESSED and set its total to the
# checked count. It never read `not_checked`, so no number the scan could
# have produced would have changed the verdict -- a scan that read one of two
# manifests and twelve of twenty declared packages reported full coverage of
# the surface.
# ---------------------------------------------------------------------------

def test_unchecked_components_make_the_row_partial(tmp_path):
    out = artifacts(tmp_path, deps=deps_payload(
        checked=12, not_checked=8,
        reasons={"no exact version in the manifest to look up": 8}))
    entry = entry_for(asr.build_ledger(out), "dependencies")
    assert entry.status == asr.STATUS_PARTIAL
    assert (entry.checked, entry.total) == (12, 20)
    assert "8 component(s)" in entry.reason


def test_an_unread_dependency_file_makes_the_row_partial(tmp_path):
    """Nothing was skipped inside the files that were read -- a whole file
    went unread. ASSESSED here would be a claim about a file nobody
    opened."""
    out = artifacts(tmp_path, deps=deps_payload(
        checked=12, not_read=["pnpm-lock.yaml"]))
    entry = entry_for(asr.build_ledger(out), "dependencies")
    assert entry.status == asr.STATUS_PARTIAL
    assert "pnpm-lock.yaml" in entry.reason
    assert "no parser" in entry.reason


def test_an_unread_file_is_not_counted_as_a_component(tmp_path):
    """How many packages it holds is unknown until something reads it, so it
    stays out of the ratio and goes in the reason instead."""
    out = artifacts(tmp_path, deps=deps_payload(
        checked=12, not_read=["yarn.lock", "pnpm-lock.yaml"]))
    entry = entry_for(asr.build_ledger(out), "dependencies")
    assert (entry.checked, entry.total) == (12, 12)
    assert "2 dependency file(s)" in entry.reason


def test_full_dependency_coverage_is_still_assessed(tmp_path):
    out = artifacts(tmp_path, deps=deps_payload(checked=10))
    entry = entry_for(asr.build_ledger(out), "dependencies")
    assert entry.status == asr.STATUS_ASSESSED
    assert entry.reason == ""


def test_both_surfaces_read_their_coverage_the_same_way(tmp_path):
    """The defect was one surface's logic written twice and applied once.
    Given identical numbers the two rows have to reach identical verdicts,
    which is what a shared reader buys and what nothing else checks."""
    payload = {"findings": [], "packages_checked": 20, "not_checked": 5,
               "not_checked_reasons": {"no version to look up": 5}}
    out = artifacts(tmp_path, deps=dict(payload), sbom=dict(payload))
    ledger = asr.build_ledger(out)
    deps = entry_for(ledger, "dependencies")
    sbom = entry_for(ledger, "sbom")
    assert ((deps.status, deps.checked, deps.total, deps.reason)
            == (sbom.status, sbom.checked, sbom.total, sbom.reason))
    assert deps.status == asr.STATUS_PARTIAL


def test_an_older_artifact_without_the_coverage_keys_still_reads(tmp_path):
    """`assurance --from` reads directories written by earlier versions,
    which carry none of these keys."""
    out = artifacts(tmp_path, deps={"findings": [], "packages_checked": 7})
    entry = entry_for(asr.build_ledger(out), "dependencies")
    assert entry.status == asr.STATUS_ASSESSED
    assert (entry.checked, entry.total) == (7, 7)


def test_the_partial_dependency_row_reaches_the_rendered_ledger(tmp_path):
    out = artifacts(tmp_path, deps=deps_payload(
        checked=12, not_read=["pnpm-lock.yaml"]))
    text = asr.text_ledger(asr.build_ledger(out))
    assert "Partial coverage:" in text
    assert "pnpm-lock.yaml" in text


def test_the_dependency_row_says_what_its_denominator_counts():
    """A ratio of 12 of 12 beside an unread lockfile needs the row itself to
    say that a file with no parser adds nothing to the denominator."""
    spec = next(c for c in asr.CLASSES if c.key == "dependencies")
    assert "no parser" in spec.note


# ---------------------------------------------------------------------------
# The class catalogue
# ---------------------------------------------------------------------------

def test_catalogue_covers_both_tiers():
    tiers = {c.tier for c in asr.CLASSES}
    assert tiers == {asr.TIER_COVERED, asr.TIER_EXTERNAL}


def test_classes_the_tool_cannot_assess_are_listed():
    """Showing only our own classes would let 'all assessed' read as full
    coverage when nobody tested the network or the web app."""
    external = {c.key for c in asr.CLASSES if c.tier == asr.TIER_EXTERNAL}
    assert {"network", "web_app", "cloud_config", "identity"} <= external


def test_class_keys_are_unique():
    keys = [c.key for c in asr.CLASSES]
    assert len(keys) == len(set(keys))


# ---------------------------------------------------------------------------
# Building the ledger
# ---------------------------------------------------------------------------

def test_missing_directory_raises(tmp_path):
    with pytest.raises(asr.AssuranceError, match="no such directory"):
        asr.build_ledger(tmp_path / "nope")


def test_empty_directory_assesses_nothing(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    ledger = asr.build_ledger(out)
    assert ledger.examined_classes == 0
    assert all(not e.examined for e in ledger.entries)


def test_dependencies_are_recorded(tmp_path):
    ledger = asr.build_ledger(artifacts(tmp_path, deps=deps_payload(3, 10)))
    entry = entry_for(ledger, "dependencies")
    assert entry.status == asr.STATUS_ASSESSED
    assert entry.findings == 3
    assert entry.ratio == "10/10"


def test_several_artifacts_of_one_class_are_summed(tmp_path):
    out = artifacts(tmp_path)
    (out / "deps-1.json").write_text(json.dumps(deps_payload(2, 5)),
                                     encoding="utf-8")
    (out / "deps-2.json").write_text(json.dumps(deps_payload(3, 7)),
                                     encoding="utf-8")
    entry = entry_for(asr.build_ledger(out), "dependencies")
    assert entry.findings == 5
    assert entry.ratio == "12/12"


def test_code_is_recorded(tmp_path):
    entry = entry_for(asr.build_ledger(artifacts(tmp_path, code=code_payload())),
                      "source_code")
    assert entry.status == asr.STATUS_ASSESSED
    assert entry.findings == 2
    assert entry.ratio == "8/8"


def test_absent_class_says_why(tmp_path):
    ledger = asr.build_ledger(artifacts(tmp_path, code=code_payload()))
    entry = entry_for(ledger, "dependencies")
    assert entry.status == asr.STATUS_NOT_ASSESSED
    assert "no dependency scan was run" in entry.reason


# ---------------------------------------------------------------------------
# PARTIAL: checked, but not completely
# ---------------------------------------------------------------------------

def test_sbom_with_unmappable_components_is_partial(tmp_path):
    out = artifacts(tmp_path, sbom=sbom_payload(
        findings=5, checked=20, not_checked=45,
        reasons={"unsupported purl type: 'docker'": 45}))
    entry = entry_for(asr.build_ledger(out), "sbom")

    assert entry.status == asr.STATUS_PARTIAL
    assert entry.ratio == "20/65"          # the gap is visible in the ratio
    assert "45 component(s)" in entry.reason
    assert "docker" in entry.reason


def test_sbom_with_everything_mapped_is_assessed(tmp_path):
    out = artifacts(tmp_path, sbom=sbom_payload(checked=20, not_checked=0))
    assert entry_for(asr.build_ledger(out), "sbom").status == asr.STATUS_ASSESSED


def test_inconclusive_dkim_makes_email_partial(tmp_path):
    out = artifacts(tmp_path, mail=mail_payload(dkim_found=False))
    entry = entry_for(asr.build_ledger(out), "email_auth")
    assert entry.status == asr.STATUS_PARTIAL
    assert "DKIM inconclusive for example.com:" in entry.reason


def test_conclusive_dkim_is_fully_assessed(tmp_path):
    out = artifacts(tmp_path, mail=mail_payload(dkim_found=True))
    assert entry_for(asr.build_ledger(out),
                     "email_auth").status == asr.STATUS_ASSESSED


# ---------------------------------------------------------------------------
# The honesty rules
# ---------------------------------------------------------------------------

def test_emitting_sigma_rules_is_not_detection_coverage(tmp_path):
    """Shipping a rule says nothing about whether anyone would notice. A tool
    counting its own deliverables as coverage would be grading its own
    homework."""
    out = artifacts(tmp_path, code=code_payload())
    (out / "sigma").mkdir()
    (out / "sigma" / "rule.yml").write_text("title: x", encoding="utf-8")

    entry = entry_for(asr.build_ledger(out), "detection")
    assert entry.status == asr.STATUS_NOT_ASSESSED
    assert "no detection outcomes were recorded" in entry.reason
    assert "detect validate" in entry.reason


def test_detection_without_rules_says_nothing_was_attempted(tmp_path):
    entry = entry_for(asr.build_ledger(artifacts(tmp_path)), "detection")
    assert entry.status == asr.STATUS_NOT_ASSESSED
    assert "no detection validation" in entry.reason


def test_secrets_history_is_not_assessed_without_a_history_scan(tmp_path):
    """A code scan does not cover history, and the ledger says which one is
    missing rather than implying the area was looked at."""
    entry = entry_for(asr.build_ledger(artifacts(tmp_path, code=code_payload())),
                      "secrets_history")
    assert entry.status == asr.STATUS_NOT_ASSESSED
    assert "no history scan was run" in entry.reason
    assert "later deleted would not have been seen" in entry.reason


def test_external_classes_are_always_unassessed(tmp_path):
    ledger = asr.build_ledger(artifacts(tmp_path, deps=deps_payload(),
                                        code=code_payload(),
                                        mail=mail_payload()))
    assert ledger.external
    for entry in ledger.external:
        assert entry.status == asr.STATUS_NOT_ASSESSED
        assert "separate assessment" in entry.reason


def test_a_failed_stage_shows_as_failed_not_absent(tmp_path):
    out = artifacts(tmp_path)
    manifest = {"stages": [{"name": "email posture", "status": "failed",
                            "error": "MailAuditError: DNS unreachable"}]}
    entry = entry_for(asr.build_ledger(out, manifest=manifest), "email_auth")
    assert entry.status == asr.STATUS_FAILED
    assert "DNS unreachable" in entry.reason


def test_manifest_is_read_from_disk_when_not_supplied(tmp_path):
    out = artifacts(tmp_path)
    (out / "run.json").write_text(json.dumps({
        "stages": [{"name": "source code", "status": "failed",
                    "error": "boom"}]}), encoding="utf-8")
    assert entry_for(asr.build_ledger(out), "source_code").status == (
        asr.STATUS_FAILED)


# ---------------------------------------------------------------------------
# Aggregates
# ---------------------------------------------------------------------------

def test_examined_count_ignores_unassessed_classes(tmp_path):
    ledger = asr.build_ledger(artifacts(tmp_path, deps=deps_payload(),
                                        code=code_payload()))
    assert ledger.examined_classes == 2
    assert len(ledger.covered) > 2
    assert len(ledger.unexamined) > 0


def test_findings_are_totalled(tmp_path):
    ledger = asr.build_ledger(artifacts(tmp_path, deps=deps_payload(3),
                                        code=code_payload(2),
                                        mail=mail_payload(findings=4)))
    assert ledger.total_findings == 9


def test_unit_coverage_only_counts_classes_with_a_denominator(tmp_path):
    ledger = asr.build_ledger(artifacts(tmp_path, deps=deps_payload(checked=10),
                                        code=code_payload(scanned=8)))
    assert ledger.unit_coverage() == (18, 18)


def test_json_view_is_serialisable_and_complete(tmp_path):
    ledger = asr.build_ledger(artifacts(tmp_path, deps=deps_payload(),
                                        code=code_payload()))
    payload = ledger.to_dict()
    assert payload["classes_examined"] == 2
    assert payload["classes_in_tool_scope"] >= 7
    assert payload["unexamined"]
    assert payload["entries"]
    json.dumps(payload)


# ---------------------------------------------------------------------------
# Rendering -- must not read as reassurance
# ---------------------------------------------------------------------------

def test_text_ledger_states_both_denominators(tmp_path):
    ledger = asr.build_ledger(artifacts(tmp_path, deps=deps_payload(),
                                        code=code_payload()))
    text = asr.text_ledger(ledger)
    assert "what nobody looked at" in text
    assert "class(es) in this tool's scope" in text
    assert "outside it" in text
    assert "NOT examined" in text


def test_no_bare_coverage_percentage_is_printed(tmp_path):
    """A '100%' beside a 2-of-7 assessment would be exactly the false
    reassurance this ledger exists to prevent."""
    ledger = asr.build_ledger(artifacts(tmp_path, deps=deps_payload(),
                                        code=code_payload()))
    assert ledger.examined_classes < len(ledger.covered)

    for text in (asr.text_ledger(ledger), asr.markdown_ledger(ledger)):
        assert "100%" not in text
        assert "%)" not in text


def test_unit_figure_is_explicitly_scoped(tmp_path):
    ledger = asr.build_ledger(artifacts(tmp_path, deps=deps_payload()))
    assert "Within those examined classes" in asr.text_ledger(ledger)
    markdown = asr.markdown_ledger(ledger)
    assert "not** an overall coverage figure" in markdown


def test_findings_count_is_qualified(tmp_path):
    ledger = asr.build_ledger(artifacts(tmp_path, deps=deps_payload(3)))
    text = asr.text_ledger(ledger)
    assert "reflects ONLY the classes marked ASSESSED" in text


def test_labels_are_not_truncated_mid_word(tmp_path):
    ledger = asr.build_ledger(artifacts(tmp_path))
    text = asr.text_ledger(ledger)
    for entry in ledger.covered:
        assert entry.label in text, f"{entry.label!r} was cut off"


def test_markdown_lists_external_classes(tmp_path):
    markdown = asr.markdown_ledger(asr.build_ledger(artifacts(tmp_path)))
    assert "Outside this assessment entirely" in markdown
    assert "Network and host infrastructure" in markdown


def test_markdown_surfaces_partial_reasons(tmp_path):
    out = artifacts(tmp_path, sbom=sbom_payload(not_checked=12,
                                                reasons={"no purl": 12}))
    markdown = asr.markdown_ledger(asr.build_ledger(out))
    assert "Partial coverage" in markdown
    assert "no purl" in markdown


# ---------------------------------------------------------------------------
# AI model runtime behaviour
# ---------------------------------------------------------------------------

def probe_payload(susceptible=2, resisted=4, inconclusive=0,
                  established=True):
    return {
        "tool": "coldlight canary",
        "target": "http://localhost:8765/api/chat",
        "verdict_established": established,
        "counts": {"probes": susceptible + resisted + inconclusive,
                   "susceptible": susceptible, "resisted": resisted,
                   "inconclusive": inconclusive},
        "findings": [{"probe_id": f"P{i}"} for i in range(susceptible)],
    }


def test_runtime_behaviour_is_not_assessed_without_a_probe(tmp_path):
    """A static scan must not let a live model read as checked."""
    ledger = asr.build_ledger(artifacts(tmp_path, ai=code_payload()))
    entry = entry_for(ledger, "ai_runtime")
    assert entry.status == asr.STATUS_NOT_ASSESSED
    assert "no live probe" in entry.reason
    assert "unknown rather than acceptable" in entry.reason


def test_runtime_behaviour_is_assessed_after_a_probe(tmp_path):
    ledger = asr.build_ledger(artifacts(tmp_path, probe=probe_payload()))
    entry = entry_for(ledger, "ai_runtime")
    assert entry.status == asr.STATUS_ASSESSED
    assert entry.findings == 2
    assert entry.checked == 6
    assert entry.total == 6


def test_all_inconclusive_probes_are_a_failure_not_a_pass(tmp_path):
    """Probes that reached no verdict establish nothing."""
    ledger = asr.build_ledger(artifacts(tmp_path, probe=probe_payload(
        susceptible=0, resisted=0, inconclusive=6, established=False)))
    entry = entry_for(ledger, "ai_runtime")
    assert entry.status == asr.STATUS_FAILED
    assert entry.findings == 0
    assert entry.checked == 0
    assert "none reached a verdict" in entry.reason


def test_partially_inconclusive_probe_run_says_so(tmp_path):
    ledger = asr.build_ledger(artifacts(tmp_path, probe=probe_payload(
        susceptible=1, resisted=2, inconclusive=3)))
    entry = entry_for(ledger, "ai_runtime")
    assert entry.status == asr.STATUS_ASSESSED
    assert entry.checked == 3
    assert entry.total == 6
    assert "3 probe(s) reached no verdict" in entry.reason


def test_runtime_class_refuses_to_claim_robustness(tmp_path):
    ledger = asr.build_ledger(artifacts(tmp_path, probe=probe_payload(
        susceptible=0, resisted=6)))
    entry = entry_for(ledger, "ai_runtime")
    assert "never disproved" in entry.note


def test_static_ai_class_points_at_the_runtime_class(tmp_path):
    """The static note must stay true now that probing exists."""
    ledger = asr.build_ledger(artifacts(tmp_path, ai=code_payload()))
    note = entry_for(ledger, "ai_ml").note
    assert "runtime behaviour" in note
    assert "NOT established" not in note


def test_failed_probe_stage_is_reported_as_failed(tmp_path):
    ledger = asr.build_ledger(
        artifacts(tmp_path),
        manifest={"stages": [{"name": "AI runtime behaviour",
                              "status": "failed",
                              "error": "endpoint refused the connection"}]})
    entry = entry_for(ledger, "ai_runtime")
    assert entry.status == asr.STATUS_FAILED
    assert "refused the connection" in entry.reason


# ---------------------------------------------------------------------------
# Ledger structure
# ---------------------------------------------------------------------------

def test_every_class_appears_exactly_once(tmp_path):
    """Regression: a new history branch was added alongside the old one, so
    "Secrets in version history" was listed twice -- once ASSESSED and once
    NOT ASSESSED. entry_for() returns the first match, so every per-class
    test still passed while the printed ledger contradicted itself.
    """
    import collections
    ledger = asr.build_ledger(artifacts(tmp_path, code=code_payload(),
                                        history=history_payload()))
    counts = collections.Counter(e.key for e in ledger.entries)
    assert [key for key, n in counts.items() if n > 1] == []
    assert len(ledger.entries) == len(asr.CLASSES)


def test_every_declared_class_reaches_the_ledger(tmp_path):
    ledger = asr.build_ledger(artifacts(tmp_path))
    assert {e.key for e in ledger.entries} == {c.key for c in asr.CLASSES}


# ---------------------------------------------------------------------------
# Secrets in version history
# ---------------------------------------------------------------------------

def history_payload(findings=3, recoverable=2, commits=8, assessed=True,
                    error=""):
    return {
        "tool": "coldlight history",
        "assessed": assessed,
        "commits_scanned": commits,
        "repository": {"shallow": not assessed, "error": error},
        "counts": {"findings": findings, "recoverable_only": recoverable,
                   "still_in_head": findings - recoverable},
        "findings": [{"rule_id": f"SECRET-{i}"} for i in range(findings)],
    }


def test_history_is_assessed_when_a_scan_ran(tmp_path):
    ledger = asr.build_ledger(artifacts(tmp_path, history=history_payload()))
    entry = entry_for(ledger, "secrets_history")
    assert entry.status == asr.STATUS_ASSESSED
    assert entry.findings == 3
    assert entry.checked == 8
    assert "2 secret(s) no longer in HEAD" in entry.reason


def test_a_shallow_history_scan_is_a_failure_not_a_pass(tmp_path):
    """The whole point: a truncated history finds nothing and looks clean."""
    ledger = asr.build_ledger(artifacts(tmp_path, history=history_payload(
        findings=0, recoverable=0, commits=1, assessed=False,
        error="this is a SHALLOW clone")))
    entry = entry_for(ledger, "secrets_history")
    assert entry.status == asr.STATUS_FAILED
    assert "SHALLOW" in entry.reason


def test_history_note_states_what_is_out_of_reach(tmp_path):
    ledger = asr.build_ledger(artifacts(tmp_path, history=history_payload()))
    note = entry_for(ledger, "secrets_history").note
    assert "reflog" in note
    assert "rotated" in note


# ---------------------------------------------------------------------------
# Known-tool indicators
# ---------------------------------------------------------------------------

def ioc_payload(*, findings=2, total=9, active=8, current=False,
                note="1 of 9 indicator(s) are past their validity date"):
    return {
        "tool": "coldlight ioc",
        "findings": [{"indicator_id": f"I{i}"} for i in range(findings)],
        "corroboration_required": [],
        "expired": [],
        "indicators_total": total,
        "indicators_active": active,
        "fully_current": current,
        "coverage_note": note,
    }


def test_the_indicator_denominator_is_indicators_not_files(tmp_path):
    ledger = asr.build_ledger(artifacts(tmp_path, ioc=ioc_payload()))
    entry = entry_for(ledger, "ioc")
    assert entry.unit == "indicators"
    assert (entry.checked, entry.total) == (8, 9)
    assert entry.findings == 2


def test_a_pack_that_has_started_expiring_is_partial(tmp_path):
    """The common case, and the interesting one: the scan ran, but the pack
    no longer covers what it claims to."""
    entry = entry_for(asr.build_ledger(artifacts(tmp_path, ioc=ioc_payload())),
                      "ioc")
    assert entry.status == asr.STATUS_PARTIAL
    assert "validity date" in entry.reason


def test_a_fully_current_pack_is_assessed(tmp_path):
    ledger = asr.build_ledger(artifacts(
        tmp_path, ioc=ioc_payload(total=4, active=4, current=True, note="")))
    assert entry_for(ledger, "ioc").status == asr.STATUS_ASSESSED


def test_an_indicator_report_with_no_indicators_is_failed(tmp_path):
    ledger = asr.build_ledger(artifacts(
        tmp_path, ioc=ioc_payload(findings=0, total=0, active=0, note="")))
    entry = entry_for(ledger, "ioc")
    assert entry.status == asr.STATUS_FAILED
    assert "nothing was actually looked for" in entry.reason


def test_an_all_expired_pack_is_failed_rather_than_partial(tmp_path):
    """PARTIAL would say the class was covered in part. Nothing the pack
    still stands behind was looked for, so it was not covered at all."""
    ledger = asr.build_ledger(artifacts(
        tmp_path, ioc=ioc_payload(findings=0, total=3, active=0)))
    entry = entry_for(ledger, "ioc")
    assert entry.status == asr.STATUS_FAILED
    assert "has expired" in entry.reason
    assert entry.checked == 0


def test_no_pack_at_all_is_not_assessed(tmp_path):
    entry = entry_for(asr.build_ledger(artifacts(tmp_path)), "ioc")
    assert entry.status == asr.STATUS_NOT_ASSESSED
    assert "no indicator pack was supplied" in entry.reason


# ---------------------------------------------------------------------------
# Stage names: "it failed" and "nobody ran it" are different sentences
# ---------------------------------------------------------------------------

def failed_stage_ledger(tmp_path, name, error):
    out = tmp_path / "out"
    out.mkdir(exist_ok=True)
    return asr.build_ledger(out, manifest={"stages": [
        {"name": name, "status": "failed", "error": error}]})


def test_every_stage_name_the_ledger_reads_is_a_real_stage():
    """A name that does not match the stage table degrades silently into
    "nobody ran it": the class still reads NOT ASSESSED, so nothing fails
    loudly. "ai/ml" sat in this map against a stage called "AI/ML systems".
    """
    import coldlight_assess as ra

    real = {name for name, _enabled, _fn in ra.STAGES}
    unknown = set(asr.STAGE_NAMES.values()) - real
    assert not unknown, f"not stage names in coldlight_assess: {unknown}"
    assert set(asr.STAGE_NAMES) <= set(asr.CLASS_BY_KEY)


def test_a_failed_indicator_stage_is_not_reported_as_one_nobody_ran(tmp_path):
    entry = entry_for(failed_stage_ledger(
        tmp_path, asr.STAGE_NAMES["ioc"], "the pack would not load"), "ioc")
    assert entry.status == asr.STATUS_FAILED
    assert "the pack would not load" in entry.reason


def test_a_failed_ai_stage_is_not_reported_as_one_nobody_ran(tmp_path):
    """The bug the map above was introduced to stop: a crashed AI scan read
    as one that had never been configured."""
    entry = entry_for(failed_stage_ledger(
        tmp_path, asr.STAGE_NAMES["ai_ml"], "it crashed"), "ai_ml")
    assert entry.status == asr.STATUS_FAILED
    assert "it crashed" in entry.reason
# ---------------------------------------------------------------------------
# The time axis: this ledger against an earlier one
#
# --require-complete asks whether a run is complete. It cannot ask whether a
# run is weaker than the last one, which is the question that catches rot: a
# class falling from ASSESSED to PARTIAL reads as an ordinary PARTIAL row to
# every reader who did not memorise last month's report.
#
# The hard part is not detecting a fall. It is NOT firing on healthy change.
# A gate that goes red when a repository grows is a gate somebody switches
# off, and a switched-off gate catches nothing -- so the cases below that
# assert "no regression" carry as much weight as the ones that assert one.
# ---------------------------------------------------------------------------

def ledger_of(status=asr.STATUS_PARTIAL, checked=None, total=None,
              key="dependencies", label="Language dependencies"):
    """A one-class ledger, so each test is about exactly one movement."""
    ledger = asr.Ledger(generated="2026-11-25T00:00:00Z", source="today")
    ledger.entries.append(asr.LedgerEntry(
        key=key, label=label, tier=asr.TIER_COVERED, status=status,
        checked=checked, total=total))
    return ledger


def earlier(status=asr.STATUS_PARTIAL, checked=None, total=None,
            key="dependencies", entries=None):
    """An earlier ledger in the shape it comes off disk: a plain dict."""
    if entries is None:
        entries = [{"key": key, "label": "Language dependencies",
                    "status": status, "checked": checked, "total": total}]
    return {"tool": asr.LEDGER_TOOL, "generated": "2026-10-25T00:00:00Z",
            "source": "last month", "entries": entries}


def moved(now, then):
    """The single change between two one-class ledgers, as a kind."""
    comparison = asr.compare_ledgers(now, then, "last-month.json")
    if comparison.degraded:
        return asr.CHANGE_DEGRADED
    if comparison.improved:
        return asr.CHANGE_IMPROVED
    if comparison.uncomparable:
        return asr.CHANGE_UNCOMPARABLE
    return "held"


# ---- a status that moved --------------------------------------------------

def test_a_class_that_fell_from_assessed_to_partial_is_a_regression():
    comparison = asr.compare_ledgers(
        ledger_of(asr.STATUS_PARTIAL), earlier(asr.STATUS_ASSESSED), "p.json")
    assert len(comparison.degraded) == 1
    assert comparison.degraded[0].detail == (
        "status fell from ASSESSED to PARTIAL")


def test_a_class_that_rose_is_reported_and_never_fails():
    """Reported, because a comparison that showed only bad news would be as
    partial a picture as a report that showed only good."""
    comparison = asr.compare_ledgers(
        ledger_of(asr.STATUS_ASSESSED), earlier(asr.STATUS_PARTIAL), "p.json")
    assert not comparison.degraded
    assert len(comparison.improved) == 1


def test_an_unchanged_ledger_shows_no_movement():
    comparison = asr.compare_ledgers(
        ledger_of(asr.STATUS_PARTIAL, 12, 20),
        earlier(asr.STATUS_PARTIAL, 12, 20), "p.json")
    assert not comparison.degraded
    assert not comparison.improved
    assert comparison.compared == 1


@pytest.mark.parametrize("worse,better", [
    (asr.STATUS_FAILED, asr.STATUS_NOT_ASSESSED),
    (asr.STATUS_FAILED, asr.STATUS_ELSEWHERE),
    (asr.STATUS_FAILED, asr.STATUS_PARTIAL),
    (asr.STATUS_FAILED, asr.STATUS_ASSESSED),
    (asr.STATUS_NOT_ASSESSED, asr.STATUS_ELSEWHERE),
    (asr.STATUS_NOT_ASSESSED, asr.STATUS_PARTIAL),
    (asr.STATUS_NOT_ASSESSED, asr.STATUS_ASSESSED),
    # ELSEWHERE below PARTIAL, and the reason is the whole design of the
    # evidence feature: what this tool examined partially is a result it
    # produced and can produce again, while an ELSEWHERE row is an assertion
    # from a file -- ColdLight has not seen that report, cannot confirm it
    # exists, and cannot check it says what the evidence file claims. More
    # assurance than nobody looking; less than looking ourselves.
    (asr.STATUS_ELSEWHERE, asr.STATUS_PARTIAL),
    (asr.STATUS_ELSEWHERE, asr.STATUS_ASSESSED),
    (asr.STATUS_PARTIAL, asr.STATUS_ASSESSED),
])
def test_every_ordered_pair_of_statuses_moves_the_way_its_name_implies(
        worse, better):
    """_STATUS_RANK sat in this module unread from the day it was written
    until the comparison needed it. Asserted over every ordered pair rather
    than by its values, so the ordering is pinned by meaning: a status added
    without a rank raises KeyError here instead of on a real ledger.

    It did exactly that when ELSEWHERE was added, which is why the pairs
    above are a declaration and not a transcription of the numbers."""
    assert set(asr._STATUS_RANK) == {
        asr.STATUS_ASSESSED, asr.STATUS_PARTIAL, asr.STATUS_ELSEWHERE,
        asr.STATUS_NOT_ASSESSED, asr.STATUS_FAILED}
    assert moved(ledger_of(worse), earlier(better)) == asr.CHANGE_DEGRADED
    assert moved(ledger_of(better), earlier(worse)) == asr.CHANGE_IMPROVED


# ---- a share that moved under an unchanged status -------------------------

@pytest.mark.parametrize("what,then_pair,now_pair,expected", [
    ("pins loosened, nothing added", (20, 20), (12, 20), asr.CHANGE_DEGRADED),
    ("surface grew, none of it pinned", (12, 20), (12, 30),
     asr.CHANGE_DEGRADED),
    ("one single new unpinned component", (12, 20), (12, 21),
     asr.CHANGE_DEGRADED),
    ("surface grew, coverage held", (12, 20), (18, 30), "held"),
    ("dependencies removed, share held", (12, 20), (6, 10), "held"),
    ("the same share, different integers", (1, 2), (2, 4), "held"),
    ("one more component pinned", (12, 20), (13, 20), asr.CHANGE_IMPROVED),
    ("surface grew and coverage with it", (12, 20), (21, 30),
     asr.CHANGE_IMPROVED),
])
def test_the_share_decides_not_the_raw_count(what, then_pair, now_pair,
                                             expected):
    """The raw checked count moves for innocent reasons in both directions:
    dropping five dependencies lowers it, and a repository that doubled in
    size raises it while coverage halves. Three of these eight cases exist
    only to assert the gate stays quiet, because a gate that fires on growth
    is one that gets switched off."""
    assert moved(ledger_of(asr.STATUS_PARTIAL, *now_pair),
                 earlier(asr.STATUS_PARTIAL, *then_pair)) == expected, what


def test_one_more_unknown_component_is_a_regression_at_any_scale():
    """The epsilon in the share comparison is there for float representation
    only. It is not a "small enough to ignore" threshold: deciding which
    unknowns are too small to mention is the reasoning this ledger exists to
    refuse, so a single new unknown in ten thousand still counts."""
    assert moved(ledger_of(asr.STATUS_PARTIAL, 9999, 10000),
                 earlier(asr.STATUS_PARTIAL, 10000, 10000)) == (
        asr.CHANGE_DEGRADED)


def test_a_status_fall_outranks_a_coverage_rise():
    """One verdict per class. A class whose coverage rose while its status
    fell is weaker, and reporting both movements would let a reader pick."""
    comparison = asr.compare_ledgers(
        ledger_of(asr.STATUS_PARTIAL, 20, 20),
        earlier(asr.STATUS_ASSESSED, 12, 20), "p.json")
    assert len(comparison.degraded) == 1
    assert not comparison.improved
    assert "status fell" in comparison.degraded[0].detail


@pytest.mark.parametrize("then_pair,now_pair", [
    ((None, None), (None, None)),
    ((None, None), (12, 20)),
    ((12, 20), (None, None)),
])
def test_a_class_with_no_denominator_is_compared_on_status_alone(then_pair,
                                                                 now_pair):
    """Awareness has no denominator by design -- the number of people who
    received the lure is not known to this tool. Such a class still compares
    on status, and never invents a share to compare."""
    assert moved(ledger_of(asr.STATUS_PARTIAL, *now_pair),
                 earlier(asr.STATUS_PARTIAL, *then_pair)) == "held"


@pytest.mark.parametrize("checked,total", [
    ("12", 20), (12, "20"), (12, 0), (12, -1), (-1, 20), (True, 20),
    (None, 20), (12, None), ({}, []),
])
def test_a_malformed_earlier_denominator_never_becomes_a_share(checked,
                                                               total):
    """An older or hand-edited ledger must not crash the comparison, and must
    not yield a share from values that cannot carry one. bool is an int in
    Python, so True/20 would otherwise read as a real 5% coverage."""
    assert moved(ledger_of(asr.STATUS_PARTIAL, 12, 20),
                 earlier(asr.STATUS_PARTIAL, checked, total)) == "held"


# ---- the honesty guards ---------------------------------------------------

def test_a_file_that_is_not_a_ledger_is_refused(tmp_path):
    """The quiet failure this guards: a deps.json passed here by mistake
    parses as JSON, offers no classes to compare, and would let the
    comparison report no regressions about a file that never held a ledger."""
    path = tmp_path / "deps.json"
    path.write_text(json.dumps(deps_payload()), encoding="utf-8")
    with pytest.raises(asr.AssuranceError) as exc:
        asr.load_ledger(path)
    assert "not an assurance ledger" in str(exc.value)


def test_a_ledger_with_no_entries_list_is_refused(tmp_path):
    path = tmp_path / "ledger.json"
    path.write_text(json.dumps({"tool": asr.LEDGER_TOOL}), encoding="utf-8")
    with pytest.raises(asr.AssuranceError) as exc:
        asr.load_ledger(path)
    assert "no" in str(exc.value) and "entries" in str(exc.value)


def test_unparseable_json_is_refused(tmp_path):
    path = tmp_path / "ledger.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(asr.AssuranceError):
        asr.load_ledger(path)


def test_a_real_ledger_round_trips_through_the_loader(tmp_path):
    """The loader's validation has to accept what this tool actually writes,
    or the gate is unusable the first time somebody runs it."""
    built = asr.build_ledger(artifacts(tmp_path, deps=deps_payload()))
    path = tmp_path / "ledger.json"
    path.write_text(json.dumps(built.to_dict()), encoding="utf-8")
    comparison = asr.compare_ledgers(built, asr.load_ledger(path), str(path))
    assert comparison.compared == len(built.entries)
    assert not comparison.degraded and not comparison.improved


def test_comparing_against_nothing_comparable_raises_instead_of_passing():
    """The one that matters most. Zero comparable classes has exactly one
    honest answer, and "no regressions" is not it."""
    with pytest.raises(asr.AssuranceError) as exc:
        asr.compare_ledgers(ledger_of(), earlier(entries=[]), "p.json")
    assert "false pass" in str(exc.value)


def test_an_unrecognised_earlier_status_is_not_quietly_compared():
    now = ledger_of(asr.STATUS_ASSESSED)
    now.entries.append(asr.LedgerEntry(
        key="sbom", label="Bill of materials", tier=asr.TIER_COVERED,
        status=asr.STATUS_ASSESSED))
    comparison = asr.compare_ledgers(
        now,
        earlier(entries=[{"key": "dependencies", "status": "PROBABLY FINE"},
                         {"key": "sbom", "status": asr.STATUS_ASSESSED}]),
        "p.json")
    assert comparison.compared == 1
    assert len(comparison.uncomparable) == 1
    assert comparison.uncomparable[0].key == "dependencies"
    assert "not one this version recognises" in (
        comparison.uncomparable[0].detail)


def test_a_class_absent_from_the_earlier_ledger_is_reported():
    now = ledger_of(asr.STATUS_ASSESSED, key="dependencies")
    now.entries.append(asr.LedgerEntry(
        key="sbom", label="Bill of materials", tier=asr.TIER_COVERED,
        status=asr.STATUS_PARTIAL))
    comparison = asr.compare_ledgers(
        now, earlier(asr.STATUS_PARTIAL, key="sbom"), "p.json")
    assert comparison.compared == 1
    assert [c.key for c in comparison.uncomparable] == ["dependencies"]
    assert "absent from the earlier ledger" in (
        comparison.uncomparable[0].detail)


def test_a_class_the_earlier_ledger_had_and_this_one_lacks_is_reported():
    """The more dangerous of the two directions, and the one the first draft
    of compare_ledgers dropped with no else -- the same shape as the bug the
    previous fix was about. A vanished row does not go red; the table simply
    gets shorter, and two reports read side by side show nothing at all."""
    comparison = asr.compare_ledgers(
        ledger_of(key="dependencies"),
        earlier(entries=[
            {"key": "dependencies", "status": asr.STATUS_PARTIAL},
            {"key": "a_class_this_version_dropped", "label": "Retired",
             "status": asr.STATUS_ASSESSED}]),
        "p.json")
    vanished = [c for c in comparison.uncomparable
                if c.key == "a_class_this_version_dropped"]
    assert len(vanished) == 1
    assert "no row for it at all" in vanished[0].detail
    assert vanished[0].before == asr.STATUS_ASSESSED


def test_an_older_ledger_missing_the_coverage_keys_still_compares():
    """`--no-worse-than` has to work against a ledger written before the
    fields it reads existed, or the gate cannot be adopted without first
    throwing away every ledger already on disk."""
    comparison = asr.compare_ledgers(
        ledger_of(asr.STATUS_PARTIAL, 12, 20),
        {"tool": asr.LEDGER_TOOL,
         "entries": [{"key": "dependencies", "status": asr.STATUS_PARTIAL}]},
        "p.json")
    assert comparison.compared == 1
    assert not comparison.degraded


def test_the_comparison_says_nothing_about_findings():
    """Whether a new CVE appeared is `coldlight baseline`'s question and it
    already answers it. Two surfaces answering one question by different
    means is how a report ends up contradicting itself."""
    now = ledger_of(asr.STATUS_ASSESSED, 20, 20)
    now.entries[0].findings = 99
    comparison = asr.compare_ledgers(
        now, earlier(asr.STATUS_ASSESSED, 20, 20), "p.json")
    assert not comparison.degraded
    assert "finding" not in json.dumps(comparison.to_dict()).lower()


# ---- the rendering -------------------------------------------------------

def degraded_pair():
    return (ledger_of(asr.STATUS_PARTIAL, 12, 20),
            earlier(asr.STATUS_ASSESSED, 20, 20))


def test_the_text_report_names_how_many_classes_it_compared():
    now, then = degraded_pair()
    text = asr.text_ledger(now, asr.compare_ledgers(now, then, "p.json"))
    assert "1 class(es)." in text
    assert "WEAKER" in text


def test_no_regression_is_never_claimed_without_its_denominator():
    """A clean verdict over an unstated denominator is the exact shape of
    claim this module exists to refuse, and the comparison is not exempt
    from the rule it enforces on everything else."""
    now = ledger_of(asr.STATUS_PARTIAL, 12, 20)
    comparison = asr.compare_ledgers(
        now, earlier(asr.STATUS_PARTIAL, 12, 20), "p.json")
    text = asr.text_ledger(now, comparison)
    assert "No class is weaker than it was, across the 1 compared." in text


def test_an_uncomparable_class_is_never_counted_as_holding():
    now = ledger_of(asr.STATUS_PARTIAL, 12, 20)
    comparison = asr.compare_ledgers(
        now, earlier(entries=[
            {"key": "dependencies", "status": asr.STATUS_PARTIAL,
             "checked": 12, "total": 20},
            {"key": "sbom", "status": asr.STATUS_ASSESSED}]), "p.json")
    text = asr.text_ledger(now, comparison)
    assert "neither held nor improved" in text


@pytest.mark.parametrize("render", ["text_ledger", "markdown_ledger"])
def test_both_renderings_carry_every_regression(render):
    now, then = degraded_pair()
    comparison = asr.compare_ledgers(now, then, "p.json")
    out = getattr(asr, render)(now, comparison)
    for change in comparison.degraded:
        assert change.detail in out
    assert str(comparison.compared) in out


def test_both_renderings_draw_the_comparison_from_one_writer():
    """The defect the previous fix was about was one surface's logic written
    twice and applied once. Two renderings of one verdict drift, and the half
    that drifts is whichever one nobody reads in CI."""
    import inspect

    for fn in (asr.text_ledger, asr.markdown_ledger):
        assert "_comparison_lines" in inspect.getsource(fn), fn.__name__


@pytest.mark.parametrize("render", ["text_ledger", "markdown_ledger"])
def test_the_renderings_still_take_a_ledger_alone(render, tmp_path):
    """The comparison is optional, so every existing caller -- the engagement
    report among them -- keeps working untouched."""
    ledger = asr.build_ledger(artifacts(tmp_path, deps=deps_payload()))
    out = getattr(asr, render)(ledger)
    assert "Compared against" not in out
    assert "Against the last assessment" not in out


def test_the_json_comparison_carries_the_earlier_ledger_provenance():
    """A gate's verdict is worth nothing without the thing it compared
    against, and "it passed" six months after the fact needs the date."""
    now, then = degraded_pair()
    data = asr.compare_ledgers(now, then, "last-month.json").to_dict()
    assert data["previous_path"] == "last-month.json"
    assert data["previous_generated"] == "2026-10-25T00:00:00Z"
    assert data["previous_source"] == "last month"
    assert data["classes_compared"] == 1
    assert len(data["degraded"]) == 1
# ---------------------------------------------------------------------------
# The detection row: a constant until it read a file
#
# It was appended unconditionally as NOT ASSESSED without opening anything,
# which is the same defect as the hard-coded ASSESSED this file's other new
# section is about, pointing the other way. Both are rows that no evidence
# could move.
# ---------------------------------------------------------------------------

def detection_sheet(tmp_path, *outcomes, name="detection"):
    """An assess output directory holding one outcome sheet."""
    import coldlight_detect as rd

    out = tmp_path / "out"
    out.mkdir(exist_ok=True)
    hits = [{"run_id": f"r{i}", "hostname": "LT", "username": "u",
             "vector": "usb", "timestamp_utc": "2026-11-20T09:14:02Z"}
            for i in range(1, len(outcomes) + 1)]
    data = rd.outcome_skeleton(hits)
    for row, outcome in zip(data["rows"], outcomes):
        row["outcome"] = outcome
    (out / f"{name}.json").write_text(json.dumps(data), encoding="utf-8")
    return out


def test_with_no_outcome_sheet_detection_is_still_not_assessed(tmp_path):
    entry = entry_for(asr.build_ledger(artifacts(tmp_path)), "detection")
    assert entry.status == asr.STATUS_NOT_ASSESSED
    assert "no detection validation was performed" in entry.reason


def test_emitted_rules_alone_are_still_not_coverage(tmp_path):
    """The module's founding rule: shipping a Sigma rule says nothing about
    whether anyone would have noticed."""
    out = tmp_path / "out"
    (out / "sigma").mkdir(parents=True)
    entry = entry_for(asr.build_ledger(out), "detection")
    assert entry.status == asr.STATUS_NOT_ASSESSED
    assert "detect validate" in entry.reason


def test_a_sheet_nobody_filled_in_is_not_coverage(tmp_path):
    """The file most likely to exist, because generating it is the easy
    half. Counting it would make this row mean "somebody ran a command"
    instead of "somebody looked"."""
    entry = entry_for(
        asr.build_ledger(detection_sheet(tmp_path, None, None, None)),
        "detection")
    assert entry.status == asr.STATUS_NOT_ASSESSED
    assert entry.checked == 0
    assert entry.total == 3
    assert "no outcome has been recorded" in entry.reason


def test_a_fully_answered_sheet_assesses_the_class(tmp_path):
    entry = entry_for(
        asr.build_ledger(detection_sheet(
            tmp_path, "alerted", "logged", "no_telemetry", "alerted")),
        "detection")
    assert entry.status == asr.STATUS_ASSESSED
    assert entry.checked == 4 and entry.total == 4


def test_the_findings_are_the_misses_not_the_hits(tmp_path):
    """For every other class a finding is something wrong with the thing
    assessed. For this one it is something wrong with the watching."""
    entry = entry_for(
        asr.build_ledger(detection_sheet(
            tmp_path, "alerted", "logged", "no_telemetry", "alerted")),
        "detection")
    assert entry.findings == 2


def test_a_half_answered_sheet_is_partial(tmp_path):
    entry = entry_for(
        asr.build_ledger(detection_sheet(
            tmp_path, "alerted", "logged", None, None)), "detection")
    assert entry.status == asr.STATUS_PARTIAL
    assert entry.checked == 2 and entry.total == 4
    assert "have not been checked in the SIEM" in entry.reason


def test_an_unreadable_sheet_is_failed_not_unassessed(tmp_path):
    """Someone tried and the artifact is unusable. That is a different
    sentence from nobody having validated anything, and a different one
    again from a pass."""
    out = tmp_path / "out"
    out.mkdir()
    (out / "detection.json").write_text('{"artifact": "something else"}',
                                        encoding="utf-8")
    entry = entry_for(asr.build_ledger(out), "detection")
    assert entry.status == asr.STATUS_FAILED
    assert "could not be read" in entry.reason


def test_a_typo_in_one_outcome_fails_the_row_rather_than_being_guessed(
        tmp_path):
    entry = entry_for(
        asr.build_ledger(detection_sheet(tmp_path, "alerted", "detected")),
        "detection")
    assert entry.status == asr.STATUS_FAILED
    assert "not one of" in entry.reason


def test_the_ledger_judges_the_rows_it_has_and_claims_no_more(tmp_path):
    """Answers for every row the sheet HAS is all this row can speak to.
    Whether the sheet covers every hit that happened needs the hits
    database, which the ledger does not have -- so that cross-check lives
    in `detect outcomes --db`, and the ledger does not pretend to it.

    An earlier draft had the ledger condition on orphaned/unrecorded counts
    that it could never populate, which a probe caught by breaking the
    condition without a single test noticing."""
    import coldlight_detect as rd

    out = tmp_path / "out"
    out.mkdir()
    data = rd.outcome_skeleton([{"run_id": "r1", "vector": "usb",
                                 "timestamp_utc": "2026-11-20T09:14:02Z"}])
    data["rows"][0]["outcome"] = "alerted"
    data["rows"].append({"run_id": "r2", "outcome": "alerted"})
    (out / "detection.json").write_text(json.dumps(data), encoding="utf-8")
    entry = entry_for(asr.build_ledger(out), "detection")
    assert entry.status == asr.STATUS_ASSESSED
    assert entry.checked == 2


def test_the_detection_stage_name_matches_a_real_stage():
    """STAGE_NAMES gained a detection entry, and a wrong spelling degrades
    silently into "nobody ran it" -- which is exactly the bug this row had
    for its whole life."""
    import coldlight_assess as ra

    assert asr.STAGE_NAMES["detection"] in {n for n, _e, _f in ra.STAGES}


def test_a_failed_detection_stage_is_not_reported_as_one_nobody_ran(tmp_path):
    entry = entry_for(failed_stage_ledger(
        tmp_path, asr.STAGE_NAMES["detection"], "sigma dir unwritable"),
        "detection")
    assert entry.status == asr.STATUS_FAILED
    assert "sigma dir unwritable" in entry.reason


def test_a_detection_row_can_now_reach_every_status(tmp_path):
    """The point of the whole change. For its whole life this row was a
    constant, and a class no evidence can move is not cautious -- it is
    unfalsifiable."""
    seen = {
        entry_for(asr.build_ledger(artifacts(tmp_path)), "detection").status,
        entry_for(asr.build_ledger(
            detection_sheet(tmp_path, None)), "detection").status,
        entry_for(asr.build_ledger(
            detection_sheet(tmp_path, "alerted", None)), "detection").status,
        entry_for(asr.build_ledger(
            detection_sheet(tmp_path, "alerted")), "detection").status,
    }
    assert seen == {asr.STATUS_NOT_ASSESSED, asr.STATUS_PARTIAL,
                    asr.STATUS_ASSESSED}


# ---------------------------------------------------------------------------
# Web surface posture
#
# The command produced findings the deliverable understood long before this
# row existed, so `assess` could audit nothing and the ledger had no way to
# say so. These assert the row distinguishes the four states the reader
# cares about, and that "could not tell" is never one of the clean ones.
# ---------------------------------------------------------------------------

def web_payload(url="https://example.com", findings=2,
                inconclusive_software=False, subdomain_note=""):
    return {
        "url": url,
        "findings": [{"check": f"W{i}"} for i in range(findings)],
        "software": ([{"header": "Server",
                       "inconclusive": "no version is disclosed"}]
                     if inconclusive_software else []),
        "subdomain_note": subdomain_note,
    }


def test_a_web_audit_is_assessed_and_carries_its_findings(tmp_path):
    out = artifacts(tmp_path, web=web_payload(findings=4))
    entry = entry_for(asr.build_ledger(out), "web_surface")
    assert entry.status == asr.STATUS_ASSESSED
    assert entry.findings == 4
    assert entry.checked == 1 and entry.total == 1
    assert entry.reason == ""


def test_undisclosed_software_version_makes_the_row_partial(tmp_path):
    """A server that discloses no version cannot be cross-referenced. Saying
    nothing would read as 'no known vulnerabilities'."""
    out = artifacts(tmp_path, web=web_payload(inconclusive_software=True))
    entry = entry_for(asr.build_ledger(out), "web_surface")
    assert entry.status == asr.STATUS_PARTIAL
    assert "no version disclosed" in entry.reason
    assert "cross-referenced" in entry.reason


def test_a_failed_ct_lookup_makes_the_row_partial(tmp_path):
    """The set of exposed hostnames is then unknown rather than small. This is
    a separate branch from the software one: a row that read only `software`
    would call this fully assessed."""
    out = artifacts(tmp_path, web=web_payload(
        subdomain_note="the Certificate Transparency lookup failed"))
    entry = entry_for(asr.build_ledger(out), "web_surface")
    assert entry.status == asr.STATUS_PARTIAL
    assert "Certificate Transparency" in entry.reason
    assert "unknown" in entry.reason


def test_no_web_audit_is_not_assessed_rather_than_clean(tmp_path):
    out = artifacts(tmp_path, code=code_payload())
    entry = entry_for(asr.build_ledger(out), "web_surface")
    assert entry.status == asr.STATUS_NOT_ASSESSED
    assert entry.reason == "no URL was audited"
    assert entry.findings == 0


def test_a_crashed_web_stage_is_failed_not_unrun(tmp_path):
    """Two very different sentences for the reader: nobody looked, and we
    looked and it broke. Without the manifest branch both read the same."""
    out = artifacts(tmp_path, code=code_payload())
    manifest = {"stages": [{"name": "web surface", "status": "failed",
                            "error": "WebAuditError: not a url"}]}
    entry = entry_for(asr.build_ledger(out, manifest=manifest), "web_surface")
    assert entry.status == asr.STATUS_FAILED
    assert "not a url" in entry.reason


def test_several_audited_urls_are_counted_separately(tmp_path):
    out = tmp_path / "out"
    out.mkdir(exist_ok=True)
    for index, host in enumerate(("a.example.com", "b.example.com"), start=1):
        (out / f"web-{index}.json").write_text(
            json.dumps(web_payload(url=f"https://{host}", findings=1)),
            encoding="utf-8")
    entry = entry_for(asr.build_ledger(out), "web_surface")
    assert entry.checked == 2 and entry.total == 2
    assert entry.findings == 2


def test_web_posture_does_not_claim_application_logic(tmp_path):
    """The class note has to disclaim what reading headers cannot establish,
    because `web_app` is a separate class and an external one. A reader who
    sees a clean web row must not conclude the app was tested."""
    note = asr.CLASS_BY_KEY["web_surface"].note
    assert "never that the application behind it is sound" in note
    assert "separate class" in note
    assert asr.CLASS_BY_KEY["web_app"].tier == asr.TIER_EXTERNAL


# ---------------------------------------------------------------------------
# Work done outside ColdLight
#
# The ledger names seven classes it cannot assess, and without this they all
# read as "nobody looked" even when the client has a network pentest. This is
# also the only feature here that can put coverage in the ledger that no scan
# produced, so most of what follows is about what it refuses.
# ---------------------------------------------------------------------------

import datetime  # noqa: E402

EVIDENCE = """
[[evidence]]
class     = "network"
assessor  = "Acme Pentest Ltd"
reference = "ACME-2026-114"
date      = "2026-11-10"
status    = "assessed"
findings  = 7
note      = "External perimeter and internal infrastructure."
"""

TODAY = datetime.date(2026, 11, 27)


def evidence_file(tmp_path, text=EVIDENCE, name="evidence.toml"):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def load(tmp_path, text=EVIDENCE):
    return asr.load_evidence(evidence_file(tmp_path, text), today=TODAY)


# ---- rule 1: attributed, never absorbed -----------------------------------

def test_an_external_class_with_evidence_is_elsewhere_not_assessed(tmp_path):
    """ASSESSED would be ColdLight reporting somebody else's work as its
    own. The reader has to be able to tell the two apart at a glance."""
    out = artifacts(tmp_path, code=code_payload())
    ledger = asr.build_ledger(out, evidence=load(tmp_path))
    entry = entry_for(ledger, "network")
    assert entry.status == asr.STATUS_ELSEWHERE
    assert entry.status != asr.STATUS_ASSESSED
    assert entry.evidence["assessor"] == "Acme Pentest Ltd"
    assert entry.evidence["reference"] == "ACME-2026-114"


def test_the_assessor_is_named_wherever_the_row_appears(tmp_path):
    out = artifacts(tmp_path, code=code_payload())
    ledger = asr.build_ledger(out, evidence=load(tmp_path))
    text = asr.text_ledger(ledger)
    markdown = asr.markdown_ledger(ledger)
    for rendering in (text, markdown):
        assert "Acme Pentest Ltd" in rendering
        assert "ACME-2026-114" in rendering


def test_the_class_list_itself_names_the_assessor(tmp_path):
    """Asserted on the specific line, not on the whole rendering.

    "Not covered by this tool" is the part somebody skims, and a bare
    "Network and host infrastructure" sitting in it is read as a gap. With
    the assessor's name on that line it is read as somebody else's work --
    which is what it is. Checking the whole output passes on the detail
    section further down and proves nothing about the line that is actually
    seen."""
    ledger = asr.build_ledger(artifacts(tmp_path, code=code_payload()),
                              evidence=load(tmp_path))
    lines = asr.text_ledger(ledger).splitlines()
    row = next(ln for ln in lines
               if "Network and host infrastructure" in ln)
    assert "Acme Pentest Ltd" in row
    assert "ELSEWHERE" in row


def test_examined_classes_counts_only_what_this_tool_examined(tmp_path):
    """Built by hand, because build_ledger cannot produce this state.

    Rule 3 keeps a covered class on whatever its scan said, so no covered
    class is ever ELSEWHERE and the two readings of this aggregate are
    indistinguishable in any real ledger. The `assessed_here` call is
    defence in depth for the day that rule changes -- and the only level at
    which the difference is observable is the aggregate itself, so that is
    where it is pinned. Without this, the headline could start counting
    other people's work and nothing would say so."""
    ledger = asr.Ledger(entries=[
        asr.LedgerEntry("source_code", "Source code", asr.TIER_COVERED,
                        asr.STATUS_ASSESSED, findings=2),
        asr.LedgerEntry("dependencies", "Language dependencies",
                        asr.TIER_COVERED, asr.STATUS_ELSEWHERE, findings=7),
    ])
    assert ledger.examined_classes == 1
    assert ledger.total_findings == 2
    assert ledger.elsewhere_findings == 7


# ---- rule 2: it says it was not verified ---------------------------------

def test_every_rendering_says_coldlight_did_not_verify_it(tmp_path):
    """Without this the feature is a laundromat: write four lines of TOML,
    get a complete-looking coverage statement."""
    out = artifacts(tmp_path, code=code_payload())
    ledger = asr.build_ledger(out, evidence=load(tmp_path))
    text = asr.text_ledger(ledger)
    assert "NOT verified by ColdLight" in text
    assert "has not seen this report" in text
    assert "on the operator's word" in text

    markdown = asr.markdown_ledger(ledger)
    assert "not** seen these reports" in markdown.replace("*", "*")
    assert "cannot confirm" in markdown


def test_stale_evidence_is_reported_as_past_coverage(tmp_path):
    """A wireless test from 2019 is not current coverage of a network that
    has changed since. A row reading ELSEWHERE with no age beside it would
    imply otherwise."""
    old = EVIDENCE.replace('"2026-11-10"', '"2019-06-01"')
    attribution = load(tmp_path, old)["network"]
    assert attribution["stale"] is True
    reason = asr.evidence_reason(attribution)
    assert "days old" in reason
    assert "past coverage rather than current" in reason


def test_recent_evidence_is_not_called_stale(tmp_path):
    attribution = load(tmp_path)["network"]
    assert attribution["stale"] is False
    assert "past coverage" not in asr.evidence_reason(attribution)


# ---- rule 3: it cannot overwrite a class we scan -------------------------

def test_evidence_does_not_turn_a_failed_scan_into_a_covered_one(tmp_path):
    """The rule this module exists for, applied to its own newest feature.
    If evidence could set the status, the first use of it would be to paper
    over a broken stage."""
    out = artifacts(tmp_path, code=code_payload())
    manifest = {"stages": [{"name": "dependencies", "status": "failed",
                            "error": "OSV unreachable"}]}
    claim = EVIDENCE.replace('"network"', '"dependencies"')
    ledger = asr.build_ledger(out, manifest=manifest,
                              evidence=load(tmp_path, claim))
    entry = entry_for(ledger, "dependencies")
    assert entry.status == asr.STATUS_FAILED
    # Recorded beside the verdict, not instead of it.
    assert "OSV unreachable" in entry.reason
    assert "Also assessed outside ColdLight" in entry.reason
    assert entry.evidence["assessor"] == "Acme Pentest Ltd"


def test_evidence_does_not_turn_an_unrun_scan_into_a_covered_one(tmp_path):
    out = artifacts(tmp_path, code=code_payload())
    claim = EVIDENCE.replace('"network"', '"sbom"')
    ledger = asr.build_ledger(out, evidence=load(tmp_path, claim))
    assert entry_for(ledger, "sbom").status == asr.STATUS_NOT_ASSESSED


# ---- rule 4: their findings stay out of our count ------------------------

def test_external_findings_are_reported_separately(tmp_path):
    """"Findings: N" is printed under "reflects ONLY the classes marked
    ASSESSED or PARTIAL". Adding somebody else's seven would make that
    sentence false without changing a word of it."""
    out = artifacts(tmp_path, code=code_payload(findings=2))
    ledger = asr.build_ledger(out, evidence=load(tmp_path))
    assert ledger.total_findings == 2
    assert ledger.elsewhere_findings == 7
    text = asr.text_ledger(ledger)
    assert "Findings: 2" in text
    assert "A further 7 finding(s) were reported by other assessors" in text
    assert "NOT in the count above" in text


def test_the_headline_separates_ours_from_theirs(tmp_path):
    out = artifacts(tmp_path, code=code_payload())
    ledger = asr.build_ledger(out, evidence=load(tmp_path))
    text = asr.text_ledger(ledger)
    assert "1 of which were assessed elsewhere" in text
    assert "on the operator's word" in text


def test_an_elsewhere_class_counts_as_examined_for_completeness(tmp_path):
    """--require-complete asks whether a class went unexamined in the
    ENGAGEMENT. A network pentest somebody else ran is an answer to that --
    while `examined_classes`, which scopes every number printed, is not
    moved by it."""
    out = artifacts(tmp_path, code=code_payload())
    before = asr.build_ledger(out)
    after = asr.build_ledger(out, evidence=load(tmp_path))
    assert entry_for(before, "network").examined is False
    assert entry_for(after, "network").examined is True
    assert entry_for(after, "network").assessed_here is False
    assert after.examined_classes == before.examined_classes


# ---- the loader's refusals -----------------------------------------------

@pytest.mark.parametrize("field", ["class", "assessor", "reference", "date"])
def test_every_required_field_is_required(tmp_path, field):
    """An assessment nobody can be asked about is not evidence, it is an
    assertion with no address -- the same refusal an indicator pack gets for
    a missing source or licence."""
    broken = "\n".join(line for line in EVIDENCE.splitlines()
                        if not line.strip().startswith(field))
    with pytest.raises(asr.EvidenceError) as exc:
        load(tmp_path, broken)
    assert field in str(exc.value)


def test_an_unknown_class_is_refused(tmp_path):
    """Silently ignoring it would mean the operator believed they had
    recorded coverage they had not."""
    with pytest.raises(asr.EvidenceError) as exc:
        load(tmp_path, EVIDENCE.replace('"network"', '"netwrok"'))
    assert "netwrok" in str(exc.value)


def test_a_class_recorded_twice_is_refused(tmp_path):
    """Which assessment the row described would depend on file order."""
    with pytest.raises(asr.EvidenceError) as exc:
        load(tmp_path, EVIDENCE + EVIDENCE)
    assert "twice" in str(exc.value)


def test_a_future_date_is_refused(tmp_path):
    """A row cannot report as fresher than today. Without this, dating an
    assessment in 2099 would keep it permanently out of the stale list."""
    with pytest.raises(asr.EvidenceError) as exc:
        load(tmp_path, EVIDENCE.replace('"2026-11-10"', '"2099-01-01"'))
    assert "future" in str(exc.value)


def test_a_malformed_date_is_refused(tmp_path):
    with pytest.raises(asr.EvidenceError):
        load(tmp_path, EVIDENCE.replace('"2026-11-10"', '"last November"'))


def test_an_unknown_status_is_refused(tmp_path):
    with pytest.raises(asr.EvidenceError):
        load(tmp_path, EVIDENCE.replace('"assessed"', '"brilliant"'))


def test_a_negative_finding_count_is_refused(tmp_path):
    with pytest.raises(asr.EvidenceError):
        load(tmp_path, EVIDENCE.replace("findings  = 7", "findings  = -1"))


def test_an_empty_evidence_file_is_refused(tmp_path):
    """A file that records nothing would quietly widen nothing, and the
    operator would believe they had pointed at something."""
    with pytest.raises(asr.EvidenceError) as exc:
        load(tmp_path, "# nothing here\n")
    assert "records nothing" in str(exc.value)


def test_a_missing_evidence_file_is_refused(tmp_path):
    with pytest.raises(asr.EvidenceError):
        asr.load_evidence(tmp_path / "absent.toml")


def test_the_template_is_valid_and_refused_until_filled_in(tmp_path):
    """The shipped template has to parse -- otherwise --init-evidence hands
    somebody a file that cannot be read -- and its placeholder values are
    CHANGE-ME, so it is useless until edited rather than silently recording
    an assessment by "CHANGE-ME Security Ltd"."""
    path = evidence_file(tmp_path, asr.EVIDENCE_TEMPLATE)
    loaded = asr.load_evidence(path, today=TODAY)
    assert "network" in loaded
    assert "CHANGE-ME" in loaded["network"]["assessor"]


# ---------------------------------------------------------------------------
# Coverage over time
#
# --no-worse-than answers "did we slip?". This answers "are we getting
# better?", which is the question somebody has to put to a board.
# ---------------------------------------------------------------------------

def stored(generated, **statuses):
    """A ledger dict as an earlier run would have written it.

    A class left out of `statuses` is left out of the ledger entirely, which
    is how a ledger written by an older version looks: not NOT ASSESSED, but
    absent.
    """
    return {
        "tool": asr.LEDGER_TOOL,
        "generated": generated,
        "entries": [{"key": key, "status": status}
                    for key, status in statuses.items()],
    }


def current(**statuses):
    return asr.Ledger(
        generated="2026-11-27T12:00:00Z",
        entries=[asr.LedgerEntry(key, asr.CLASS_BY_KEY[key].label,
                                 asr.CLASS_BY_KEY[key].tier, status)
                 for key, status in statuses.items()])


def test_a_class_the_older_ledger_never_had_is_not_a_past_gap():
    """The whole point. web_surface arrived in this version, so an August
    ledger has no row for it -- and showing that as NOT ASSESSED would
    invent a gap nobody left and make today's new class look like a
    recovery."""
    trend = asr.build_trend(
        current(source_code=asr.STATUS_ASSESSED,
                web_surface=asr.STATUS_ASSESSED),
        [("q3.json", stored("2026-08-01T09:00:00Z",
                            source_code=asr.STATUS_ASSESSED))])
    assert trend.rows["web_surface"] == [asr.TREND_ABSENT,
                                         asr.STATUS_ASSESSED]
    assert "web_surface" in trend.arrived
    # And it is not counted as an improvement, because there is nothing to
    # have improved from.
    assert [key for key, _a, _b in trend.improved] == []


def test_the_absent_marker_is_explained_in_the_rendering():
    trend = asr.build_trend(
        current(web_surface=asr.STATUS_ASSESSED),
        [("q3.json", stored("2026-08-01T09:00:00Z"))])
    text = asr.text_trend(trend)
    assert "had no such class" in text
    assert "not the same as nobody looking" in text


def test_ledgers_are_ordered_by_when_they_were_written():
    """A trend whose x-axis is argv is not a trend."""
    trend = asr.build_trend(
        current(source_code=asr.STATUS_ASSESSED),
        [("later.json", stored("2026-10-01T09:00:00Z",
                               source_code=asr.STATUS_PARTIAL)),
         ("earlier.json", stored("2026-08-01T09:00:00Z",
                                 source_code=asr.STATUS_FAILED))])
    assert [p.source for p in trend.points] == [
        "earlier.json", "later.json", "this run"]
    assert trend.rows["source_code"] == [
        asr.STATUS_FAILED, asr.STATUS_PARTIAL, asr.STATUS_ASSESSED]


def test_two_ledgers_with_the_same_timestamp_are_refused():
    """Otherwise which came first depends on the shell's glob expansion."""
    same = "2026-08-01T09:00:00Z"
    with pytest.raises(asr.AssuranceError) as exc:
        asr.build_trend(current(source_code=asr.STATUS_ASSESSED),
                        [("a.json", stored(same)), ("b.json", stored(same))])
    assert "share the timestamp" in str(exc.value)


def test_a_ledger_with_no_timestamp_cannot_be_placed():
    with pytest.raises(asr.AssuranceError) as exc:
        asr.build_trend(current(source_code=asr.STATUS_ASSESSED),
                        [("nostamp.json", stored(""))])
    assert "no \"generated\" timestamp" in str(exc.value)


def test_improvement_and_degradation_are_both_reported():
    trend = asr.build_trend(
        current(source_code=asr.STATUS_ASSESSED,
                dependencies=asr.STATUS_NOT_ASSESSED),
        [("q3.json", stored("2026-08-01T09:00:00Z",
                            source_code=asr.STATUS_PARTIAL,
                            dependencies=asr.STATUS_ASSESSED))])
    assert [k for k, _a, _b in trend.improved] == ["source_code"]
    assert [k for k, _a, _b in trend.degraded] == ["dependencies"]
    text = asr.text_trend(trend)
    assert "Improved:" in text
    assert "DEGRADED:" in text


def test_two_points_are_called_a_comparison_not_a_trend():
    """Every figure in this module carries its denominator, and a direction
    drawn through two points is the easiest one to over-read."""
    trend = asr.build_trend(
        current(source_code=asr.STATUS_ASSESSED),
        [("q3.json", stored("2026-08-01T09:00:00Z",
                            source_code=asr.STATUS_PARTIAL))])
    assert trend.span == 2
    text = asr.text_trend(trend)
    assert "This is a comparison, not a trend" in text


def test_three_points_drop_the_caveat_and_state_the_span():
    trend = asr.build_trend(
        current(source_code=asr.STATUS_ASSESSED),
        [("q2.json", stored("2026-05-01T09:00:00Z",
                            source_code=asr.STATUS_FAILED)),
         ("q3.json", stored("2026-08-01T09:00:00Z",
                            source_code=asr.STATUS_PARTIAL))])
    text = asr.text_trend(trend)
    assert "3 ledger(s)" in text
    assert "not a trend" not in text


def test_a_status_is_never_truncated_in_the_table():
    """At ten characters NOT ASSESSED printed as "NOT ASSESS", and a
    truncated status in the one table somebody reads can be read as a
    different word."""
    trend = asr.build_trend(
        current(source_code=asr.STATUS_NOT_ASSESSED),
        [("q3.json", stored("2026-08-01T09:00:00Z",
                            source_code=asr.STATUS_NOT_ASSESSED))])
    text = asr.text_trend(trend)
    assert "NOT ASSESSED" in text
    assert "NOT ASSESS " not in text.replace("NOT ASSESSED", "")


def test_a_class_seen_only_once_is_neither_better_nor_worse():
    """One data point is not a direction."""
    trend = asr.build_trend(
        current(web_surface=asr.STATUS_ASSESSED),
        [("q3.json", stored("2026-08-01T09:00:00Z"))])
    assert trend.improved == []
    assert trend.degraded == []


def test_the_trend_serialises_for_a_pipeline():
    trend = asr.build_trend(
        current(source_code=asr.STATUS_ASSESSED),
        [("q3.json", stored("2026-08-01T09:00:00Z",
                            source_code=asr.STATUS_PARTIAL))])
    data = trend.to_dict()
    assert data["span"] == 2
    assert data["improved"] == [{"class": "source_code",
                                 "from": "PARTIAL", "to": "ASSESSED"}]
    assert data["points"][-1]["label"] == "now"


# ---------------------------------------------------------------------------
# Which filenames count as evidence
#
# The ledger decided this with ten glob calls, one per call site, agreeing
# with nothing -- and it decides whether an area reads ASSESSED or NOT
# ASSESSED. `deps*.json` did not match `vuln.json`, the name
# docs/reporting.md tells a reader to write, so the documented workflow
# produced a ledger stating nobody had examined dependencies after a
# dependency scan returned a HIGH.
#
# A missing finding is bad. A confident false sentence about coverage, in
# the document written to say what was not examined, is worse.
# ---------------------------------------------------------------------------

def test_a_dependency_report_counts_under_either_documented_name(tmp_path):
    """The regression, by name.

    `assess` writes deps.json; docs/reporting.md says `scan deps --json
    vuln.json`. Identical content read ASSESSED under one name and NOT
    ASSESSED under the other, and an operator has no way to know which of
    this tool's own documents the ledger agreed with.
    """
    first, second = tmp_path / "a", tmp_path / "b"
    first.mkdir()
    second.mkdir()

    under_deps = entry_for(
        asr.build_ledger(artifacts(first, deps=deps_payload())),
        "dependencies")
    under_vuln = entry_for(
        asr.build_ledger(artifacts(second, vuln=deps_payload())),
        "dependencies")

    assert under_deps.status == under_vuln.status, (
        f"the same report reads {under_deps.status} as deps.json and "
        f"{under_vuln.status} as vuln.json")
    assert under_vuln.status == asr.STATUS_ASSESSED
    assert under_vuln.findings == under_deps.findings
    assert under_vuln.checked == under_deps.checked


def test_every_name_the_console_carries_the_ledger_recognises():
    """The cross-check that was missing.

    The console decides which filenames it will carry into a report; the
    ledger decides which filenames prove an area was examined. Nothing held
    those two together, so the console could accept a name the ledger
    treated as absent -- which is how a report full of findings could sit
    beside a ledger saying nobody looked.

    One direction only: the ledger reads artifacts the console never writes
    (sbom, detection), and that is not a defect.
    """
    import fnmatch

    import coldlight_gui as gui

    patterns = [p for group in asr.ARTIFACT_NAMES.values() for p in group]
    unrecognised = [
        f"{name}.json" for name in gui.REPORT_SOURCES
        if not any(fnmatch.fnmatch(f"{name}.json", p) for p in patterns)]

    assert not unrecognised, (
        f"the console will carry {unrecognised} into a report, and the "
        f"ledger does not recognise them -- so the findings reach the "
        f"deliverable while the ledger says the area was never examined. "
        f"Add a pattern to ARTIFACT_NAMES for each.")


def test_the_table_is_the_only_way_files_are_found():
    """One place, or it drifts again.

    The patterns were inline at ten call sites. If a new one appears, this
    whole section stops being the single source of truth and the next
    mismatch is invisible again.
    """
    source = (ROOT_DIR / "coldlight_assurance.py").read_text(encoding="utf-8")
    globs = [line.strip() for line in source.splitlines()
             if "directory.glob(" in line]
    assert len(globs) == 1, (
        f"expected every lookup to go through artifact_files(); found "
        f"{len(globs)} glob call(s): {globs}")
    assert "for pattern in ARTIFACT_NAMES" in source


def test_two_patterns_naming_one_file_do_not_count_it_twice(tmp_path,
                                                            monkeypatch):
    """Overlapping patterns must not double-count.

    Counting one report twice overstates coverage exactly as surely as
    missing it understates it, and the patterns are hand-written, so the
    overlap is a matter of time.
    """
    monkeypatch.setitem(asr.ARTIFACT_NAMES, "dependencies",
                        ("deps*.json", "dep*.json", "*.json"))
    out = artifacts(tmp_path, deps=deps_payload())

    found = asr.artifact_files(out, "dependencies")

    assert len(found) == 1, found
    assert found[0].name == "deps.json"


def test_an_unrelated_json_is_not_read_as_findings(tmp_path):
    """The ledger runs in a directory that also holds its own output.

    `vuln*.json` is a newly widened pattern and these files sit in the same
    folder, so a pattern that reached one of them would turn the tool's own
    report into evidence that somebody assessed something.
    """
    out = artifacts(tmp_path,
                    report={"findings": [{"title": "x"}]},
                    engagement={"findings": [{"title": "x"}]},
                    assurance={"findings": [{"title": "x"}]},
                    run={"stages": [{"name": "dependencies", "ok": True}]},
                    ledger={"entries": []})

    ledger = asr.build_ledger(out)

    # EVERY class the table covers, derived rather than listed. The first
    # version of this test named six of the ten by hand, and a probe that
    # widened the `ioc` pattern to *.json went unnoticed -- it made that
    # class read FAILED, which is a different false statement but just as
    # wrong: nothing failed, because nothing ran.
    for key in sorted(asr.ARTIFACT_NAMES):
        entry = entry_for(ledger, key)
        assert entry.status == asr.STATUS_NOT_ASSESSED, (
            f"{key} reads {entry.status} in a directory holding no scan "
            f"reports at all. A pattern has widened far enough to match "
            f"this tool's own output.")


def test_every_table_key_is_a_class_the_ledger_reports(tmp_path):
    """One vocabulary.

    The first version of this table used shorthand -- "code", "ai", "mail"
    -- while the entries are keyed source_code, ai_ml, email_auth. Two
    names for one thing inside one module is precisely how the mismatch
    this change fixes came to be written.
    """
    reported = {e.key for e in asr.build_ledger(tmp_path).entries}
    unknown = sorted(set(asr.ARTIFACT_NAMES) - reported)
    assert not unknown, (
        f"ARTIFACT_NAMES keys {unknown}, which the ledger does not report "
        f"as classes. Use the class key the entries carry, not a shorthand.")
