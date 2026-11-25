"""Tests for coldlight_assurance (the coverage ledger).

The ledger's value is entirely in its honesty, so most of these assert that it
refuses to flatter: classes it cannot assess are listed, emitted Sigma rules
do not count as detection coverage, and no figure can be read as overall
coverage when it isn't.
"""

import json

import pytest

import coldlight_assurance as asr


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
    assert "DKIM inconclusive" in entry.reason
    assert "example.com" in entry.reason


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
    (asr.STATUS_FAILED, asr.STATUS_PARTIAL),
    (asr.STATUS_FAILED, asr.STATUS_ASSESSED),
    (asr.STATUS_NOT_ASSESSED, asr.STATUS_PARTIAL),
    (asr.STATUS_NOT_ASSESSED, asr.STATUS_ASSESSED),
    (asr.STATUS_PARTIAL, asr.STATUS_ASSESSED),
])
def test_every_ordered_pair_of_statuses_moves_the_way_its_name_implies(
        worse, better):
    """_STATUS_RANK sat in this module unread from the day it was written
    until the comparison needed it. Asserted over every ordered pair rather
    than by its values, so the ordering is pinned by meaning: a fifth status
    added without a rank raises KeyError here instead of on a real ledger."""
    assert set(asr._STATUS_RANK) == {
        asr.STATUS_ASSESSED, asr.STATUS_PARTIAL, asr.STATUS_NOT_ASSESSED,
        asr.STATUS_FAILED}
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
