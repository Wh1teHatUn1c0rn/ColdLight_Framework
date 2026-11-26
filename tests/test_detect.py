"""Tests for coldlight_detect (ATT&CK mapping, Sigma rules, validation worksheet)."""

import json

import pytest

from urllib.parse import urlsplit

import coldlight_detect as rd
from coldlight_config import CampaignConfig


# ---------------------------------------------------------------------------
# Technique catalog
# ---------------------------------------------------------------------------

def test_every_technique_has_tactics_and_a_url():
    assert rd.TECHNIQUES
    for tid, tech in rd.TECHNIQUES.items():
        assert tech.technique_id == tid
        assert tech.tactics, f"{tid} has no tactics"
        assert tech.name
        assert tech.exercised, f"{tid} must say what ColdLight actually does"
        assert tech.url.startswith("https://attack.mitre.org/techniques/")


def test_subtechnique_url_uses_a_slash():
    assert rd.TECHNIQUES["T1204.002"].url.endswith("/T1204/002/")
    assert rd.TECHNIQUES["T1091"].url.endswith("/T1091/")


def test_technique_sigma_tag_form():
    assert rd.TECHNIQUES["T1204.002"].tag == "attack.t1204.002"
    assert rd.TECHNIQUES["T1091"].tag == "attack.t1091"


def test_expected_techniques_are_covered():
    # The ones a USB-drop / phishing awareness test genuinely exercises.
    assert {"T1091", "T1204.002", "T1566.002", "T1071.001"} <= set(rd.TECHNIQUES)


# ---------------------------------------------------------------------------
# Vector coverage
# ---------------------------------------------------------------------------

def test_vectors_match_the_db_vector_values():
    # These keys must line up with the `vector` column written by the collector.
    assert set(rd.VECTORS) == {"usb", "link", "qr"}
    for key, vector in rd.VECTORS.items():
        assert vector.vector == key


def test_every_vector_resolves_its_techniques():
    for vector in rd.VECTORS.values():
        techs = vector.techniques
        assert techs, f"{vector.vector} maps to no techniques"
        for tech in techs:
            assert isinstance(tech, rd.Technique)


def test_every_vector_has_telemetry():
    for vector in rd.VECTORS.values():
        assert vector.telemetry, f"{vector.vector} lists no telemetry"
        for source in vector.telemetry:
            assert source.platform in {"windows", "network", "mobile"}
            assert source.source and source.detail


def test_qr_vector_is_honest_about_the_blind_spot():
    gaps = " ".join(rd.VECTORS["qr"].gaps).lower()
    assert "personal" in gaps or "cellular" in gaps


def test_usb_vector_flags_logging_that_is_off_by_default():
    off = [s for s in rd.VECTORS["usb"].telemetry if not s.default_on]
    assert off, "should warn that some USB telemetry is disabled by default"


# ---------------------------------------------------------------------------
# YAML emitter
# ---------------------------------------------------------------------------

def test_quoting_leaves_plain_strings_bare():
    assert rd._q("process_creation") == "process_creation"
    assert rd._q("windows") == "windows"


def test_quoting_protects_special_characters():
    assert rd._q("a: b").startswith("'")
    assert rd._q("C:\\Windows").startswith("'")
    assert rd._q("") == "''"


def test_quoting_protects_ambiguous_scalars():
    # These would otherwise parse as bool/number, not string.
    for value in ("true", "false", "null", "1.0", "42"):
        assert rd._q(value).startswith("'"), value


def test_booleans_and_ints_are_native():
    assert rd._q(True) == "true"
    assert rd._q(False) == "false"
    assert rd._q(6416) == "6416"


def test_single_quotes_are_escaped_by_doubling():
    assert rd._q("it's") == "'it''s'"


def test_emit_renders_nested_structures():
    lines = rd._emit({
        "logsource": {"category": "proxy"},
        "tags": ["attack.t1091", "attack.execution"],
        "level": "high",
    })
    text = "\n".join(lines)
    assert "logsource:" in text
    assert "    category: proxy" in text
    assert "    - attack.t1091" in text
    assert "level: high" in text


# ---------------------------------------------------------------------------
# Sigma rules
# ---------------------------------------------------------------------------

def test_generic_rules_exist_and_have_unique_ids():
    rules = rd.generic_rules()
    assert len(rules) >= 4
    ids = [r.rule_id for r in rules]
    assert len(ids) == len(set(ids)), "Sigma rule ids must be unique"
    filenames = [r.filename for r in rules]
    assert len(filenames) == len(set(filenames))


def test_rule_ids_look_like_uuids():
    for rule in rd.generate_rules():
        parts = rule.rule_id.split("-")
        assert len(parts) == 5, rule.rule_id
        assert [len(p) for p in parts] == [8, 4, 4, 4, 12], rule.rule_id


def test_rule_levels_are_valid_sigma_levels():
    valid = {"informational", "low", "medium", "high", "critical"}
    for rule in rd.generate_rules():
        assert rule.level in valid, f"{rule.filename}: {rule.level}"


def test_rule_yaml_has_the_required_sigma_fields():
    rule = rd.generic_rules()[0]
    text = rule.to_yaml()
    for field in ("title:", "id:", "status:", "description:", "references:",
                  "author:", "date:", "tags:", "logsource:", "detection:",
                  "falsepositives:", "level:"):
        assert field in text, f"missing {field}"


def test_every_rule_has_a_detection_condition():
    for rule in rd.generate_rules():
        assert "condition" in rule.detection, rule.filename
        assert rule.falsepositives, f"{rule.filename} must state false positives"


def test_condition_only_references_defined_selections():
    keywords = {"and", "or", "not", "all", "of", "them", "1", "any"}
    for rule in rd.generate_rules():
        defined = {k for k in rule.detection if k != "condition"}
        condition = rule.detection["condition"]
        for token in condition.replace("(", " ").replace(")", " ").split():
            if token in keywords:
                continue
            assert token in defined, (
                f"{rule.filename}: condition references undefined "
                f"selection {token!r}"
            )


def test_tags_include_both_tactic_and_technique():
    rule = next(r for r in rd.generic_rules()
                if r.filename == "proc_exec_from_removable_media.yml")
    assert "attack.t1091" in rule.tags
    assert "attack.t1204.002" in rule.tags
    assert "attack.initial_access" in rule.tags
    assert "attack.execution" in rule.tags


def test_references_point_at_attack():
    """The HOST has to be MITRE, not merely contain it: a substring check
    passes for https://elsewhere.example/?see=attack.mitre.org, which is the
    shape of a reference an operator should not be sent to."""
    for rule in rd.generate_rules():
        assert any(urlsplit(ref).hostname == "attack.mitre.org"
                   for ref in rule.references)


def test_removable_media_rule_excludes_the_system_drive():
    rule = next(r for r in rd.generic_rules()
                if r.filename == "proc_exec_from_removable_media.yml")
    text = rule.to_yaml()
    assert "[D-Z]" in text          # only non-system drive letters
    assert "explorer.exe" in text   # user-initiated from the shell


def test_generated_rules_parse_as_real_yaml():
    """The YAML emitter is hand-rolled, so verify it against a real parser.

    A subtly invalid rule would otherwise fail silently here and only surface
    later in someone's SIEM.
    """
    yaml = pytest.importorskip("yaml", reason="pyyaml not installed")

    cfg = CampaignConfig(
        engagement_id="ENG-1",
        lure_filename="Q3_Salary_Review.exe",
        collector_url="https://collector.example.com:8000/awareness/hit",
    )
    required = ("title", "id", "status", "description", "references", "author",
                "date", "tags", "logsource", "detection", "falsepositives",
                "level")

    rules = rd.generate_rules(cfg)
    assert len(rules) >= 6

    for rule in rules:
        doc = yaml.safe_load(rule.to_yaml())
        assert isinstance(doc, dict), rule.filename
        for key in required:
            assert key in doc, f"{rule.filename} missing {key}"
        assert doc["id"] == rule.rule_id
        assert doc["level"] == rule.level
        assert isinstance(doc["tags"], list) and doc["tags"]
        assert isinstance(doc["falsepositives"], list)
        assert "condition" in doc["detection"]


def test_yaml_roundtrip_preserves_regex_and_paths():
    """Backslashes must survive quoting -- a mangled regex silently matches
    nothing, which looks like 'no detections' rather than a broken rule."""
    import re

    yaml = pytest.importorskip("yaml", reason="pyyaml not installed")

    rule = next(r for r in rd.generic_rules()
                if r.filename == "proc_exec_from_removable_media.yml")
    doc = yaml.safe_load(rule.to_yaml())
    detection = doc["detection"]

    pattern = detection["selection_image"]["Image|re"]
    assert pattern == r"^[D-Z]:\\"          # exactly one literal backslash
    assert re.compile(pattern)              # and it is a valid regex
    assert re.match(pattern, r"E:\tool.exe")
    assert not re.match(pattern, r"C:\Windows\system32\cmd.exe")

    assert detection["selection_shell_parent"]["ParentImage|endswith"] == [
        r"\explorer.exe"
    ]
    assert detection["filter_system_drive"]["Image|startswith"] == "C:\\"


def test_yaml_event_ids_stay_integers():
    yaml = pytest.importorskip("yaml", reason="pyyaml not installed")

    rule = next(r for r in rd.generic_rules()
                if r.filename == "usb_device_arrival_driverframeworks.yml")
    doc = yaml.safe_load(rule.to_yaml())
    assert doc["detection"]["selection"]["EventID"] == [2003, 2100, 2102]

    rule = next(r for r in rd.generic_rules()
                if r.filename == "usb_mass_storage_device_arrival.yml")
    doc = yaml.safe_load(rule.to_yaml())
    assert doc["detection"]["selection"]["EventID"] == 6416


def test_yaml_booleans_stay_native():
    yaml = pytest.importorskip("yaml", reason="pyyaml not installed")
    rule = next(r for r in rd.generic_rules()
                if r.filename == "net_conn_from_removable_media.yml")
    doc = yaml.safe_load(rule.to_yaml())
    assert doc["detection"]["selection"]["Initiated"] is True


def test_backslashes_survive_yaml_quoting():
    rule = next(r for r in rd.generic_rules()
                if r.filename == "proc_exec_from_removable_media.yml")
    text = rule.to_yaml()
    # Single-quoted YAML keeps backslashes literal: the regex must not be mangled.
    assert "'^[D-Z]:\\\\'" in text
    assert "'\\explorer.exe'" in text or "- '\\explorer.exe'" in text


# ---------------------------------------------------------------------------
# Campaign-pinned rules
# ---------------------------------------------------------------------------

def test_no_campaign_rules_without_a_config():
    assert rd.generate_rules(None) == rd.generic_rules()


def test_campaign_rules_pin_the_lure_and_collector():
    cfg = CampaignConfig(
        engagement_id="ENG-2026-11",
        authorization_reference="RoE-77",
        lure_filename="Q3_Salary_Review.exe",
        collector_url="https://collector.example.com:8000/awareness/hit",
    )
    rules = rd.generate_rules(cfg)
    names = {r.filename for r in rules}
    assert "campaign_lure_execution.yml" in names
    assert "campaign_landing_page_access.yml" in names

    lure_rule = next(r for r in rules if r.filename == "campaign_lure_execution.yml")
    assert "Q3_Salary_Review.exe" in lure_rule.to_yaml()
    assert "ENG-2026-11" in lure_rule.to_yaml()

    page_rule = next(r for r in rules
                     if r.filename == "campaign_landing_page_access.yml")
    yaml_text = page_rule.to_yaml()
    assert "c-host: collector.example.com" in yaml_text   # the selection field
    assert ":8000" not in yaml_text                       # host only, no port


def test_campaign_rules_skipped_when_values_are_absent():
    cfg = CampaignConfig(lure_filename="", collector_url="")
    assert rd.campaign_rules(cfg) == []


@pytest.mark.parametrize("url,expected", [
    ("https://host.example.com/awareness/hit", "host.example.com"),
    ("http://10.0.0.5:8000/land", "10.0.0.5"),
    ("host.example.com:8000", "host.example.com"),
    ("", ""),
])
def test_collector_host_extraction(url, expected):
    assert rd._collector_host(url) == expected


# ---------------------------------------------------------------------------
# ATT&CK Navigator layer
# ---------------------------------------------------------------------------

def test_navigator_layer_shape():
    layer = rd.navigator_layer()
    assert layer["domain"] == "enterprise-attack"
    assert layer["versions"]["layer"] == "4.5"
    ids = {t["techniqueID"] for t in layer["techniques"]}
    assert ids == set(rd.TECHNIQUES)
    for entry in layer["techniques"]:
        assert entry["enabled"] is True
        assert entry["score"] == 100
        assert entry["comment"]


def test_navigator_json_is_valid_json():
    parsed = json.loads(rd.navigator_json())
    assert parsed["techniques"]
    assert parsed["name"]


def test_navigator_layer_accepts_a_custom_name():
    assert rd.navigator_layer("My Campaign")["name"] == "My Campaign"
    assert json.loads(rd.navigator_json("Other"))["name"] == "Other"


# ---------------------------------------------------------------------------
# Mapping report / checklist
# ---------------------------------------------------------------------------

def test_mapping_report_covers_every_vector_and_technique():
    text = rd.mapping_report()
    for vector in rd.VECTORS.values():
        assert vector.label in text
    for tid in rd.TECHNIQUES:
        assert tid in text


def test_mapping_report_states_the_scope_limit():
    text = rd.mapping_report().lower()
    assert "benign" in text
    assert "delivery" in text or "user-execution" in text


def test_checklist_warns_to_verify_logging_first():
    text = rd.checklist_markdown()
    assert "Before the test" in text
    assert "Sysmon" in text
    # The key insight: missing logs look like a detection failure.
    assert "logging" in text.lower()


def test_checklist_includes_campaign_details_when_given():
    cfg = CampaignConfig(engagement_id="ENG-9", authorization_reference="RoE-5")
    text = rd.checklist_markdown(cfg)
    assert "ENG-9" in text
    assert "RoE-5" in text


def test_checklist_distinguishes_logged_from_alerted():
    text = rd.checklist_markdown()
    assert "Logged, not alerted" in text
    assert "No telemetry" in text


# ---------------------------------------------------------------------------
# Validation worksheet
# ---------------------------------------------------------------------------

def _hit(**over):
    base = {
        "engagement_id": "ENG-1",
        "run_id": "r1",
        "timestamp_utc": "2026-11-17T14:30:00Z",
        "received_utc": "2026-11-17T14:30:05Z",
        "hostname": "WS-0042",
        "username": "jdoe",
        "os": "Windows 10",
        "ran_from": "E:\\",
        "excluded": 0,
        "vector": "usb",
    }
    base.update(over)
    return base


def test_worksheet_handles_no_hits():
    text = rd.validation_worksheet([])
    assert "No hits recorded yet" in text


def test_worksheet_lists_each_hit_with_host_user_and_time():
    text = rd.validation_worksheet([_hit(), _hit(hostname="WS-9", username="asmith")])
    assert "Hits to validate:** 2" in text
    assert "WS-0042" in text and "jdoe" in text
    assert "WS-9" in text and "asmith" in text
    assert "2026-11-17T14:30:00Z" in text


def test_worksheet_computes_a_search_window():
    text = rd.validation_worksheet([_hit()])
    # +/- 5 minutes around 14:30:00
    assert "2026-11-17T14:25:00Z" in text
    assert "2026-11-17T14:35:00Z" in text


def test_worksheet_tolerates_a_bad_timestamp():
    text = rd.validation_worksheet([_hit(timestamp_utc="not-a-date",
                                         received_utc="")])
    assert "Search window" not in text    # omitted rather than wrong
    assert "WS-0042" in text              # the hit is still listed


def test_worksheet_counts_by_vector():
    hits = [_hit(), _hit(vector="link"), _hit(vector="link")]
    text = rd.validation_worksheet(hits)
    assert "link=2" in text
    assert "usb=1" in text


def test_worksheet_notes_excluded_hits():
    text = rd.validation_worksheet([_hit(excluded=1)])
    assert "safe-listed" in text


def test_worksheet_includes_the_engagement_when_config_given():
    cfg = CampaignConfig(engagement_id="ENG-77")
    assert "ENG-77" in rd.validation_worksheet([_hit()], cfg)


def test_search_hints_are_vector_specific():
    usb = " ".join(rd.hit_search_hints(_hit(vector="usb"))).lower()
    assert "process creation" in usb
    assert "e:\\" in usb or "removable" in usb

    link = " ".join(rd.hit_search_hints(_hit(vector="link"))).lower()
    assert "proxy" in link or "gateway" in link
    assert "dns" in link

    qr = " ".join(rd.hit_search_hints(_hit(vector="qr"))).lower()
    assert "personal" in qr or "cellular" in qr


def test_search_hints_default_for_unknown_vector():
    assert rd.hit_search_hints(_hit(vector="carrier-pigeon"))


def test_shift_handles_offsets_and_bad_input():
    assert rd._shift("2026-11-17T14:30:00Z", 5) == "2026-11-17T14:35:00Z"
    assert rd._shift("2026-11-17T14:30:00+00:00", -30) == "2026-11-17T14:00:00Z"
    assert rd._shift("", 5) == ""
    assert rd._shift("garbage", 5) == ""
# ---------------------------------------------------------------------------
# Recording an outcome: the half this module did not have
#
# coldlight_detect was write-only. It had no load, read or parse function of
# any kind, and the assurance ledger's detection row was appended
# unconditionally as NOT ASSESSED without opening a file -- the same defect
# as the hard-coded ASSESSED the dependency row carried, pointing the other
# way. A class no evidence can move is not cautious, it is unfalsifiable.
#
# Most of what follows guards the two ways this can lie: counting a sheet
# nobody filled in as coverage, and guessing at an answer it does not
# recognise.
# ---------------------------------------------------------------------------

def hit(run_id="r1", vector="usb", **extra):
    base = {"run_id": run_id, "hostname": "LT-01", "username": "u",
            "os": "Windows 11", "vector": vector,
            "timestamp_utc": "2026-11-20T09:14:02Z"}
    base.update(extra)
    return base


def sheet_for(*outcomes, hits=None):
    """A skeleton with the given outcomes filled in, in order."""
    hits = hits or [hit(f"r{i}") for i in range(1, len(outcomes) + 1)]
    data = rd.outcome_skeleton(hits)
    for row, outcome in zip(data["rows"], outcomes):
        row["outcome"] = outcome
    return data, hits


# ---- the skeleton --------------------------------------------------------

def test_the_skeleton_leaves_every_outcome_blank():
    """Generating the sheet must establish nothing. It is the file most
    likely to exist, because generating it is the easy half."""
    data = rd.outcome_skeleton([hit("r1"), hit("r2")])
    assert [row["outcome"] for row in data["rows"]] == [None, None]
    assert rd.summarise_outcomes(data).answered == 0


def test_the_skeleton_is_keyed_on_run_id():
    """run_id is already the hits table's PRIMARY KEY and already how hits
    are de-duplicated, so an answer survives new hits arriving, the export
    being re-ordered, and the sheet being regenerated."""
    data = rd.outcome_skeleton([hit("abc"), hit("def")])
    assert [row["run_id"] for row in data["rows"]] == ["abc", "def"]


def test_a_hit_with_no_run_id_gets_no_row():
    """There would be nothing to attach an answer to, and such a row would
    read as unanswered forever. The hit is then reported as unrecorded."""
    data = rd.outcome_skeleton([hit("r1"), hit("")])
    assert len(data["rows"]) == 1


def test_the_skeleton_carries_what_the_filler_needs():
    """Whoever fills this in should not have to find this module to know
    what the three words are, or which hit a row is."""
    data = rd.outcome_skeleton([hit("r1")])
    row = data["rows"][0]
    assert row["hostname"] and row["when_utc"] and row["look_for"]
    assert row["search_window"][0] and row["search_window"][1]
    for answer in rd.ANSWERS:
        assert answer in data["how_to_fill"]
    assert "null is not an answer" in data["how_to_fill"]


def test_the_three_answers_are_the_worksheets_own():
    """Not a new vocabulary. The markdown worksheet has always said: "mark
    the earliest layer that saw it: alerted / logged, not alerted / no
    telemetry"."""
    text = rd.validation_worksheet([hit("r1")])
    for answer in ("alerted", "logged", "telemetry"):
        assert answer in text
    assert rd.ANSWERS == ("alerted", "logged", "no_telemetry")


def test_only_alerted_is_not_a_finding():
    """The worksheet states the rule in its closing line: "Every row that is
    not 'alerted' is a detection-engineering backlog item"."""
    assert rd.OUTCOME_ALERTED not in rd.MISSES
    assert set(rd.MISSES) == set(rd.ANSWERS) - {rd.OUTCOME_ALERTED}


# ---- counting -------------------------------------------------------------

def test_a_recorded_miss_is_a_finding():
    data, hits = sheet_for("alerted", "logged", "no_telemetry", "alerted")
    summary = rd.summarise_outcomes(data, hits)
    assert summary.total == 4
    assert summary.answered == 4
    assert summary.alerted == 2
    assert summary.missed == 2
    assert summary.unanswered == 0


def test_an_unanswered_row_is_not_an_answer():
    """The single most important property here. Unanswered is the absence of
    an answer, not a fourth kind of answer, and it must never read as
    either detected or missed."""
    data, hits = sheet_for("alerted", None, None, None)
    summary = rd.summarise_outcomes(data, hits)
    assert summary.answered == 1
    assert summary.unanswered == 3
    assert summary.missed == 0
    assert summary.alerted == 1


@pytest.mark.parametrize("blank", [None, "", "   "])
def test_every_way_of_leaving_a_row_blank_counts_as_unanswered(blank):
    data, hits = sheet_for(blank)
    assert rd.summarise_outcomes(data, hits).unanswered == 1


@pytest.mark.parametrize("written,means", [
    ("alerted", "alerted"), ("Alerted", "alerted"), ("ALERTED", "alerted"),
    (" alerted ", "alerted"), ("logged", "logged"), ("LOGGED", "logged"),
    ("no_telemetry", "no_telemetry"), ("no telemetry", "no_telemetry"),
    ("no-telemetry", "no_telemetry"), ("No Telemetry", "no_telemetry"),
])
def test_spelling_is_forgiven(written, means):
    """A human types this into a JSON file. Case, spaces and hyphens are
    not meaning."""
    data, hits = sheet_for(written)
    assert rd.summarise_outcomes(data, hits).counts == {means: 1}


@pytest.mark.parametrize("wrong", [
    "detected", "yes", "no", "missed", "alerted!", "partial", "unknown",
    True, False, 0, 1, [], {}, 3.5,
])
def test_an_answer_this_version_does_not_know_is_refused(wrong):
    """Both ways of being lenient are wrong. Reading "detected" as alerted
    invents coverage nobody demonstrated; reading it as unanswered throws
    away work somebody did. A typo is the operator's to fix, and the error
    names the three words that are accepted."""
    data, hits = sheet_for(wrong)
    with pytest.raises(rd.DetectError) as exc:
        rd.summarise_outcomes(data, hits)
    for answer in rd.ANSWERS:
        assert answer in str(exc.value)


def test_a_row_that_is_not_an_object_is_refused():
    with pytest.raises(rd.DetectError):
        rd.summarise_outcomes({"rows": ["alerted"]})


# ---- cross-checking against the hits -------------------------------------

def test_an_answer_about_a_hit_that_is_not_here_is_reported():
    """An answer about a hit not in the set says nothing about the ones that
    are -- the same discipline as the ledger comparison's uncomparable
    classes."""
    data, _ = sheet_for("alerted", hits=[hit("gone")])
    summary = rd.summarise_outcomes(data, [hit("here")])
    assert summary.orphaned == ["gone"]
    assert summary.unrecorded == ["here"]


def test_a_hit_with_no_row_at_all_is_reported():
    data, _ = sheet_for("alerted", hits=[hit("r1")])
    summary = rd.summarise_outcomes(data, [hit("r1"), hit("r2")])
    assert summary.unrecorded == ["r2"]
    assert summary.orphaned == []


def test_without_the_hits_no_cross_check_is_claimed():
    """Called with no hit set, the summary must not pretend every row
    matched something."""
    data, _ = sheet_for("alerted")
    summary = rd.summarise_outcomes(data)
    assert summary.orphaned == [] and summary.unrecorded == []


# ---- the loader ----------------------------------------------------------

def test_a_file_that_is_not_an_outcome_sheet_is_refused(tmp_path):
    """The quiet failure: some other JSON passed here parses, yields no
    rows, and would report that nothing needed detecting."""
    path = tmp_path / "other.json"
    path.write_text(json.dumps({"findings": [], "packages_checked": 3}),
                    encoding="utf-8")
    with pytest.raises(rd.DetectError) as exc:
        rd.load_outcomes(path)
    assert "not a detection outcomes file" in str(exc.value)


def test_a_sheet_with_no_rows_list_is_refused(tmp_path):
    path = tmp_path / "s.json"
    path.write_text(json.dumps({"artifact": rd.OUTCOMES_ARTIFACT}),
                    encoding="utf-8")
    with pytest.raises(rd.DetectError):
        rd.load_outcomes(path)


def test_unparseable_json_is_refused(tmp_path):
    path = tmp_path / "s.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(rd.DetectError):
        rd.load_outcomes(path)


def test_a_missing_file_is_refused(tmp_path):
    with pytest.raises(rd.DetectError):
        rd.load_outcomes(tmp_path / "nope.json")


def test_what_this_module_writes_is_what_its_loader_accepts(tmp_path):
    """The round trip, or the loop is unusable the first time anyone runs
    it."""
    path = tmp_path / "s.json"
    path.write_text(json.dumps(rd.outcome_skeleton([hit("r1"), hit("r2")])),
                    encoding="utf-8")
    assert rd.summarise_outcomes(rd.load_outcomes(path)).total == 2


# ---- the report ----------------------------------------------------------

def test_the_report_never_claims_a_clean_result_from_an_empty_sheet():
    data, hits = sheet_for(None, None)
    text = rd.outcome_report(rd.summarise_outcomes(data, hits))
    assert "establishes nothing about detection either way" in text
    assert "unanswered is not a clean result" in text


def test_the_report_quotes_its_denominator():
    data, hits = sheet_for("alerted", "logged", None)
    text = rd.outcome_report(rd.summarise_outcomes(data, hits))
    assert "1 of 2 validated hit(s) would not have reached a human" in text
    assert "NOT yet checked       : 1" in text
# ---------------------------------------------------------------------------
# Purple-team analysis
#
# Seven analyses over the same recorded outcomes. Most of what follows guards
# a denominator: every figure here is one somebody will quote in a slide, and
# a detection metric with a flattering denominator survives into the slide
# whether or not it was true.
# ---------------------------------------------------------------------------

def sheet(spec, times=None, vectors=None):
    """An outcome sheet for {vector: [answers]}, answers filled in."""
    hits, flat = [], []
    index = 0
    for vector, answers in spec.items():
        for answer in answers:
            index += 1
            hits.append({"run_id": f"r{index}", "hostname": "LT",
                         "username": "u", "vector": vector,
                         "timestamp_utc": (times or {}).get(
                             f"r{index}", "2026-11-20T10:00:00Z")})
            flat.append(answer)
    data = rd.outcome_skeleton(hits)
    for row, answer in zip(data["rows"], flat):
        row["outcome"] = answer
    return data, hits


# ---- per-vector rollup ----------------------------------------------------

def test_outcomes_roll_up_per_vector():
    data, _ = sheet({"usb": ["alerted", "logged"], "qr": ["no_telemetry"]})
    rolled = rd.by_vector(data)
    assert rolled["usb"].alerted == 1 and rolled["usb"].missed == 1
    assert rolled["qr"].blind == 1
    assert rolled["usb"].label == rd.VECTORS["usb"].label


def test_a_rate_is_withheld_below_the_sample_floor():
    """Three of four is 75% and means nothing. A rate is the figure most
    likely to be quoted without its n, so below the floor there is no rate
    to quote -- the counts are always there for anyone who wants to divide
    them knowing how few there were."""
    data, _ = sheet({"usb": ["alerted"] * 3 + ["logged"]})
    assert rd.by_vector(data)["usb"].alerted_rate is None
    data, _ = sheet({"usb": ["alerted"] * 3 + ["logged"] * 2})
    assert rd.by_vector(data)["usb"].alerted_rate == 0.6


def test_an_unanswered_row_is_in_no_rate():
    data, _ = sheet({"usb": ["alerted"] * 5 + [None] * 5})
    rolled = rd.by_vector(data)["usb"]
    assert rolled.total == 10 and rolled.answered == 5
    assert rolled.alerted_rate == 1.0


# ---- measured time to alert ----------------------------------------------

def test_latency_is_measured_only_over_hits_that_alerted_and_were_timed():
    """The denominator is the whole value of this number. A mean time to
    detect over a set that excludes everything undetected is the figure
    every vendor quotes, and quoting it without saying so is how an
    organisation that catches one attack in five reports four minutes."""
    data, _ = sheet({"usb": ["alerted", "alerted", "logged", "no_telemetry"]},
                    times={"r1": "2026-11-20T10:00:00Z",
                           "r2": "2026-11-20T10:00:00Z"})
    data["rows"][0]["alerted_at"] = "2026-11-20T10:01:00Z"
    data["rows"][1]["alerted_at"] = "2026-11-20T10:03:00Z"
    latency = rd.detection_latency(data)
    assert latency.count == 2
    assert latency.mean_seconds == 120
    assert latency.median_seconds == 120
    assert latency.worst_seconds == 180


def test_an_alerted_hit_with_no_time_is_counted_as_untimed_not_as_zero():
    data, _ = sheet({"usb": ["alerted", "alerted"]})
    data["rows"][0]["alerted_at"] = "2026-11-20T10:02:00Z"
    latency = rd.detection_latency(data)
    assert latency.count == 1 and latency.untimed == 1
    assert latency.mean_seconds == 120


def test_a_logged_hit_never_contributes_a_latency():
    """Only `alerted` has a time to alert. A `logged` row with an
    alerted_at is a contradiction in the sheet, and taking the number would
    put a latency on a hit that alerted nobody."""
    data, _ = sheet({"usb": ["logged"]})
    data["rows"][0]["alerted_at"] = "2026-11-20T10:01:00Z"
    assert rd.detection_latency(data).count == 0


@pytest.mark.parametrize("alerted_at", [
    "2026-11-20T09:59:00Z",          # before the hit
    "2027-11-20T10:00:00Z",          # a year later
])
def test_an_impossible_latency_is_reported_not_clamped(alerted_at):
    """A negative or absurd latency is a broken clock or a mistyped date.
    Clamping it to zero would launder a data error into a flattering
    number, and dropping it silently would hide that the sheet is wrong."""
    data, _ = sheet({"usb": ["alerted"]})
    data["rows"][0]["alerted_at"] = alerted_at
    latency = rd.detection_latency(data)
    assert latency.count == 0
    assert latency.implausible == ["r1"]


@pytest.mark.parametrize("bad", ["", "not a date", None, 17, "2026-13-45"])
def test_an_unparseable_time_never_raises(bad):
    """This runs over a file a human edited by hand."""
    data, _ = sheet({"usb": ["alerted"]})
    data["rows"][0]["alerted_at"] = bad
    assert rd.detection_latency(data).untimed == 1


# ---- shift coverage -------------------------------------------------------

def test_shift_coverage_splits_on_the_hit_time():
    data, _ = sheet(
        {"usb": ["alerted"] * 5 + ["no_telemetry"] * 5},
        times={f"r{i}": ("2026-11-20T10:00:00Z" if i <= 5
                         else "2026-11-21T03:00:00Z") for i in range(1, 11)})
    shift = rd.shift_coverage(data)
    assert shift.comparable
    assert shift.buckets["business_hours"].alerted == 5
    assert shift.buckets["out_of_hours"].blind == 5


def test_a_weekend_daytime_hit_is_out_of_hours():
    """2026-11-21 is a Saturday."""
    data, _ = sheet({"usb": ["alerted"]},
                    times={"r1": "2026-11-21T10:00:00Z"})
    assert "out_of_hours" in rd.shift_coverage(data).buckets


def test_shift_coverage_refuses_to_contrast_two_tiny_buckets():
    """Two buckets of three will always differ and the difference will
    always be noise. A staffing finding somebody acts on needs more than
    that."""
    data, _ = sheet({"usb": ["alerted", "logged"]},
                    times={"r1": "2026-11-20T10:00:00Z",
                           "r2": "2026-11-21T03:00:00Z"})
    assert not rd.shift_coverage(data).comparable


def test_an_undated_hit_is_counted_as_undated():
    data, _ = sheet({"usb": ["alerted"]}, times={"r1": ""})
    assert rd.shift_coverage(data).undated == 1


# ---- rules against telemetry ---------------------------------------------

def test_every_rule_declares_telemetry_that_exists():
    """The dependency is declared on the rule because Sigma's logsource
    taxonomy and DataSource.source prose have no mapping between them, and
    guessing one would be the kind of inference this project refuses. This
    is what makes the declaration safe: a name that resolves to nothing
    fails here."""
    known = rd.all_data_sources()
    for rule in rd.generate_rules(None):
        assert rule.requires, f"{rule.filename} declares no telemetry"
        for name in rule.requires:
            assert name in known, (rule.filename, name)


def test_two_vectors_describing_one_source_agree_about_it():
    """all_data_sources keeps the first of a repeated name, so a
    disagreement about default_on would be resolved silently by table
    order."""
    seen: dict[str, bool] = {}
    for coverage in rd.VECTORS.values():
        for source in coverage.telemetry:
            if source.source in seen:
                assert seen[source.source] == source.default_on, source.source
            seen[source.source] = source.default_on


def test_a_rule_needing_telemetry_that_is_off_is_presumed_inert():
    """A tool that counts its own deliverables as value is grading its own
    homework. Four rules in a directory look like four detections whether
    or not the telemetry beneath them exists."""
    inert = rd.inert_rules()
    assert inert, "no rule is flagged, yet one requires an off-by-default source"
    assert all(not item.demonstrated for item in inert)
    names = {item.filename for item in inert}
    assert "usb_device_arrival_driverframeworks.yml" in names


def test_one_blind_hit_does_not_condemn_a_vectors_rules():
    """One host among many recording nothing is a problem with that host.
    Calling every rule on the vector inert from a single blind hit would
    be a finding the data does not support."""
    data, _ = sheet({"usb": ["alerted", "alerted", "no_telemetry"]})
    assert not [i for i in rd.inert_rules(data) if i.demonstrated]


def test_a_wholly_blind_vector_demonstrates_its_rules_cannot_fire():
    data, _ = sheet({"usb": ["no_telemetry", "no_telemetry"]})
    demonstrated = [i for i in rd.inert_rules(data) if i.demonstrated]
    assert demonstrated
    assert "not established" in demonstrated[0].reason


def test_the_demonstrated_case_never_names_one_missing_source():
    """A `no_telemetry` answer says the chain produced nothing. It does not
    say which link broke, and picking one would be inventing a finding."""
    data, _ = sheet({"usb": ["no_telemetry"]})
    for item in rd.inert_rules(data):
        if item.demonstrated:
            assert "which of this vector's sources is missing is not " \
                   "established" in item.reason


def test_unfired_rules_are_grouped_per_vector_not_per_hit():
    """The rules that claim a hit are a property of its vector. Twenty
    identical lines teach a reader to skim past the section."""
    data, _ = sheet({"usb": ["logged"] * 5})
    unfired = rd.unfired_rules(data)
    assert len(unfired) == 1
    assert unfired[0].hits == 5


def test_an_inert_rule_is_never_recommended_for_deployment():
    """Telling somebody to deploy a rule that cannot fire is worse advice
    than saying nothing."""
    data, _ = sheet({"usb": ["logged"]})
    item = rd.unfired_rules(data)[0]
    assert "usb_device_arrival_driverframeworks.yml" in item.needs_telemetry
    assert "usb_device_arrival_driverframeworks.yml" not in item.deployable
    assert item.deployable


def test_only_logged_hits_produce_a_deployment_step():
    """An `alerted` hit needs no rule and a `no_telemetry` hit cannot be
    fixed by one."""
    data, _ = sheet({"usb": ["alerted", "no_telemetry"]})
    assert rd.unfired_rules(data) == []


# ---- the negative control -------------------------------------------------

def test_a_vector_with_a_control_source_can_be_read_as_a_detection_gap():
    data, _ = sheet({"usb": ["alerted", "no_telemetry"]})
    verdict = next(v for v in rd.control_verdicts(data) if v.vector == "usb")
    assert verdict.verdict == rd.VERDICT_WORKING


def test_a_wholly_silent_controlled_vector_is_an_instrumentation_finding():
    """The ambiguity this resolves: an exercise that detected nothing is
    either a blind blue team, or an exercise that never ran, or telemetry
    that never reached the SIEM. Three findings with three owners."""
    data, _ = sheet({"usb": ["no_telemetry", "no_telemetry"]})
    verdict = next(v for v in rd.control_verdicts(data) if v.vector == "usb")
    assert verdict.verdict == rd.VERDICT_BROKEN
    assert rd.VECTORS["usb"].control in verdict.detail


@pytest.mark.parametrize("vector", ["link", "qr"])
def test_a_vector_that_can_bypass_corporate_telemetry_has_no_control(vector):
    """A QR code is scanned on a personal phone over cellular, which
    produces no corporate telemetry by construction. Silence there is the
    expected result, and inventing a control for it would turn the expected
    result into a finding -- which is what the vector's own gap text has
    always warned about."""
    assert not rd.VECTORS[vector].control
    data, _ = sheet({vector: ["no_telemetry"]})
    verdict = next(v for v in rd.control_verdicts(data)
                   if v.vector == vector)
    assert verdict.verdict == rd.VERDICT_NO_CONTROL
    assert "not evidence of a detection gap" in verdict.detail


def test_the_control_source_is_one_that_is_actually_on_by_default():
    """A control that needs enabling is not a control."""
    sources = rd.all_data_sources()
    for coverage in rd.VECTORS.values():
        if coverage.control:
            assert coverage.control in sources, coverage.vector
            assert sources[coverage.control].default_on, coverage.vector


def test_an_unanswered_vector_establishes_no_verdict():
    data, _ = sheet({"usb": [None, None]})
    verdict = next(v for v in rd.control_verdicts(data) if v.vector == "usb")
    assert verdict.verdict == rd.VERDICT_UNANSWERED


# ---- predicted against measured ------------------------------------------

def predictions(**per_vector):
    data = rd.prediction_skeleton()
    for row in data["rows"]:
        if row["vector"] in per_vector:
            row["predicted"] = per_vector[row["vector"]]
    return data


def test_the_prediction_sheet_asks_before_and_leaves_it_blank():
    data = rd.prediction_skeleton()
    assert {row["vector"] for row in data["rows"]} == set(rd.VECTORS)
    assert all(row["predicted"] is None for row in data["rows"])
    assert "BEFORE the exercise" in data["how_to_fill"]


def test_a_prediction_uses_the_same_three_words_as_an_outcome():
    """A prediction is an outcome stated early. Two scales would need a
    mapping between them, and the mapping is where the argument would be."""
    for answer in rd.ANSWERS:
        assert answer in rd.prediction_skeleton()["how_to_fill"]


@pytest.mark.parametrize("predicted,answers,verdict", [
    ("alerted", ["alerted", "alerted"], "met"),
    ("alerted", ["alerted", "logged"], "partly_met"),
    ("alerted", ["logged", "no_telemetry"], "overconfident"),
    ("logged", ["alerted", "alerted"], "beaten"),
    ("logged", ["logged", "alerted"], "met"),
    ("logged", ["no_telemetry"], "overconfident"),
    ("no_telemetry", ["no_telemetry"], "met"),
])
def test_the_delta_is_classified_per_hit_not_averaged(predicted, answers,
                                                      verdict):
    """A vector predicted `alerted` whose hits came back two alerted and
    two blind is not half an alert. Averaging would hide the half that
    failed."""
    data, _ = sheet({"usb": answers})
    delta = next(d for d in rd.overconfidence(predictions(usb=predicted), data)
                 if d.vector == "usb")
    assert delta.verdict == verdict, delta.detail


def test_a_predicted_vector_never_exercised_is_reported():
    data, _ = sheet({"usb": ["alerted"]})
    delta = next(d for d in rd.overconfidence(predictions(qr="alerted"), data)
                 if d.vector == "qr")
    assert delta.verdict == rd.DELTA_UNMEASURED


def test_an_exercised_vector_never_predicted_is_reported():
    """Dropping either side would let the comparison quietly shrink to the
    cases that happen to agree."""
    data, _ = sheet({"qr": ["no_telemetry"]})
    delta = next(d for d in rd.overconfidence(predictions(), data)
                 if d.vector == "qr")
    assert delta.verdict == rd.DELTA_UNPREDICTED


@pytest.mark.parametrize("wrong", ["detected", "maybe", True, 3, []])
def test_a_prediction_this_version_does_not_know_is_refused(wrong):
    data, _ = sheet({"usb": ["alerted"]})
    with pytest.raises(rd.DetectError):
        rd.overconfidence(predictions(usb=wrong), data)


def test_a_prediction_dated_after_the_hits_is_called_out():
    """A prediction recorded after the results is not a prediction, and
    this is the one thing the artifacts can check for themselves."""
    data, _ = sheet({"usb": ["alerted"]},
                    times={"r1": "2026-11-20T10:00:00Z"})
    late = predictions(usb="alerted")
    late["generated"] = "2026-11-25T10:00:00Z"
    assert "not a prediction" in rd.prediction_was_late(late, data)


def test_a_prediction_dated_before_the_hits_says_nothing():
    data, _ = sheet({"usb": ["alerted"]},
                    times={"r1": "2026-11-20T10:00:00Z"})
    early = predictions(usb="alerted")
    early["generated"] = "2026-11-01T09:00:00Z"
    assert rd.prediction_was_late(early, data) == ""


def test_the_lateness_check_is_reported_not_enforced():
    """The clock may be wrong and the sheet may have been regenerated.
    Calling an honest team dishonest over a timestamp would be worse than
    the thing the check guards, so it returns a sentence rather than
    raising."""
    data, _ = sheet({"usb": ["alerted"]})
    late = predictions(usb="alerted")
    late["generated"] = "2026-11-25T10:00:00Z"
    assert isinstance(rd.prediction_was_late(late, data), str)
    assert rd.overconfidence(late, data)


def test_a_prediction_sheet_round_trips_through_its_loader(tmp_path):
    path = tmp_path / "p.json"
    path.write_text(json.dumps(rd.prediction_skeleton()), encoding="utf-8")
    assert len(rd.load_predictions(path)["rows"]) == len(rd.VECTORS)


def test_an_outcome_sheet_is_not_a_prediction_sheet(tmp_path):
    """The two artifacts are nearly the same shape, which is exactly why
    each is validated on its own name."""
    path = tmp_path / "mix.json"
    data, _ = sheet({"usb": ["alerted"]})
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(rd.DetectError) as exc:
        rd.load_predictions(path)
    assert "not a prediction sheet" in str(exc.value)
    path.write_text(json.dumps(rd.prediction_skeleton()), encoding="utf-8")
    with pytest.raises(rd.DetectError) as exc:
        rd.load_outcomes(path)
    assert "not a detection outcomes file" in str(exc.value)


# ---- detection decay ------------------------------------------------------

@pytest.mark.parametrize("before,after,verdict", [
    (["alerted", "alerted"], ["logged", "logged"], "regressed"),
    (["logged"], ["no_telemetry"], "regressed"),
    (["logged", "logged"], ["alerted", "logged"], "improved"),
    (["alerted", "logged"], ["alerted", "no_telemetry"], "held"),
    (["alerted"], ["alerted"], "held"),
])
def test_the_best_outcome_achieved_survives_a_small_sample(before, after,
                                                           verdict):
    """Robust with four hits, which is what a real engagement has. This is
    the signal worth gating on."""
    now, _ = sheet({"usb": after})
    then, _ = sheet({"usb": before})
    drift = next(d for d in rd.compare_outcomes(now, then)
                 if d.vector == "usb")
    assert drift.verdict == verdict, drift.detail


def test_twice_the_hits_with_twice_the_alerts_has_not_got_worse():
    """A gate that goes red when an exercise grows is a gate somebody
    switches off, and a switched-off gate catches nothing."""
    then, _ = sheet({"usb": ["alerted"] * 3 + ["logged"] * 2})
    now, _ = sheet({"usb": ["alerted"] * 6 + ["logged"] * 4})
    drift = next(d for d in rd.compare_outcomes(now, then)
                 if d.vector == "usb")
    assert drift.verdict == rd.DECAY_HELD


def test_the_same_hits_with_half_the_alerts_has():
    then, _ = sheet({"usb": ["alerted"] * 4 + ["logged"]})
    now, _ = sheet({"usb": ["alerted"] * 2 + ["logged"] * 3})
    drift = next(d for d in rd.compare_outcomes(now, then)
                 if d.vector == "usb")
    assert drift.verdict == rd.DECAY_REGRESSED
    assert "80%" in drift.detail and "40%" in drift.detail


def test_rates_are_not_compared_below_the_sample_floor():
    then, _ = sheet({"usb": ["alerted", "logged"]})
    now, _ = sheet({"usb": ["alerted", "alerted"]})
    drift = next(d for d in rd.compare_outcomes(now, then)
                 if d.vector == "usb")
    assert drift.verdict == rd.DECAY_HELD
    assert f"{rd.MIN_RATE_SAMPLE} needed" in drift.detail


def test_a_vector_that_stopped_being_exercised_is_not_one_that_held():
    then, _ = sheet({"usb": ["alerted"], "qr": ["no_telemetry"]})
    now, _ = sheet({"usb": ["alerted"]})
    drift = next(d for d in rd.compare_outcomes(now, then) if d.vector == "qr")
    assert drift.verdict == rd.DECAY_UNCOMPARABLE
    assert "stopped being checked" in drift.detail


def test_a_newly_exercised_vector_is_uncomparable_not_an_improvement():
    then, _ = sheet({"usb": ["alerted"]})
    now, _ = sheet({"usb": ["alerted"], "qr": ["alerted"]})
    drift = next(d for d in rd.compare_outcomes(now, then) if d.vector == "qr")
    assert drift.verdict == rd.DECAY_UNCOMPARABLE


# ---- the measured ATT&CK layer -------------------------------------------

def test_the_exercise_layer_still_says_what_it_always_said():
    """It is titled "awareness-test coverage", its description says
    "Techniques exercised", and its legend says "Exercised by ColdLight".
    score 100 is a claim about this tool, labelled as such in three places,
    and nothing here changes it."""
    layer = rd.navigator_layer()
    assert all(t["score"] == 100 for t in layer["techniques"])
    assert "exercised" in layer["description"].lower()
    assert "ATTEMPTED" in layer["description"]


def test_the_measured_layer_scores_the_share_that_alerted():
    data, _ = sheet({"usb": ["alerted", "alerted", "logged", "no_telemetry"]})
    layer = rd.navigator_layer(outcomes=data)
    tile = next(t for t in layer["techniques"] if t["techniqueID"] == "T1091")
    assert tile["score"] == 50
    assert "2 of 4" in tile["comment"]


def test_a_technique_with_no_recorded_outcome_is_off_the_gradient():
    """Scoring it 0 would put "nobody checked" at the same place on the
    gradient as "nobody caught it", which is the distinction this whole
    tool exists to keep."""
    data, _ = sheet({"usb": ["alerted"]})
    layer = rd.navigator_layer(outcomes=data)
    tile = next(t for t in layer["techniques"]
                if t["techniqueID"] == "T1566.002")
    assert "score" not in tile
    assert tile["color"] == rd.UNKNOWN_COLOR
    assert "either way" in tile["comment"]


def test_the_two_layers_cannot_be_mistaken_for_each_other():
    data, _ = sheet({"usb": ["alerted"]})
    exercise = rd.navigator_layer()
    measured = rd.navigator_layer(outcomes=data)
    assert exercise["name"] != measured["name"]
    assert exercise["gradient"]["colors"] != measured["gradient"]["colors"]
    assert "CAUGHT" in measured["description"]
    assert any("no outcome recorded" in item["label"]
               for item in measured["legendItems"])


def test_a_technique_exercised_by_two_vectors_counts_both():
    data, _ = sheet({"link": ["alerted"], "qr": ["no_telemetry"]})
    layer = rd.navigator_layer(outcomes=data)
    tile = next(t for t in layer["techniques"]
                if t["techniqueID"] == "T1566.002")
    assert tile["score"] == 50
    assert "1 of 2" in tile["comment"]


def test_the_layer_json_is_valid_json_in_both_modes():
    data, _ = sheet({"usb": ["alerted"]})
    for outcomes in (None, data):
        assert json.loads(rd.navigator_json(outcomes=outcomes))["techniques"]


# ---- the composed report --------------------------------------------------

def test_the_report_omits_the_sections_its_data_cannot_carry():
    """A report that prints "mean time to detect: -" teaches the reader to
    skim past the sections that do have numbers."""
    data, _ = sheet({"usb": ["logged"]})
    text = rd.purple_report(data)
    assert "Time to alert" not in text
    assert "Predicted against measured" not in text
    assert "Against the last exercise" not in text


def test_the_report_states_why_a_rate_is_absent():
    data, _ = sheet({"usb": ["alerted", "logged"]})
    assert f"{rd.MIN_RATE_SAMPLE}+" in rd.purple_report(data)


def test_the_report_carries_the_latency_denominator_in_words():
    data, _ = sheet({"usb": ["alerted", "logged"]})
    data["rows"][0]["alerted_at"] = "2026-11-20T10:01:00Z"
    text = rd.purple_report(data)
    assert "not over all hits, and not over all that alerted" in text


def test_the_report_grows_the_sections_its_data_supports():
    # The earlier exercise alerted on everything and this one on nothing,
    # so the best achieved genuinely falls. An earlier draft used a case
    # where one hit still alerted, which correctly reads as held.
    data, _ = sheet({"usb": ["logged", "logged"]})
    then, _ = sheet({"usb": ["alerted", "alerted"]})
    text = rd.purple_report(data, predictions=predictions(usb="alerted"),
                            previous=then)
    assert "Predicted against measured" in text
    assert "overconfident" in text or "not one of" in text
    assert "Against the last exercise" in text
    assert "detect LESS than they did" in text
