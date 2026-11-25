"""Tests for coldlight_detect (ATT&CK mapping, Sigma rules, validation worksheet)."""

import json

import pytest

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
    for rule in rd.generate_rules():
        assert any("attack.mitre.org" in ref for ref in rule.references)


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
    assert "collector.example.com" in yaml_text
    assert ":8000" not in yaml_text   # host only, no port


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
