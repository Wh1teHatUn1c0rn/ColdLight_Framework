"""CLI-level tests: exit codes and graceful failure.

These cover the paths that only break when the tool is run from somewhere
other than a checkout -- which is exactly how an installed wheel behaves.
"""

import pytest

import coldlight
from coldlight_config import __version__


def run(argv, capsys):
    """Invoke main() and return (exit_code, stdout)."""
    code = coldlight.main(argv)
    return code, capsys.readouterr().out


# ---------------------------------------------------------------------------
# Version / help
# ---------------------------------------------------------------------------

def test_version_flag_exits_zero(capsys):
    with pytest.raises(SystemExit) as exc:
        coldlight.main(["--version"])
    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out


def _pyproject():
    """The repo's packaging metadata, or skip.

    These two tests assert a property of the repository. They are skipped when
    the suite runs outside one -- which is exactly what happens against the
    sources extracted from the single-file build.
    """
    from pathlib import Path

    path = Path(__file__).resolve().parent.parent / "pyproject.toml"
    if not path.is_file():
        pytest.skip("no pyproject.toml: not running from a checkout")
    import tomllib
    return path.parent, tomllib.loads(path.read_text(encoding="utf-8"))


def test_version_matches_pyproject():
    """One source of truth: coldlight_config.__version__ and the packaging
    metadata must not drift apart."""
    _root, data = _pyproject()
    assert data["project"]["version"] == __version__


def test_every_declared_module_exists():
    """py-modules in pyproject must match the modules actually shipped, or the
    wheel silently omits one."""
    root, data = _pyproject()
    declared = set(data["tool"]["setuptools"]["py-modules"])
    on_disk = {p.stem for p in root.glob("coldlight*.py")}
    assert declared == on_disk, (
        f"missing from pyproject: {on_disk - declared}; "
        f"declared but absent: {declared - on_disk}"
    )


def test_bundle_module_list_matches_the_package():
    """build_bundle.py has its own module list; if it drifts from pyproject the
    single-file build silently omits a module."""
    root, data = _pyproject()
    bundler = root / "build_bundle.py"
    if not bundler.is_file():
        pytest.skip("build_bundle.py not present")

    import importlib.util

    spec = importlib.util.spec_from_file_location("_bundler", bundler)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    assert set(module.MODULES) == set(data["tool"]["setuptools"]["py-modules"])


def test_subcommand_required(capsys):
    with pytest.raises(SystemExit) as exc:
        coldlight.main([])
    assert exc.value.code != 0


# ---------------------------------------------------------------------------
# Missing campaign config -- must not traceback
# ---------------------------------------------------------------------------

def test_validate_without_a_config_fails_cleanly(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    code, out = run(["validate"], capsys)
    assert code == 2
    assert "no campaign config" in out
    assert "coldlight new" in out          # tells you what to do instead


def test_build_without_a_config_fails_cleanly(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    code, out = run(["build"], capsys)
    assert code == 2
    assert "no campaign config" in out


def test_validate_with_an_explicit_missing_path(tmp_path, capsys):
    code, out = run(["validate", str(tmp_path / "nope.toml")], capsys)
    assert code == 2
    assert "nope.toml" in out


def test_new_without_templates_fails_cleanly(tmp_path, monkeypatch, capsys):
    """An installed wheel has no campaign.toml beside the modules. Writing an
    empty config and reporting success would be worse than refusing."""
    monkeypatch.setattr(coldlight, "CAMPAIGN_TEMPLATE", tmp_path / "absent.toml")
    monkeypatch.setattr(coldlight, "HERE", tmp_path)

    code, out = run(["new", "some-campaign"], capsys)
    assert code == 2
    assert "template not found" in out
    assert "checkout" in out
    # And it must not have left a half-made directory behind.
    assert not (tmp_path / "campaigns" / "some-campaign").exists()


# ---------------------------------------------------------------------------
# Optional dependencies -- must explain, not traceback
# ---------------------------------------------------------------------------

def test_qr_without_qrcode_points_at_the_extra(monkeypatch, capsys):
    import builtins

    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == "qrcode":
            raise ImportError("no qrcode")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    code, out = run(["qr", "--base-url", "https://x/land",
                     "--campaign", "E1"], capsys)
    assert code == 1
    assert 'pip install "coldlight[qr]"' in out


def test_build_without_pyinstaller_points_at_the_extra(tmp_path, monkeypatch,
                                                       capsys):
    import importlib.util

    config = tmp_path / "campaign.toml"
    config.write_text(
        '[campaign]\nengagement_id = "E1"\nauthorization_reference = "RoE"\n',
        encoding="utf-8")

    real_find_spec = importlib.util.find_spec
    monkeypatch.setattr(
        importlib.util, "find_spec",
        lambda name, *a, **k: (None if name == "PyInstaller"
                               else real_find_spec(name, *a, **k)))

    code, out = run(["build", str(config)], capsys)
    assert code == 1
    assert 'pip install "coldlight[build]"' in out


# ---------------------------------------------------------------------------
# Engagement with no inputs
# ---------------------------------------------------------------------------

def test_engagement_without_inputs_explains_itself(capsys):
    code, out = run(["engagement"], capsys)
    assert code == 1
    assert "no inputs given" in out
    assert "--vuln" in out and "--hits" in out


# ---------------------------------------------------------------------------
# Read-only commands run from anywhere (the installed-wheel case)
# ---------------------------------------------------------------------------

def test_scan_code_runs_outside_a_checkout(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "sample.py").write_text("import os\nos.system(x)\n",
                                        encoding="utf-8")
    code, out = run(["scan", "code", str(tmp_path)], capsys)
    assert code == 0
    assert "CMD-OS-SYSTEM" in out


def test_detect_map_runs_outside_a_checkout(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    code, out = run(["detect", "map"], capsys)
    assert code == 0
    assert "T1091" in out


def test_detect_validate_without_a_db_fails_cleanly(tmp_path, monkeypatch,
                                                    capsys):
    monkeypatch.chdir(tmp_path)
    code, out = run(["detect", "validate"], capsys)
    assert code == 1
    assert "no database" in out


def test_assess_refuses_half_a_configured_indicator_stage(tmp_path, capsys):
    """--ioc without --ioc-pack would scan a tree for nothing at all, and
    report the same 'no markers' as a scan that found none."""
    code, out = run(["assess", "--ioc", str(tmp_path), "--client", "Acme",
                     "--out-dir", str(tmp_path / "out"), "--no-preflight"],
                    capsys)
    assert code == 2
    assert "nothing would be looked for" in out


def _example_bundle_path():
    from pathlib import Path as _Path

    path = (_Path(__file__).resolve().parent.parent / "examples" / "ioc"
            / "example-bundle.json")
    if not path.is_file():
        pytest.skip("no examples/: not running from a checkout")
    return path


def test_ioc_import_writes_a_pack_and_loads_it_back(tmp_path, capsys):
    out = tmp_path / "pack.toml"
    code, printed = run(["ioc", "import", str(_example_bundle_path()),
                         "--out", str(out)], capsys)

    assert code == 0
    assert out.is_file()
    assert "verified:" in printed
    # The refusal list is the point of the command's output.
    assert "NOT imported" in printed


def test_ioc_import_refuses_a_bundle_with_nothing_usable(tmp_path, capsys):
    bundle = tmp_path / "b.json"
    bundle.write_text(
        '{"type": "bundle", "objects": [{"type": "indicator", '
        '"id": "indicator--1", "pattern": "[ipv4-addr:value = \'1.2.3.4\']",'
        ' "pattern_type": "stix", "confidence": 50}]}', encoding="utf-8")
    code, printed = run(["ioc", "import", str(bundle),
                         "--out", str(tmp_path / "pack.toml")], capsys)

    assert code == 2
    assert "no indicator this tool can evaluate" in printed
    assert not (tmp_path / "pack.toml").exists()


def test_ioc_import_fails_loudly_if_it_writes_a_pack_that_does_not_load(
        tmp_path, capsys, monkeypatch):
    """The command loads its own output back before claiming success. A
    generated pack the scanner refuses is worse than an import that failed:
    the operator keeps a file that looks like intel and finds out at scan
    time."""
    import coldlight_stix as sx

    monkeypatch.setattr(sx, "render_pack",
                        lambda imported: "[pack]\nname = 'broken'\n")
    out = tmp_path / "pack.toml"
    code, printed = run(["ioc", "import", str(_example_bundle_path()),
                         "--out", str(out)], capsys)

    assert code == 2
    assert "does not load" in printed
    assert "bug in the importer" in printed
# ---------------------------------------------------------------------------
# assurance --no-worse-than: the exit codes CI depends on
#
# Three outcomes, and the difference between the last two is the point: a
# comparison that found nothing wrong and a comparison that never ran must
# not share an exit code.
# ---------------------------------------------------------------------------

def assurance_artifacts(tmp_path, name, checked, not_checked):
    import json

    out = tmp_path / name
    out.mkdir(parents=True, exist_ok=True)
    (out / "deps.json").write_text(json.dumps({
        "findings": [], "packages_checked": checked,
        "not_checked": not_checked,
        "not_checked_reasons": ({"no exact version in the manifest to look up":
                                 not_checked} if not_checked else {}),
        "manifests_not_read": []}), encoding="utf-8")
    return out


def test_assurance_gate_passes_when_nothing_got_worse(tmp_path, capsys):
    good = assurance_artifacts(tmp_path, "before", 20, 0)
    ledger = tmp_path / "ledger.json"
    assert run(["assurance", str(good), "--json", str(ledger)], capsys)[0] == 0
    code, out = run(["assurance", str(good), "--no-worse-than",
                     str(ledger)], capsys)
    assert code == 0
    assert "No class is weaker" in out


def test_assurance_gate_fails_when_a_class_got_weaker(tmp_path, capsys):
    ledger = tmp_path / "ledger.json"
    run(["assurance", str(assurance_artifacts(tmp_path, "before", 20, 0)),
         "--json", str(ledger)], capsys)
    code, out = run(["assurance",
                     str(assurance_artifacts(tmp_path, "after", 12, 8)),
                     "--no-worse-than", str(ledger)], capsys)
    assert code == 1
    assert "FAIL" in out and "weaker" in out


def test_an_unreadable_earlier_ledger_exits_two_not_one(tmp_path, capsys):
    """2 is "the comparison did not run". 1 is "it ran and found a
    regression". Collapsing them would let a CI job that can no longer find
    its baseline read as a job that found rot -- or, far worse, the reverse
    once somebody adds a retry on 1."""
    wrong = tmp_path / "deps.json"
    wrong.write_text('{"packages_checked": 12}', encoding="utf-8")
    code, out = run(["assurance",
                     str(assurance_artifacts(tmp_path, "now", 12, 8)),
                     "--no-worse-than", str(wrong)], capsys)
    assert code == 2
    assert "not an assurance ledger" in out


def test_both_gates_report_when_both_trip(tmp_path, capsys):
    """Returning on the first gate would let an incompleteness hide a
    regression, and the run where both trip is the one whose reader most
    needs the two sentences."""
    ledger = tmp_path / "ledger.json"
    run(["assurance", str(assurance_artifacts(tmp_path, "before", 20, 0)),
         "--json", str(ledger)], capsys)
    code, out = run(["assurance",
                     str(assurance_artifacts(tmp_path, "after", 12, 8)),
                     "--no-worse-than", str(ledger),
                     "--require-complete"], capsys)
    assert code == 1
    assert "not every check class in scope was examined" in out
    assert "weaker than in" in out


def test_the_written_ledger_carries_the_comparison(tmp_path, capsys):
    import json

    ledger = tmp_path / "ledger.json"
    run(["assurance", str(assurance_artifacts(tmp_path, "before", 20, 0)),
         "--json", str(ledger)], capsys)
    out_path = tmp_path / "with-comparison.json"
    run(["assurance", str(assurance_artifacts(tmp_path, "after", 12, 8)),
         "--no-worse-than", str(ledger), "--json", str(out_path)], capsys)
    data = json.loads(out_path.read_text(encoding="utf-8"))
    assert data["comparison"]["classes_compared"]
    assert data["comparison"]["degraded"][0]["key"] == "dependencies"


@pytest.mark.parametrize("fmt", ["text", "md", "json"])
def test_every_output_format_carries_the_comparison(tmp_path, fmt, capsys):
    """One probe found this: both renderings are covered at module level, but
    only the text one was reached through the command, so breaking the
    markdown call site left the suite green. Markdown is the rendering that
    goes into the engagement report."""
    ledger = tmp_path / "ledger.json"
    run(["assurance", str(assurance_artifacts(tmp_path, "before", 20, 0)),
         "--json", str(ledger)], capsys)
    code, out = run(["assurance",
                     str(assurance_artifacts(tmp_path, "after", 12, 8)),
                     "--no-worse-than", str(ledger), "--format", fmt], capsys)
    assert code == 1
    assert "status fell from ASSESSED to PARTIAL" in out


def test_no_comparison_key_when_no_baseline_was_given(tmp_path, capsys):
    import json

    out_path = tmp_path / "plain.json"
    run(["assurance", str(assurance_artifacts(tmp_path, "solo", 12, 8)),
         "--json", str(out_path)], capsys)
    assert "comparison" not in json.loads(
        out_path.read_text(encoding="utf-8"))
# ---------------------------------------------------------------------------
# detect validate --json / detect outcomes: the detection loop's two ends
# ---------------------------------------------------------------------------

def hits_db(tmp_path, count=3):
    """A real hits database, the way `report --ingest` would leave one."""
    import json

    import coldlight_report as rr

    log = tmp_path / "hits.jsonl"
    log.write_text("\n".join(json.dumps({
        "run_id": f"r{i}", "engagement_id": "ENG-1", "hostname": f"LT-{i}",
        "username": "u", "os": "Windows 11", "vector": "usb",
        "timestamp_utc": "2026-11-20T09:14:02Z"}) for i in range(1, count + 1)),
        encoding="utf-8")
    db = tmp_path / "hits.db"
    conn = rr.connect(str(db))
    for line in log.read_text(encoding="utf-8").splitlines():
        rr.insert_hit(conn, json.loads(line))
    conn.commit()
    return db


def test_validate_json_writes_a_sheet_with_every_answer_blank(tmp_path,
                                                              capsys):
    import json

    sheet = tmp_path / "detection.json"
    code, out = run(["detect", "validate", "--db", str(hits_db(tmp_path)),
                     "--json", str(sheet)], capsys)
    assert code == 0
    assert sheet.is_file(), out
    data = json.loads(sheet.read_text(encoding="utf-8"))
    assert [row["outcome"] for row in data["rows"]] == [None, None, None]
    assert "NOT ASSESSED" in out


def test_outcomes_reports_what_was_established(tmp_path, capsys):
    import json

    import coldlight_detect as rd

    sheet = tmp_path / "detection.json"
    run(["detect", "validate", "--db", str(hits_db(tmp_path)),
         "--json", str(sheet)], capsys)
    data = json.loads(sheet.read_text(encoding="utf-8"))
    for row, outcome in zip(data["rows"], ["alerted", "logged", None]):
        row["outcome"] = outcome
    sheet.write_text(json.dumps(data), encoding="utf-8")

    code, out = run(["detect", "outcomes", str(sheet),
                     "--db", str(tmp_path / "hits.db")], capsys)
    assert code == 0
    assert "1 of 2 validated hit(s) would not have reached a human" in out
    assert "NOT yet checked" in out
    assert rd.OUTCOME_ALERTED in out


def test_outcomes_fail_on_miss_exits_one(tmp_path, capsys):
    import json

    sheet = tmp_path / "detection.json"
    run(["detect", "validate", "--db", str(hits_db(tmp_path, 2)),
         "--json", str(sheet)], capsys)
    data = json.loads(sheet.read_text(encoding="utf-8"))
    data["rows"][0]["outcome"] = "alerted"
    data["rows"][1]["outcome"] = "no_telemetry"
    sheet.write_text(json.dumps(data), encoding="utf-8")

    code, out = run(["detect", "outcomes", str(sheet), "--fail-on-miss"],
                    capsys)
    assert code == 1
    assert "would not have reached a human" in out


def test_outcomes_on_an_unanswered_sheet_does_not_fail(tmp_path, capsys):
    """--fail-on-miss fires on a recorded miss, never on an absence of
    evidence. An unchecked sheet is not the blue team failing, and the
    assurance ledger is where that absence belongs."""
    sheet = tmp_path / "detection.json"
    run(["detect", "validate", "--db", str(hits_db(tmp_path, 2)),
         "--json", str(sheet)], capsys)
    code, out = run(["detect", "outcomes", str(sheet), "--fail-on-miss"],
                    capsys)
    assert code == 0
    assert "establishes nothing about detection either way" in out


def test_outcomes_on_a_file_that_is_not_a_sheet_exits_two(tmp_path, capsys):
    """2 is "it could not be read". 1 is "it was read and detection
    failed". A CI job must be able to tell those apart."""
    wrong = tmp_path / "deps.json"
    wrong.write_text('{"packages_checked": 12}', encoding="utf-8")
    code, out = run(["detect", "outcomes", str(wrong), "--fail-on-miss"],
                    capsys)
    assert code == 2
    assert "not a detection outcomes file" in out


def test_outcomes_json_format_carries_the_counts(tmp_path, capsys):
    import json

    sheet = tmp_path / "detection.json"
    run(["detect", "validate", "--db", str(hits_db(tmp_path, 2)),
         "--json", str(sheet)], capsys)
    data = json.loads(sheet.read_text(encoding="utf-8"))
    data["rows"][0]["outcome"] = "alerted"
    sheet.write_text(json.dumps(data), encoding="utf-8")

    code, out = run(["detect", "outcomes", str(sheet), "--format", "json"],
                    capsys)
    assert code == 0
    payload = json.loads(out)
    assert payload["answered"] == 1 and payload["unanswered"] == 1
    assert payload["alerted"] == 1 and payload["missed"] == 0


# ---------------------------------------------------------------------------
# serve: the token is no longer argparse's to require
# ---------------------------------------------------------------------------

def test_serve_without_a_token_anywhere_refuses_rather_than_starting(
        capsys, monkeypatch, tmp_path):
    """`--token` stopped being `required=True` so that --token-file and
    COLDLIGHT_TOKEN could be used instead -- which makes "no token anywhere"
    a case the command has to answer for itself. Exit 2: could not run, as
    distinct from ran and found a problem."""
    monkeypatch.delenv("COLDLIGHT_TOKEN", raising=False)
    code, out = run(["serve", "--db", str(tmp_path / "h.db")], capsys)
    assert code == 2
    assert "ingest token" in out


def test_serve_reads_the_token_from_a_file(capsys, monkeypatch, tmp_path):
    """The file path exists so the secret stays out of argv, where `ps` shows
    it to every local user on the box."""
    import coldlight_collector

    token_file = tmp_path / "t.token"
    token_file.write_text("a-token-long-enough-to-pass\n", encoding="utf-8")
    seen = {}
    monkeypatch.setattr(coldlight_collector, "serve",
                        lambda *a, **k: seen.update(token=a[2],
                                                    admin=k.get("admin_token")))
    code, _out = run(["serve", "--token-file", str(token_file),
                      "--db", str(tmp_path / "h.db")], capsys)
    assert code == 0
    assert seen["token"] == "a-token-long-enough-to-pass"
    # Nothing silently reuses the ingest token for reads.
    assert seen["admin"] is None



# ---------------------------------------------------------------------------
# What the README claims about itself
#
# Added while the command count was being updated. The prose was right at
# the time -- but deriving the number by eye off `--help` output was not: a
# `choices=` positional reads exactly like a subcommand group there, which
# inflated the count by two before this test settled it against the parser
# objects themselves. The same README has stated its own test count twice,
# differently, and been wrong both times. A number nothing checks is a
# number that rots, so these derive the truth from the parser and the
# filesystem and hold the prose against it.
# ---------------------------------------------------------------------------

def _readme():
    from pathlib import Path

    path = Path(__file__).resolve().parent.parent / "README.md"
    if not path.is_file():
        pytest.skip("no README.md: not running from a checkout")
    return path, path.read_text(encoding="utf-8")


def _command_tree():
    """(top-level names, {parent: [subcommand names]}) from the real parser."""
    import argparse

    parser = coldlight.build_parser()
    top: list[str] = []
    children: dict[str, list[str]] = {}
    for action in parser._actions:
        if not isinstance(action, argparse._SubParsersAction):
            continue
        for name, sub in action.choices.items():
            top.append(name)
            kids = [
                child
                for inner in sub._actions
                if isinstance(inner, argparse._SubParsersAction)
                for child in inner.choices
            ]
            if kids:
                children[name] = kids
    return top, children


def test_the_readme_command_count_matches_the_parser():
    """Both numbers in the prose, derived rather than trusted."""
    import re

    _path, text = _readme()
    top, children = _command_tree()
    # A parent command is not itself invokable, so it counts as its
    # subcommands rather than as one plus them -- which is how the prose has
    # always read it.
    total = sum(len(kids) for kids in children.values()) + \
        len([name for name in top if name not in children])

    match = re.search(r"(\d+) top-level commands, (\d+) including "
                      r"subcommands", text)
    assert match, "the README no longer states its command counts"
    claimed_top, claimed_total = int(match.group(1)), int(match.group(2))
    assert claimed_top == len(top), (
        f"README claims {claimed_top} top-level commands; the parser has "
        f"{len(top)}: {sorted(top)}")
    assert claimed_total == total, (
        f"README claims {claimed_total} commands including subcommands; "
        f"the parser has {total}")


def test_every_command_the_parser_has_appears_in_the_readme():
    """A command nobody documented is a command nobody finds."""
    _path, text = _readme()
    top, children = _command_tree()
    missing = []
    for name in sorted(top):
        if name in children:
            # Documented either as `parent sub` or as a `parent` row.
            if any(f"`{name} {kid}`" in text for kid in children[name]):
                continue
            if f"`{name}`" in text:
                continue
            missing.append(name)
        elif f"`{name}`" not in text:
            missing.append(name)
    assert not missing, f"not mentioned in README.md: {missing}"


def test_every_doc_the_readme_links_to_exists():
    """A broken docs link in the landing page is the first thing a reader
    hits, and the one thing nothing else would catch."""
    import re

    path, text = _readme()
    root = path.parent
    broken = [target for target in re.findall(r"\]\((docs/[^)#]+)\)", text)
              if not (root / target).is_file()]
    assert not broken, f"README links to missing files: {sorted(set(broken))}"


def test_every_doc_links_to_a_file_that_exists():
    """The same, inside docs/ -- the new page cross-references three others."""
    import re
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent / "docs"
    if not root.is_dir():
        pytest.skip("no docs/: not running from a checkout")
    broken = []
    for page in sorted(root.glob("*.md")):
        body = page.read_text(encoding="utf-8")
        for target in re.findall(r"\]\(([^)#:]+\.md)[^)]*\)", body):
            if not (page.parent / target).is_file():
                broken.append(f"{page.name} -> {target}")
    assert not broken, f"broken docs links: {broken}"
