"""Tests for the campaign console (coldlight_gui).

All of them exercise the half that holds the decisions, which is the half with
no tkinter in it: what a step will run, why it cannot run yet, and which
interpreter is allowed to compile a payload. A CI runner has no display, so a
test that needed a window would be a test nobody runs.

The most important ones here are about the authorization gate. The console's
whole claim is that it WRAPS the CLI rather than reimplementing it, which is
what keeps the placeholder refusal and the scope check in force -- so the
tests pin the delegation itself, not just the happy path.
"""

import subprocess
import sys
from pathlib import Path

import pytest

import coldlight_gui as gui

ROOT = Path(__file__).resolve().parent.parent


class _Reply:
    """Stand-in for a CompletedProcess from a candidate interpreter."""

    def __init__(self, returncode=0, stdout=""):
        self.returncode = returncode
        self.stdout = stdout


def _runner(replies):
    """A fake subprocess.run that answers from a list, in order.

    Once the list runs out it answers "not a usable Python" rather than
    raising: find_python is allowed to keep looking, and a test about the
    first candidate should not also be a test about how many it tries.
    """
    queue = list(replies)

    def run(argv, **kwargs):
        if not queue:
            return _Reply(1, "")
        reply = queue.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply

    return run


@pytest.fixture
def only_the_override(monkeypatch):
    """Consider exactly one candidate, so the choice is what is under test.

    Which interpreters are OFFERED (the override, COLDLIGHT_PYTHON, sys.
    executable, the py launcher, PATH) and which one is CHOSEN are separate
    decisions. Without this the tests would silently depend on whatever
    Python the machine running them happens to have -- and this machine has
    one with PyInstaller, which would mask every "nothing found" case.
    """
    monkeypatch.setattr(gui, "_candidates",
                        lambda override: [[override]] if override else [])


def _good(version="3.14.0", pyi=True):
    return _Reply(0, f"COLDLIGHT_PY {version}\nCOLDLIGHT_PYI {pyi}\n")


def _usable(path="python"):
    return gui.Interpreter(argv=(path,), version="3.14.0", has_pyinstaller=True)


def _state(**kw):
    base = dict(config=str(ROOT / "campaign.toml"), name="demo",
                ingest_token="i" * 24, admin_token="d" * 24,
                qr_base_url="https://collector.example", qr_campaign="c1",
                domain="example.com", web_url="https://example.com",
                scope_file=str(ROOT / "campaign.toml"),   # any existing file
                scope_target="https://staging.example.com/api",
                deps_path=str(ROOT), cve_id="CVE-2021-44228",
                vuln_query="next.js", kev_search="fortinet")
    base.update(kw)
    return gui.State(**base)


def _runnable(key, tmp_path):
    """State that makes one named step runnable.

    Per-step because the requirements genuinely conflict: scope_check wants a
    scope file that exists, scope_init wants a name that does not, and
    engagement wants findings files that only exist after a scan has run.
    Papering over that with one permissive fixture would mean never testing
    any of those rules.
    """
    state = _state(reports_dir=str(tmp_path / "reports"))
    if key == "scope_init":
        state.scope_file = str(tmp_path / "fresh-scope.toml")
    if key == "webimport":
        report = tmp_path / "zap.json"
        report.write_text("{}", encoding="utf-8")
        state.import_file = str(report)
    if key == "engagement":
        folder = Path(state.reports_dir)
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "deps.json").write_text("{}", encoding="utf-8")
    return state


# ---------------------------------------------------------------------------
# The authorization gate
# ---------------------------------------------------------------------------

def test_build_does_not_offer_to_skip_the_gate_by_default():
    """--allow-placeholders is what lets an unedited template through, and the
    whole authorization gate rests on it being absent unless somebody asked.
    A GUI that passed it to avoid an error dialog would silently turn the
    refusal off for every operator who never saw the flag."""
    argv = gui.argv_for(gui.STEPS_BY_KEY["build"], _state(), _usable())
    assert "--allow-placeholders" not in argv


def test_allow_placeholders_appears_only_when_it_was_asked_for():
    argv = gui.argv_for(gui.STEPS_BY_KEY["build"],
                        _state(allow_placeholders=True), _usable())
    assert "--allow-placeholders" in argv


@pytest.mark.parametrize("key,subcommand", [
    ("new", "new"),
    ("validate", "validate"),
    ("build", "build"),
    ("qr", "qr"),
    ("serve", "serve"),
    ("report", "report"),
])
def test_every_step_delegates_to_the_cli(key, subcommand):
    """The console wraps the CLI; it does not reimplement it. Every step has
    to come out as a call to the real subcommand, because that is what keeps
    one copy of the validation rules instead of two -- and the copy that
    drifts is the one that lets something through."""
    argv = gui.argv_for(gui.STEPS_BY_KEY[key], _state(), _usable())
    assert subcommand in argv
    assert argv.index(subcommand) > 0, "the subcommand needs a runner before it"


def test_the_console_runs_no_shell():
    """shell=True would make quoting decide whether an operator's campaign
    name is an argument or a command. The project's own scanner rates it HIGH;
    this says why it must never appear here."""
    source = (ROOT / "coldlight_gui.py").read_text(encoding="utf-8")
    assert "shell=True" not in source


@pytest.mark.parametrize("key", [s.key for s in gui.STEPS])
def test_a_command_is_a_list_of_strings(key, tmp_path):
    argv = gui.argv_for(gui.STEPS_BY_KEY[key], _runnable(key, tmp_path),
                        _usable())
    assert isinstance(argv, list)
    assert all(isinstance(part, str) for part in argv), argv
    assert len(argv) >= 3


# ---------------------------------------------------------------------------
# Tokens on screen
# ---------------------------------------------------------------------------

def test_tokens_are_not_in_the_echoed_command():
    """The window prints the command it is about to run, which is the honest
    thing to do and would otherwise put both tokens into a screenshot.

    This asserted `shown.count("***") == 2` while the tokens were passed as
    --token and --admin-token. They travel in the environment now, so there
    is nothing in the command to mask: the intent is met more strongly than
    by masking, and asserting the masks would pin the weaker mechanism.
    redact() is still exercised, for an operator who passes the flags by
    hand -- see the tests below and test_a_secret_flag_with_no_value.
    """
    argv = gui.argv_for(gui.STEPS_BY_KEY["serve"], _state(), _usable())
    shown = gui.redact(argv)
    assert "i" * 24 not in shown
    assert "d" * 24 not in shown
    assert "i" * 24 not in argv and "d" * 24 not in argv, (
        "the command itself carries a token, so masking the echo is the "
        "only thing standing between it and a screenshot")


def test_redacting_does_not_change_the_command_that_runs():
    argv = gui.argv_for(gui.STEPS_BY_KEY["serve"], _state(), _usable())
    before = list(argv)
    gui.redact(argv)
    assert argv == before, "redact must copy, not edit the live command"


def test_a_secret_flag_with_no_value_does_not_crash():
    assert gui.redact(["x", "--token"]) == ["x", "--token"]


# ---------------------------------------------------------------------------
# Which interpreter is allowed to compile a payload
# ---------------------------------------------------------------------------

def test_the_first_candidate_with_pyinstaller_is_used():
    found = gui.find_python("/opt/py", runner=_runner([_good()]))
    assert found.usable
    assert found.argv == ("/opt/py",)
    assert found.version == "3.14.0"


def test_a_python_without_pyinstaller_is_reported_not_used(only_the_override):
    """Two different failures with two different fixes. "No Python" sends the
    operator to python.org; "a Python without PyInstaller" sends them to pip.
    Conflating them sends them to the wrong one."""
    found = gui.find_python("/opt/py", runner=_runner([_good(pyi=False)]))
    assert not found.usable
    assert "PyInstaller" in found.why_not
    assert "pip install" in found.why_not
    assert "/opt/py" in found.why_not


def test_nothing_found_says_what_to_install(only_the_override):
    found = gui.find_python("/opt/py", runner=_runner([_Reply(1, "")]))
    assert not found.usable
    assert "No Python with PyInstaller" in found.why_not
    assert "COLDLIGHT_PYTHON" in found.why_not


def test_the_two_failures_do_not_share_a_message(only_the_override):
    no_python = gui.find_python("/opt/py", runner=_runner([_Reply(1, "")]))
    no_pyi = gui.find_python("/opt/py", runner=_runner([_good(pyi=False)]))
    assert no_python.why_not != no_pyi.why_not


def test_a_stub_that_answers_without_identifying_itself_is_rejected(
        only_the_override):
    """`python` on PATH can be a shim that prints an install advert and exits
    0. Exit status is not identity, so the candidate has to print the markers
    before it is believed.

    The assertion is about the MESSAGE, not just usability -- and that is the
    whole test. "Not usable" is already true of any Python without
    PyInstaller, so checking only that would leave the identity guard proving
    nothing (a probe showed exactly this). What the guard protects is being
    told "Python <blank> at /opt/stub has no PyInstaller", which sends the
    operator to pip install into something that cannot run pip.
    """
    found = gui.find_python(
        "/opt/stub", runner=_runner([_Reply(0, "Python was not found.\n")]))
    assert not found.usable
    assert found.version == ""
    assert found.why_not.startswith("No Python with PyInstaller"), found.why_not
    assert "has no PyInstaller" not in found.why_not


def test_a_candidate_that_cannot_be_executed_is_skipped_not_fatal(
        only_the_override):
    found = gui.find_python("/opt/py", runner=_runner([OSError("no such file")]))
    assert not found.usable
    assert "/opt/py" in found.tried


def test_a_candidate_that_hangs_is_skipped_not_fatal(only_the_override):
    timeout = subprocess.TimeoutExpired(cmd="py", timeout=gui.PROBE_TIMEOUT)
    found = gui.find_python("/opt/py", runner=_runner([timeout]))
    assert not found.usable


def test_the_search_reports_what_it_tried(only_the_override):
    """So an operator can see why their interpreter was passed over, rather
    than being told only that nothing was found."""
    found = gui.find_python("/opt/py", runner=_runner([_Reply(1, "")]))
    assert found.tried
    assert any("/opt/py" in entry for entry in found.tried)


def test_the_candidate_list_prefers_the_launcher_to_whatever_is_on_path(
        monkeypatch):
    """The py launcher resolves through the registry to an installation
    Windows itself recorded. The first python.exe on PATH is whatever a
    directory earlier in PATH happens to contain, which is a weaker claim
    about what is about to compile an executable."""
    monkeypatch.setattr(gui.shutil, "which",
                        lambda name: f"/fake/{name}")
    order = [" ".join(c) for c in gui._candidates(None)]
    assert order.index("/fake/py -3") < order.index("/fake/python")


def test_the_console_never_picks_itself_to_build_with(monkeypatch):
    """A frozen console asked to build through itself would open a second
    console instead of compiling a payload. `python` can resolve to this exe
    through a PATH entry or a copied filename, so it is checked for by
    identity rather than assumed not to happen."""
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setenv("COLDLIGHT_PYTHON", sys.executable)
    monkeypatch.setattr(gui.shutil, "which", lambda name: None)

    def never(argv, **kwargs):
        raise AssertionError(f"the console probed itself: {argv}")

    found = gui.find_python(runner=never)
    assert not found.usable
    assert any("this console" in entry for entry in found.tried)


def test_describe_names_the_interpreter_and_its_state():
    assert "PyInstaller present" in _usable("/opt/py").describe()
    partial = gui.Interpreter(argv=("/opt/py",), version="3.14.0")
    assert "no PyInstaller" in partial.describe().replace(
        "PyInstaller is not installed", "no PyInstaller")


# ---------------------------------------------------------------------------
# Why a step cannot run yet
# ---------------------------------------------------------------------------

def test_build_is_blocked_with_no_usable_interpreter():
    why = gui.blockers(gui.STEPS_BY_KEY["build"], _state(),
                       gui.Interpreter(why_not="nothing found"))
    assert why == ["nothing found"]


def test_a_missing_config_is_named_in_the_refusal():
    """A refusal that does not say which file it wanted is a refusal the
    operator has to guess at."""
    why = gui.blockers(gui.STEPS_BY_KEY["validate"],
                       _state(config="nowhere/campaign.toml"))
    assert any("nowhere/campaign.toml" in reason for reason in why)


def test_every_step_explains_itself_rather_than_greying_out(tmp_path):
    """Every blocker is a sentence naming what to supply. A disabled control
    with no reason is indistinguishable from a broken one.

    The length floor is the whole assertion: an empty State blocks almost
    every step, and a bare "invalid" for any of them would be a control the
    operator cannot act on. The interpreter's own text is passed through
    verbatim, so it is posed here as the real thing rather than a placeholder
    -- asserting the shape of a one-character fixture would have been a test
    of the fixture.

    reports_dir is pinned to tmp_path because State()'s default is the
    RELATIVE path "reports", which resolves against whatever directory pytest
    was started in. Taking a screenshot of the app wrote reports/mail.json
    into the repository, `engagement` stopped counting as blocked, and this
    test failed with no code change at all.
    """
    empty = gui.State(reports_dir=str(tmp_path / "reports"))
    nothing_found = gui.find_python(runner=lambda *a, **k: _Reply(1, ""))
    seen = 0
    for step in gui.STEPS:
        for reason in gui.blockers(step, empty, nothing_found):
            seen += 1
            assert len(reason.strip()) > 10, (step.key, reason)
    # Named rather than counted: a count breaks every time a step is added,
    # and what matters is that the steps WITH requirements explain them.
    for key in ("validate", "build", "mail", "cve", "vulns", "engagement"):
        assert gui.blockers(gui.STEPS_BY_KEY[key], empty, nothing_found), key
    assert seen >= 6


def test_serve_will_not_let_one_token_do_both_jobs():
    """serve() itself refuses this, and the console must not invite it. The
    ingest token ships on every stick, so it must never read results."""
    same = "s" * 24
    why = gui.blockers(gui.STEPS_BY_KEY["serve"],
                       _state(ingest_token=same, admin_token=same))
    assert any("must differ" in reason for reason in why)


def test_serve_needs_an_ingest_token():
    why = gui.blockers(gui.STEPS_BY_KEY["serve"], _state(ingest_token=""))
    assert any("ingest token" in reason for reason in why)


def test_serve_accepts_an_empty_dashboard_token():
    """Empty means "generate one and print it", which is the better default --
    so it must not be treated as a mistake."""
    why = gui.blockers(gui.STEPS_BY_KEY["serve"], _state(admin_token=""))
    assert why == []


@pytest.mark.parametrize("port", ["", "abc", "0", "70000", "-1", "8080.5"])
def test_a_port_that_is_not_a_port_is_refused(port):
    why = gui.blockers(gui.STEPS_BY_KEY["serve"], _state(port=port))
    assert any("Port must be" in reason for reason in why)


def test_new_needs_a_name():
    why = gui.blockers(gui.STEPS_BY_KEY["new"], _state(name="   "))
    assert any("name" in reason for reason in why)


def test_a_blocked_step_builds_no_half_command():
    """Better to raise than to hand a subprocess an argv with a hole in it."""
    with pytest.raises(ValueError):
        gui.argv_for(gui.STEPS_BY_KEY["build"], _state(),
                     gui.Interpreter(why_not="nothing found"))


# ---------------------------------------------------------------------------
# The frozen asymmetry
# ---------------------------------------------------------------------------

def test_from_source_every_step_goes_through_coldlight_py():
    prefix = gui.cli_prefix()
    assert prefix[0] == sys.executable
    assert prefix[1].endswith("coldlight.py")


def test_frozen_steps_reinvoke_the_exe_as_the_cli(monkeypatch):
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    assert gui.cli_prefix() == [sys.executable, gui.CLI_FLAG]


def test_build_from_source_uses_the_located_interpreter():
    prefix = gui.build_prefix(_usable("/opt/py"))
    assert prefix[0] == "/opt/py"
    assert prefix[1].endswith("coldlight.py")


def test_a_frozen_build_runs_the_bundle_not_the_exe(monkeypatch, tmp_path):
    """The one step a frozen console cannot do itself. It has to hand a real
    interpreter something on disk, and the single-file bundle is that thing --
    it writes the payload sources out when asked to build, which is exactly
    what PyInstaller needs."""
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path), raising=False)
    (tmp_path / gui.BUNDLE_NAME).write_text("# bundle\n", encoding="utf-8")

    prefix = gui.build_prefix(_usable("/opt/py"))
    assert prefix[0] == "/opt/py"
    assert prefix[1].endswith(gui.BUNDLE_NAME)
    assert sys.executable not in prefix


def test_a_frozen_build_without_the_bundle_says_so(monkeypatch, tmp_path):
    """Rather than running something that cannot work and reporting whatever
    PyInstaller says about a file that is not there."""
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path), raising=False)
    monkeypatch.setattr(gui, "HERE", tmp_path)

    with pytest.raises(gui.MissingRunner) as caught:
        gui.build_prefix(_usable("/opt/py"))
    assert gui.BUNDLE_NAME in str(caught.value)
    assert "build_gui.py" in str(caught.value)


def test_build_refuses_an_unusable_interpreter():
    with pytest.raises(gui.MissingRunner):
        gui.build_prefix(gui.Interpreter(why_not="nothing found"))


# ---------------------------------------------------------------------------
# Structure
# ---------------------------------------------------------------------------

def test_the_whole_surface_is_declared_and_described():
    """Written out rather than counted, so adding a step is a deliberate
    edit here too -- which is the moment to ask whether it needs a guard."""
    assert [s.key for s in gui.STEPS] == [
        "new", "validate", "build", "qr", "serve", "report",
        "mail", "web", "scope_init", "scope_check", "scope_target",
        "webscan", "webimport",
        "code", "engagement", "deps", "cve", "vulns", "kev"]
    for step in gui.STEPS:
        assert step.label and step.blurb
        assert len(step.blurb) > 30, f"{step.key} needs a real explanation"


def test_the_campaign_steps_come_first():
    """The window opens on the campaign tabs, which is the workflow the
    console was built for; the assessment tabs are additions to it."""
    keys = [s.key for s in gui.STEPS]
    assert keys[:6] == ["new", "validate", "build", "qr", "serve", "report"]


def test_every_step_has_exactly_one_tab():
    """A step with no tab is unreachable from the window, and a step on two
    tabs is two buttons that disagree about which one ran."""
    homes = {}
    for tab in gui.TABS:
        for key in tab.steps:
            homes.setdefault(key, []).append(tab.key)
    assert sorted(homes) == sorted(s.key for s in gui.STEPS)
    doubled = {k: v for k, v in homes.items() if len(v) > 1}
    assert not doubled, doubled


def test_every_tab_names_steps_that_exist():
    for tab in gui.TABS:
        assert tab.steps, f"{tab.key} has no steps"
        assert tab.label and len(tab.blurb) > 30, tab.key
        for key in tab.steps:
            assert key in gui.STEPS_BY_KEY, (tab.key, key)


def test_report_and_serve_read_separate_database_fields():
    """These used to be one field chosen by comparing the selected tab's
    LABEL to a string, which would break the moment a tab was reworded."""
    state = _state(db="live.db", report_db="archive.db")
    serve = gui.argv_for(gui.STEPS_BY_KEY["serve"], state, _usable())
    report = gui.argv_for(gui.STEPS_BY_KEY["report"], state, _usable())
    assert "live.db" in serve and "archive.db" not in serve
    assert "archive.db" in report and "live.db" not in report


# ---------------------------------------------------------------------------
# The assessment tab
# ---------------------------------------------------------------------------

def test_a_url_pasted_into_the_domain_box_is_caught():
    """The mistake the tool invites: `mail audit` wants example.com, and the
    obvious thing to paste is what the browser shows. The refusal extracts
    the bare domain so it can be copied straight back in."""
    why = gui.blockers(gui.STEPS_BY_KEY["mail"],
                       _state(domain="https://www.example.com/"))
    assert why
    assert "www.example.com" in why[0]
    assert "bare domain" in why[0]


@pytest.mark.parametrize("domain", ["", "   ", "not a domain", "localhost"])
def test_something_that_is_not_a_domain_is_refused(domain):
    assert gui.blockers(gui.STEPS_BY_KEY["mail"], _state(domain=domain))


def test_a_bare_domain_is_accepted():
    assert gui.blockers(gui.STEPS_BY_KEY["mail"],
                        _state(domain="example.com")) == []


def test_scope_init_will_not_overwrite_an_authorization_record(tmp_path):
    """A scope file is the record of who authorized what and when. Writing a
    fresh template over one would destroy that silently, so this refuses and
    names the file rather than putting it behind a dialog."""
    existing = tmp_path / "scope.toml"
    existing.write_text("# a real authorization\n", encoding="utf-8")
    why = gui.blockers(gui.STEPS_BY_KEY["scope_init"],
                       _state(scope_file=str(existing)))
    assert any("already exists" in reason for reason in why)
    assert any("authorization" in reason for reason in why)


def test_scope_init_accepts_a_name_that_is_free(tmp_path):
    assert gui.blockers(gui.STEPS_BY_KEY["scope_init"],
                        _state(scope_file=str(tmp_path / "new.toml"))) == []


def test_a_missing_scope_file_is_named():
    why = gui.blockers(gui.STEPS_BY_KEY["scope_check"],
                       _state(scope_file="nowhere/scope.toml"))
    assert any("nowhere/scope.toml" in reason for reason in why)


def test_asking_about_a_target_needs_a_target():
    why = gui.blockers(gui.STEPS_BY_KEY["scope_target"],
                       _state(scope_target=""))
    assert any("URL" in reason for reason in why)


# ---------------------------------------------------------------------------
# The vulnerabilities tab
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("bad", [
    "", "CVE-x", "2021-44228", "CVE-2021-4", "CVE-21-44228",
    "../CVE-2021-44228", "CVE-2021-44228; rm -rf"])
def test_a_cve_id_has_to_look_like_one(bad):
    """A typo reaches NVD as a miss, and "not found" reads like "not
    vulnerable" -- which is the wrong thing for a security tool to imply."""
    why = gui.blockers(gui.STEPS_BY_KEY["cve"], _state(cve_id=bad))
    assert why, f"accepted {bad!r}"


@pytest.mark.parametrize("good", ["CVE-2021-44228", "cve-2021-44228",
                                  "CVE-2024-1234567", "  CVE-2021-44228  "])
def test_a_real_cve_id_is_accepted_in_either_case(good):
    """Surrounding whitespace is forgiven: pasting is how an id gets into
    that box, and refusing a trailing space would be pedantry rather than a
    guard. The anchored pattern still rejects anything around the id that is
    not whitespace."""
    assert gui.blockers(gui.STEPS_BY_KEY["cve"], _state(cve_id=good)) == []


def test_a_cve_id_is_normalised_before_it_is_sent():
    argv = gui.argv_for(gui.STEPS_BY_KEY["cve"],
                        _state(cve_id="cve-2021-44228"), _usable())
    assert "CVE-2021-44228" in argv


def test_the_dependency_scan_reports_what_to_upgrade():
    """`scan deps` is the one that answers "what do I patch" -- it carries
    the fixed versions. The tab exists for that, so the command has to be the
    one that produces it."""
    argv = gui.argv_for(gui.STEPS_BY_KEY["deps"], _state(), _usable())
    assert argv[-3:] == ["deps", str(ROOT), "--fail-on"] or "deps" in argv
    assert "scan" in argv and "deps" in argv


def test_a_dependency_path_that_does_not_exist_is_named():
    why = gui.blockers(gui.STEPS_BY_KEY["deps"], _state(deps_path="/nope"))
    assert any("/nope" in reason for reason in why)


def test_exploited_only_is_passed_only_when_asked():
    plain = gui.argv_for(gui.STEPS_BY_KEY["vulns"], _state(), _usable())
    asked = gui.argv_for(gui.STEPS_BY_KEY["vulns"],
                         _state(vuln_kev_only=True), _usable())
    assert "--kev-only" not in plain
    assert "--kev-only" in asked


@pytest.mark.parametrize("limit", ["", "0", "-3", "abc", "2.5"])
def test_a_limit_that_is_not_a_count_is_refused(limit):
    why = gui.blockers(gui.STEPS_BY_KEY["vulns"], _state(vuln_limit=limit))
    assert any("Limit must be" in reason for reason in why)


def test_searching_needs_something_to_search_for():
    why = gui.blockers(gui.STEPS_BY_KEY["vulns"], _state(vuln_query="  "))
    assert any("keyword" in reason for reason in why)


def test_a_severity_the_cli_does_not_know_is_dropped_not_forwarded():
    """The box is a read-only dropdown, so this cannot happen from the
    window -- but passing an unknown severity through would turn a typo into
    an argparse error the operator sees as a crash."""
    argv = gui.argv_for(gui.STEPS_BY_KEY["deps"],
                        _state(deps_fail_on="catastrophic"), _usable())
    assert "--fail-on" not in argv
    assert "catastrophic" not in argv


def test_the_kev_catalogue_needs_no_arguments():
    """Browsing it whole is the default, so an empty filter is not an error."""
    assert gui.blockers(gui.STEPS_BY_KEY["kev"], _state(kev_search="")) == []
    argv = gui.argv_for(gui.STEPS_BY_KEY["kev"], _state(kev_search=""),
                        _usable())
    assert argv[-1] == "kev"


def test_nothing_on_the_new_tabs_needs_an_interpreter():
    """Only build does. If an assessment step grew that requirement the
    frozen console would stop working for it with no sign in the window."""
    for tab in gui.TABS:
        if tab.key in ("assessment", "vulns"):
            for key in tab.steps:
                assert not gui.STEPS_BY_KEY[key].needs_python, key


def test_nothing_on_the_new_tabs_blocks_the_window():
    """Read-only lookups finish. If one of these ever became long-running the
    Stop button would be on the wrong tab."""
    for tab in gui.TABS:
        if tab.key in ("assessment", "vulns"):
            for key in tab.steps:
                assert not gui.STEPS_BY_KEY[key].long_running, key


def test_only_the_declared_steps_write_findings():
    """The claim the reports folder rests on: a lookup answers a question
    about the world, not about your system, so it produces no findings file
    and nothing it returns is folded into an assessment report.

    The set itself is deliberately NOT named here any more. It was, and that
    made this a second place to remember when a step was added -- which is
    half of how `web` came to be written and never assembled. The membership
    of the two lists is asserted against each other instead, by
    test_every_report_file_reaches_the_report; this test keeps only the claim
    in its first paragraph, which no new step changes."""
    for key in ("cve", "vulns", "kev", "scope_check"):
        assert gui.written_report(gui.STEPS_BY_KEY[key], _state()) is None
        assert key not in gui.REPORT_SOURCES
        assert key not in gui.REPORT_FILES


# ---------------------------------------------------------------------------
# Where the results go
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("key", ["mail", "deps", "code"])
def test_each_scan_writes_into_the_reports_folder(key, tmp_path):
    state = _state(reports_dir=str(tmp_path))
    argv = gui.argv_for(gui.STEPS_BY_KEY[key], state, _usable())
    assert "--json" in argv
    written = Path(argv[argv.index("--json") + 1])
    assert written.parent == tmp_path.resolve()
    assert written.name == f"{key}.json"


@pytest.mark.parametrize("key", ["cve", "vulns", "kev"])
def test_a_lookup_writes_no_findings_file(key, tmp_path):
    argv = gui.argv_for(gui.STEPS_BY_KEY[key],
                        _state(reports_dir=str(tmp_path)), _usable())
    assert "--json" not in argv


def test_the_reported_path_is_absolute(tmp_path, monkeypatch):
    """It is printed for the operator to go and open. A relative path is
    printed relative to a working directory they may not be thinking about."""
    monkeypatch.chdir(tmp_path)
    written = gui.written_report(gui.STEPS_BY_KEY["deps"],
                                 _state(reports_dir="reports"))
    assert written is not None and written.is_absolute()


def test_a_scan_without_a_reports_folder_is_refused():
    """Rather than running and leaving the findings nowhere. The whole point
    of the folder is being able to find them afterwards."""
    why = gui.blockers(gui.STEPS_BY_KEY["deps"], _state(reports_dir="  "))
    assert any("found again" in reason for reason in why)


def test_assembling_needs_something_to_assemble(tmp_path):
    why = gui.blockers(gui.STEPS_BY_KEY["engagement"],
                       _state(reports_dir=str(tmp_path)))
    assert any("run a scan first" in reason for reason in why)
    assert any(str(tmp_path) in reason for reason in why)


def test_assembling_names_only_the_reports_that_exist(tmp_path):
    """Naming a report that was never produced makes engagement fail on a
    missing file, which reads as the assembly being broken rather than as a
    scan not having been run yet."""
    (tmp_path / "deps.json").write_text("{}", encoding="utf-8")
    (tmp_path / "mail.json").write_text("{}", encoding="utf-8")
    argv = gui.argv_for(gui.STEPS_BY_KEY["engagement"],
                        _state(reports_dir=str(tmp_path)), _usable())
    assert "--vuln" in argv and "--mail" in argv
    assert "--code" not in argv, "code.json was never written"


def test_the_assembled_report_lands_in_the_folder_by_default(tmp_path):
    (tmp_path / "deps.json").write_text("{}", encoding="utf-8")
    state = _state(reports_dir=str(tmp_path), report_format="html")
    argv = gui.argv_for(gui.STEPS_BY_KEY["engagement"], state, _usable())
    assert argv[argv.index("--out") + 1] == str(
        tmp_path.resolve() / "engagement.html")
    assert gui.written_report(gui.STEPS_BY_KEY["engagement"], state) == (
        tmp_path.resolve() / "engagement.html")


def test_an_explicit_output_path_wins(tmp_path):
    (tmp_path / "deps.json").write_text("{}", encoding="utf-8")
    state = _state(reports_dir=str(tmp_path),
                   report_out=str(tmp_path / "for-the-client.html"))
    argv = gui.argv_for(gui.STEPS_BY_KEY["engagement"], state, _usable())
    assert argv[argv.index("--out") + 1].endswith("for-the-client.html")


@pytest.mark.parametrize("fmt", ["html", "md", "json"])
def test_every_offered_format_is_one_the_cli_takes(fmt, tmp_path):
    (tmp_path / "deps.json").write_text("{}", encoding="utf-8")
    argv = gui.argv_for(gui.STEPS_BY_KEY["engagement"],
                        _state(reports_dir=str(tmp_path), report_format=fmt),
                        _usable())
    assert argv[argv.index("--format") + 1] == fmt


def test_a_format_the_cli_does_not_know_is_refused(tmp_path):
    (tmp_path / "deps.json").write_text("{}", encoding="utf-8")
    why = gui.blockers(gui.STEPS_BY_KEY["engagement"],
                       _state(reports_dir=str(tmp_path),
                              report_format="pdf"))
    assert any("Unknown report format" in reason for reason in why)


def test_the_source_scan_needs_a_path_that_exists():
    why = gui.blockers(gui.STEPS_BY_KEY["code"], _state(code_path="/nope"))
    assert any("/nope" in reason for reason in why)


def test_only_build_needs_an_interpreter():
    """If another step grew that requirement, the frozen console would stop
    working for it with no sign in the window."""
    assert [s.key for s in gui.STEPS if s.needs_python] == ["build"]


def test_the_window_can_actually_be_built(monkeypatch):
    """The one test that touches the view half, and the only one needing a
    display. Everything above launch() is tested with no tkinter at all,
    which is the point of the split -- but that leaves the widget
    construction uncovered, and a typo in a grid() call or a StringVar read
    under a key that moved would surface the first time somebody
    double-clicked the exe.

    mainloop is replaced, so the window is built, wired and torn down without
    being shown or waiting for input. find_python is replaced too: a test
    should not go searching the machine for interpreters.
    """
    tk = pytest.importorskip("tkinter")
    try:
        probe = tk.Tk()
    except Exception as exc:                 # pragma: no cover - headless CI
        pytest.skip(f"no display available: {exc}")
    probe.destroy()

    entered = []
    monkeypatch.setattr(tk.Tk, "mainloop", lambda self: entered.append(True))
    monkeypatch.setattr(
        gui, "find_python",
        lambda *a, **k: gui.Interpreter(why_not="not searched during a test"))

    assert gui.launch([]) == 0
    assert entered == [True], "the window was built but never entered its loop"


def test_the_cli_passthrough_flag_is_documented():
    """An operator debugging a frozen console has to be able to run the same
    thing by hand, so the flag is in the docstring rather than hidden."""
    assert gui.CLI_FLAG in (gui.__doc__ or "")


def test_a_web_audit_is_written_and_then_assembled(tmp_path):
    """This test used to assert the opposite, and its name ended in "yet".

    engagement had no --web flag, so the console wrote web.json to keep the
    evidence and left it out of the assembly -- an honest compromise, pinned
    here on purpose. engagement gained the flag and neither this test nor the
    map was revisited, so for two commits a report assembled after a web
    audit silently contained no web findings and did not say the web surface
    had gone unassessed. Keeping evidence on disk is not putting it in the
    deliverable, and the deliverable is what somebody acts on."""
    state = _state(reports_dir=str(tmp_path))
    argv = gui.argv_for(gui.STEPS_BY_KEY["web"], state, _usable())
    assert argv[argv.index("--json") + 1].endswith("web.json")
    assert "web" in gui.REPORT_FILES
    assert gui.REPORT_SOURCES["web"] == "--web"
    (tmp_path / "web.json").write_text("{}", encoding="utf-8")
    assert "web.json" in " ".join(gui.assembled_sources(str(tmp_path)))


@pytest.mark.parametrize("url,reason", [
    ("", "Give the URL"),
    ("   ", "Give the URL"),
    ("https://example.com /x", "not a URL"),
    ("ftp://example.com", "Only http and https"),
])
def test_a_url_the_audit_cannot_use_is_refused(url, reason):
    why = gui.blockers(gui.STEPS_BY_KEY["web"], _state(web_url=url))
    assert any(reason in item for item in why), why


@pytest.mark.parametrize("url", ["https://example.com", "http://example.com",
                                 "example.com"])
def test_a_usable_url_is_accepted_including_a_bare_host(url):
    assert gui.blockers(gui.STEPS_BY_KEY["web"], _state(web_url=url)) == []


def test_the_web_opt_outs_are_passed_only_when_ticked():
    plain = gui.argv_for(gui.STEPS_BY_KEY["web"], _state(), _usable())
    skipped = gui.argv_for(gui.STEPS_BY_KEY["web"],
                           _state(web_no_ct=True, web_no_cve=True), _usable())
    assert "--no-ct" not in plain and "--no-cve" not in plain
    assert "--no-ct" in skipped and "--no-cve" in skipped


# ---------------------------------------------------------------------------
# Words a reader need not already know
# ---------------------------------------------------------------------------

def test_every_step_says_where_its_inputs_come_from():
    """A guide per step, because the window used to assume its reader already
    knew. These are short, so the floor is low -- what matters is that none
    is empty."""
    missing = [s.key for s in gui.STEPS if len(s.guide.strip()) < 40]
    assert not missing, missing


def test_the_window_answers_where_the_reporting_password_comes_from():
    """The question that prompted this: nothing in the window said where an
    ingest token comes from, and the answer was only in a comment inside
    campaign.toml. It has to be findable from the screen that asks for it."""
    guide = gui.STEPS_BY_KEY["serve"].guide
    assert "secrets.token_urlsafe" in guide, "say how to make one"
    assert "campaign.toml" in guide, "say where it has to be pasted"
    assert "16 characters" in guide, "say the minimum length"
    assert "must differ" in guide, "say the two cannot be the same"
    assert "public once the sticks are out" in guide, "say what it is worth"


def test_the_build_guide_points_at_the_button_that_finds_a_python():
    guide = gui.STEPS_BY_KEY["build"].guide
    assert "PyInstaller" in guide
    assert "Find a Python" in guide


def test_the_email_guide_heads_off_the_url_mistake():
    """The refusal exists; the guide should mean you never hit it."""
    guide = gui.STEPS_BY_KEY["mail"].guide
    assert "not a web address" in guide
    assert "www." in guide


def test_no_label_is_a_flag_or_a_filename():
    """A label with --stage-config or campaign.toml in it is documentation for
    somebody who already knows. The explanation belongs in the guide, where
    there is room for a sentence."""
    for step in gui.STEPS:
        assert "--" not in step.label, step.key
        assert ".toml" not in step.label and ".py" not in step.label, step.key
    for tab in gui.TABS:
        assert "--" not in tab.label, tab.key


def test_the_campaign_tabs_are_numbered_in_order():
    """They are a sequence, so the window says so -- somebody who has not
    read the README should be able to tell what comes next."""
    labels = [t.label for t in gui.TABS if t.key.startswith("campaign_")]
    assert [label.split(".")[0] for label in labels] == list("123456")


def test_every_blurb_says_what_happens_not_what_it_is_called():
    """Each one is a sentence or more, not a restatement of the button."""
    for step in gui.STEPS:
        assert len(step.blurb) > 80, step.key
        assert step.blurb.rstrip().endswith("."), step.key
        assert step.blurb.lower() != step.label.lower()


def test_the_reports_folder_is_created_before_anything_writes_to_it(tmp_path):
    """Found by photographing the console for the user guide: every scan came
    back with a FileNotFoundError, because `--json reports/mail.json` cannot
    be written when reports/ does not exist. The CLI is right not to create
    it -- you typed that path -- but in a window the folder is a setting
    somebody filled in once, and nothing was creating it."""
    folder = tmp_path / "not-there-yet" / "reports"
    state = _state(reports_dir=str(folder))
    assert not folder.exists()

    assert gui.ensure_report_dir(gui.STEPS_BY_KEY["mail"], state) == ""
    assert folder.is_dir()


def test_a_step_that_writes_nothing_needs_no_folder(tmp_path):
    folder = tmp_path / "never-made"
    state = _state(reports_dir=str(folder))
    assert gui.ensure_report_dir(gui.STEPS_BY_KEY["kev"], state) == ""
    assert not folder.exists(), "a lookup should not create a reports folder"


def test_a_folder_that_cannot_be_created_is_reported_not_raised(tmp_path):
    """The window shows problems as a line of text beside the step, so this
    returns the trouble rather than throwing it at the event loop."""
    blocker = tmp_path / "in-the-way"
    blocker.write_text("not a directory", encoding="utf-8")
    state = _state(reports_dir=str(blocker / "reports"))
    trouble = gui.ensure_report_dir(gui.STEPS_BY_KEY["mail"], state)
    assert trouble and "Cannot create the reports folder" in trouble


# ---------------------------------------------------------------------------
# The two lists that have to agree
#
# They did not, for two commits. `web` was absent from REPORT_SOURCES with a
# comment saying it was deliberate -- true when engagement had no --web flag,
# and quietly wrong afterwards. The console kept writing web.json and never
# passing it, so a report assembled after a web audit had no web findings and
# no statement that the web surface went unassessed.
#
# Derived from both sides rather than listed, so the next step to write a
# report file cannot repeat it.
# ---------------------------------------------------------------------------

def _engagement_flags():
    """Every option `coldlight engagement` actually accepts."""
    import argparse

    import coldlight

    for action in coldlight.build_parser()._actions:
        if isinstance(action, argparse._SubParsersAction):
            engagement = action.choices["engagement"]
            return {option for item in engagement._actions
                    for option in item.option_strings}
    raise AssertionError("no subparsers on the top-level parser")


def test_every_report_file_reaches_the_report():
    """A step that writes findings the report never reads is the bug this
    test exists for. Keeping the evidence on disk is not the same as putting
    it in the deliverable, and the deliverable is what somebody acts on."""
    missing = [key for key in gui.REPORT_FILES
               if key not in gui.REPORT_SOURCES]
    assert not missing, (
        f"these steps write a report file that `engagement` is never given: "
        f"{missing}. Add each to REPORT_SOURCES with the flag engagement "
        f"reads it with, or the findings are collected and silently dropped.")


def test_every_report_source_flag_exists_on_engagement():
    """What makes the original fear impossible rather than unlikely.

    `web` was left out because naming a flag engagement did not have would
    break the assembly at run time. This turns that into a test failure here:
    a typo, or a flag engagement later loses, fails in CI rather than on
    somebody's machine mid-engagement."""
    flags = _engagement_flags()
    unknown = {key: flag for key, flag in gui.REPORT_SOURCES.items()
               if flag not in flags}
    assert not unknown, (
        f"REPORT_SOURCES names flag(s) `engagement` does not accept: "
        f"{unknown}. The assembly would fail at run time.")


def test_a_web_audit_reaches_the_assembled_report(tmp_path):
    """The case that was broken, end to end through argv.

    web.json on disk has to appear in the command the console builds, or the
    report is assembled without it -- which is what happened."""
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "web.json").write_text('{"url": "https://example.com", '
                                      '"findings": []}', encoding="utf-8")
    (reports / "deps.json").write_text('{"findings": []}', encoding="utf-8")

    state = gui.State(reports_dir=str(reports), report_format="html")
    argv = gui.argv_for(gui.STEPS_BY_KEY["engagement"], state)

    assert "--web" in argv, "the web audit never reaches the report"
    assert str(reports / "web.json") in argv
    # And the one that already worked, so this does not pass by replacing it.
    assert "--vuln" in argv
    assert str(reports / "deps.json") in argv


def test_a_report_file_that_does_not_exist_is_not_passed(tmp_path):
    """Only files actually on disk. Naming a missing one would make the
    assembly fail on a file the operator never produced."""
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "web.json").write_text('{"findings": []}', encoding="utf-8")

    state = gui.State(reports_dir=str(reports), report_format="html")
    argv = gui.argv_for(gui.STEPS_BY_KEY["engagement"], state)

    assert "--web" in argv
    assert "--vuln" not in argv
    assert "--code" not in argv
    assert "--mail" not in argv


# ---------------------------------------------------------------------------
# The direction that was missing
#
# The two guards above both run outward from REPORT_SOURCES: every key has a
# flag, every flag exists on `engagement`. Neither can see a findings source
# `engagement` accepts that the console never passes -- so when engagement
# gained --ai, --webscan, --web-import, --probe, --history and --ioc, six of
# its ten sources were dropped by the assembly and the whole suite stayed
# green. A report built from the window after a webscan contained no web
# application findings and did not say the area was unassessed.
#
# Derived from the parser, not listed, because a list here is the same thing
# that went stale in the module twice.
# ---------------------------------------------------------------------------

def _engagement_findings_flags():
    """Every flag `engagement` reads a findings file from.

    Structural rather than named: a findings source is a repeatable option
    taking a JSON path, which is `action="append"` with `metavar="JSON"`.
    Picking them out by signature is what makes a NEW source fail this test
    on the commit that adds it, which a hand-written list cannot do.
    """
    import argparse

    import coldlight

    for action in coldlight.build_parser()._actions:
        if isinstance(action, argparse._SubParsersAction):
            engagement = action.choices["engagement"]
            return {option
                    for item in engagement._actions
                    if isinstance(item, argparse._AppendAction)
                    and item.metavar == "JSON"
                    for option in item.option_strings}
    raise AssertionError("no subparsers on the top-level parser")


def test_every_engagement_findings_flag_is_carried():
    """A findings source the report can read and the console never hands it.

    This is the failure the other two cannot see. The console writes or finds
    the evidence, never passes it, and the deliverable neither holds those
    findings nor admits the area went unexamined -- which is the one outcome
    this project exists to prevent.
    """
    dropped = _engagement_findings_flags() - set(gui.REPORT_SOURCES.values())
    assert not dropped, (
        f"`engagement` reads findings from {sorted(dropped)} and the console "
        f"never passes them. Add a name to REPORT_SOURCES for each, or a "
        f"file sitting in the reports folder is found and silently left out "
        f"of the report.")


def test_the_console_names_no_flag_engagement_will_not_read():
    """The same equality from the other side.

    Kept separate from the test above so a failure says which way round the
    disagreement is: a flag named here that engagement does not read is a
    typo or a removed option, not a missing source.
    """
    invented = set(gui.REPORT_SOURCES.values()) - _engagement_findings_flags()
    assert not invented, (
        f"REPORT_SOURCES names {sorted(invented)}, which `engagement` does "
        f"not accept as a findings file.")


def test_the_findings_signature_does_not_catch_the_near_misses():
    """What keeps the signature above honest.

    Two options on `engagement` look almost like findings sources and are
    not. `--scope` is repeatable but takes an in-scope item, not a file.
    `--vex` takes a JSON path but is single-valued, and it is triage: it
    moves findings OUT of the count. If either ever matched, the console
    would start carrying it as evidence, so the exclusion is asserted rather
    than assumed.
    """
    flags = _engagement_findings_flags()
    assert "--scope" not in flags, (
        "--scope now looks like a findings source. It carries an in-scope "
        "item, not a path; the console must not pass a file for it.")
    assert "--vex" not in flags, (
        "--vex now looks like a findings source. A VEX file is triage -- it "
        "moves findings to an appendix -- so carrying it as findings would "
        "invert what it is for.")
    # And the signature still finds the real ones, so this cannot pass by
    # matching nothing at all.
    assert {"--vuln", "--web", "--webscan", "--ioc"} <= flags


def test_an_artifact_no_step_writes_is_still_assembled(tmp_path):
    """The case this all exists for.

    `webscan` and `web import` are deliberately not steps in this window --
    neither can be driven from a Browse button. That is a reason not to run
    them here, never a reason to leave their findings out of the report an
    operator assembles here.
    """
    reports = tmp_path / "reports"
    reports.mkdir()
    for name in ("webscan", "webimport", "ioc", "probe", "history", "ai"):
        (reports / f"{name}.json").write_text('{"findings": []}',
                                              encoding="utf-8")

    state = gui.State(reports_dir=str(reports), report_format="html")
    argv = gui.argv_for(gui.STEPS_BY_KEY["engagement"], state)

    for flag, name in (("--webscan", "webscan"),
                       ("--web-import", "webimport"),
                       ("--ioc", "ioc"),
                       ("--probe", "probe"),
                       ("--history", "history"),
                       ("--ai", "ai")):
        assert flag in argv, f"{name}.json was found and then dropped"
        assert argv[argv.index(flag) + 1] == str(reports / f"{name}.json")


def test_two_names_may_share_one_repeatable_flag(tmp_path):
    """deps.json is this window's name, vuln.json is the README's.

    Both describe the same `scan deps` report, and every findings flag is
    repeatable, so both are passed when both exist. Dropping one because the
    other was already named would lose a real report over a filename.
    """
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "deps.json").write_text('{"findings": []}', encoding="utf-8")
    (reports / "vuln.json").write_text('{"findings": []}', encoding="utf-8")

    argv = gui.assembled_sources(str(reports))

    assert argv.count("--vuln") == 2, argv
    assert str(reports / "deps.json") in argv
    assert str(reports / "vuln.json") in argv


def test_the_two_path_questions_stay_apart(tmp_path):
    """`report_path` answers where a STEP writes; `artifact_path` whether a
    findings file of some name would be there. Routing both through the
    REPORT_FILES guard is what made every carried-but-not-written source
    resolve to None and vanish from the assembly.
    """
    folder = str(tmp_path)

    # Carried, but no step writes it: there is a path to look for...
    #
    # This used to use webscan, until the console gained a step that writes
    # it. The invariant is unchanged; the example had to move to a name that
    # is still only ever produced from the command line.
    assert gui.artifact_path(folder, "ioc") is not None
    # ...and no step that writes one.
    assert gui.report_path(folder, "ioc") is None

    # A step that does write: both agree.
    assert gui.report_path(folder, "web") == gui.artifact_path(folder, "web")

    # A lookup writes nothing, whichever question is asked of the step.
    assert gui.report_path(folder, "cve") is None

    # No folder set, no path.
    assert gui.artifact_path("", "webscan") is None
    assert gui.artifact_path("   ", "webscan") is None


def test_the_console_doc_lists_the_names_the_console_looks_for():
    """docs/console.md is where an operator learns which filenames get
    picked up, and the assembly matches on the name -- so a file called
    `scan.json` is skipped however good the findings in it are.

    Held against REPORT_SOURCES in both directions. A name only in the code
    is a report nobody knows to produce; a name only in the doc is one they
    will produce and the window will quietly ignore.
    """
    path = ROOT / "docs" / "console.md"
    if not path.is_file():
        pytest.skip("no docs/: not running from a checkout")
    doc = path.read_text(encoding="utf-8")
    cells = {line.split("|")[1].strip() for line in doc.splitlines()
             if line.startswith("| `") and ".json`" in line}
    documented = {name.strip("`")
                  for cell in cells for name in cell.split(", ")}
    expected = {f"{name}.json" for name in gui.REPORT_SOURCES}

    assert documented == expected, (
        f"docs/console.md and REPORT_SOURCES disagree.\n"
        f"  in the code, not in the doc: {sorted(expected - documented)}\n"
        f"  in the doc, not in the code: {sorted(documented - expected)}")


# ---------------------------------------------------------------------------
# Where the collector's two tokens travel
#
# They used to be argv. `coldlight serve` has read COLDLIGHT_TOKEN and
# COLDLIGHT_ADMIN_TOKEN all along, and the CLI's own --token help says to
# prefer them because the flag is "visible in `ps` to every local user" --
# so the window was using the one option the project warns against, for the
# whole life of a server left running "for as long as the test does".
#
# redact() masking those flags shows the exposure was known. It closed the
# display channel and left the process table open, and that is the one that
# needs nobody looking over a shoulder.
# ---------------------------------------------------------------------------

def test_no_collector_token_reaches_the_command_line():
    """The regression. Any local account can read argv."""
    state = _state(ingest_token="i" * 24, admin_token="d" * 24)
    argv = gui.argv_for(gui.STEPS_BY_KEY["serve"], state, _usable())

    assert "--token" not in argv
    assert "--admin-token" not in argv
    leaked = [part for part in argv
              if "i" * 24 in part or "d" * 24 in part]
    assert not leaked, f"a token is still in argv: {leaked}"


def test_the_serve_step_delivers_both_tokens_to_the_collector():
    """The other half, and nothing pinned it before.

    Behavioural rather than by name: the collector is handed the Namespace
    the new argv produces -- no token flags on it at all -- with the
    environment the console builds, and has to resolve both. If either side
    renames its variable this fails here instead of at an operator's
    machine, where it would read as "serve needs an ingest token".
    """
    import argparse
    import os

    import coldlight_collector as col

    state = _state(ingest_token="i" * 24, admin_token="d" * 24)
    env = gui.child_env(gui.STEPS_BY_KEY["serve"], state)

    # What `serve` now parses: the flags are gone.
    args = argparse.Namespace(token=None, token_file=None,
                              admin_token=None, admin_token_file=None)

    saved = dict(os.environ)
    try:
        os.environ.clear()
        os.environ.update(env)
        assert col.resolve_token(args) == "i" * 24
        assert col.resolve_admin_token(args) == "d" * 24
    finally:
        os.environ.clear()
        os.environ.update(saved)


def test_the_child_environment_adds_to_the_real_one_rather_than_replacing_it():
    """A replacement environment is a child that cannot start.

    Also a copy: handing out os.environ itself would let this leak the
    tokens into the parent process for every later step.
    """
    import os

    state = _state(ingest_token="i" * 24, admin_token="d" * 24)
    env = gui.child_env(gui.STEPS_BY_KEY["serve"], state)

    for name in os.environ:
        if name.startswith("COLDLIGHT_"):
            continue
        assert name in env, f"the child would lose {name}"

    env["COLDLIGHT_TOKEN"] = "mutated"
    assert os.environ.get("COLDLIGHT_TOKEN") != "mutated"


def test_only_the_serve_step_is_given_the_tokens():
    """Derived from STEPS, so a step added later is covered.

    Every other step inherits the console's own environment, which carries
    neither token -- there is no reason for a dependency scan to hold the
    dashboard credential.
    """
    state = _state(ingest_token="i" * 24, admin_token="d" * 24)
    for step in gui.STEPS:
        env = gui.child_env(step, state)
        if step.key == "serve":
            assert env is not None
            continue
        assert env is None, f"{step.key} was handed an environment"


def test_an_empty_dashboard_token_is_left_unset_not_blank():
    """Unset means "generate one and print it", which is the better default.

    An empty string would read as a token the operator chose, and the
    collector would have no way to tell the two apart.
    """
    state = _state(ingest_token="i" * 24, admin_token="")
    env = gui.child_env(gui.STEPS_BY_KEY["serve"], state)

    assert env["COLDLIGHT_TOKEN"] == "i" * 24
    assert "COLDLIGHT_ADMIN_TOKEN" not in env


def test_the_launch_hands_the_environment_to_the_child():
    """The one line that makes the rest of this effective.

    child_env() can be exactly right and the tokens still never arrive if
    the Popen call does not pass it. A test run has no window, so this is
    asserted against the source rather than by launching anything: crude,
    and it pins the single line a careless edit would drop in silence while
    every other test here kept passing.
    """
    source = (ROOT / "coldlight_gui.py").read_text(encoding="utf-8")

    launches = [line.strip() for line in source.splitlines()
                if "subprocess.Popen(" in line]
    assert len(launches) == 1, (
        f"expected one place that starts a child process, found "
        f"{len(launches)}: {launches}")
    assert "env=child_env(step, state)" in source, (
        "the console builds a child environment and never hands it to "
        "Popen, so the collector would be started with neither token")


def test_the_console_does_not_claim_to_hide_passwords():
    """The sentence that went stale in four places.

    docs/console.md, the README and this module all said the command is
    printed "with any passwords hidden". Since the collector's tokens moved
    into the environment there is nothing in the command to hide, and the
    copy inside the window is the only one a user of the console reads.

    Asserted as an absence because that is what went wrong: three of the
    four were corrected and the fourth was found by launching the app and
    reading its own greeting.
    """
    source = (ROOT / "coldlight_gui.py").read_text(encoding="utf-8")
    assert "passwords hidden" not in source, (
        "the console still advertises a protection it no longer needs; the "
        "tokens are not in the command at all")


def test_the_output_pane_can_reach_a_line_wider_than_itself():
    """A line nobody can scroll to is a line nobody can read.

    The pane used ScrolledText, which only ever adds a vertical bar, with
    wrap="none" -- so anything wider than the window was both invisible and
    unreachable, starting with the console's own greeting. wrap="none" is
    kept deliberately for the ledger's columns, so the horizontal bar is
    what makes that safe.

    Checked against the source: a headless test run has no display, so the
    widget itself cannot be built here.
    """
    source = (ROOT / "coldlight_gui.py").read_text(encoding="utf-8")

    assert "scrolledtext" not in source, (
        "ScrolledText is back; it provides no horizontal scrollbar")
    assert 'orient="horizontal", command=out.xview' in source, (
        "the output pane has no horizontal scrollbar, so a line wider than "
        "the pane cannot be reached")
    assert 'xscrollcommand=out_x.set' in source, (
        "the scrollbar exists but the text widget does not drive it, so it "
        "will never move")


# ---------------------------------------------------------------------------
# The web application tab
#
# Left out of the console at first on the reasoning that a window cannot ask
# for two sets of credentials and an `owns` map. It does not have to: all of
# that lives in the permission file, and the command takes one path to it --
# which this window already collected for `scope check`.
# ---------------------------------------------------------------------------

def test_webscan_passes_the_permission_file_and_nothing_else(tmp_path):
    """One path. The credentials stay in the file.

    If this window ever grows cookie fields of its own, they would be in
    argv and therefore in the process list -- the thing the collector's
    tokens were moved out of.
    """
    scope = tmp_path / "scope.toml"
    scope.write_text("x", encoding="utf-8")
    state = _state(scope_file=str(scope), reports_dir=str(tmp_path))

    argv = gui.argv_for(gui.STEPS_BY_KEY["webscan"], state, _usable())

    assert argv[2] == "webscan"
    assert "--scope" in argv
    assert argv[argv.index("--scope") + 1] == str(scope)
    assert "--json" in argv
    assert argv[argv.index("--json") + 1].endswith("webscan.json")
    for part in argv:
        assert "Cookie" not in part and "session=" not in part


def test_webscan_offers_a_dry_run(tmp_path):
    """The console's own ethic, and the safest way to meet this command.

    It prints the exact requests and sends none, which is what somebody
    pointing a scanner at a system for the first time should be able to do
    from a window.
    """
    scope = tmp_path / "scope.toml"
    scope.write_text("x", encoding="utf-8")
    state = _state(scope_file=str(scope), reports_dir=str(tmp_path),
                   webscan_dry_run=True)

    assert "--dry-run" in gui.argv_for(gui.STEPS_BY_KEY["webscan"], state,
                                       _usable())

    state.webscan_dry_run = False
    assert "--dry-run" not in gui.argv_for(gui.STEPS_BY_KEY["webscan"],
                                           state, _usable())


def test_the_import_step_names_the_report_and_writes_a_findings_file(
        tmp_path):
    report = tmp_path / "zap.json"
    report.write_text("{}", encoding="utf-8")
    state = _state(import_file=str(report), reports_dir=str(tmp_path))

    argv = gui.argv_for(gui.STEPS_BY_KEY["webimport"], state, _usable())

    assert argv[2:4] == ["web", "import"]
    assert argv[4] == str(report)
    assert argv[argv.index("--json") + 1].endswith("webimport.json")


def test_neither_step_runs_without_the_file_it_needs(tmp_path):
    """Refuse and say which file, rather than failing inside the command."""
    missing = str(tmp_path / "nope.toml")

    why = gui.blockers(gui.STEPS_BY_KEY["webscan"],
                       _state(scope_file=missing), _usable())
    assert any("No such permission file" in reason for reason in why), why

    why = gui.blockers(gui.STEPS_BY_KEY["webimport"],
                       _state(import_file=""), _usable())
    assert any("Choose the report" in reason for reason in why), why


def test_what_the_window_writes_is_what_the_assembly_carries():
    """The two lists this console got wrong twice before.

    A step that writes a findings file whose name the assembly does not
    know is a report found and dropped -- which is exactly what happened to
    web.json, and then to six more.
    """
    for key in ("webscan", "webimport"):
        assert key in gui.REPORT_FILES, f"{key} writes nothing"
        assert key in gui.REPORT_SOURCES, f"{key} is written and not carried"
