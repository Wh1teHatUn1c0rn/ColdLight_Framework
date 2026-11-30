#!/usr/bin/env python3
"""
ColdLight operator console: the campaign workflow, in a window.

    python coldlight.py gui

SCOPE BOUNDARY: this wraps the CLI, it does not reimplement it. Every step
runs the same entry point a terminal would call, as a subprocess, so the
authorization gate, the placeholder refusal and the validation messages are
the ones the CLI enforces. A GUI that re-implemented them would be a second
copy of the rules to keep in step, and the copy that drifts is the one that
lets something through.

Two halves, and the split is deliberate. Everything above `launch()` never
imports tkinter: it decides what to run, what is runnable yet and what a
result means. That is the part worth testing, and the part tkinter makes
untestable on a machine with no display. `launch()` imports tkinter and
builds widgets, and holds no decisions of its own.

THE FROZEN ASYMMETRY, which is the whole reason this module is interesting:
`build` compiles the payload with PyInstaller, and `coldlight build` invokes
it as `[sys.executable, "-m", "PyInstaller", ...]`. Inside a frozen exe
`sys.executable` is the exe, so that line would relaunch this console
instead of compiling anything. So:

  * every step EXCEPT build re-invokes this exe with `--cli`, which runs the
    bundled CLI in a child process -- real isolation, live output, and no
    second implementation;
  * `build` needs a genuine interpreter with PyInstaller in it. One is
    located and VERIFIED (see `find_python`), and the command run there is
    the single-file bundle shipped alongside, which materialises the payload
    sources on disk for exactly this purpose.

Run from source, none of that applies: sys.executable is already a real
Python and every step goes through coldlight.py.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, replace
from pathlib import Path

HERE = Path(__file__).resolve().parent

# The flag the console uses to re-invoke itself as the CLI. Not a secret and
# not a hidden feature -- it is in --help, because an operator debugging a
# frozen console needs to be able to run the same thing by hand.
CLI_FLAG = "--cli"

# Name of the single-file bundle shipped beside a frozen console, used for the
# one step a frozen exe cannot do itself.
BUNDLE_NAME = "coldlight-standalone.py"

# How long to wait for a candidate interpreter to identify itself. Generous:
# a cold first run of python.exe on Windows can be slow, and a false "not a
# Python" is worse than a slow start.
PROBE_TIMEOUT = 30

# Printed by a candidate interpreter so we can tell a real Python with
# PyInstaller from a stub, a wrapper, or this console pointed at itself.
_PROBE = (
    "import importlib.util, sys;"
    "print('COLDLIGHT_PY', sys.version.split()[0]);"
    "print('COLDLIGHT_PYI',"
    " importlib.util.find_spec('PyInstaller') is not None)"
)


def is_frozen() -> bool:
    """True when running from a PyInstaller-built exe."""
    return bool(getattr(sys, "frozen", False))


# ---------------------------------------------------------------------------
# The workflow, as data
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Step:
    """One action: what it does, why it matters, and where its inputs come from.

    Three pieces of text rather than one, because they answer three different
    people's questions. `label` is what the button does. `blurb` is what
    happens and why it matters, for somebody deciding whether to run it --
    which includes a manager reading over a shoulder. `guide` is where the
    values come from, for whoever has to fill the boxes in.

    Keeping `guide` separate is what stopped the window assuming its reader
    already knew. "Where do I get an ingest token" has an answer; it was just
    never written down anywhere a person running this would look.
    """
    key: str
    label: str
    blurb: str
    guide: str = ""
    needs_config: bool = False
    needs_python: bool = False
    long_running: bool = False      # serve blocks until stopped


@dataclass(frozen=True)
class Tab:
    """One screen, and the steps that live on it.

    Separate from Step because a screen is not an action: the authorization
    screen runs three different commands against one file, and the build
    screen has a second button that only looks for an interpreter. Declaring
    the grouping rather than letting the order the view builds things in
    imply it means a test can assert every step has exactly one home -- the
    kind of thing that rots quietly when somebody adds a step and forgets
    the window.
    """
    key: str
    label: str
    blurb: str
    steps: tuple[str, ...]


STEPS: tuple[Step, ...] = (
    # --- the campaign ----------------------------------------------------
    Step("new", "Set up a new test",
         "Creates the settings file for one awareness test. You fill in who "
         "authorised it, which organisation it is for, and what the training "
         "message says. Nothing is built or sent at this stage.",
         "Pick a short name with no spaces, such as acme-q1. A folder of that "
         "name appears under campaigns/, with a campaign.toml inside for you "
         "to edit."),
    Step("validate", "Check the settings",
         "Reads the settings file and lists anything missing or wrong, "
         "without building anything. Safe to run as often as you like while "
         "you edit. The test will not build until this is clean.",
         "Choose the campaign.toml the previous step made, using Browse at "
         "the top of this window.",
         needs_config=True),
    Step("build", "Make the USB files",
         "Builds the harmless program that goes on the USB sticks, and lays "
         "out the files to copy onto each one. The program shows a training "
         "message and writes a line to your log. It installs nothing, "
         "changes nothing on the machine, and leaves no way back in.",
         "Needs a Python with PyInstaller installed. Press Find a Python and "
         "the window will say which one it found, or exactly what to install. "
         "If you are using a reporting password, put it in campaign.toml "
         "BEFORE this step -- it gets built into the program.",
         needs_config=True, needs_python=True),
    Step("qr", "Make a QR poster",
         "Creates a printable poster with a QR code on it. Anyone who scans "
         "it lands on the same training page, which is how the test reaches "
         "people who never pick up a USB stick.",
         "Collector address is where your results server will be reachable "
         "from a phone, for example https://awareness.yourcompany.com. "
         "Campaign id is any short label you will recognise in the results, "
         "like reception-poster.",
         needs_config=True),
    Step("serve", "Collect the results",
         "Starts a small server on this machine that records who ran the "
         "program, and a page where you can watch results arrive. Leave it "
         "running for as long as the test does.",
         "Two passwords, doing two different jobs.\n"
         "  Reporting password -- goes inside the program on every stick, so "
         "treat it as public once the sticks are out. It can only submit "
         "results, never read them.\n"
         "  Viewing password -- yours. It opens the results page. Leave it "
         "empty and one is generated and printed here when the server "
         "starts.\n"
         "Make a reporting password by running:  python -c \"import secrets; "
         "print(secrets.token_urlsafe(24))\"  then paste the SAME value into "
         "campaign.toml under [collector] token before Make the USB files. "
         "It must be at least 16 characters, and the two passwords must "
         "differ.",
         long_running=True),
    Step("report", "Read the results",
         "Summarises what has come in: how many people ran the program, from "
         "how many machines, and by which route. Optionally writes a "
         "spreadsheet you can open in Excel.",
         "Results file is the one the collecting step wrote, hits.db unless "
         "you changed it."),

    # --- exposure ---------------------------------------------------------
    Step("mail", "Can someone send fake email as you?",
         "Checks whether your domain tells the world who is allowed to send "
         "email for it. Without those records anyone can send mail that "
         "looks like it came from your organisation, and the recipient's mail "
         "system has no way to tell. This is the single most common way a "
         "phishing email gets taken seriously.",
         "Enter the domain on its own -- yourcompany.com, not a web address. "
         "Use the domain your email addresses end with, which is usually not "
         "the www. one. Nothing is sent to your mail servers: this reads "
         "public DNS records."),
    Step("web", "How exposed is your website?",
         "Reads what a visitor's browser can see: whether the site asks "
         "browsers to protect it, whether its certificate is sound and not "
         "about to expire, whether outdated insecure connections are still "
         "accepted, and which other addresses exist on your domain. Nothing "
         "is attacked -- this is a visit, not a test.",
         "Paste the address you would type into a browser, for example "
         "https://yourcompany.com. The two tick boxes turn off the optional "
         "extras: looking up other addresses on your domain in a public "
         "certificate log, and checking named software against the public "
         "vulnerability database."),
    Step("scope_init", "Start a permission record",
         "Creates a file recording who authorised this work, which systems "
         "it covers, and between which dates. Anything that touches a system "
         "actively is refused until this is filled in properly -- the "
         "placeholder text in the template is rejected on purpose.",
         "Name the file something you will keep, such as "
         "permission-acme-q1.toml. Then open it and replace every CHANGE-ME: "
         "the authorisation reference is whatever your ticket, email or "
         "contract is called."),
    Step("scope_check", "Check the permission record",
         "Confirms the permission file is complete: a real authorisation "
         "reference, dates that include today, and systems listed in a form "
         "the tool understands.",
         "Choose the file you created. Dates are compared in UTC, so a "
         "permission starting today may read as starting tomorrow if you are "
         "ahead of UTC."),
    Step("scope_target", "Is this system covered?",
         "Asks the permission file about one address, and answers yes or no "
         "with the reason. Exclusions always win, and anything not listed is "
         "refused -- you opt systems in, never out.",
         "Paste the full address you are about to test, including https://."),

    # --- web application --------------------------------------------------
    Step("webscan", "Probe a web application",
         "Sends a small number of harmless requests to the addresses named "
         "in your permission file and answers four questions: do pages you "
         "marked as needing a login answer without one, can one account "
         "read another account's data, is anything you type echoed back "
         "into the page unescaped, and does the session identifier change "
         "when you log in. Nothing is attacked, no data is taken, and a "
         "question it could not settle is reported as unsettled rather "
         "than as a pass.",
         "Everything it needs -- the addresses, each account's cookie, and "
         "which object belongs to which account -- goes in the permission "
         "file, not in this window. Make one with Start a permission "
         "record on the Exposure tab, then open it in an editor and fill "
         "in the [webscan] section; the template explains each field. Tick "
         "Dry run first: it prints the exact requests it would send and "
         "sends none of them."),
    Step("webimport", "Read another scanner's report",
         "Folds findings from ZAP, Nuclei or anything that writes SARIF "
         "into your report, keeping that tool's name against every row it "
         "contributed. ColdLight did not run that scan and the report says "
         "so, so the coverage statement cannot be read as though it did.",
         "Point it at the JSON file the other tool wrote. The format is "
         "recognised by what is inside the file rather than by its name, "
         "so a .json from any of the three works. Severities stay as that "
         "tool graded them and are never re-scored here."),

    # --- known problems ---------------------------------------------------
    Step("code", "Risky patterns and leaked passwords in your code",
         "Reads your source files for patterns that commonly cause security "
         "problems, and for passwords or keys somebody left in the code. It "
         "reads only -- nothing in your project is run.",
         "Point it at the folder your project lives in. If you keep "
         "deliberately insecure examples in a tests folder, expect those to "
         "be reported too."),
    Step("engagement", "Put everything into one report",
         "Collects every check you have run into a single document you can "
         "hand to someone: what was found, how serious it is, where it is, "
         "and what to do about it. It also states what was NOT examined, so "
         "the report cannot be read as covering more than it did.",
         "Run at least one check above first. HTML is for reading in a "
         "browser, Markdown for pasting into a document, JSON for other "
         "tools. It appears in the reports folder set at the top of this "
         "window."),
    Step("deps", "Out-of-date software with known problems",
         "Reads the list of third-party components your project uses and "
         "checks every version against public vulnerability databases. This "
         "is the one that tells you what to upgrade, because it reports the "
         "version that fixes each problem and flags anything attackers are "
         "known to be exploiting.",
         "Point it at the folder containing your project -- the one with a "
         "package.json, requirements.txt, go.mod or similar in it. Your code "
         "is not sent anywhere; only package names and version numbers are "
         "looked up."),
    Step("cve", "Look up one advisory",
         "Looks up a single published security advisory and tells you how "
         "serious it is, whether attackers are known to be using it, and "
         "whether a working exploit is public.",
         "An advisory number looks like CVE-2021-44228. You will usually have "
         "been given one by a vendor notice, a news story or an auditor."),
    Step("vulns", "Search for problems in a product",
         "Searches the public vulnerability database by product name, for "
         "when you want to know what is known about something you run.",
         "Type the product, for example apache struts or next.js. Tick the "
         "box to see only the problems attackers are actively using."),
    Step("kev", "What attackers are using right now",
         "The US government's list of vulnerabilities being actively "
         "exploited, with the dates federal agencies are required to fix them "
         "by. A sensible place to start when deciding what to do first.",
         "Leave the filter empty to see the whole list, or type a vendor or "
         "product name to narrow it."),
)

STEPS_BY_KEY = {step.key: step for step in STEPS}

TABS: tuple[Tab, ...] = (
    Tab("campaign_new", "1. Set up", STEPS_BY_KEY["new"].blurb, ("new",)),
    Tab("campaign_check", "2. Check", STEPS_BY_KEY["validate"].blurb,
        ("validate",)),
    Tab("campaign_build", "3. Make the USB", STEPS_BY_KEY["build"].blurb,
        ("build",)),
    Tab("campaign_qr", "4. QR poster", STEPS_BY_KEY["qr"].blurb, ("qr",)),
    Tab("campaign_serve", "5. Collect", STEPS_BY_KEY["serve"].blurb,
        ("serve",)),
    Tab("campaign_report", "6. Results", STEPS_BY_KEY["report"].blurb,
        ("report",)),
    Tab("assessment", "Exposure",
        "What somebody outside your organisation can see and take advantage "
        "of, and the written permission that has to be in place before "
        "anything active is run. Everything here reads public records or "
        "makes an ordinary visit -- nothing is attacked.",
        ("mail", "web", "scope_init", "scope_check", "scope_target")),
    Tab("web_app", "Web application",
        "Active checks against a web application you have written "
        "permission to test, and a way to bring in another scanner's "
        "findings. Everything on the Exposure tab reads public records or "
        "pays an ordinary visit; the first of these signs in and sends "
        "requests as a user, which is why it refuses to start without a "
        "permission file naming the targets.",
        ("webscan", "webimport")),
    Tab("vulns", "Known problems",
        "Software with publicly known security problems, and what to upgrade "
        "to. These are lookups against public databases -- your code and your "
        "systems are not touched, and no attack is attempted.",
        ("deps", "code", "engagement", "cve", "vulns", "kev")),
)

TABS_BY_KEY = {tab.key: tab for tab in TABS}


# ---------------------------------------------------------------------------
# Locating an interpreter that can actually build
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Interpreter:
    """A verified interpreter, or an explanation of why there isn't one."""
    argv: tuple[str, ...] = ()
    version: str = ""
    has_pyinstaller: bool = False
    why_not: str = ""
    tried: tuple[str, ...] = ()

    @property
    def usable(self) -> bool:
        return bool(self.argv) and self.has_pyinstaller

    def describe(self) -> str:
        if not self.argv:
            return self.why_not or "no interpreter found"
        where = " ".join(self.argv)
        if not self.has_pyinstaller:
            return f"{where} -- Python {self.version}, but PyInstaller is not installed there"
        return f"{where} -- Python {self.version}, PyInstaller present"


def _probe_candidate(argv: list[str], runner=subprocess.run) -> tuple[str, bool] | None:
    """Ask a candidate what it is. None if it is not a usable Python.

    Verified rather than trusted: `python` on PATH can be a stub, a shim that
    prints an install advert, or a wrapper around something else entirely. The
    candidate has to print the two markers before it is believed.
    """
    try:
        done = runner(argv + ["-c", _PROBE], capture_output=True, text=True,
                      timeout=PROBE_TIMEOUT)
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode != 0:
        return None
    version, has_pyi = "", False
    for line in (done.stdout or "").splitlines():
        parts = line.strip().split()
        if len(parts) == 2 and parts[0] == "COLDLIGHT_PY":
            version = parts[1]
        elif len(parts) == 2 and parts[0] == "COLDLIGHT_PYI":
            has_pyi = parts[1] == "True"
    if not version:
        return None
    return version, has_pyi


def _candidates(override: str | None) -> list[list[str]]:
    """Interpreters to try, best first.

    The `py` launcher comes before PATH deliberately. It resolves through the
    registry to an installation Windows itself recorded, whereas the first
    `python.exe` on PATH is whatever a directory earlier in PATH happens to
    contain. Both are reported in the window once resolved, because an
    operator about to compile an executable should be able to see which
    interpreter is going to do it.
    """
    out: list[list[str]] = []
    if override:
        out.append([override])
    from_env = os.environ.get("COLDLIGHT_PYTHON", "").strip()
    if from_env:
        out.append([from_env])
    if not is_frozen():
        # Already a real Python, and the one the operator chose by launching
        # this. Nothing on PATH beats it.
        out.append([sys.executable])
    launcher = shutil.which("py")
    if launcher:
        out.append([launcher, "-3"])
    for name in ("python3", "python"):
        found = shutil.which(name)
        if found:
            out.append([found])
    return out


def _is_this_exe(path: str) -> bool:
    """True if a candidate is the console itself, which cannot build.

    Worth its own check: when frozen, `python` may well resolve to this exe
    via a PATH entry or a copied filename, and re-invoking ourselves would
    produce a console that opens a console, not a payload.
    """
    if not is_frozen():
        return False
    try:
        return os.path.samefile(path, sys.executable)
    except OSError:
        return Path(path).name.lower() == Path(sys.executable).name.lower()


def find_python(override: str | None = None, runner=subprocess.run) -> Interpreter:
    """Find an interpreter that can compile the payload.

    Returns the first candidate that is a real Python AND has PyInstaller. If
    some Python was found but none had PyInstaller, that is reported with the
    install command rather than as "not found" -- the two have different
    fixes, and conflating them sends the operator looking for the wrong one.
    """
    tried: list[str] = []
    without_pyi: Interpreter | None = None

    for argv in _candidates(override):
        shown = " ".join(argv)
        if _is_this_exe(argv[0]):
            tried.append(f"{shown} (this console, cannot build)")
            continue
        tried.append(shown)
        result = _probe_candidate(argv, runner=runner)
        if result is None:
            continue
        version, has_pyi = result
        found = Interpreter(argv=tuple(argv), version=version,
                            has_pyinstaller=has_pyi, tried=tuple(tried))
        if has_pyi:
            return found
        if without_pyi is None:
            without_pyi = found

    if without_pyi is not None:
        return replace(
            without_pyi,
            tried=tuple(tried),
            why_not=(f"Python {without_pyi.version} at "
                     f"{' '.join(without_pyi.argv)} has no PyInstaller. "
                     f'Install it there: pip install "coldlight[build]"'),
        )
    return Interpreter(
        tried=tuple(tried),
        why_not=("No Python with PyInstaller was found. Install Python, then "
                 'pip install "coldlight[build]" -- or set COLDLIGHT_PYTHON '
                 "to the interpreter you want used."),
    )


# ---------------------------------------------------------------------------
# What a step will actually run
# ---------------------------------------------------------------------------

@dataclass
class State:
    """Everything the window knows. Plain data, so a test can pose any of it."""
    config: str = ""
    name: str = ""
    db: str = "hits.db"
    out_dir: str = "build"
    qr_base_url: str = ""
    qr_campaign: str = ""
    qr_out: str = "poster.png"
    host: str = "127.0.0.1"
    port: str = "8080"
    ingest_token: str = ""
    admin_token: str = ""
    csv_out: str = ""
    report_db: str = "hits.db"
    stage_config: bool = False
    console_payload: bool = False
    allow_placeholders: bool = False
    python_override: str = ""
    # assessment
    domain: str = ""
    mail_fail_on: str = "high"
    web_url: str = ""
    web_no_ct: bool = False
    web_no_cve: bool = False
    scope_file: str = "scope.toml"
    scope_target: str = ""
    # web application
    webscan_dry_run: bool = False
    import_file: str = ""
    # vulnerabilities
    deps_path: str = "."
    deps_fail_on: str = "high"
    deps_enrich: bool = False
    cve_id: str = ""
    vuln_query: str = ""
    vuln_limit: str = "20"
    vuln_kev_only: bool = False
    kev_search: str = ""
    code_path: str = "."
    # reports
    reports_dir: str = "reports"
    report_format: str = "html"
    report_out: str = ""


class MissingRunner(RuntimeError):
    """Raised when the CLI this console is supposed to drive is not present."""


def cli_prefix() -> list[str]:
    """The argv prefix that runs the CLI for every step except build."""
    if is_frozen():
        return [sys.executable, CLI_FLAG]
    entry = HERE / "coldlight.py"
    if not entry.is_file():
        raise MissingRunner(f"coldlight.py is not beside this module ({HERE})")
    return [sys.executable, str(entry)]


def bundle_path() -> Path | None:
    """The single-file bundle a frozen console builds through, if present."""
    roots = [Path(getattr(sys, "_MEIPASS", HERE)), HERE]
    exe_dir = Path(sys.executable).resolve().parent if is_frozen() else None
    if exe_dir is not None:
        roots.append(exe_dir)
    for root in roots:
        candidate = root / BUNDLE_NAME
        if candidate.is_file():
            return candidate
    return None


def build_prefix(interp: Interpreter) -> list[str]:
    """The argv prefix for the one step a frozen console cannot run itself.

    From source this is just the CLI under the located interpreter. Frozen, it
    is the bundle: it carries the payload sources and writes them to disk when
    asked to build, which is exactly what PyInstaller needs and exactly why
    that code exists.
    """
    if not interp.usable:
        raise MissingRunner(interp.why_not or "no usable interpreter")
    if not is_frozen():
        entry = HERE / "coldlight.py"
        if not entry.is_file():
            raise MissingRunner(f"coldlight.py is not beside this module ({HERE})")
        return list(interp.argv) + [str(entry)]
    bundle = bundle_path()
    if bundle is None:
        raise MissingRunner(
            f"{BUNDLE_NAME} was not shipped beside this console, so there is "
            "nothing for the located Python to run. Rebuild with build_gui.py."
        )
    return list(interp.argv) + [str(bundle)]


def blockers(step: Step, state: State, interp: Interpreter | None = None) -> list[str]:
    """Why this step cannot run yet, as sentences an operator can act on.

    Sentences and not a disabled button: a control that is greyed out with no
    reason is indistinguishable from one that is broken, and the operator
    cannot tell which. Every refusal here names the thing to supply.
    """
    out: list[str] = []
    if step.key == "new" and not state.name.strip():
        out.append("Give the campaign a name.")
    if step.needs_config and not state.config.strip():
        out.append("Choose a campaign.toml first.")
    elif step.needs_config and not Path(state.config).is_file():
        out.append(f"No such config: {state.config}")
    if step.needs_python and (interp is None or not interp.usable):
        out.append((interp.why_not if interp is not None else "")
                   or "No Python with PyInstaller was found.")
    if step.key == "qr":
        if not state.qr_base_url.strip():
            out.append("The QR poster needs the collector's base URL.")
        if not state.qr_campaign.strip():
            out.append("The QR poster needs a campaign id.")
    if step.key == "serve":
        if not state.ingest_token.strip():
            out.append("Set the ingest token the payload reports with.")
        if (state.admin_token.strip()
                and state.admin_token.strip() == state.ingest_token.strip()):
            out.append("The two tokens must differ -- the ingest token ships "
                       "on every stick, so it must not read results.")
        if not _port_of(state.port):
            out.append(f"Port must be a number between 1 and 65535: {state.port}")
    if step.key == "report" and not state.report_db.strip():
        out.append("Point at the hits database.")

    if step.key == "mail":
        problem = _domain_problem(state.domain)
        if problem:
            out.append(problem)
    if step.key == "web":
        target = state.web_url.strip()
        if not target:
            out.append("Give the URL to audit, e.g. https://example.com")
        elif " " in target:
            out.append(f"That is not a URL: {target}")
        elif ("://" in target
                and not target.lower().startswith(("http://", "https://"))):
            out.append(f"Only http and https can be audited: {target}")
    if step.key == "scope_init":
        target = state.scope_file.strip()
        if not target:
            out.append("Name the scope file to write.")
        elif Path(target).exists():
            # A scope file records who authorized what and when. Overwriting
            # one with a fresh template would destroy that quietly, so this
            # refuses and names the file rather than asking for confirmation
            # in a dialog nobody reads.
            out.append(f"{target} already exists -- it records an "
                       f"authorization, so this will not overwrite it. "
                       f"Choose another name.")
    if step.key in ("scope_check", "scope_target"):
        if not state.scope_file.strip():
            out.append("Choose a scope file.")
        elif not Path(state.scope_file).is_file():
            out.append(f"No such scope file: {state.scope_file}")
    if step.key == "scope_target" and not state.scope_target.strip():
        out.append("Give the URL to ask about.")
    if step.key == "webscan":
        if not state.scope_file.strip():
            out.append("Choose the permission file that names the targets.")
        elif not Path(state.scope_file).is_file():
            out.append(f"No such permission file: {state.scope_file}")
    if step.key == "webimport":
        if not state.import_file.strip():
            out.append("Choose the report the other scanner wrote.")
        elif not Path(state.import_file).is_file():
            out.append(f"No such report: {state.import_file}")
    if step.key == "deps":
        if not state.deps_path.strip():
            out.append("Give the directory to read manifests from.")
        elif not Path(state.deps_path).exists():
            out.append(f"No such path: {state.deps_path}")
    if step.key == "cve" and not CVE_RE.match(state.cve_id.strip()):
        out.append(f"That is not a CVE id: {state.cve_id.strip() or '(empty)'}"
                   " -- they look like CVE-2021-44228")
    if step.key == "code":
        if not state.code_path.strip():
            out.append("Give the directory to analyse.")
        elif not Path(state.code_path).exists():
            out.append(f"No such path: {state.code_path}")
    if step.key == "engagement":
        if not state.reports_dir.strip():
            out.append("Set the reports folder first.")
        elif not assembled_sources(state.reports_dir):
            out.append("Nothing to assemble yet -- run a scan first, and its "
                       f"findings will land in {state.reports_dir.strip()}.")
        if state.report_format not in REPORT_FORMATS:
            out.append(f"Unknown report format: {state.report_format}")
    if step.key in REPORT_FILES and not state.reports_dir.strip():
        out.append("Set the reports folder, so the findings can be found "
                   "again afterwards.")
    if step.key == "vulns":
        if not state.vuln_query.strip():
            out.append("Give a product or keyword to search for.")
        if not _positive(state.vuln_limit):
            out.append(f"Limit must be a positive number: {state.vuln_limit}")
    return out


def _positive(raw: str) -> int | None:
    try:
        value = int(str(raw).strip())
    except (TypeError, ValueError):
        return None
    return value if value > 0 else None


# A CVE id, in the only shape NVD uses. A typo here would otherwise come
# back as "not found", which reads like "not vulnerable".
CVE_RE = re.compile(r"\ACVE-\d{4}-\d{4,}\Z", re.I)

SEVERITIES = ("critical", "high", "medium", "low")

REPORT_FORMATS = ("html", "md", "json")

# Steps that write a findings file. A lookup (cve, vulns, kev) is
# deliberately absent: those answer a question about the world, not a
# question about your system, so folding them into an assessment report
# would overstate what was examined.
REPORT_FILES = ("deps", "code", "mail", "web", "webscan", "webimport")

# Every findings file the assembly will carry, and the flag `engagement`
# reads it with.
#
# A superset of REPORT_FILES, and the difference is the point: REPORT_FILES
# is what this window RUNS, this map is what it CARRIES. The reports folder
# is the handover point between the window and the command line, so a
# `webscan.json` an operator produced themselves and dropped in it was put
# there to be used.
#
# Collapsing those two questions into one list broke this twice. `web` was
# left out while engagement had no --web flag, with a comment saying so --
# correct at the time, and quietly wrong once the flag existed. Then
# `webscan` and `web import` were built, engagement gained --webscan and
# --web-import, and this map was not revisited: six of engagement's ten
# findings sources were dropped. Both failures read identically from
# outside. The evidence is written or found, it is never passed, and the
# report neither contains those findings nor says the area went unassessed
# -- which is the one thing this project will not do.
#
# So neither direction is described here any more, because a description is
# what went stale both times. test_gui.py derives all three from the parser:
#
#   test_every_report_file_reaches_the_report
#       every step that writes findings has a flag here
#   test_every_report_source_flag_exists_on_engagement
#       every flag here is one `engagement` actually accepts
#   test_every_engagement_findings_flag_is_carried
#       every findings source `engagement` accepts appears here -- the
#       direction that was missing, and the reason a gap this size was
#       invisible to every test in the suite
REPORT_SOURCES = {
    # Written by a step in this window.
    "deps": "--vuln",
    "code": "--code",
    "web": "--web",
    "mail": "--mail",
    # The README tells a command-line reader to write `scan deps --json
    # vuln.json`, which is the same report this window calls deps.json.
    # Both are passed when both exist: every findings flag is repeatable,
    # so two names may share one. Not the `vulns` step, which is a product
    # search and writes nothing at all.
    "vuln": "--vuln",
    # Also written by a step now, on the Web application tab. They were
    # left out of the window on the reasoning that it could not ask for two
    # sets of credentials and an `owns` map -- which was wrong, because it
    # does not have to: all of that goes in the permission file, and the
    # command takes one path to it, which this window already collects.
    "webscan": "--webscan",
    "webimport": "--web-import",
    # Still command line only. Each needs an input this window has nowhere
    # to ask for yet.
    "ai": "--ai",
    "probe": "--probe",
    "history": "--history",
    "ioc": "--ioc",
}


def artifact_path(reports_dir: str, name: str) -> Path | None:
    """Where a findings file of this name would sit, if the folder is set.

    Deliberately separate from `report_path`, which answers a different
    question. This one gets asked about files this window may never have
    written -- a webscan.json the operator produced from the command line --
    so it must not consult REPORT_FILES, which lists only the steps the
    window runs.

    Routing both questions through REPORT_FILES is exactly how the assembly
    came to skip six of engagement's ten findings sources: every carried
    name that was not also a step resolved to None, so the file was found
    on disk and then dropped without a word.
    """
    if not (reports_dir or "").strip():
        return None
    return Path(reports_dir.strip()).resolve() / f"{name}.json"


def report_path(reports_dir: str, step_key: str) -> Path | None:
    """Where a step writes its findings, or None if it writes none.

    One folder and a predictable name per step, rather than a path box per
    scan. The question being answered is "where did the results go", and the
    honest answer to that is one place, said once.

    Keeps its REPORT_FILES guard: a caller asking where the `cve` step will
    write should hear that it writes nothing, not be handed a path to a file
    that will never exist.
    """
    if step_key not in REPORT_FILES:
        return None
    return artifact_path(reports_dir, step_key)


def assembled_sources(reports_dir: str) -> list[str]:
    """The --flag/path pairs for the reports that actually exist.

    Only files on disk: naming a report that was never produced makes
    `engagement` fail on a missing file, which reads as the assembly being
    broken rather than as a scan not having been run yet.

    Every name in REPORT_SOURCES, not only the ones a step here writes,
    because the folder is a handover point and an operator who put a
    findings file in it meant it to be read. Nothing is globbed: each name
    is one this project documents, so an unrelated .json sitting in the
    folder is still not fed to the report as findings.
    """
    argv: list[str] = []
    for name, flag in REPORT_SOURCES.items():
        found = artifact_path(reports_dir, name)
        if found is not None and found.is_file():
            argv += [flag, str(found)]
    return argv


def _domain_problem(value: str) -> str:
    """Why this is not a bare domain, if it is not.

    Worth a guard rather than a pass-through: `mail audit` wants
    `example.com`, and the obvious thing to paste is the URL from a browser.
    SPF and DMARC live on the domain that sends mail, so `www.` is usually
    wrong too -- said as a note rather than a refusal, because a subdomain
    can legitimately send mail.
    """
    value = (value or "").strip()
    if not value:
        return "Give the domain to audit, e.g. example.com"
    if "://" in value or "/" in value:
        bare = value.split("://")[-1].split("/")[0]
        return (f"Use the bare domain, not a URL: {bare or 'example.com'} "
                f"rather than {value}")
    if " " in value or "." not in value:
        return f"That does not look like a domain: {value}"
    return ""


def _port_of(raw: str) -> int | None:
    try:
        port = int(str(raw).strip())
    except (TypeError, ValueError):
        return None
    return port if 1 <= port <= 65535 else None


def argv_for(step: Step, state: State,
             interp: Interpreter | None = None) -> list[str]:
    """The exact command a step runs. No shell, ever.

    A list and never a string: the campaign name, the paths and the tokens
    are operator input, and a shell between here and the CLI would make
    quoting the thing that decides whether an argument stays an argument.
    This module's own scanner rates handing a command to a shell HIGH, and
    the phrase is left unwritten here on purpose -- that rule matches any
    non-comment line, a docstring explaining the rule included, so saying it
    outright would make this file a finding in the project's own CI gate.
    """
    if blockers(step, state, interp):
        raise ValueError(f"{step.key} is not runnable: "
                         + " ".join(blockers(step, state, interp)))

    if step.key == "build":
        argv = build_prefix(interp) + ["build", state.config]
        if state.out_dir.strip():
            argv += ["--output", state.out_dir.strip()]
        if state.console_payload:
            argv.append("--console")
        if state.stage_config:
            argv.append("--stage-config")
        # Passed only when the operator ticked the box, never as a default.
        # This flag is what lets an unedited template through, and the whole
        # authorization gate rests on it being off unless somebody asked.
        if state.allow_placeholders:
            argv.append("--allow-placeholders")
        return argv

    argv = cli_prefix()
    if step.key == "new":
        return argv + ["new", state.name.strip()]
    if step.key == "validate":
        return argv + ["validate", state.config]
    if step.key == "qr":
        argv += ["qr", "--base-url", state.qr_base_url.strip(),
                 "--campaign", state.qr_campaign.strip()]
        if state.qr_out.strip():
            argv += ["--out", state.qr_out.strip()]
        return argv
    if step.key == "serve":
        # No tokens here. They travel in the environment instead -- see
        # child_env() -- because argv is readable by every local account for
        # as long as the server runs, and this step is the long-running one.
        argv += ["serve", "--host", state.host.strip() or "127.0.0.1",
                 "--port", str(_port_of(state.port))]
        if state.db.strip():
            argv += ["--db", state.db.strip()]
        return argv
    if step.key == "report":
        argv += ["report", "--db", state.report_db.strip()]
        if state.csv_out.strip():
            argv += ["--csv", state.csv_out.strip()]
        return argv

    if step.key == "mail":
        argv += ["mail", "audit", state.domain.strip()]
        if state.mail_fail_on in SEVERITIES:
            argv += ["--fail-on", state.mail_fail_on]
        return argv + _report_args(step, state)
    if step.key == "code":
        argv += ["scan", "code", state.code_path.strip()]
        return argv + _report_args(step, state)
    if step.key == "webscan":
        # One path. The credentials and the `owns` map are inside it, which
        # is why this window never asks for them.
        argv += ["webscan", "--scope", state.scope_file.strip()]
        if state.webscan_dry_run:
            argv.append("--dry-run")
        return argv + _report_args(step, state)
    if step.key == "webimport":
        argv += ["web", "import", state.import_file.strip()]
        return argv + _report_args(step, state)
    if step.key == "engagement":
        argv += ["engagement"] + assembled_sources(state.reports_dir)
        argv += ["--format", state.report_format]
        out_file = state.report_out.strip() or str(
            Path(state.reports_dir.strip()).resolve()
            / f"engagement.{state.report_format}")
        return argv + ["--out", out_file]
    if step.key == "web":
        argv += ["web", "audit", state.web_url.strip(), "--verbose"]
        if state.web_no_ct:
            argv.append("--no-ct")
        if state.web_no_cve:
            argv.append("--no-cve")
        return argv + _report_args(step, state)
    if step.key == "scope_init":
        return argv + ["scope", "--init", state.scope_file.strip()]
    if step.key == "scope_check":
        return argv + ["scope", state.scope_file.strip()]
    if step.key == "scope_target":
        return argv + ["scope", state.scope_file.strip(),
                       "--target", state.scope_target.strip()]
    if step.key == "deps":
        argv += ["scan", "deps", state.deps_path.strip()]
        if state.deps_fail_on in SEVERITIES:
            argv += ["--fail-on", state.deps_fail_on]
        if state.deps_enrich:
            argv.append("--enrich")
        return argv + _report_args(step, state)
    if step.key == "cve":
        return argv + ["cve", state.cve_id.strip().upper()]
    if step.key == "vulns":
        argv += ["vulns", state.vuln_query.strip(),
                 "--limit", str(_positive(state.vuln_limit))]
        if state.vuln_kev_only:
            argv.append("--kev-only")
        return argv
    if step.key == "kev":
        argv += ["kev"]
        if state.kev_search.strip():
            argv += ["--search", state.kev_search.strip()]
        return argv
    raise ValueError(f"unknown step: {step.key}")


def _report_args(step: Step, state: State) -> list[str]:
    """`--json <folder>/<step>.json`, for the steps that produce findings."""
    found = report_path(state.reports_dir, step.key)
    return ["--json", str(found)] if found is not None else []


def written_report(step: Step, state: State) -> Path | None:
    """What a step will have written, so the window can name it afterwards.

    Printed only once the step SUCCEEDS: naming a file that was never created
    because the command failed would send the operator looking for it.
    """
    if step.key == "engagement":
        if state.report_out.strip():
            return Path(state.report_out.strip()).resolve()
        if not state.reports_dir.strip():
            return None
        return (Path(state.reports_dir.strip()).resolve()
                / f"engagement.{state.report_format}")
    return report_path(state.reports_dir, step.key)


def ensure_report_dir(step: Step, state: State) -> str:
    """Create the folder a step is about to write into. "" when fine.

    The CLI does not create it: `--json reports/mail.json` is a path, and a
    tool asked to write one file does not go making directories. From a
    terminal that is right -- you typed the path, so you know where it goes.
    From a window where the folder is a setting somebody filled in once, it
    is not, and every scan failed on first use with a FileNotFoundError
    traceback in the output pane.

    Returns the problem rather than raising, because the window shows
    problems as a line of text next to the step that caused them.
    """
    target = written_report(step, state)
    if target is None:
        return ""
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return f"Cannot create the reports folder {target.parent}: {exc}"
    return ""


def redact(argv: list[str]) -> list[str]:
    """A copy of argv safe to show on screen and paste into a ticket.

    The window echoes the command it is about to run, which is the honest
    thing to do -- and would otherwise print the tokens into a log, a
    screenshot or a shoulder's view.
    """
    out = list(argv)
    secret_flags = {"--token", "--admin-token"}
    for i, item in enumerate(out[:-1]):
        if item in secret_flags:
            out[i + 1] = "***"
    return out


def cli_passthrough(argv: list[str]) -> int:
    """Run the bundled CLI in this process. The `--cli` half of the console."""
    import coldlight

    return int(coldlight.main(argv) or 0)


# ---------------------------------------------------------------------------
# The window
# ---------------------------------------------------------------------------

def child_env(step: Step, state: State) -> dict | None:
    """The environment for a step's child process, or None to inherit.

    Only `serve` gets anything, and only the two tokens. `coldlight serve`
    already resolves them from COLDLIGHT_TOKEN and COLDLIGHT_ADMIN_TOKEN --
    file first, then environment, then the flag -- and the CLI's own --token
    help says to prefer those because the flag is "visible in `ps` to every
    local user". This window is written for the operator who will not read
    that help, so it has to make the safer choice on their behalf rather
    than offer it.

    A COPY of the current environment, never a replacement: the child needs
    PATH and the rest of it to start at all.

    A reduction, not a cure, and worth being exact about which. Another
    process running as this same user can still read the environment of one
    of its own. What this closes is the much easier read: argv, which any
    local account can list with `wmic process get CommandLine` on Windows or
    `ps -ef` on a Unix box, with no privileges at all. The tokens are also
    inherited by anything the child spawns, which `serve` does not do.
    """
    if step.key != "serve":
        return None
    env = dict(os.environ)
    ingest = state.ingest_token.strip()
    admin = state.admin_token.strip()
    if ingest:
        env["COLDLIGHT_TOKEN"] = ingest
    # Left unset when empty on purpose: `serve` then generates a dashboard
    # token and prints it, which is the better default. Setting it to ""
    # would read as "the operator chose an empty one".
    if admin:
        env["COLDLIGHT_ADMIN_TOKEN"] = admin
    return env


def popen_kwargs() -> dict:
    """Keep a frozen, console-less build from flashing a window per step.

    Without CREATE_NO_WINDOW every subprocess opens and closes a console on
    Windows, which on the build step means a black rectangle blinking for
    each of PyInstaller's phases. Cosmetic, but it reads as a crash.
    """
    if os.name != "nt":
        return {}
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return {"creationflags": flags} if flags else {}


def launch(argv: list[str] | None = None) -> int:
    """Open the console. Imports tkinter here and nowhere else.

    Lazily, and with a message rather than a traceback when it is absent:
    tkinter ships with CPython on Windows and macOS but is a separate package
    on most Linux distributions, and "No module named _tkinter" tells an
    operator nothing about what to install.
    """
    try:
        import queue
        import threading
        import tkinter as tk
        from tkinter import filedialog, ttk
    except Exception as exc:                        # pragma: no cover - env
        print(f"The console needs tkinter, which is not available here: {exc}")
        print("On Debian/Ubuntu: sudo apt install python3-tk")
        print("Everything the console does is available from the CLI:")
        print("  python coldlight.py --help")
        return 1

    state = State()
    interp: list[Interpreter] = [Interpreter(why_not="not looked for yet")]
    lines: queue.Queue = queue.Queue()
    running: list[subprocess.Popen | None] = [None]

    root = tk.Tk()
    root.title("ColdLight - campaign console")
    root.geometry("1000x780")
    root.minsize(820, 560)

    # --- shared: the config every config-bound step uses -------------------
    top = ttk.LabelFrame(root, text="Shared settings", padding=8)
    top.pack(fill="x", padx=10, pady=(10, 4))
    top.columnconfigure(1, weight=1)

    ttk.Label(top, text="Settings file for this test").grid(
        row=0, column=0, sticky="e", padx=(0, 8), pady=2)
    cfg_var = tk.StringVar()
    ttk.Entry(top, textvariable=cfg_var).grid(row=0, column=1, sticky="we")

    def pick_config():
        chosen = filedialog.askopenfilename(
            title="Choose campaign.toml",
            filetypes=[("Settings file", "*.toml"), ("All files", "*.*")])
        if chosen:
            cfg_var.set(chosen)

    ttk.Button(top, text="Browse...", command=pick_config).grid(
        row=0, column=2, padx=(8, 0))

    # Up here rather than on a tab: both the Assessment and the
    # Vulnerabilities tabs write into it, and a setting on one tab that
    # changes another tab's behaviour is a setting nobody finds.
    ttk.Label(top, text="Where results are saved").grid(
        row=1, column=0, sticky="e", padx=(0, 8), pady=(6, 2))
    reports_var = tk.StringVar(value="reports")
    ttk.Entry(top, textvariable=reports_var).grid(
        row=1, column=1, sticky="we", pady=(6, 2))

    def pick_reports():
        chosen = filedialog.askdirectory(title="Where should findings go?")
        if chosen:
            reports_var.set(chosen)

    ttk.Button(top, text="Browse...", command=pick_reports).grid(
        row=1, column=2, padx=(8, 0), pady=(6, 2))
    ttk.Label(top, text="Every scan writes its findings here, and the path is "
                        "printed below once it has. One report assembles "
                        "them.",
              foreground="#555").grid(row=2, column=1, sticky="w")

    # --- output, shared by every step --------------------------------------
    out_frame = ttk.LabelFrame(root, text="Output", padding=6)
    out_frame.pack(fill="both", expand=True, padx=10, pady=4, side="bottom")
    # Not ScrolledText: it only ever adds a vertical bar, so with
    # wrap="none" any line wider than the pane was unreadable AND
    # unreachable. The console's own greeting was the first thing it cut
    # off, and this pane is where scan results and long paths land.
    #
    # wrap="none" stays on purpose -- the ledger's columns and the
    # recommended DNS records are worth more unfolded than wrapped. What
    # was missing is the bar, which both reaches the rest of the line and
    # is the only hint that there is any.
    out = tk.Text(out_frame, height=11, wrap="none", state="disabled")
    out_y = ttk.Scrollbar(out_frame, orient="vertical", command=out.yview)
    out_x = ttk.Scrollbar(out_frame, orient="horizontal", command=out.xview)
    out.configure(yscrollcommand=out_y.set, xscrollcommand=out_x.set)
    out_frame.rowconfigure(0, weight=1)
    out_frame.columnconfigure(0, weight=1)
    out.grid(row=0, column=0, sticky="nsew")
    out_y.grid(row=0, column=1, sticky="ns")
    out_x.grid(row=1, column=0, sticky="ew")

    status = ttk.Label(root, text="", anchor="w", padding=(12, 2))
    status.pack(fill="x", side="bottom")

    def say(text: str = "") -> None:
        out.configure(state="normal")
        out.insert("end", text + "\n")
        out.see("end")
        out.configure(state="disabled")

    def drain() -> None:
        try:
            while True:
                say(lines.get_nowait())
        except queue.Empty:
            pass
        root.after(120, drain)

    # --- running a step ----------------------------------------------------
    def pump(proc: subprocess.Popen, step: Step) -> None:
        """Worker thread: never touches a widget, only the queue."""
        assert proc.stdout is not None
        for raw in proc.stdout:
            lines.put(raw.rstrip("\r\n"))
        code = proc.wait()
        running[0] = None
        lines.put(f"--- {step.key} finished, exit {code} ---")
        # Only on success, and only if it is really there: naming a file the
        # command never managed to write sends the operator looking for it.
        # `scan` exits 1 when it FINDS something, so a non-zero exit is not
        # evidence that nothing was written.
        written = written_report(step, state)
        if written is not None and written.is_file():
            lines.put(f"    report written: {written}")

    def run_step(step: Step) -> None:
        if running[0] is not None:
            say("Something is already running. Stop it first.")
            return
        sync_state()
        why = blockers(step, state, interp[0])
        if why:
            say(f"--- {step.key} cannot run yet ---")
            for reason in why:
                say(f"    {reason}")
            return
        trouble = ensure_report_dir(step, state)
        if trouble:
            say(f"--- {step.key} cannot run ---")
            say(f"    {trouble}")
            return
        try:
            argv_list = argv_for(step, state, interp[0])
        except (ValueError, MissingRunner) as exc:
            say(f"--- {step.key} cannot run: {exc} ---")
            return
        say("")
        say(f"$ {' '.join(redact(argv_list))}")
        try:
            proc = subprocess.Popen(
                argv_list, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1, cwd=str(Path.cwd()),
                env=child_env(step, state), **popen_kwargs())
        except OSError as exc:
            say(f"--- could not start it: {exc} ---")
            return
        running[0] = proc
        threading.Thread(target=pump, args=(proc, step),
                         daemon=True).start()

    def stop_running() -> None:
        proc = running[0]
        if proc is None:
            say("Nothing is running.")
            return
        proc.terminate()
        say("--- asked it to stop ---")

    # --- one tab per step --------------------------------------------------
    book = ttk.Notebook(root)
    book.pack(fill="both", expand=True, padx=10, pady=4)

    fields: dict[str, tk.StringVar] = {}
    flags: dict[str, tk.BooleanVar] = {}

    def add_field(parent, row, label, key, default="", width=44, secret=False):
        ttk.Label(parent, text=label).grid(
            row=row, column=0, sticky="e", padx=(0, 8), pady=3)
        var = tk.StringVar(value=default)
        entry = ttk.Entry(parent, textvariable=var, width=width,
                          show="*" if secret else "")
        entry.grid(row=row, column=1, sticky="we", pady=3)
        parent.columnconfigure(1, weight=1)
        fields[key] = var
        return var

    def add_flag(parent, row, label, key, default=False):
        var = tk.BooleanVar(value=default)
        ttk.Checkbutton(parent, text=label, variable=var).grid(
            row=row, column=1, sticky="w", pady=2)
        flags[key] = var
        return var

    def tab_for(key: str) -> ttk.Frame:
        """A scrolling tab body.

        Without this a tab taller than the window simply hides its lower
        controls, with no scrollbar to hint that there is more -- the button
        reads as missing rather than as out of view, which is exactly how the
        Vulnerabilities tab shipped its first time.
        """
        tab = TABS_BY_KEY[key]
        holder = ttk.Frame(book)
        book.add(holder, text=tab.label)

        canvas = tk.Canvas(holder, highlightthickness=0, borderwidth=0)
        bar = ttk.Scrollbar(holder, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=bar.set)
        canvas.pack(side="left", fill="both", expand=True)
        bar.pack(side="right", fill="y")

        frame = ttk.Frame(canvas, padding=12)
        window = canvas.create_window((0, 0), window=frame, anchor="nw")
        frame.bind("<Configure>", lambda e: canvas.configure(
            scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda e: canvas.itemconfigure(
            window, width=e.width))

        def wheel(event):
            # Windows and macOS report delta; X11 sends Button-4/5 instead.
            step = -1 if getattr(event, "delta", 0) > 0 else 1
            canvas.yview_scroll(step, "units")

        for widget in (canvas, frame):
            widget.bind("<Enter>", lambda e, c=canvas: c.bind_all(
                "<MouseWheel>", wheel))
            widget.bind("<Leave>", lambda e, c=canvas: c.unbind_all(
                "<MouseWheel>"))

        wrap = ttk.Label(frame, text=tab.blurb, wraplength=820,
                         justify="left", foreground="#555")
        wrap.grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 10))
        return frame

    def section(parent, row, title) -> ttk.LabelFrame:
        box = ttk.LabelFrame(parent, text=title, padding=10)
        box.grid(row=row, column=0, columnspan=2, sticky="we", pady=(0, 10))
        box.columnconfigure(1, weight=1)
        parent.columnconfigure(0, weight=1)
        return box

    def add_choice(parent, row, label, key, values, default):
        ttk.Label(parent, text=label).grid(
            row=row, column=0, sticky="e", padx=(0, 8), pady=3)
        var = tk.StringVar(value=default)
        ttk.Combobox(parent, textvariable=var, values=list(values),
                     state="readonly", width=12).grid(
            row=row, column=1, sticky="w", pady=3)
        fields[key] = var
        return var

    def go(step_key):
        return lambda: run_step(STEPS_BY_KEY[step_key])

    def guide_for(parent, row, step_key, span=2):
        """Where the values come from, under the controls that want them.

        Shown rather than hidden behind a help button: the question it
        answers ("where do I get this?") arrives while somebody is looking at
        an empty box, and a help button is one click too many at that moment.
        """
        step = STEPS_BY_KEY[step_key]
        if not step.guide:
            return None
        box = ttk.LabelFrame(parent, text="Where to get this", padding=8)
        box.grid(row=row, column=0, columnspan=span, sticky="we",
                 pady=(8, 0))
        ttk.Label(box, text=step.guide, wraplength=720, justify="left",
                  foreground="#444").pack(anchor="w")
        return box

    # new
    f = tab_for("campaign_new")
    add_field(f, 1, "Short name for this test", "name")
    ttk.Button(f, text="Create the settings file",
               command=lambda: run_step(STEPS_BY_KEY["new"])).grid(
        row=2, column=1, sticky="w", pady=(10, 0))
    guide_for(f, 3, "new")

    # validate
    f = tab_for("campaign_check")
    ttk.Button(f, text="Check the settings above",
               command=lambda: run_step(STEPS_BY_KEY["validate"])).grid(
        row=1, column=1, sticky="w")
    guide_for(f, 2, "validate")

    # build
    f = tab_for("campaign_build")
    add_field(f, 1, "Where to put the files", "out_dir", "build")
    add_flag(f, 2, "Show a black console window when it runs (testing only)",
             "console_payload")
    add_flag(f, 3, "Also copy the settings file onto the stick",
             "stage_config")
    add_flag(f, 4, "Build without checking who authorised this -- LAB USE ONLY", "allow_placeholders")
    ttk.Button(f, text="Compile and stage",
               command=lambda: run_step(STEPS_BY_KEY["build"])).grid(
        row=5, column=1, sticky="w", pady=(10, 0))
    py_label = ttk.Label(f, text="", wraplength=820, justify="left")
    py_label.grid(row=6, column=0, columnspan=2, sticky="w", pady=(10, 0))

    def relocate_python() -> None:
        interp[0] = find_python(fields["python_override"].get().strip() or None)
        py_label.configure(text="Interpreter: " + interp[0].describe())
        if interp[0].tried:
            say("--- looked for a Python that can build ---")
            for entry in interp[0].tried:
                say(f"    tried {entry}")
            say(f"    using: {interp[0].describe()}")

    add_field(f, 7, "Use a particular Python (optional)", "python_override")
    ttk.Button(f, text="Find a Python", command=relocate_python).grid(
        row=8, column=1, sticky="w", pady=(4, 0))
    guide_for(f, 9, "build")

    # qr
    f = tab_for("campaign_qr")
    add_field(f, 1, "Collector address", "qr_base_url")
    add_field(f, 2, "Label for this poster", "qr_campaign")
    add_field(f, 3, "Save the poster as", "qr_out", "poster.png")
    ttk.Button(f, text="Make the poster",
               command=lambda: run_step(STEPS_BY_KEY["qr"])).grid(
        row=4, column=1, sticky="w", pady=(10, 0))
    guide_for(f, 5, "qr")

    # serve
    f = tab_for("campaign_serve")
    add_field(f, 1, "Listen on", "host", "127.0.0.1")
    add_field(f, 2, "Port", "port", "8080", width=10)
    add_field(f, 3, "Reporting password (goes on every stick)", "ingest_token",
              secret=True)
    add_field(f, 4, "Viewing password (keep this private)",
              "admin_token", secret=True)
    add_field(f, 5, "Results file", "db", "hits.db")
    btns = ttk.Frame(f)
    btns.grid(row=6, column=1, sticky="w", pady=(10, 0))
    ttk.Button(btns, text="Start collecting",
               command=lambda: run_step(STEPS_BY_KEY["serve"])).pack(
        side="left", padx=(0, 8))
    ttk.Button(btns, text="Stop", command=stop_running).pack(side="left")
    guide_for(f, 7, "serve")

    # report
    f = tab_for("campaign_report")
    add_field(f, 1, "Results file", "report_db", "hits.db")
    add_field(f, 2, "Also save a spreadsheet (optional)", "csv_out")
    ttk.Button(f, text="Summarise the results", command=go("report")).grid(
        row=3, column=1, sticky="w", pady=(10, 0))
    guide_for(f, 4, "report")

    # --- assessment ------------------------------------------------------
    f = tab_for("assessment")

    box = section(f, 1, "Can someone send fake email as you?")
    ttk.Label(box, text=STEPS_BY_KEY["mail"].blurb, wraplength=760,
              justify="left", foreground="#555").grid(
        row=0, column=0, columnspan=2, sticky="w", pady=(0, 8))
    add_field(box, 1, "Email domain", "domain")
    add_choice(box, 2, "Count as a failure from", "mail_fail_on", SEVERITIES, "high")
    ttk.Button(box, text="Check the domain", command=go("mail")).grid(
        row=3, column=1, sticky="w", pady=(8, 0))
    guide_for(box, 4, "mail")

    box = section(f, 2, "How exposed is your website?")
    ttk.Label(box, text=STEPS_BY_KEY["web"].blurb, wraplength=760,
              justify="left", foreground="#555").grid(
        row=0, column=0, columnspan=2, sticky="w", pady=(0, 8))
    add_field(box, 1, "Website address", "web_url", width=38)
    add_flag(box, 2, "Skip looking up other addresses on your domain", "web_no_ct")
    add_flag(box, 3, "Skip checking named software for known problems", "web_no_cve")
    ttk.Label(box, text="Writes web.json to the reports folder as evidence. "
                        "One report cannot fold it in yet -- engagement has "
                        "no --web input.",
              wraplength=760, justify="left", foreground="#555").grid(
        row=4, column=0, columnspan=2, sticky="w", pady=(6, 0))
    ttk.Button(box, text="Check the website", command=go("web")).grid(
        row=5, column=1, sticky="w", pady=(8, 0))
    guide_for(box, 6, "web")

    box = section(f, 3, "Written permission")
    ttk.Label(box, text="Nothing active runs without this. The template is "
                        "refused until you replace the placeholder reference, "
                        "and dates are compared in UTC.",
              wraplength=760, justify="left", foreground="#555").grid(
        row=0, column=0, columnspan=3, sticky="w", pady=(0, 8))
    add_field(box, 1, "Permission file", "scope_file", "scope.toml", width=38)

    def pick_scope():
        chosen = filedialog.askopenfilename(
            title="Choose a scope file",
            filetypes=[("Permission file", "*.toml"), ("All files", "*.*")])
        if chosen:
            fields["scope_file"].set(chosen)

    ttk.Button(box, text="Browse...", command=pick_scope).grid(
        row=1, column=2, sticky="w", padx=(8, 0))
    row = ttk.Frame(box)
    row.grid(row=2, column=1, sticky="w", pady=(6, 0))
    ttk.Button(row, text="Create the file",
               command=go("scope_init")).pack(side="left", padx=(0, 8))
    ttk.Button(row, text="Check it",
               command=go("scope_check")).pack(side="left")
    add_field(box, 3, "Address to check", "scope_target", width=38)
    ttk.Button(box, text="Is it covered?", command=go("scope_target")).grid(
        row=4, column=1, sticky="w", pady=(8, 0))
    guide_for(box, 5, "scope_init", span=3)

    # --- web application --------------------------------------------------
    f = tab_for("web_app")

    box = section(f, 1, "Probe a web application")
    ttk.Label(box, text=STEPS_BY_KEY["webscan"].blurb, wraplength=760,
              justify="left", foreground="#555").grid(
        row=0, column=0, columnspan=3, sticky="w", pady=(0, 8))
    add_field(box, 1, "Permission file", "scope_file", "scope.toml",
              width=38)
    ttk.Button(box, text="Browse...", command=pick_scope).grid(
        row=1, column=2, sticky="w", padx=(8, 0))
    add_flag(box, 2, "Dry run -- print what would be sent, send nothing",
             "webscan_dry_run")
    ttk.Button(box, text="Probe the application",
               command=go("webscan")).grid(
        row=3, column=1, sticky="w", pady=(8, 0))
    guide_for(box, 4, "webscan", span=3)

    box = section(f, 2, "Read another scanner's report")
    ttk.Label(box, text=STEPS_BY_KEY["webimport"].blurb, wraplength=760,
              justify="left", foreground="#555").grid(
        row=0, column=0, columnspan=3, sticky="w", pady=(0, 8))
    add_field(box, 1, "Report file", "import_file", width=38)

    def pick_import():
        chosen = filedialog.askopenfilename(
            title="Choose a scanner report",
            filetypes=[("Scanner report", "*.json *.jsonl *.sarif"),
                       ("All files", "*.*")])
        if chosen:
            fields["import_file"].set(chosen)

    ttk.Button(box, text="Browse...", command=pick_import).grid(
        row=1, column=2, sticky="w", padx=(8, 0))
    ttk.Button(box, text="Read the report", command=go("webimport")).grid(
        row=2, column=1, sticky="w", pady=(8, 0))
    guide_for(box, 3, "webimport", span=3)

    # --- vulnerabilities -------------------------------------------------
    f = tab_for("vulns")

    box = section(f, 1, "Out-of-date software with known problems")
    ttk.Label(box, text=STEPS_BY_KEY["deps"].blurb, wraplength=760,
              justify="left", foreground="#555").grid(
        row=0, column=0, columnspan=3, sticky="w", pady=(0, 8))
    add_field(box, 1, "Project folder", "deps_path", ".", width=38)

    def pick_deps():
        chosen = filedialog.askdirectory(title="Choose a project directory")
        if chosen:
            fields["deps_path"].set(chosen)

    ttk.Button(box, text="Browse...", command=pick_deps).grid(
        row=1, column=2, sticky="w", padx=(8, 0))
    add_choice(box, 2, "Count as a failure from", "deps_fail_on", SEVERITIES, "high")
    add_flag(box, 3, "Look up extra detail for each problem (slower)",
             "deps_enrich")
    ttk.Button(box, text="Check for known problems",
               command=go("deps")).grid(
        row=4, column=1, sticky="w", pady=(8, 0))
    guide_for(box, 5, "deps", span=3)

    box = section(f, 2, "Risky patterns and leaked passwords")
    ttk.Label(box, text=STEPS_BY_KEY["code"].blurb, wraplength=760,
              justify="left", foreground="#555").grid(
        row=0, column=0, columnspan=3, sticky="w", pady=(0, 8))
    add_field(box, 1, "Project folder", "code_path", ".", width=38)

    def pick_code():
        chosen = filedialog.askdirectory(title="Choose a source directory")
        if chosen:
            fields["code_path"].set(chosen)

    ttk.Button(box, text="Browse...", command=pick_code).grid(
        row=1, column=2, sticky="w", padx=(8, 0))
    ttk.Button(box, text="Read through the code", command=go("code")).grid(
        row=2, column=1, sticky="w", pady=(8, 0))
    guide_for(box, 3, "code", span=3)

    box = section(f, 3, "Put everything into one report")
    ttk.Label(box, text=STEPS_BY_KEY["engagement"].blurb, wraplength=760,
              justify="left", foreground="#555").grid(
        row=0, column=0, columnspan=2, sticky="w", pady=(0, 8))
    add_choice(box, 1, "Report format", "report_format", REPORT_FORMATS, "html")
    add_field(box, 2, "Save it as (optional)", "report_out", width=38)
    ttk.Button(box, text="Build the report",
               command=go("engagement")).grid(
        row=3, column=1, sticky="w", pady=(8, 0))
    guide_for(box, 4, "engagement")

    box = section(f, 4, "Look up one advisory")
    add_field(box, 0, "Advisory number", "cve_id", width=24)
    ttk.Button(box, text="Look it up", command=go("cve")).grid(
        row=1, column=1, sticky="w", pady=(8, 0))
    guide_for(box, 2, "cve")

    box = section(f, 5, "Search for problems in a product")
    add_field(box, 0, "Product or keyword", "vuln_query", width=38)
    add_field(box, 1, "How many to show", "vuln_limit", "20", width=10)
    add_flag(box, 2, "Only problems attackers are actively using",
             "vuln_kev_only")
    ttk.Button(box, text="Search", command=go("vulns")).grid(
        row=3, column=1, sticky="w", pady=(8, 0))
    guide_for(box, 4, "vulns")

    box = section(f, 6, "What attackers are using right now")
    add_field(box, 0, "Filter (optional)", "kev_search",
              width=38)
    ttk.Button(box, text="Show the list", command=go("kev")).grid(
        row=1, column=1, sticky="w", pady=(8, 0))
    guide_for(box, 2, "kev")

    def sync_state() -> None:
        """Copy the widgets into State. One direction, one place."""
        state.config = cfg_var.get().strip()
        state.name = fields["name"].get()
        state.out_dir = fields["out_dir"].get()
        state.qr_base_url = fields["qr_base_url"].get()
        state.qr_campaign = fields["qr_campaign"].get()
        state.qr_out = fields["qr_out"].get()
        state.host = fields["host"].get()
        state.port = fields["port"].get()
        state.ingest_token = fields["ingest_token"].get()
        state.admin_token = fields["admin_token"].get()
        state.csv_out = fields["csv_out"].get()
        state.python_override = fields["python_override"].get()
        # Two separate database boxes, read straight into two separate
        # fields. This used to pick one by comparing the selected tab's LABEL
        # to a string, which would have broken the moment a tab was reworded.
        state.db = fields["db"].get()
        state.report_db = fields["report_db"].get()
        state.stage_config = flags["stage_config"].get()
        state.console_payload = flags["console_payload"].get()
        state.allow_placeholders = flags["allow_placeholders"].get()
        state.domain = fields["domain"].get()
        state.mail_fail_on = fields["mail_fail_on"].get()
        state.web_url = fields["web_url"].get()
        state.web_no_ct = flags["web_no_ct"].get()
        state.web_no_cve = flags["web_no_cve"].get()
        state.scope_file = fields["scope_file"].get()
        state.scope_target = fields["scope_target"].get()
        state.deps_path = fields["deps_path"].get()
        state.deps_fail_on = fields["deps_fail_on"].get()
        state.deps_enrich = flags["deps_enrich"].get()
        state.cve_id = fields["cve_id"].get()
        state.vuln_query = fields["vuln_query"].get()
        state.vuln_limit = fields["vuln_limit"].get()
        state.vuln_kev_only = flags["vuln_kev_only"].get()
        state.kev_search = fields["kev_search"].get()
        state.code_path = fields["code_path"].get()
        state.reports_dir = reports_var.get()
        state.report_format = fields["report_format"].get()
        state.report_out = fields["report_out"].get()

    say("ColdLight console.")
    say("Each step prints the exact command it is about to run, then the "
        "command's own output. Nothing happens until you press a button.")
    say("The collector's two tokens are not in that command -- they travel "
        "in the environment, so they are not left in the process list for "
        "other accounts on this machine to read.")
    say("If a step cannot run yet it will say what is missing rather than "
        "doing nothing.")
    say("")
    status.configure(
        text=("frozen build" if is_frozen() else f"source: {HERE}")
        + f"  |  working directory: {Path.cwd()}")
    relocate_python()
    root.after(120, drain)
    root.mainloop()
    proc = running[0]
    if proc is not None:
        # Closing the window while a step is running would otherwise leave an
        # orphan: serve in particular runs until something stops it.
        proc.terminate()
    try:
        root.destroy()
    except Exception:            # pragma: no cover - already gone
        pass
    return 0


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] == CLI_FLAG:
        return cli_passthrough(args[1:])
    return launch(args)


if __name__ == "__main__":
    raise SystemExit(main())
