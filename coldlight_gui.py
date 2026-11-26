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
    """One stage of a campaign, and what has to be true before it can run."""
    key: str
    label: str
    blurb: str
    needs_config: bool = False
    needs_python: bool = False
    long_running: bool = False      # serve blocks until stopped


STEPS: tuple[Step, ...] = (
    Step("new", "Create a campaign",
         "Scaffold campaigns/<name>/campaign.toml from the template. "
         "Edit it afterwards -- the placeholders are refused on purpose."),
    Step("validate", "Check the config",
         "Run every validation the build runs, and nothing else. Safe to "
         "repeat while you edit.",
         needs_config=True),
    Step("build", "Compile and stage",
         "Validate, compile the payload, and lay out the USB contents. "
         "Needs a Python with PyInstaller.",
         needs_config=True, needs_python=True),
    Step("qr", "QR poster",
         "Render a poster pointing at the landing page, for the QR vector.",
         needs_config=True),
    Step("serve", "Collect hits",
         "Run the collection server and the dashboard. Two tokens: one the "
         "payload reports with, one you read results with.",
         long_running=True),
    Step("report", "Read results",
         "Summarise what has come in, optionally to CSV."),
)

STEPS_BY_KEY = {step.key: step for step in STEPS}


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
    stage_config: bool = False
    console_payload: bool = False
    allow_placeholders: bool = False
    python_override: str = ""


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
    if step.key == "report" and not state.db.strip():
        out.append("Point at the hits database.")
    return out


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
        argv += ["serve", "--host", state.host.strip() or "127.0.0.1",
                 "--port", str(_port_of(state.port)),
                 "--token", state.ingest_token.strip()]
        if state.admin_token.strip():
            argv += ["--admin-token", state.admin_token.strip()]
        if state.db.strip():
            argv += ["--db", state.db.strip()]
        return argv
    if step.key == "report":
        argv += ["report", "--db", state.db.strip()]
        if state.csv_out.strip():
            argv += ["--csv", state.csv_out.strip()]
        return argv
    raise ValueError(f"unknown step: {step.key}")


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
        from tkinter import filedialog, scrolledtext, ttk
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
    root.geometry("980x720")
    root.minsize(820, 600)

    # --- shared: the config every config-bound step uses -------------------
    top = ttk.LabelFrame(root, text="Campaign config", padding=8)
    top.pack(fill="x", padx=10, pady=(10, 4))
    cfg_var = tk.StringVar()
    ttk.Entry(top, textvariable=cfg_var).pack(
        side="left", fill="x", expand=True, padx=(0, 8))

    def pick_config():
        chosen = filedialog.askopenfilename(
            title="Choose campaign.toml",
            filetypes=[("Campaign config", "*.toml"), ("All files", "*.*")])
        if chosen:
            cfg_var.set(chosen)

    ttk.Button(top, text="Browse...", command=pick_config).pack(side="left")

    # --- output, shared by every step --------------------------------------
    out_frame = ttk.LabelFrame(root, text="Output", padding=6)
    out_frame.pack(fill="both", expand=True, padx=10, pady=4, side="bottom")
    out = scrolledtext.ScrolledText(out_frame, height=14, wrap="none",
                                    state="disabled")
    out.pack(fill="both", expand=True)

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
    def pump(proc: subprocess.Popen, label: str) -> None:
        """Worker thread: never touches a widget, only the queue."""
        assert proc.stdout is not None
        for raw in proc.stdout:
            lines.put(raw.rstrip("\r\n"))
        code = proc.wait()
        running[0] = None
        lines.put(f"--- {label} finished, exit {code} ---")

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
                text=True, bufsize=1, cwd=str(Path.cwd()), **popen_kwargs())
        except OSError as exc:
            say(f"--- could not start it: {exc} ---")
            return
        running[0] = proc
        threading.Thread(target=pump, args=(proc, step.key),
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

    def tab_for(step: Step) -> ttk.Frame:
        frame = ttk.Frame(book, padding=12)
        book.add(frame, text=step.label)
        wrap = ttk.Label(frame, text=step.blurb, wraplength=820,
                         justify="left", foreground="#555")
        wrap.grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 10))
        return frame

    # new
    f = tab_for(STEPS_BY_KEY["new"])
    add_field(f, 1, "Campaign name", "name")
    ttk.Button(f, text="Create campaign",
               command=lambda: run_step(STEPS_BY_KEY["new"])).grid(
        row=2, column=1, sticky="w", pady=(10, 0))

    # validate
    f = tab_for(STEPS_BY_KEY["validate"])
    ttk.Button(f, text="Check the config above",
               command=lambda: run_step(STEPS_BY_KEY["validate"])).grid(
        row=1, column=1, sticky="w")

    # build
    f = tab_for(STEPS_BY_KEY["build"])
    add_field(f, 1, "Output directory", "out_dir", "build")
    add_flag(f, 2, "Payload shows a console window (debugging)",
             "console_payload")
    add_flag(f, 3, "Write the config onto the stick (--stage-config)",
             "stage_config")
    add_flag(f, 4, "Allow placeholders -- LAB ONLY, skips the "
                   "authorization check", "allow_placeholders")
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

    add_field(f, 7, "Use this Python instead (optional)", "python_override")
    ttk.Button(f, text="Find a Python", command=relocate_python).grid(
        row=8, column=1, sticky="w", pady=(4, 0))

    # qr
    f = tab_for(STEPS_BY_KEY["qr"])
    add_field(f, 1, "Collector base URL", "qr_base_url")
    add_field(f, 2, "Campaign id", "qr_campaign")
    add_field(f, 3, "Poster file", "qr_out", "poster.png")
    ttk.Button(f, text="Render poster",
               command=lambda: run_step(STEPS_BY_KEY["qr"])).grid(
        row=4, column=1, sticky="w", pady=(10, 0))

    # serve
    f = tab_for(STEPS_BY_KEY["serve"])
    add_field(f, 1, "Bind host", "host", "127.0.0.1")
    add_field(f, 2, "Port", "port", "8080", width=10)
    add_field(f, 3, "Ingest token (ships on every stick)", "ingest_token",
              secret=True)
    add_field(f, 4, "Dashboard token (reads results -- must differ)",
              "admin_token", secret=True)
    add_field(f, 5, "Hits database", "db", "hits.db")
    ttk.Label(f, text="The ingest token is baked into the payload and can be "
                      "recovered from any stick, so it must never be the one "
                      "that reads results. Leave the dashboard token empty "
                      "and the server generates one and prints it here.",
              wraplength=820, justify="left", foreground="#555").grid(
        row=6, column=0, columnspan=2, sticky="w", pady=(8, 0))
    btns = ttk.Frame(f)
    btns.grid(row=7, column=1, sticky="w", pady=(10, 0))
    ttk.Button(btns, text="Start collecting",
               command=lambda: run_step(STEPS_BY_KEY["serve"])).pack(
        side="left", padx=(0, 8))
    ttk.Button(btns, text="Stop", command=stop_running).pack(side="left")

    # report
    f = tab_for(STEPS_BY_KEY["report"])
    add_field(f, 1, "Hits database", "db_report", "hits.db")
    add_field(f, 2, "Also write CSV (optional)", "csv_out")
    ttk.Button(f, text="Summarise",
               command=lambda: run_step(STEPS_BY_KEY["report"])).grid(
        row=3, column=1, sticky="w", pady=(10, 0))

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
        # `report` keeps its own database box so the two tabs cannot silently
        # disagree about which file is meant.
        page = book.tab(book.select(), "text")
        state.db = (fields["db_report"].get() if page == "Read results"
                    else fields["db"].get())
        state.stage_config = flags["stage_config"].get()
        state.console_payload = flags["console_payload"].get()
        state.allow_placeholders = flags["allow_placeholders"].get()

    say("ColdLight campaign console.")
    say("Every step runs the CLI as a child process and prints the exact "
        "command first, with tokens masked.")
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
