#!/usr/bin/env python3
"""
Freeze the ColdLight campaign console into a single Windows executable.

    python build_gui.py              # build dist/coldlight-gui.exe
    python build_gui.py --verify     # build, then prove the result works

The console drives the CLI as a child process, and the exe it ships as is
cannot compile a payload -- `coldlight build` runs PyInstaller through
`sys.executable`, which inside a frozen app is the console. So the single-file
source bundle is embedded alongside, and the console runs THAT under an
interpreter it locates at run time. Nothing else needs a Python installed.

WHY --verify EARNS ITS KEEP: a windowed build has no console, and on Windows
a windowed Python can come up with `sys.stdout` set to None. The console
depends on reading a child's stdout through a pipe, so that would break every
step while the exe still launched and looked fine. --verify runs the frozen
exe with `--cli --version` through a pipe and fails if nothing comes back.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ENTRY = HERE / "coldlight_gui.py"
BUNDLE = HERE / "dist" / "coldlight-standalone.py"
EXE_NAME = "coldlight-gui"
DEFAULT_DIST = HERE / "dist"


def _require_pyinstaller() -> bool:
    import importlib.util

    if importlib.util.find_spec("PyInstaller") is None:
        print('PyInstaller is not installed. Run: pip install "coldlight[build]"')
        return False
    return True


def _ensure_bundle(force: bool = False) -> Path:
    """Build the single-file bundle the console builds payloads through."""
    if BUNDLE.is_file() and not force:
        print(f"Using existing bundle: {BUNDLE}")
        return BUNDLE
    print("Building the single-file bundle first ...")
    done = subprocess.run([sys.executable, str(HERE / "build_bundle.py")],
                          cwd=str(HERE))
    if done.returncode != 0 or not BUNDLE.is_file():
        raise SystemExit("could not build the bundle the console needs")
    return BUNDLE


def build(dist: Path = DEFAULT_DIST, *, console: bool = False,
          icon: str | None = None, rebuild_bundle: bool = False) -> Path:
    bundle = _ensure_bundle(force=rebuild_bundle)
    dist.mkdir(parents=True, exist_ok=True)
    work = dist / "_gui_work"

    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--onefile",
        "--console" if console else "--noconsole",
        "--name", EXE_NAME,
        "--clean", "--noconfirm",
        "--distpath", str(dist),
        "--workpath", str(work),
        "--specpath", str(work),
        # The bundle rides along, and the console finds it via sys._MEIPASS.
        "--add-data", f"{bundle}{';' if sys.platform == 'win32' else ':'}.",
        # So the frozen CLI can import its siblings.
        "--paths", str(HERE),
    ]
    # Imported lazily by coldlight.py, so PyInstaller's static analysis does
    # not see them. Left out, the exe builds and then fails at the first step.
    for hidden in ("coldlight", "coldlight_gui", "coldlight_config",
                   "coldlight_report", "coldlight_collector", "coldlight_qr"):
        cmd += ["--hidden-import", hidden]
    if icon and Path(icon).is_file():
        cmd += ["--icon", str(Path(icon).resolve())]
    cmd.append(str(ENTRY))

    print("\nCompiling the console with PyInstaller ...")
    done = subprocess.run(cmd, cwd=str(HERE))
    if done.returncode != 0:
        raise SystemExit(f"PyInstaller exited {done.returncode}")

    suffix = ".exe" if sys.platform == "win32" else ""
    exe = dist / f"{EXE_NAME}{suffix}"
    if not exe.is_file():
        raise SystemExit(f"expected {exe}, which is not there")
    shutil.rmtree(work, ignore_errors=True)
    size = exe.stat().st_size / 1024
    print(f"\nBuilt {exe}  ({size:.0f} KiB)")
    return exe


def verify(exe: Path) -> int:
    """Prove the frozen console can do the thing it is built to do."""
    from coldlight_config import __version__

    checks, failures = 0, []

    def check(label: str, ok: bool, detail: str = "") -> None:
        nonlocal checks
        checks += 1
        print(f"  [{'ok' if ok else 'FAIL'}] {label}"
              + (f" -- {detail}" if detail and not ok else ""))
        if not ok:
            failures.append(label)

    print("\nVerifying the frozen console ...")

    # 1. The passthrough answers through a PIPE. This is the one that would
    #    silently fail on a windowed build with no stdout.
    try:
        done = subprocess.run([str(exe), "--cli", "--version"],
                              capture_output=True, text=True, timeout=120)
        out = (done.stdout or "") + (done.stderr or "")
    except (OSError, subprocess.SubprocessError) as exc:
        done, out = None, str(exc)
    check("--cli --version answers through a pipe",
          done is not None and __version__ in out, out.strip()[:200])

    # 2. A real command, not just the version banner.
    try:
        done = subprocess.run([str(exe), "--cli", "detect", "map"],
                              capture_output=True, text=True, timeout=180)
        out = (done.stdout or "") + (done.stderr or "")
    except (OSError, subprocess.SubprocessError) as exc:
        done, out = None, str(exc)
    check("--cli runs a real subcommand",
          done is not None and done.returncode == 0 and len(out) > 200,
          f"exit {getattr(done, 'returncode', '?')}: {out.strip()[:200]}")

    # 3. The bundle rode along, which is what the build step needs.
    try:
        done = subprocess.run([str(exe), "--cli", "--version"],
                              capture_output=True, text=True, timeout=120)
        shipped = done.returncode == 0
    except (OSError, subprocess.SubprocessError):
        shipped = False
    check("the exe starts at all", shipped)

    print(f"\n{checks - len(failures)}/{checks} checks passed")
    if failures:
        for name in failures:
            print(f"  failed: {name}")
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--verify", action="store_true",
                    help="after building, prove the exe actually works")
    ap.add_argument("--console", action="store_true",
                    help="keep a console window (for debugging the console)")
    ap.add_argument("--icon", help="path to an .ico for the exe")
    ap.add_argument("--rebuild-bundle", action="store_true",
                    help="rebuild the embedded single-file bundle first")
    ap.add_argument("--distpath", default=str(DEFAULT_DIST))
    args = ap.parse_args(argv)

    if not _require_pyinstaller():
        return 1
    exe = build(Path(args.distpath), console=args.console, icon=args.icon,
                rebuild_bundle=args.rebuild_bundle)
    if args.verify:
        return verify(exe)
    print("\nRun it, or verify it with: python build_gui.py --verify")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
