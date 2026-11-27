# Installing ColdLight

[← back to README](../README.md)  ·  [docs index](README.md)

What `pip install` gives you, what the stdlib-only guarantee actually covers, and the two commands that need a checkout.

---

```bash
pip install .                 # the assessment commands; no dependencies at all
pip install ".[dev]"          # + pytest, pyyaml (to run the test suite)
pip install ".[build,qr]"     # + PyInstaller and qrcode, for campaign building
coldlight --version
```

**The runtime is stdlib-only.** `scan`, `mail`, `detect`, `vex`, `engagement`,
`cve`, `vulns`, `kev`, `report` and `purge` all run on a bare Python 3.11+
(3.11 is the floor because of `tomllib`). Verified by installing the wheel into
an empty virtualenv — `pip list` shows only `pip` and `coldlight` — and running
those commands from it. Extras are needed for exactly two commands: `build`
(PyInstaller) and `qr` (qrcode); both say so clearly rather than failing with a
traceback. `gui` needs neither: tkinter ships with CPython on Windows and
macOS, and on the Linux distributions that package it separately the console
says which package to install instead of raising `No module named _tkinter`.

### One caveat: run `new` and `build` from a checkout

ColdLight ships as flat modules rather than a package, so an installed wheel does
not carry `campaign.toml` or `awareness_message.html` beside them. Those two
commands need the templates, so run them from a clone:

```bash
git clone <repo> && cd coldlight
python coldlight.py new october-drop
python coldlight.py build campaigns/october-drop/campaign.toml
```

Rather than silently writing an empty config, `new` refuses and explains, and
`build` warns if the training page template is missing. Everything else works
identically installed or from a checkout.

*(The tidier fix is restructuring into a `coldlight/` package with the templates
as package data. It is deliberately not done yet: it would rewrite every import
**and** the PyInstaller `--paths` plumbing that lets the frozen payload import
`coldlight_config`, and a frozen exe cannot be covered by the test suite — so the
failure mode is a silent runtime break in the built payload. Not worth it for
tidiness.)*

