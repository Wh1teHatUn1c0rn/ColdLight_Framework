# The console

[← back to README](../README.md)  ·  [docs index](README.md)

A window, for the work that is a sequence rather than a single command -- and how it becomes a standalone executable.

---

A window, for the work that is a sequence rather than a single command:

```bash
python coldlight.py gui          # from a checkout
coldlight-gui                    # after pip install
```

Eight tabs. Six are the campaign in order — create, check, compile and
stage, QR poster, collect hits, read results — and two are the assessment
side:

| tab | what is on it |
| --- | --- |
| **Exposure** | `mail audit` for email-spoofing posture, and the authorization scope file: write a template, validate it, ask it about a URL |
| **Known problems** | `scan deps` for what to upgrade (it reports the fixed versions), `scan code` for insecure patterns and leaked secrets, **one report** assembling both, then one CVE by id, a keyword search of NVD, and the CISA exploited-in-the-wild catalogue |

Everything on both new tabs is read-only: public DNS, a published policy
file, and lookups against OSV.dev, NVD and CISA. Nothing is probed, and no
exploit code is fetched or run.

### Where the findings go

One **reports folder**, set once in the window's top bar, because both tabs
write into it. Each scan drops its findings there under a predictable name —
`deps.json`, `code.json`, `mail.json` — and the window prints the **absolute
path** of the file once it exists:

```
--- deps finished, exit 1 ---
    report written: C:\projects\site\reports\deps.json
```

*One report* then assembles the findings files in that folder into a single
HTML, Markdown or JSON document. It names only the files that are actually
there, so a scan you have not run yet is a missing section rather than a
crash. The HTML carries each finding's severity, its CWE, **and the file path
it was found in** — which is the thing you want when the question is "where
is this".

It also carries reports this window cannot produce itself. The reports
folder is the handover point between the window and the command line, so a
findings file you leave there is read whether or not a button here wrote it:

| file in the reports folder | written by |
| --- | --- |
| `deps.json`, `vuln.json` | `scan deps`, `scan sbom` |
| `code.json` | `scan code` |
| `web.json` | `web audit` |
| `mail.json` | `mail audit` |
| `ai.json` | `scan ai` |
| `webscan.json` | `webscan` |
| `webimport.json` | `web import` |
| `probe.json` | `probe` |
| `history.json` | `scan history` |
| `ioc.json` | `scan ioc` |

Only those names, so an unrelated `.json` left in the folder is not read as
findings. Six of the ten were understood by `engagement` and not by this
window, which meant the window could find such a file and assemble the
report without it -- carrying neither those findings nor any note that the
area had gone unexamined. Both directions are now asserted against the
command-line parser itself, because the previous attempt at this was a
comment, and the comment is what went out of date.

Lookups — one CVE, a product search, the KEV catalogue — deliberately write
nothing. They answer a question about the world, not about your system, so
folding them into an assessment report would overstate what was examined.

**ATT&CK is not in this.** `detect map` maps what the awareness *exercise*
does to ATT&CK techniques; it says nothing about a scanned host. Vulnerability
findings come from OSV.dev, NVD and CISA KEV. Wiring one into the other would
imply a mapping that does not exist.

Each tab runs the CLI as a child process and **prints the exact command
first**, so the window is a way into the tool rather than a layer over it.

The command carries no secrets to hide. The collector's ingest and dashboard
tokens go to it through `COLDLIGHT_TOKEN` and `COLDLIGHT_ADMIN_TOKEN`, which
`coldlight serve` has always read, because a token in `--token` is readable by
every local account for as long as the server runs -- `wmic process get
CommandLine` on Windows, `ps -ef` elsewhere. The echo used to mask them
instead, which hid them from a screenshot and from nothing else.

### Written for somebody who has not read any of this

The window is the one place in the project that has to work for a reader who
is not going to learn the vocabulary first — a manager watching over a
shoulder, or whoever has to run the test next quarter. So every step carries
three separate pieces of text:

| | answers |
| --- | --- |
| the button | what it does |
| the paragraph under it | what happens, and why it matters |
| **Where to get this** | where the values in the boxes come from |

That third one exists because of a real gap: nothing in the window said where
an *ingest token* comes from, and the answer lived only in a comment inside
`campaign.toml`. It now sits under the boxes that ask for it, calls the two
secrets a **reporting password** and a **viewing password**, says which one
ends up on every USB stick, and gives the command that generates one.

The campaign tabs are numbered `1.` to `6.` because they are a sequence, and
a reader should be able to tell what comes next without being told. Labels
carry no flags and no filenames — `--stage-config` is documentation for
somebody who already knows, so the explanation goes in the guide where there
is room for a sentence. Tests hold all of that: a guide that empties, a flag
that creeps back into a label, or a blurb that shrinks to restating its own
button all fail the build.

Three of the refusals are there because the tool invites the mistake:

- **a URL pasted into the domain box.** `mail audit` wants `example.com`, and
  the obvious thing to paste is what the browser shows. The refusal extracts
  the bare domain so it can be copied straight back in.
- **writing a scope template over an existing file.** A scope file is the
  record of who authorized what and when, so this refuses and names the file
  rather than hiding behind a confirmation dialog.
- **a CVE id that is not one.** A typo reaches NVD as a miss, and "not found"
  reads like "not vulnerable" — the wrong thing for a security tool to
  imply.

**It wraps the CLI; it does not reimplement it.** Every step shells out to
the same entry point a terminal would call, which is what keeps the
authorization gate, the placeholder refusal and the validation messages in
one place. A console with its own copy of those rules would be a second copy
to keep in step, and the copy that drifts is the one that lets something
through. `--allow-placeholders` is a labelled checkbox that says it skips the
authorization check and is for a lab — never a default, and there is a test
and a mutation probe holding that.

A step that cannot run yet says why, in a sentence naming what to supply. A
greyed-out button with no reason is indistinguishable from a broken one.

### Making it an executable

```bash
python build_gui.py --verify     # dist/coldlight-gui.exe, then prove it works
```

One file, no Python needed on the operator's machine — with one exception,
and it is worth understanding rather than working around.

`coldlight build` compiles the payload by invoking
`[sys.executable, "-m", "PyInstaller", ...]`. Inside a frozen exe
`sys.executable` **is the exe**, so that line would relaunch the console
instead of compiling anything. So the console does two different things:

| step | how a frozen console runs it |
| --- | --- |
| everything except `build` | re-invokes itself with `--cli`, which runs the bundled CLI in a child process |
| `build` | runs the embedded single-file bundle under a real interpreter it locates at run time |

The interpreter is **verified, not trusted**: a candidate has to print two
markers before it is believed, because `python` on PATH can be a shim that
prints an install advert and exits 0, and exit status is not identity. The
`py` launcher is preferred over PATH — it resolves through the registry to an
installation Windows itself recorded — and whichever one is chosen is named
in the window, because an operator about to compile an executable should be
able to see what is going to compile it. The console is also checked for by
identity and never chosen to build with itself.

"No Python at all" and "a Python without PyInstaller" are reported as
different things, because they have different fixes and conflating them sends
the operator to the wrong one. `COLDLIGHT_PYTHON`, or the box on the Build
tab, overrides the search.

`--verify` is not decoration. A windowed build has no console, and a windowed
Python on Windows can come up with `sys.stdout` set to None — which would
break every step while the exe still launched and looked fine, since the
console reads each child's output through a pipe. So `--verify` runs the
frozen exe with `--cli --version` through a pipe and fails if nothing comes
back. It does, on PyInstaller 6.22: 3/3 checks pass.


