# The awareness campaign

[← back to README](../README.md)  ·  [docs index](README.md)

A USB-drop, link or QR campaign that measures how many people run a file from an unknown stick or click an unknown link -- and teaches them in the moment.

---

## Quick start

```bash
# 1. (optional) scaffold a fresh campaign config
python coldlight.py new october-drop        # -> campaigns/october-drop/campaign.toml

# 2. edit campaign.toml — set engagement_id, authorization_reference, sponsor, lure

# 3. check it
python coldlight.py validate campaign.toml

# 4. build: validates, compiles the exe, and stages the USB — one command
python coldlight.py build campaign.toml
```

`build` produces:
- `dist/coldlight_awareness.exe` — the payload, with your campaign **baked in**.
- `USB_stage/` — copy the **contents** onto each stick: the exe (renamed to your
  lure), `autorun.inf`, the rendered training page, and a "found this USB" note.

### Useful build flags

| Flag | Effect |
|------|--------|
| `--console` | Keep a console window (handy while testing; omit for deployment). |
| `--icon path.ico` | Give the exe a believable icon. |
| `--output DIR` | Where to put `dist/` and `USB_stage/` (default: current dir). |
| `--allow-placeholders` | Build even with `CHANGE-ME` values (lab/testing only). |
| `--stage-config` | Also drop an editable `campaign.json` on the USB (overrides the baked config without a rebuild; breaks the lure's cover, so off by default). |

## How config flows

You edit **`campaign.toml`** → `build` validates it, bakes a JSON copy **inside**
the exe, and renders the training page. At runtime the payload resolves config in
this order:

1. `campaign.json` next to the exe (if you used `--stage-config`) — tweak without rebuilding,
2. the **baked** copy inside the exe,
3. safe built-in defaults.

Nothing is hardcoded anymore; one `campaign.toml` is the single source of truth.

## Authorization

`validate` / `build` **block** on placeholder values: `engagement_id` and
`authorization_reference` must be real before a production build. Keep them honest
— they're shown to the person and make the test auditable. Only test people and
machines you're explicitly authorized to, under a signed RoE.

## Reality check: autorun is dead

`autorun.inf` will **not** auto-execute. Microsoft disabled AutoRun for USB /
removable drives in 2011 (Windows 7+). It's included only as a label. A modern
USB-drop test succeeds through social engineering — a believable lure filename
and icon the person chooses to open.

## Requirements / build notes

- Python 3.11+ (uses stdlib `tomllib`); `pip install -r requirements-dev.txt` for
  `build` (PyInstaller) and the test suite (pytest).
- **Code-sign the exe** with your org's cert before deploying — unsigned, it trips
  SmartScreen/AV, which confounds "did the person run it" with "did AV catch it"
  (signing for trust, not evasion):
  ```bash
  python coldlight.py sign dist\coldlight_awareness.exe --thumbprint <SHA1>   # cert in store
  # or a PFX, password from an env var (never on the command line):
  set COLDLIGHT_PFX_PASS=...  &  python coldlight.py sign dist\coldlight_awareness.exe --pfx c.pfx --password-env COLDLIGHT_PFX_PASS
  ```
  Add `--dry-run` to preview the exact `signtool` command. Needs `signtool.exe`
  from the Windows SDK (auto-located, or pass `--signtool`).

## Delivery vectors

The USB drop is the default, but the same collector + training back a second,
link-based vector:

- **Click-tracking landing page** (`GET /land?c=<campaign>&t=<tag>`): put the link
  in a simulated phishing email or on a flyer. Visiting it records an awareness
  "click" (vector `link`, de-duped per visitor via a cookie) and shows the training
  page. It **never asks for credentials** — no form, no password field.
- **QR-code drop**: a printable poster whose QR points at that landing URL.

```bash
python coldlight.py qr --base-url https://host:8000/land --campaign <id> --tag lobby-poster --out poster.svg
```

Hits from every vector land in the same DB; `report` and the dashboard break them
down **by vector** (and keep excluded/safe-listed hits separate).

## Collect results

Each run appends a JSON line to `coldlight_awareness_hits.jsonl` (on the USB and in
`%TEMP%`) and, if a collector is configured, POSTs the same record home. Two ways
to turn that into numbers:

**Offline — from collected USB sticks (no server):**
```bash
python coldlight.py report --ingest D:\coldlight_awareness_hits.jsonl E:\...jsonl --csv report.csv
```
De-dupes by run id into `hits.db`, prints a summary (totals, unique hosts/users,
per-engagement, runs-by-day), and optionally exports a CSV for leadership.

**Live — central collector + dashboard:**
```bash
# the INGEST token: goes in campaign.toml ([collector] url + token), then rebuild
python -c "import secrets; print(secrets.token_urlsafe(24))" > ingest.token
python coldlight.py serve --token-file ingest.token   # http://127.0.0.1:8000/
```

**Two tokens, because they are trusted by different people.** The ingest token
is baked into the payload, and `build --stage-config` writes it onto the stick
in cleartext — so it belongs to anyone who picks one up. Treat it as public the
moment a campaign starts. The dashboard token never leaves you:

| | |
|---|---|
| `--token` / `--token-file` | **Ingest.** Authenticates `POST /awareness/hit`. Ships inside the payload. |
| `--admin-token` / `--admin-token-file` | **Dashboard.** Authenticates `GET /api/stats`. Generated and printed once if you omit it. |

`serve` refuses to start if the two match, and refuses a token under 16
characters (`--allow-weak-token` for a lab). Prefer the `--*-file` forms or
`COLDLIGHT_TOKEN` / `COLDLIGHT_ADMIN_TOKEN`: a token on the command line is
readable with `ps` by every local user on the box.

Rate limiting, a body-size cap, a ceiling on concurrent connections, and a
nonce-based CSP on every response. Auth failures and every 4xx/5xx are logged
(`--access-log` for the rest), and the run prints its counters on exit, so a
quiet run and a probed one do not look alike afterwards.

It binds to `127.0.0.1` by default. **The link and QR vectors need `/land`
reachable by targets**, so those campaigns do expose it — terminate TLS in
front of it, and add `--trust-forwarded-for` so rate limiting keys on the
client rather than on your proxy (without it, every client shares one bucket
and one chatty target can starve collection). Only pass it with a proxy you
control: otherwise a client can pick its own bucket by inventing a header.

The dashboard asks for the dashboard token and shows live tiles, a
runs-by-day chart, and a per-engagement table. It builds its DOM with
`textContent` throughout — `/land` accepts a record from anyone who can load a
URL, so none of the data it renders is the operator's to trust.

Labels in the landing-page URL (`?c=` and `?t=`) are restricted to
`[A-Za-z0-9._:-]`, up to 64 characters. One that fails is recorded as
`(invalid)` and counted, **not dropped**: the click happened, and
under-reporting a real click is worse than losing its label.

Recorded per hit: engagement id, run id, UTC timestamp, hostname, username, OS,
and the path it ran from. Nothing more — keep it that way, and purge it when the
campaign closes.

## Opt-out safe-list & data retention

**Safe-list (opt-out / sensitive identities)** — exclude people who opted out,
executives, or service accounts. Case-insensitive globs, `host:` / `user:` scoped
or bare (matches either):

- *Payload-side* (`[safelist] patterns` in `campaign.toml`): a matching host/user
  makes the payload **suppress itself** — no log, no beacon, no message. These
  patterns are baked onto the USB, so prefer role/prefix patterns over full names.
- *Collector-side* (`serve --safelist file.txt`, one pattern per line): matching
  hits are stored flagged **excluded** and left out of the headline stats. Kept on
  your server, not the USB — the privacy-preferred option.

**Data retention** — purge PII when the campaign closes. `purge` is a **dry-run by
default**; nothing is deleted without `--yes`.

```bash
python coldlight.py purge --db hits.db --older-than 30         # dry-run count
python coldlight.py purge --db hits.db --older-than 30 --yes   # actually delete
python coldlight.py purge --db hits.db --engagement OLD-ID --yes
python coldlight.py serve --token <t> --retention-days 30      # auto-purge while serving
```


## Self-test

```bash
python coldlight_awareness.py --dry-run     # prints the record + config source, no side effects
python coldlight.py validate campaign.toml  # config check
```

