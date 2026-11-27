# Purple team: did anyone notice?

[← back to README](../README.md)  ·  [docs index](README.md)

The awareness test tells you how many people ran the file. This tells you whether anyone would have caught it.

---

The awareness test tells you how many people ran the file. This tells you
whether anyone would have **caught** it. Those are different findings, and the
second is usually the more actionable: *"31% ran it and nothing alerted"* is a
very different report from *"31% ran it and we caught every one."*

```bash
python coldlight.py detect map                              # what this exercises, per ATT&CK
python coldlight.py detect rules --out sigma/ --config campaign.toml
python coldlight.py detect navigator --out attack_layer.json
python coldlight.py detect checklist --config campaign.toml --out checklist.md
python coldlight.py detect predict --json predictions.json   # BEFORE the exercise
python coldlight.py detect validate --db hits.db --out worksheet.md \
                                    --json detection.json
python coldlight.py detect outcomes detection.json --db hits.db \
        --predictions predictions.json --no-worse-than last-quarter.json
python coldlight.py detect navigator --out measured.json --outcomes detection.json
```

Once outcomes are recorded, `detect outcomes` reports what they support and
nothing more:

| | |
|---|---|
| **Predicted vs measured** | What the blue team said it would catch, against what it did. Classified per hit, not averaged. A sheet dated after the hits is called out. |
| **Detection decay** | `--no-worse-than` fails when a vector detects less than it did last time. Shares, never counts, so a bigger exercise is not a regression. |
| **Inert rules** | Which rules *we shipped* need telemetry that is off by default — and which are demonstrably inert because a whole vector came back blind. |
| **Negative control** | Whether silence means a detection gap at all. A vector that can be opened off the corporate network has no control, and says so. |
| **Time to alert** | Measured, over the hits that alerted **and** recorded a time. Never over all hits. |
| **Unfired rules** | For a logged-but-not-alerted hit, the rule already written that would have caught it — excluding any that cannot fire. |
| **Shift coverage** | Whether the gap is a rota rather than a rule. Only when both buckets clear the sample floor. |

A rate is withheld below five answered hits, in every one of those rows.
Three of four is 75% and means almost nothing, and a rate is the figure most
likely to be quoted without its *n*.

### What it maps to

| Technique | Vector | What ColdLight actually does |
|-----------|--------|---------------------------|
| **T1091** Replication Through Removable Media | USB | A binary is carried in on removable media and run. *No* self-copying, *no* autorun abuse. |
| **T1204.002** User Execution: Malicious File | USB | The user is socially engineered into double-clicking an unsigned exe. |
| **T1566.002** Phishing: Spearphishing Link | link, QR | A tracked link records the click. No form, no credential prompt. |
| **T1071.001** Application Layer Protocol: Web Protocols | USB | One authenticated HTTPS POST home — looks like beaconing to a sensor. One-way: no tasking. |

`detect map` prints the full mapping with, for each vector, the telemetry to
check and the known gaps. It's explicit that ColdLight covers only the **entry**
behaviour — but that's the point: the behavioural indicator (unsigned binary
from removable media, then egress) is identical whether the payload is benign
or not, which is exactly what makes it usable for detection engineering.

### Sigma rules

`detect rules` writes rules you can convert with `sigma convert -t <backend>`:

- Executable launched from removable media by the shell (T1091 + T1204.002)
- Outbound connection from a binary on removable media (T1091 + T1071.001) —
  execution *plus* egress is much higher fidelity than either alone
- Removable device arrival (Security 6416; DriverFrameworks 2003/2100/2102)

With `--config`, it also emits **campaign-pinned** rules: your exact lure
filename and collector host, so the blue team can hunt this specific engagement
and separate test activity from real activity.

### Closing the loop

`detect validate` is the part that makes this worth doing. ColdLight already knows
which host, which user and which second each run happened — precisely the pivot
a defender needs. It emits a per-hit worksheet with a ±5-minute SIEM search
window and vector-specific things to look for, and asks for one of three
outcomes per hit — and `--json` writes those same hits as a sheet to record
the answers in, which `detect outcomes` and the assurance ledger both read:

| Outcome | Meaning | Action |
|---------|---------|--------|
| **Alerted** | An analyst was notified | Confirm it reached a human, and how fast |
| **Logged, not alerted** | Telemetry exists, no rule fired | Highest-value gap — write/tune the rule |
| **No telemetry** | Nothing recorded it | Fix *collection* before detection |

> Run `detect checklist` **before** the campaign. Several of the most useful
> USB log sources (removable-storage auditing, DriverFrameworks-UserMode) are
> **off by default** — if you don't enable them first, the test will look like a
> detection failure when it's really a logging gap.

For technique depth beyond the entry behaviour, drive the same technique IDs
with **Atomic Red Team**; ColdLight covers delivery and user execution only.

