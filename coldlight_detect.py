#!/usr/bin/env python3
"""
ColdLight purple-team layer: map what ColdLight exercises to MITRE ATT&CK, emit the
telemetry a defender should see, and ship Sigma rules so the blue team can
prove they would have detected it.

The point: an awareness test tells you how many people ran the file. This tells
you whether anyone would have *noticed*. Those are different findings, and the
second one is usually the more actionable.

Honest scoping: ColdLight exercises the delivery and user-execution portion of
these techniques with a benign payload. It does not exercise post-exploitation,
so a detection that catches ColdLight proves coverage of the *entry* behaviour
only. That is still worth proving -- the behavioural indicator (an unsigned
binary launched from removable media, then making an outbound request) is
identical whether the payload is benign or not. That shared indicator is
exactly what makes this useful for detection engineering.

Stdlib only. Read-only: generates documents, changes nothing on any host.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Sigma rule metadata. Pinned so regenerating rules doesn't churn their
# identity -- Sigma consumers key on `id`.
RULE_DATE = "2026-11-17"
RULE_AUTHOR = "ColdLight"
ATTACK_VERSION = "16"


# ---------------------------------------------------------------------------
# ATT&CK techniques ColdLight actually exercises
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Technique:
    technique_id: str
    name: str
    tactics: tuple[str, ...]
    exercised: str          # what ColdLight genuinely does for this technique
    not_exercised: str = ""  # what it deliberately does not

    @property
    def url(self) -> str:
        path = self.technique_id.replace(".", "/")
        return f"https://attack.mitre.org/techniques/{path}/"

    @property
    def tag(self) -> str:
        """Sigma tag form, e.g. attack.t1204.002"""
        return f"attack.{self.technique_id.lower()}"


TECHNIQUES: dict[str, Technique] = {
    "T1091": Technique(
        "T1091", "Replication Through Removable Media",
        ("Initial Access", "Lateral Movement"),
        exercised="A binary is placed on removable media and carried into the "
                  "environment, where a user mounts it and runs it.",
        not_exercised="No self-copying onto other drives, no autorun abuse "
                      "(AutoRun has been off for removable media since 2011).",
    ),
    "T1204.002": Technique(
        "T1204.002", "User Execution: Malicious File",
        ("Execution",),
        exercised="A user is socially engineered by filename and icon into "
                  "double-clicking an unsigned executable.",
        not_exercised="The file does nothing but log the run and show a "
                      "training message.",
    ),
    "T1566.002": Technique(
        "T1566.002", "Phishing: Spearphishing Link",
        ("Initial Access",),
        exercised="A link (in a simulated mail, a flyer, or a QR code) leads to "
                  "a tracked landing page that records the click.",
        not_exercised="The landing page has no form and never requests "
                      "credentials -- there is nothing to harvest.",
    ),
    "T1071.001": Technique(
        "T1071.001", "Application Layer Protocol: Web Protocols",
        ("Command and Control",),
        exercised="The payload makes a single authenticated HTTPS POST to the "
                  "collector, which looks like beaconing to a network sensor.",
        not_exercised="One-way reporting only: no tasking, no command channel, "
                      "no retry/jitter loop, no response parsing.",
    ),
}


# ---------------------------------------------------------------------------
# Telemetry: where the evidence lives
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class DataSource:
    platform: str     # windows | network | mobile
    source: str
    detail: str
    default_on: bool = True


@dataclass
class VectorCoverage:
    vector: str                     # matches the `vector` column in hits.db
    label: str
    technique_ids: tuple[str, ...]
    telemetry: tuple[DataSource, ...]
    gaps: tuple[str, ...] = ()
    # The one source that MUST see a hit on this vector, on a managed host,
    # with default settings. Its job is to tell a detection gap from an
    # instrumentation failure: if even this saw nothing, the exercise proves
    # nothing about detection. Empty where no such source exists -- a link
    # or a QR code can be opened on a personal device over cellular, where
    # silence is the expected result and not a finding.
    control: str = ""

    @property
    def techniques(self) -> list[Technique]:
        return [TECHNIQUES[t] for t in self.technique_ids]


VECTORS: dict[str, VectorCoverage] = {
    "usb": VectorCoverage(
        vector="usb",
        label="USB drop (found-drive)",
        technique_ids=("T1091", "T1204.002", "T1071.001"),
        # The payload runs ON a managed host, so process creation is
        # unmissable there: the source below is on by default and the
        # telemetry list calls it "the strongest single signal".
        control="Sysmon EID 1 (ProcessCreate)",
        telemetry=(
            DataSource("windows", "Sysmon EID 1 (ProcessCreate)",
                       "Image path on a non-system drive letter; parent is "
                       "explorer.exe; binary unsigned. This is the strongest "
                       "single signal."),
            DataSource("windows", "Sysmon EID 3 (NetworkConnect)",
                       "Outbound connection whose initiating image lives on "
                       "removable media -- execution plus egress in one chain."),
            DataSource("windows", "Sysmon EID 11 (FileCreate)",
                       "The payload writes coldlight_awareness_hits.jsonl to the "
                       "drive and %TEMP%."),
            DataSource("windows", "Security 6416 (new external device)",
                       "Device arrival. Noisy -- baseline before alerting."),
            DataSource("windows", "Security 4663 (removable storage access)",
                       "Requires Audit Object Access > Removable Storage.",
                       default_on=False),
            DataSource("windows",
                       "Microsoft-Windows-Partition/Diagnostic EID 1058",
                       "Disk serial, VID/PID and model of the inserted device. "
                       "On by default -- excellent for attributing which "
                       "physical stick was used."),
            DataSource("windows",
                       "Microsoft-Windows-DriverFrameworks-UserMode EID "
                       "2003/2100/2102",
                       "Device arrival/removal timing.", default_on=False),
            DataSource("windows", "Registry: USBSTOR / MountedDevices / "
                                  "MountPoints2",
                       "Forensic record of every device ever attached."),
            DataSource("network", "Proxy / firewall / DNS",
                       "The collector beacon: resolution of and connection to "
                       "the collector host."),
        ),
        gaps=(
            "DriverFrameworks-UserMode and removable-storage auditing are both "
            "OFF by default. If you rely on them, enable them first or the test "
            "will look like a detection failure when it is a logging gap.",
            "If the host has no EDR/Sysmon, process creation from removable "
            "media is invisible -- Security 4688 without command line and "
            "without image-path context is rarely enough.",
        ),
    ),
    "link": VectorCoverage(
        vector="link",
        label="Tracked link (simulated phish)",
        technique_ids=("T1566.002",),
        telemetry=(
            DataSource("network", "Web proxy / secure web gateway",
                       "GET of the landing URL, with the user and source host."),
            DataSource("network", "DNS resolver logs",
                       "Resolution of the collector hostname."),
            DataSource("network", "Email gateway click-tracking",
                       "If the link was delivered by mail.", default_on=False),
            DataSource("windows", "Browser history / Sysmon EID 22 (DNSQuery)",
                       "Host-side confirmation of who visited."),
        ),
        gaps=(
            "A click from a personal or off-VPN device produces no corporate "
            "telemetry. Compare click counts against proxy hits -- the "
            "difference is your blind spot, and it is usually non-zero.",
        ),
    ),
    "qr": VectorCoverage(
        vector="qr",
        label="QR code (quishing)",
        technique_ids=("T1566.002",),
        telemetry=(
            DataSource("network", "Corporate wifi DNS / proxy",
                       "Only if the phone is on the corporate network."),
            DataSource("mobile", "MDM / mobile threat defence browsing logs",
                       "Only on managed devices.", default_on=False),
        ),
        gaps=(
            "This is the big one: QR codes are usually scanned on a personal "
            "phone over cellular, which generates NO corporate telemetry at "
            "all. Expect near-zero detection and treat that as the finding -- "
            "the control for quishing is awareness and mail/link filtering, "
            "not endpoint or network detection.",
        ),
    ),
}


# ---------------------------------------------------------------------------
# Minimal YAML emitter (no pyyaml dependency)
# ---------------------------------------------------------------------------

_YAML_SPECIAL = set(":#{}[],&*!|>'\"%@`\\")


def _q(value) -> str:
    """Render a scalar as YAML, quoting only when necessary.

    Single quotes are used because Sigma detections are full of backslashes
    (regexes, Windows paths) and single-quoted YAML treats them literally.
    """
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    text = str(value)
    needs_quotes = (
        not text
        or text != text.strip()
        or any(ch in _YAML_SPECIAL for ch in text)
        or text.lower() in {"true", "false", "null", "yes", "no", "~"}
    )
    try:
        float(text)
        needs_quotes = True
    except ValueError:
        pass
    if needs_quotes:
        return "'" + text.replace("'", "''") + "'"
    return text


def _emit(value, indent: int = 0) -> list[str]:
    """Render nested dicts/lists/scalars as YAML lines."""
    pad = " " * indent
    lines: list[str] = []

    if isinstance(value, dict):
        for key, val in value.items():
            if isinstance(val, dict):
                lines.append(f"{pad}{key}:")
                lines.extend(_emit(val, indent + 4))
            elif isinstance(val, (list, tuple)):
                lines.append(f"{pad}{key}:")
                for item in val:
                    if isinstance(item, dict):
                        rendered = _emit(item, indent + 6)
                        rendered[0] = f"{pad}    - " + rendered[0].lstrip()
                        lines.extend(rendered)
                    else:
                        lines.append(f"{pad}    - {_q(item)}")
            else:
                lines.append(f"{pad}{key}: {_q(val)}")
    elif isinstance(value, (list, tuple)):
        for item in value:
            lines.append(f"{pad}- {_q(item)}")
    else:
        lines.append(f"{pad}{_q(value)}")

    return lines


# ---------------------------------------------------------------------------
# Sigma rules
# ---------------------------------------------------------------------------

@dataclass
class SigmaRule:
    rule_id: str                      # stable UUID
    filename: str
    title: str
    description: str
    technique_ids: tuple[str, ...]
    logsource: dict
    detection: dict
    falsepositives: tuple[str, ...]
    level: str                        # informational|low|medium|high|critical
    status: str = "experimental"
    extra_references: tuple[str, ...] = ()
    # The telemetry this rule needs, by DataSource.source. Declared rather
    # than derived: `logsource` is Sigma's taxonomy and DataSource.source is
    # prose, nothing maps one to the other, and guessing would be the kind
    # of inference this project refuses. A test fails if a name here does
    # not resolve to a declared source.
    requires: tuple[str, ...] = ()

    @property
    def tags(self) -> list[str]:
        tags: list[str] = []
        for tid in self.technique_ids:
            tech = TECHNIQUES[tid]
            for tactic in tech.tactics:
                tag = f"attack.{tactic.lower().replace(' ', '_')}"
                if tag not in tags:
                    tags.append(tag)
            if tech.tag not in tags:
                tags.append(tech.tag)
        return tags

    @property
    def references(self) -> list[str]:
        refs = [TECHNIQUES[t].url for t in self.technique_ids]
        refs.extend(self.extra_references)
        return refs

    def to_yaml(self) -> str:
        doc = {
            "title": self.title,
            "id": self.rule_id,
            "status": self.status,
            "description": self.description,
            "references": self.references,
            "author": RULE_AUTHOR,
            "date": RULE_DATE,
            "tags": self.tags,
            "logsource": self.logsource,
            "detection": self.detection,
            "falsepositives": list(self.falsepositives),
            "level": self.level,
        }
        return "\n".join(_emit(doc)) + "\n"


# Regex for "an image path on a drive letter other than C:".
_REMOVABLE_IMAGE_RE = "^[D-Z]:\\\\"


def generic_rules() -> list[SigmaRule]:
    """Rules that apply to any ColdLight-style campaign."""
    return [
        SigmaRule(
            rule_id="8f4b1d2e-5c7a-4e39-9b61-0a2d7c4f1e80",
            filename="proc_exec_from_removable_media.yml",
            requires=("Sysmon EID 1 (ProcessCreate)",),
            title="Executable Launched From Removable Media By A User",
            description=(
                "Detects a process whose image lives on a non-system drive "
                "letter being launched from the shell. This is the core "
                "behaviour of a USB-drop intrusion and of a ColdLight awareness "
                "test alike: a user mounts unknown media and runs a binary "
                "from it."
            ),
            technique_ids=("T1091", "T1204.002"),
            logsource={"category": "process_creation", "product": "windows"},
            detection={
                "selection_image": {"Image|re": _REMOVABLE_IMAGE_RE},
                "selection_shell_parent": {
                    "ParentImage|endswith": ["\\explorer.exe"]
                },
                "filter_system_drive": {"Image|startswith": "C:\\"},
                "condition": (
                    "selection_image and selection_shell_parent "
                    "and not filter_system_drive"
                ),
            },
            falsepositives=(
                "Portable applications deliberately run from USB by staff",
                "Installers run from a mounted ISO or a lettered network share",
                "Software distribution from a mapped drive",
            ),
            level="medium",
        ),
        SigmaRule(
            rule_id="c2a79e14-6b3d-4f58-8e0c-91d5a7b26f43",
            filename="net_conn_from_removable_media.yml",
            requires=("Sysmon EID 3 (NetworkConnect)",),
            title="Outbound Connection From A Binary On Removable Media",
            description=(
                "Detects a process running from removable media initiating an "
                "outbound network connection. Execution plus egress in one "
                "chain is a far higher-fidelity signal than either alone, and "
                "it is rarely legitimate."
            ),
            technique_ids=("T1091", "T1071.001"),
            logsource={"category": "network_connection", "product": "windows"},
            detection={
                "selection": {
                    "Image|re": _REMOVABLE_IMAGE_RE,
                    "Initiated": True,
                },
                "condition": "selection",
            },
            falsepositives=(
                "Portable browsers or updaters run from USB",
                "Licensing checks by portable applications",
            ),
            level="high",
        ),
        SigmaRule(
            rule_id="5d6e8b03-9f21-4a7c-b8d4-3e1c0f5a92b7",
            filename="usb_mass_storage_device_arrival.yml",
            requires=("Security 6416 (new external device)",),
            title="New Removable Storage Device Recognised",
            description=(
                "Device-arrival events for removable storage. On its own this "
                "is noisy and should be baselined rather than alerted on, but "
                "it is the pivot that tells you WHICH physical device appeared "
                "and when -- correlate it with process execution from the same "
                "drive letter."
            ),
            technique_ids=("T1091",),
            logsource={"product": "windows", "service": "security"},
            detection={
                "selection": {"EventID": 6416, "ClassName": "DiskDrive"},
                "condition": "selection",
            },
            falsepositives=(
                "Every legitimate USB stick, external disk and phone ever "
                "attached -- baseline this before alerting",
            ),
            level="informational",
            extra_references=(
                "https://learn.microsoft.com/windows/security/threat-protection/"
                "auditing/event-6416",
            ),
        ),
        SigmaRule(
            rule_id="a1c93f76-2d48-4b50-8f6e-7b05d2e4c198",
            filename="usb_device_arrival_driverframeworks.yml",
            requires=("Microsoft-Windows-DriverFrameworks-UserMode EID "
                      "2003/2100/2102",),
            title="USB Device Arrival (DriverFrameworks-UserMode)",
            description=(
                "Device arrival and removal timing from the "
                "DriverFrameworks-UserMode operational log. NOTE: this log is "
                "DISABLED by default -- enable it before relying on this rule, "
                "or its silence will look like a detection failure when it is "
                "really a logging gap."
            ),
            technique_ids=("T1091",),
            logsource={
                "product": "windows",
                "service": "driver-framework",
            },
            detection={
                "selection": {"EventID": [2003, 2100, 2102]},
                "condition": "selection",
            },
            falsepositives=(
                "All legitimate peripheral use",
            ),
            level="informational",
        ),
    ]


def campaign_rules(cfg) -> list[SigmaRule]:
    """Rules pinned to one engagement, so the blue team can hunt this exact
    campaign. Requires a loaded CampaignConfig."""
    rules: list[SigmaRule] = []

    lure = (getattr(cfg, "lure_filename", "") or "").strip()
    engagement = (getattr(cfg, "engagement_id", "") or "").strip()
    collector = (getattr(cfg, "collector_url", "") or "").strip()

    if lure:
        rules.append(SigmaRule(
            rule_id="e7b24a90-3c15-4d6f-9a82-5f0e1b7c3d46",
            filename="campaign_lure_execution.yml",
            requires=("Sysmon EID 1 (ProcessCreate)",),
            title=f"ColdLight Awareness Lure Executed ({lure})",
            description=(
                f"Detects execution of the specific lure filename used by "
                f"engagement {engagement or '(unset)'}. Use this to confirm "
                f"your tooling saw the test, and to separate test activity "
                f"from real activity during the engagement window."
            ),
            technique_ids=("T1204.002", "T1091"),
            logsource={"category": "process_creation", "product": "windows"},
            detection={
                "selection": {"Image|endswith": f"\\{lure}"},
                "condition": "selection",
            },
            falsepositives=(
                "None expected -- this filename is unique to the engagement",
            ),
            level="high",
        ))

    host = _collector_host(collector)
    if host:
        rules.append(SigmaRule(
            rule_id="b93d5c81-7e04-42af-8c19-6d2b0a4f7e35",
            filename="campaign_landing_page_access.yml",
            requires=("Web proxy / secure web gateway",),
            title=f"ColdLight Awareness Landing Page Accessed ({host})",
            description=(
                "Detects access to the awareness landing page / collector for "
                "this engagement. Compare the count of proxy hits against the "
                "click count ColdLight recorded: clicks that ColdLight saw but the "
                "proxy did not are devices outside your visibility."
            ),
            technique_ids=("T1566.002",),
            logsource={"category": "proxy"},
            detection={
                "selection": {"c-host": host},
                "condition": "selection",
            },
            falsepositives=(
                "Security team members validating the campaign",
            ),
            level="medium",
        ))

    return rules


def _collector_host(url: str) -> str:
    """Host portion of a collector URL, without scheme, port or path."""
    if not url:
        return ""
    import urllib.parse

    parsed = urllib.parse.urlsplit(url if "//" in url else f"//{url}")
    return (parsed.hostname or "").strip()


def generate_rules(cfg=None) -> list[SigmaRule]:
    rules = generic_rules()
    if cfg is not None:
        rules.extend(campaign_rules(cfg))
    return rules


# ---------------------------------------------------------------------------
# ATT&CK Navigator layer
# ---------------------------------------------------------------------------

# Techniques with no recorded outcome are painted this, off the gradient
# entirely. Unknown is not a point on the detected-to-undetected scale, and
# a grey tile beside a red one is the difference between "nobody looked" and
# "nobody caught it" -- which is the distinction this whole tool exists to
# keep. A dark score of 0 would have read as a measured failure.
UNKNOWN_COLOR = "#8e8e8e"


def _technique_outcomes(data: dict) -> dict[str, VectorOutcome]:
    """Recorded outcomes rolled up per ATT&CK technique.

    A technique is exercised by more than one vector, so its outcomes are
    every hit on every vector that claims it. A hit therefore counts toward
    each of its vector's techniques, which is right for a detection layer:
    the question per tile is "when this technique was exercised, was it
    caught", and every such hit is evidence.
    """
    rolled: dict[str, VectorOutcome] = {}
    for vector, outcome in by_vector(data).items():
        coverage = VECTORS.get(vector)
        if coverage is None:
            continue
        for tid in coverage.technique_ids:
            entry = rolled.setdefault(tid, VectorOutcome(
                vector=tid, label=TECHNIQUES[tid].name
                if tid in TECHNIQUES else tid))
            entry.total += outcome.total
            entry.unanswered += outcome.unanswered
            for answer, count in outcome.counts.items():
                entry.counts[answer] = entry.counts.get(answer, 0) + count
    return rolled


def navigator_layer(name: str | None = None, outcomes: dict | None = None
                    ) -> dict:
    """An ATT&CK Navigator layer (v4.5).

    Two layers, not one, because they answer different questions and a
    reader cannot tell them apart from the picture alone:

      * without `outcomes` -- what ColdLight EXERCISES. Every technique it
        touches scores 100, which is a claim about this tool and not about
        anybody's detection.
      * with `outcomes` -- what was CAUGHT, scored by the share of answered
        hits that alerted, with techniques nobody recorded an outcome for
        painted off the gradient in grey.

    The second is the one worth putting in a report, and it only became
    possible once outcomes could be read back in.
    """
    measured = _technique_outcomes(outcomes) if outcomes else {}
    techniques = []
    for tid, tech in TECHNIQUES.items():
        vectors = [v.label for v in VECTORS.values() if tid in v.technique_ids]
        entry: dict = {
            "techniqueID": tid,
            "enabled": True,
            "metadata": [
                {"name": "ColdLight vectors", "value": ", ".join(vectors)},
            ],
        }
        if outcomes is None:
            entry["score"] = 100
            entry["comment"] = (
                f"{tech.exercised} Vectors: {', '.join(vectors)}."
                + (f" Not exercised: {tech.not_exercised}"
                   if tech.not_exercised else ""))
        else:
            seen = measured.get(tid)
            if seen is None or not seen.answered:
                # No score at all, and an explicit colour. Scoring this 0
                # would put "nobody checked" at the same place on the
                # gradient as "nobody caught it".
                entry["color"] = UNKNOWN_COLOR
                entry["comment"] = (
                    "exercised, but no outcome was recorded for it, so "
                    "nothing is established about detection here either way"
                    + (f" ({seen.total} hit(s) unanswered)" if seen else ""))
            else:
                entry["score"] = round(100 * seen.alerted / seen.answered)
                entry["comment"] = (
                    f"{seen.alerted} of {seen.answered} answered hit(s) "
                    f"alerted; {seen.counts.get(OUTCOME_LOGGED, 0)} logged "
                    f"without an alert, "
                    f"{seen.counts.get(OUTCOME_NO_TELEMETRY, 0)} with no "
                    f"telemetry at all"
                    + (f". {seen.unanswered} hit(s) not yet checked"
                       if seen.unanswered else ""))
                entry["metadata"].append(
                    {"name": "answered hits", "value": str(seen.answered)})
        techniques.append(entry)

    if outcomes is not None:
        return {
            "name": name or "ColdLight measured detection",
            "versions": {
                "attack": ATTACK_VERSION,
                "navigator": "4.9.0",
                "layer": "4.5",
            },
            "domain": "enterprise-attack",
            "description": (
                "What was actually CAUGHT, not what was exercised. Scored by "
                "the share of answered hits that reached a human. Grey means "
                "no outcome was recorded, which is not the same as a miss."
            ),
            "techniques": techniques,
            "gradient": {
                # Low is bad here, so low is red. The exercise layer's
                # gradient runs the other way because high means "we do
                # this", and handing a reader two layers whose colours mean
                # opposite things is worse than handing them one.
                "colors": ["#ce232e", "#f0c419", "#1e7b3c"],
                "minValue": 0,
                "maxValue": 100,
            },
            "legendItems": [
                {"label": "every answered hit alerted", "color": "#1e7b3c"},
                {"label": "some alerted", "color": "#f0c419"},
                {"label": "none alerted", "color": "#ce232e"},
                {"label": "no outcome recorded", "color": UNKNOWN_COLOR},
            ],
            "sorting": 0,
            "hideDisabled": True,
        }

    return {
        "name": name or "ColdLight awareness-test coverage",
        "versions": {
            "attack": ATTACK_VERSION,
            "navigator": "4.9.0",
            "layer": "4.5",
        },
        "domain": "enterprise-attack",
        "description": (
            "Techniques exercised by ColdLight awareness testing, with a benign "
            "payload. Covers delivery and user execution only -- no "
            "post-exploitation. This says what was ATTEMPTED and nothing "
            "about whether anyone detected it: for that, record outcomes and "
            "render the measured layer instead."
        ),
        "techniques": techniques,
        "gradient": {
            "colors": ["#ffffff", "#ce232e"],
            "minValue": 0,
            "maxValue": 100,
        },
        "legendItems": [
            {"label": "Exercised by ColdLight (benign payload)", "color": "#ce232e"},
        ],
        "sorting": 0,
        "hideDisabled": True,
    }


# ---------------------------------------------------------------------------
# Human-readable mapping
# ---------------------------------------------------------------------------

def mapping_report() -> str:
    out: list[str] = []
    out.append("=" * 70)
    out.append("ColdLight -> MITRE ATT&CK coverage")
    out.append("=" * 70)
    out.append("")
    out.append("ColdLight exercises the DELIVERY and USER-EXECUTION portion of")
    out.append("these techniques with a benign payload. A detection that fires")
    out.append("on ColdLight proves entry-behaviour coverage -- the behavioural")
    out.append("indicator is the same whether or not the payload is malicious.")
    out.append("")

    for vector in VECTORS.values():
        out.append("-" * 70)
        out.append(f"VECTOR: {vector.label}   (hits.db vector = {vector.vector!r})")
        out.append("-" * 70)

        for tech in vector.techniques:
            out.append(f"  {tech.technique_id}  {tech.name}")
            out.append(f"      tactics : {', '.join(tech.tactics)}")
            out.append(f"      does    : {tech.exercised}")
            if tech.not_exercised:
                out.append(f"      does not: {tech.not_exercised}")
            out.append(f"      ref     : {tech.url}")
            out.append("")

        out.append("  Telemetry to check:")
        for src in vector.telemetry:
            flag = "" if src.default_on else "   [OFF BY DEFAULT]"
            out.append(f"    - [{src.platform}] {src.source}{flag}")
            out.append(f"        {src.detail}")
        out.append("")

        if vector.gaps:
            out.append("  Known gaps:")
            for gap in vector.gaps:
                out.append(f"    ! {gap}")
            out.append("")

    return "\n".join(out)


# ---------------------------------------------------------------------------
# Blue-team validation checklist
# ---------------------------------------------------------------------------

def checklist_markdown(cfg=None) -> str:
    engagement = (getattr(cfg, "engagement_id", "") or "(set engagement_id)"
                  if cfg else "(no campaign config supplied)")
    auth = (getattr(cfg, "authorization_reference", "") or "(set authorization_reference)"
            if cfg else "(n/a)")

    out: list[str] = []
    out.append("# ColdLight blue-team validation checklist")
    out.append("")
    out.append(f"- **Engagement:** {engagement}")
    out.append(f"- **Authorization:** {auth}")
    out.append(f"- **Generated:** {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC")
    out.append("")
    out.append("Work this in order. The goal is not a pass/fail grade -- it is "
               "to find out which layer would have caught it, and to turn each "
               "gap into a concrete backlog item.")
    out.append("")

    out.append("## 0. Before the test (do this first)")
    out.append("")
    out.append("Running the test against missing logging produces a false "
               "'detection failure'. Confirm up front:")
    out.append("")
    out.append("- [ ] Sysmon (or EDR with equivalent process/network "
               "visibility) deployed on the target population")
    out.append("- [ ] Process creation events include the **full image path** "
               "and **command line**")
    out.append("- [ ] `Audit Object Access > Removable Storage` enabled, if you "
               "intend to rely on Security 4663")
    out.append("- [ ] `Microsoft-Windows-DriverFrameworks-UserMode/Operational` "
               "enabled, if you intend to rely on 2003/2100/2102")
    out.append("- [ ] Proxy/DNS logs retained for the engagement window and "
               "searchable by host and user")
    out.append("- [ ] Record the engagement window (start/end UTC) so test "
               "activity can be separated from real activity")
    out.append("")

    out.append("## 1. Detection coverage, by vector")
    out.append("")
    for vector in VECTORS.values():
        techs = ", ".join(t.technique_id for t in vector.techniques)
        out.append(f"### {vector.label} ({techs})")
        out.append("")
        for src in vector.telemetry:
            note = "" if src.default_on else " *(off by default)*"
            out.append(f"- [ ] **{src.source}**{note} — {src.detail}")
        out.append("")
        if vector.gaps:
            for gap in vector.gaps:
                out.append(f"> ⚠️ {gap}")
            out.append("")

    out.append("## 2. For each recorded hit")
    out.append("")
    out.append("Use `coldlight detect validate --db hits.db` to generate the "
               "per-hit worksheet with exact hosts and timestamps. For each "
               "one, record the earliest layer that saw it:")
    out.append("")
    out.append("| Outcome | Meaning | Action |")
    out.append("|---------|---------|--------|")
    out.append("| **Alerted** | An analyst was notified | Confirm triage time "
               "and that it reached a human |")
    out.append("| **Logged, not alerted** | Telemetry exists, no rule fired | "
               "Highest-value gap: write/tune the rule |")
    out.append("| **No telemetry** | Nothing recorded it | Logging gap — fix "
               "collection before detection |")
    out.append("")

    out.append("## 3. Close the loop")
    out.append("")
    out.append("- [ ] Deploy the Sigma rules from `coldlight detect rules` into "
               "your SIEM (convert with `sigma convert`)")
    out.append("- [ ] Re-run the affected vector and confirm the rule fires")
    out.append("- [ ] Record mean time to detect, not just whether it detected")
    out.append("- [ ] For technique depth beyond the entry behaviour, use "
               "Atomic Red Team tests for the same technique IDs")
    out.append("- [ ] Report detection findings **alongside** the awareness "
               "numbers — \"31% ran it and nothing alerted\" is a very "
               "different finding from \"31% ran it and we caught all of them\"")
    out.append("")

    return "\n".join(out)


# ---------------------------------------------------------------------------
# Hit -> detection validation worksheet
# ---------------------------------------------------------------------------

WINDOW_MINUTES = 5


def _shift(timestamp: str, minutes: int) -> str:
    """Offset an ISO-8601 timestamp, for a SIEM search window."""
    text = (timestamp or "").strip()
    if not text:
        return ""
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return ""
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return (parsed + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")


def hit_search_hints(hit: dict) -> list[str]:
    """What a defender should go look for, for one recorded hit."""
    vector = (hit.get("vector") or "usb").lower()
    host = hit.get("hostname") or "?"
    user = hit.get("username") or "?"
    ran_from = hit.get("ran_from") or ""

    hints: list[str] = []
    if vector == "usb":
        hints.append(
            f"Process creation on {host} for an image under {ran_from or '<removable drive>'}"
        )
        hints.append(f"Device arrival on {host} shortly before the run "
                     f"(Security 6416 / Partition-Diagnostic 1058)")
        hints.append(f"Outbound connection from that image on {host}")
        hints.append(f"File creation of coldlight_awareness_hits.jsonl on {host}")
    elif vector == "link":
        hints.append(f"Proxy/web-gateway GET of the landing URL by {user} on {host}")
        hints.append("DNS resolution of the collector hostname from that source")
    else:
        hints.append("Corporate wifi DNS/proxy hit for the collector hostname "
                     "(absent if scanned on a personal device over cellular)")
    return hints


def validation_worksheet(hits: list[dict], cfg=None) -> str:
    """Turn recorded hits into a per-hit detection-validation worksheet.

    This is the step that makes the awareness test useful to the blue team:
    ColdLight knows exactly which host, which user and which second each run
    happened, which is precisely the pivot needed to go check the SIEM.
    """
    engagement = getattr(cfg, "engagement_id", "") if cfg else ""

    out: list[str] = []
    out.append("# ColdLight detection-validation worksheet")
    out.append("")
    if engagement:
        out.append(f"- **Engagement:** {engagement}")
    out.append(f"- **Hits to validate:** {len(hits)}")
    out.append(f"- **Generated:** {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC")
    out.append("")

    if not hits:
        out.append("No hits recorded yet. Run the campaign, ingest the logs "
                   "(`coldlight report --ingest ...`), then re-run this.")
        out.append("")
        return "\n".join(out)

    out.append("For each hit below, search the window in your SIEM and mark the "
               "earliest layer that saw it: **alerted** / **logged, not "
               "alerted** / **no telemetry**.")
    out.append("")

    by_vector: dict[str, int] = {}
    for hit in hits:
        key = (hit.get("vector") or "usb").lower()
        by_vector[key] = by_vector.get(key, 0) + 1
    out.append("Hits by vector: "
               + ", ".join(f"{k}={v}" for k, v in sorted(by_vector.items())))
    out.append("")

    for index, hit in enumerate(hits, start=1):
        timestamp = hit.get("timestamp_utc") or hit.get("received_utc") or ""
        vector = (hit.get("vector") or "usb").lower()
        coverage = VECTORS.get(vector)
        techs = (", ".join(t.technique_id for t in coverage.techniques)
                 if coverage else "-")

        out.append(f"## Hit {index}: {hit.get('hostname', '?')} / "
                   f"{hit.get('username', '?')}")
        out.append("")
        out.append(f"- **When (UTC):** {timestamp or 'unknown'}")
        out.append(f"- **Vector:** {vector} ({techs})")
        out.append(f"- **OS:** {hit.get('os', '?')}")
        if hit.get("ran_from"):
            out.append(f"- **Ran from:** {hit['ran_from']}")
        if hit.get("excluded"):
            out.append("- **Note:** safe-listed/excluded hit")
        window_start = _shift(timestamp, -WINDOW_MINUTES)
        window_end = _shift(timestamp, WINDOW_MINUTES)
        if window_start and window_end:
            out.append(f"- **Search window:** `{window_start}` to `{window_end}`")
        out.append("")
        out.append("Look for:")
        for hint in hit_search_hints(hit):
            out.append(f"- [ ] {hint}")
        out.append("")
        out.append("Result: ( ) alerted  ( ) logged, not alerted  ( ) no telemetry")
        out.append("")

    out.append("## Summary")
    out.append("")
    out.append("| Vector | Hits | Alerted | Logged only | No telemetry |")
    out.append("|--------|------|---------|-------------|--------------|")
    for vector, count in sorted(by_vector.items()):
        out.append(f"| {vector} | {count} |  |  |  |")
    out.append("")
    out.append("Every row that is not 'alerted' is a detection-engineering "
               "backlog item. That list is the real deliverable.")
    out.append("")

    return "\n".join(out)


# ---------------------------------------------------------------------------
# Recording what the blue team found -- the half that was missing
# ---------------------------------------------------------------------------
#
# This module emitted a worksheet and could not read one. Every function in
# it wrote; none read. The assurance ledger's detection row was appended
# unconditionally as NOT ASSESSED without opening a file, so no amount of
# validation work could move it -- the inverse of the hard-coded ASSESSED
# that the dependency row carried until it was fixed.
#
# The vocabulary is the worksheet's own, not a new one: "mark the earliest
# layer that saw it: alerted / logged, not alerted / no telemetry".

OUTCOME_ALERTED = "alerted"
OUTCOME_LOGGED = "logged"
OUTCOME_NO_TELEMETRY = "no_telemetry"

# The three answers a row can carry. A row with none of them is UNANSWERED,
# which is not a fourth answer -- it is the absence of one, and the whole
# reason this file is worth reading is that the two must never collapse.
ANSWERS: tuple[str, ...] = (OUTCOME_ALERTED, OUTCOME_LOGGED,
                            OUTCOME_NO_TELEMETRY)

# What each answer means to a reader, carried into the skeleton so whoever
# fills it in does not have to find this module to know what to type.
ANSWER_HELP: dict[str, str] = {
    OUTCOME_ALERTED: "somebody was told -- an alert fired and reached a human",
    OUTCOME_LOGGED: "the telemetry exists but no alert fired",
    OUTCOME_NO_TELEMETRY: "nothing recorded it at all",
}

# Only `alerted` is not a finding. The worksheet has always said so in its
# closing line: "Every row that is not 'alerted' is a detection-engineering
# backlog item. That list is the real deliverable."
MISSES: tuple[str, ...] = (OUTCOME_LOGGED, OUTCOME_NO_TELEMETRY)

OUTCOMES_ARTIFACT = "coldlight detection outcomes"


class DetectError(ValueError):
    """An outcomes file could not be read, or does not say what it claims."""


def outcome_skeleton(hits: list[dict], cfg=None) -> dict:
    """A machine-readable worksheet: one row per hit, every answer blank.

    The markdown worksheet stays what a defender reads. This is what they
    record into, and the two are separate on purpose: parsing a markdown
    file a human has edited freely is the fragile path, and a mis-parse here
    would either invent detection coverage that nobody demonstrated or
    discard work somebody actually did. Neither is acceptable for the one
    artifact whose whole job is answering "would we have noticed?", so the
    structure is generated and the human only ever fills in values.

    Keyed on run_id, which is already the hits table's PRIMARY KEY and
    already how hits are de-duplicated. An answer therefore survives new
    hits arriving, the export being re-ordered, and the file being
    regenerated.
    """
    rows = []
    for hit in hits:
        run_id = str(hit.get("run_id") or "").strip()
        if not run_id:
            # Without a key there is nothing to attach an answer to, and a
            # row that cannot be matched back would read as unanswered
            # forever. Dropped loudly in the summary instead of silently.
            continue
        vector = (hit.get("vector") or "usb").lower()
        coverage = VECTORS.get(vector)
        timestamp = hit.get("timestamp_utc") or hit.get("received_utc") or ""
        rows.append({
            "run_id": run_id,
            "when_utc": timestamp,
            "hostname": hit.get("hostname") or "",
            "username": hit.get("username") or "",
            "vector": vector,
            "techniques": ([t.technique_id for t in coverage.techniques]
                           if coverage else []),
            "search_window": [_shift(timestamp, -WINDOW_MINUTES),
                              _shift(timestamp, WINDOW_MINUTES)],
            "look_for": hit_search_hints(hit),
            # The one field to fill in. null means nobody has answered yet.
            "outcome": None,
            # Optional, and only meaningful on an `alerted` row: when the
            # alert actually fired. Filling it in is what makes a measured
            # time-to-detect possible; leaving it blank costs nothing but
            # that one figure.
            "alerted_at": None,
            "notes": "",
        })
    return {
        "artifact": OUTCOMES_ARTIFACT,
        "engagement_id": (getattr(cfg, "engagement_id", "") if cfg else ""),
        "generated": f"{datetime.now(timezone.utc):%Y-%m-%dT%H:%M:%SZ}",
        "how_to_fill": (
            'For each row, search the window in your SIEM and set "outcome" '
            'to one of: ' + ", ".join(f'"{a}" ({ANSWER_HELP[a]})'
                                      for a in ANSWERS)
            + '. Leave it null if you have not checked yet -- null is not an '
              'answer, and a row left null keeps this class off ASSESSED '
              'rather than counting as clean. On an "alerted" row you may '
              'also set "alerted_at" to when the alert fired, which is what '
              'makes a measured time-to-detect possible.'),
        "rows": rows,
    }


@dataclass
class OutcomeSummary:
    """What a filled-in outcomes file says, and what it leaves open."""
    total: int = 0
    counts: dict[str, int] = field(default_factory=dict)
    unanswered: int = 0
    # run_ids carrying an answer that match no hit in the set compared
    # against. Reported rather than dropped: an answer about a hit that is
    # not here is not an answer about one that is.
    orphaned: list[str] = field(default_factory=list)
    # hits in the set with no row at all in the file
    unrecorded: list[str] = field(default_factory=list)

    @property
    def answered(self) -> int:
        return sum(self.counts.get(a, 0) for a in ANSWERS)

    @property
    def missed(self) -> int:
        """Rows that are not `alerted`: the detection-engineering backlog."""
        return sum(self.counts.get(a, 0) for a in MISSES)

    @property
    def alerted(self) -> int:
        return self.counts.get(OUTCOME_ALERTED, 0)

    def to_dict(self) -> dict:
        return {"total": self.total, "answered": self.answered,
                "unanswered": self.unanswered, "alerted": self.alerted,
                "missed": self.missed, "counts": dict(self.counts),
                "orphaned": list(self.orphaned),
                "unrecorded": list(self.unrecorded)}


def load_outcomes(path: str | Path) -> dict:
    """Read an outcomes file, and refuse anything that is not one.

    Validated on the `artifact` field rather than trusted. The quiet failure
    this guards is the same one the ledger comparison guards: some other JSON
    passed here by mistake parses, yields no rows, and would report that
    nothing was detected -- or, worse, that nothing needed to be.
    """
    path = Path(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise DetectError(f"{path}: {exc}") from exc
    if not isinstance(data, dict):
        raise DetectError(f"{path}: expected a JSON object")
    if data.get("artifact") != OUTCOMES_ARTIFACT:
        raise DetectError(
            f"{path}: not a detection outcomes file -- its \"artifact\" "
            f"field says {data.get('artifact')!r}, expected "
            f"{OUTCOMES_ARTIFACT!r}. Write one with "
            f"`coldlight detect validate --json OUTCOMES.json`.")
    if not isinstance(data.get("rows"), list):
        raise DetectError(f"{path}: an outcomes file with no \"rows\" list")
    return data


def summarise_outcomes(data: dict, hits: list[dict] | None = None
                       ) -> OutcomeSummary:
    """Count what a filled-in outcomes file establishes.

    An unrecognised answer raises rather than being read as unanswered. Both
    ways of being lenient are wrong here: treating "detected" as `alerted`
    invents coverage nobody demonstrated, and treating it as unanswered
    discards work somebody did. A typo is the operator's to fix, and the
    error names the three words that are accepted.
    """
    summary = OutcomeSummary()
    seen: set[str] = set()
    for index, row in enumerate(data.get("rows") or [], start=1):
        if not isinstance(row, dict):
            raise DetectError(f"row {index}: expected an object")
        run_id = str(row.get("run_id") or "").strip()
        summary.total += 1
        if run_id:
            seen.add(run_id)
        outcome = row.get("outcome")
        if outcome is None or (isinstance(outcome, str) and not outcome.strip()):
            summary.unanswered += 1
            continue
        if not isinstance(outcome, str):
            raise DetectError(
                f"row {index} ({run_id or 'no run_id'}): outcome "
                f"{outcome!r} is not one of {', '.join(ANSWERS)}")
        key = outcome.strip().lower().replace(" ", "_").replace("-", "_")
        if key not in ANSWERS:
            raise DetectError(
                f"row {index} ({run_id or 'no run_id'}): outcome "
                f"{outcome!r} is not one of {', '.join(ANSWERS)}")
        summary.counts[key] = summary.counts.get(key, 0) + 1

    if hits is not None:
        live = {str(h.get("run_id") or "").strip() for h in hits}
        live.discard("")
        summary.orphaned = sorted(seen - live)
        summary.unrecorded = sorted(live - seen)
    return summary


def outcome_report(summary: OutcomeSummary) -> str:
    """The summary as text, with its denominator always attached."""
    out: list[str] = []
    out.append(f"hits in the worksheet : {summary.total}")
    out.append(f"outcomes recorded     : {summary.answered}")
    for answer in ANSWERS:
        count = summary.counts.get(answer, 0)
        if count:
            out.append(f"  {answer:<14} {count:>4}  -- {ANSWER_HELP[answer]}")
    if summary.unanswered:
        out.append(f"NOT yet checked       : {summary.unanswered} "
                   f"-- unanswered is not a clean result")
    if summary.answered:
        out.append("")
        out.append(f"{summary.missed} of {summary.answered} validated hit(s) "
                   f"would not have reached a human. Every row that is not "
                   f"'alerted' is a detection-engineering backlog item.")
    else:
        out.append("")
        out.append("No outcome has been recorded, so this establishes "
                   "nothing about detection either way.")
    if summary.orphaned:
        out.append("")
        out.append(f"!! {len(summary.orphaned)} recorded outcome(s) are for "
                   f"a run_id not among the hits given, so they say nothing "
                   f"about these: {', '.join(summary.orphaned[:5])}")
    if summary.unrecorded:
        out.append("")
        out.append(f"!! {len(summary.unrecorded)} hit(s) have no row in the "
                   f"worksheet at all: {', '.join(summary.unrecorded[:5])}")
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Detection decay: this exercise against the last one
# ---------------------------------------------------------------------------
#
# A rule tuned away after a noisy week, a log source that stopped shipping
# after a migration, an EDR policy changed by someone who did not know what
# depended on it. Detection content rots quietly and the organisation finds
# out during an incident.
#
# Two signals, because they survive different sample sizes:
#
#   * BEST ACHIEVED -- the vector used to produce at least one `alerted` and
#     now produces none. Robust with four hits, which is what a real
#     engagement has, and the signal worth gating on.
#   * RATE -- the share of answered hits that alerted. Only offered when
#     both sides clear MIN_RATE_SAMPLE, because comparing one-in-three to
#     one-in-four is comparing noise.
#
# Shares, never counts: a quarter with twice the hits and twice the alerts
# has not got worse, and a gate that says otherwise gets switched off.

DECAY_REGRESSED = "regressed"
DECAY_IMPROVED = "improved"
DECAY_HELD = "held"
DECAY_UNCOMPARABLE = "uncomparable"

# Float-representation noise only, exactly as in the assurance ledger's
# comparison. Not a "close enough" threshold.
_RATE_EPSILON = 1e-9


@dataclass(frozen=True)
class VectorDrift:
    vector: str
    label: str
    verdict: str
    detail: str

    def to_dict(self) -> dict:
        return {"vector": self.vector, "label": self.label,
                "verdict": self.verdict, "detail": self.detail}


def _best_achieved(outcome: VectorOutcome) -> int | None:
    """The rank of the best outcome any answered hit reached, or None."""
    ranks = [_ANSWER_RANK[a] for a in ANSWERS if outcome.counts.get(a)]
    return max(ranks) if ranks else None


def _name_of_rank(rank: int) -> str:
    for answer, value in _ANSWER_RANK.items():
        if value == rank:
            return answer
    return "?"


def compare_outcomes(data: dict, previous: dict) -> list[VectorDrift]:
    """This exercise's outcomes against an earlier exercise's.

    Keyed on vector, not run_id: the hits are different hits. A vector
    present on one side only is uncomparable and says so, rather than being
    dropped -- a vector that stopped being exercised is not a vector that
    held.
    """
    now = by_vector(data)
    then = by_vector(previous)
    out: list[VectorDrift] = []

    for vector in sorted(set(now) | set(then)):
        coverage = VECTORS.get(vector)
        label = coverage.label if coverage else vector
        before, after = then.get(vector), now.get(vector)

        if before is None or not before.answered:
            out.append(VectorDrift(
                vector, label, DECAY_UNCOMPARABLE,
                "no answered outcome for this vector in the earlier sheet"))
            continue
        if after is None or not after.answered:
            out.append(VectorDrift(
                vector, label, DECAY_UNCOMPARABLE,
                "exercised before, but no answered outcome this time -- a "
                "vector that stopped being checked is not one that held"))
            continue

        was, is_now = _best_achieved(before), _best_achieved(after)
        if was is not None and is_now is not None and is_now != was:
            fell = is_now < was
            out.append(VectorDrift(
                vector, label,
                DECAY_REGRESSED if fell else DECAY_IMPROVED,
                f"best outcome {'fell' if fell else 'rose'} from "
                f"{_name_of_rank(was)} to {_name_of_rank(is_now)}"))
            continue

        # The best achieved held. Did the share that reached it move?
        before_rate, after_rate = before.alerted_rate, after.alerted_rate
        if before_rate is None or after_rate is None:
            out.append(VectorDrift(
                vector, label, DECAY_HELD,
                f"best outcome held at {_name_of_rank(is_now)}; too few "
                f"answered hits on one side to compare rates "
                f"({before.answered} then, {after.answered} now, "
                f"{MIN_RATE_SAMPLE} needed)"))
            continue
        if abs(after_rate - before_rate) <= _RATE_EPSILON:
            out.append(VectorDrift(
                vector, label, DECAY_HELD,
                f"alert rate held at {100 * after_rate:.0f}% of "
                f"{after.answered} answered hit(s)"))
            continue
        fell = after_rate < before_rate
        out.append(VectorDrift(
            vector, label,
            DECAY_REGRESSED if fell else DECAY_IMPROVED,
            f"alert rate {'fell' if fell else 'rose'} from "
            f"{100 * before_rate:.0f}% of {before.answered} to "
            f"{100 * after_rate:.0f}% of {after.answered} answered hit(s)"))
    return out


# ---------------------------------------------------------------------------
# Predicted against measured: the overconfidence delta
# ---------------------------------------------------------------------------
#
# Asked before the exercise, answered after it. Nobody does this
# systematically, and it is the one figure that changes a conversation: a
# team that expected to alert on every USB run and alerted on one in four
# learns something no finding list conveys.
#
# A prediction uses the SAME three words as an outcome, because a prediction
# is an outcome stated early. Two scales would need a mapping between them,
# and the mapping would be where the argument went.

PREDICTIONS_ARTIFACT = "coldlight detection predictions"

# How the three answers rank against each other, worst first. The ONLY
# ordering in this module, used for both prediction and measurement.
_ANSWER_RANK = {OUTCOME_NO_TELEMETRY: 0, OUTCOME_LOGGED: 1,
                OUTCOME_ALERTED: 2}

DELTA_MET = "met"
DELTA_BEATEN = "beaten"
DELTA_PARTLY = "partly_met"
DELTA_OVERCONFIDENT = "overconfident"
DELTA_UNPREDICTED = "not_predicted"
DELTA_UNMEASURED = "not_measured"


def prediction_skeleton(cfg=None) -> dict:
    """One row per vector, asking what the blue team expects to happen.

    Per VECTOR rather than per hit, because a prediction has to be made
    before the hits exist. Per vector rather than per ATT&CK technique
    because a vector is the thing an exercise actually exercises, and the
    techniques follow from it.
    """
    rows = []
    for vector, coverage in VECTORS.items():
        rows.append({
            "vector": vector,
            "label": coverage.label,
            "techniques": list(coverage.technique_ids),
            "telemetry_we_expect_you_to_have":
                [s.source for s in coverage.telemetry if s.default_on],
            # The one field to fill in, before the exercise runs.
            "predicted": None,
            "confidence_notes": "",
        })
    return {
        "artifact": PREDICTIONS_ARTIFACT,
        "engagement_id": (getattr(cfg, "engagement_id", "") if cfg else ""),
        "generated": f"{datetime.now(timezone.utc):%Y-%m-%dT%H:%M:%SZ}",
        "how_to_fill": (
            'BEFORE the exercise runs, set "predicted" for each vector to '
            'the best outcome you expect: '
            + ", ".join(f'"{a}" ({ANSWER_HELP[a]})' for a in ANSWERS)
            + '. Leave it null for a vector you would rather not call. The '
              'point of recording this first is that a prediction made after '
              'the results is not a prediction, and the comparison says so '
              'when the timestamps show it happened that way.'),
        "rows": rows,
    }


def load_predictions(path: str | Path) -> dict:
    """Read a prediction sheet, and refuse anything else."""
    path = Path(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise DetectError(f"{path}: {exc}") from exc
    if not isinstance(data, dict):
        raise DetectError(f"{path}: expected a JSON object")
    if data.get("artifact") != PREDICTIONS_ARTIFACT:
        raise DetectError(
            f"{path}: not a prediction sheet -- its \"artifact\" field says "
            f"{data.get('artifact')!r}, expected {PREDICTIONS_ARTIFACT!r}. "
            f"Write one with `coldlight detect predict --json "
            f"PREDICTIONS.json`.")
    if not isinstance(data.get("rows"), list):
        raise DetectError(f"{path}: a prediction sheet with no \"rows\" list")
    return data


@dataclass(frozen=True)
class Delta:
    """One vector's prediction against what was measured."""
    vector: str
    label: str
    predicted: str
    verdict: str
    answered: int
    reached: int        # answered hits that met or beat the prediction
    detail: str

    def to_dict(self) -> dict:
        return {"vector": self.vector, "label": self.label,
                "predicted": self.predicted, "verdict": self.verdict,
                "answered": self.answered, "reached": self.reached,
                "detail": self.detail}


def _predicted_answers(predictions: dict) -> dict[str, str]:
    """The filled-in predictions, by vector. Strict, like the outcomes."""
    out: dict[str, str] = {}
    for index, row in enumerate(predictions.get("rows") or [], start=1):
        if not isinstance(row, dict):
            raise DetectError(f"prediction row {index}: expected an object")
        vector = str(row.get("vector") or "").strip().lower()
        value = row.get("predicted")
        if value is None or (isinstance(value, str) and not value.strip()):
            continue
        if not isinstance(value, str):
            raise DetectError(
                f"prediction row {index} ({vector or 'no vector'}): "
                f"{value!r} is not one of {', '.join(ANSWERS)}")
        key = value.strip().lower().replace(" ", "_").replace("-", "_")
        if key not in ANSWERS:
            raise DetectError(
                f"prediction row {index} ({vector or 'no vector'}): "
                f"{value!r} is not one of {', '.join(ANSWERS)}")
        if vector:
            out[vector] = key
    return out


def overconfidence(predictions: dict, data: dict) -> list[Delta]:
    """Each vector's prediction against the hits that were answered.

    Classified per hit rather than against an average. A vector predicted
    `alerted` whose hits came back two alerted and two blind is not "half
    an alert" -- it is a prediction that held for half the hits, and
    averaging that into a single rate would hide the half that failed.

    A vector predicted but never exercised, and a vector exercised but
    never predicted, are both reported. Dropping either would let the
    comparison quietly shrink to the cases that happen to agree.
    """
    predicted = _predicted_answers(predictions)
    measured = by_vector(data)
    out: list[Delta] = []

    for vector in sorted(set(predicted) | set(measured)):
        coverage = VECTORS.get(vector)
        label = coverage.label if coverage else vector
        outcome = measured.get(vector)
        want = predicted.get(vector, "")

        if not want:
            out.append(Delta(
                vector, label, "", DELTA_UNPREDICTED,
                outcome.answered if outcome else 0, 0,
                "exercised, but no prediction was recorded for it"))
            continue
        if outcome is None or not outcome.answered:
            out.append(Delta(
                vector, label, want, DELTA_UNMEASURED, 0, 0,
                "predicted, but no outcome was recorded for this vector"))
            continue

        floor = _ANSWER_RANK[want]
        reached = sum(count for answer, count in outcome.counts.items()
                      if _ANSWER_RANK[answer] >= floor)
        beaten = sum(count for answer, count in outcome.counts.items()
                     if _ANSWER_RANK[answer] > floor)
        if reached == 0:
            verdict = DELTA_OVERCONFIDENT
            detail = (f"predicted {want}; not one of {outcome.answered} "
                      f"answered hit(s) reached it")
        elif reached < outcome.answered:
            verdict = DELTA_PARTLY
            detail = (f"predicted {want}; {reached} of {outcome.answered} "
                      f"answered hit(s) reached it")
        elif beaten == outcome.answered:
            verdict = DELTA_BEATEN
            detail = (f"predicted {want}; all {outcome.answered} answered "
                      f"hit(s) did better")
        else:
            verdict = DELTA_MET
            detail = (f"predicted {want}; all {outcome.answered} answered "
                      f"hit(s) reached it")
        out.append(Delta(vector, label, want, verdict, outcome.answered,
                         reached, detail))
    return out


def prediction_was_late(predictions: dict, data: dict) -> str:
    """Whether the prediction sheet was written after the hits it predicts.

    A prediction recorded after the results is not a prediction, and this is
    the one thing the artifacts can check for themselves. It is reported
    rather than refused: the clock may be wrong, the sheet may have been
    regenerated for formatting, and calling an honest team dishonest over a
    timestamp would be worse than the thing it guards. Returns an empty
    string when there is nothing to say.
    """
    written = _parse_utc(predictions.get("generated"))
    if written is None:
        return ""
    stamps = [_parse_utc(row.get("when_utc"))
              for row in (data.get("rows") or []) if isinstance(row, dict)]
    earliest = min((s for s in stamps if s is not None), default=None)
    if earliest is None or written <= earliest:
        return ""
    return (f"the prediction sheet is dated {written:%Y-%m-%d %H:%M}Z, after "
            f"the first hit it predicts ({earliest:%Y-%m-%d %H:%M}Z). A "
            f"prediction recorded after the results is not a prediction -- "
            f"check the clock, or treat the delta below as commentary")


# ---------------------------------------------------------------------------
# Rules against telemetry: which of our own deliverables cannot fire
# ---------------------------------------------------------------------------

def all_data_sources() -> dict[str, DataSource]:
    """Every declared telemetry source, by its name.

    One name can appear under more than one vector; they describe the same
    source, so the first wins and a test asserts they do not disagree about
    default_on.
    """
    sources: dict[str, DataSource] = {}
    for coverage in VECTORS.values():
        for source in coverage.telemetry:
            sources.setdefault(source.source, source)
    return sources


def rules_for_vector(vector: str, cfg=None) -> list[SigmaRule]:
    """The rules that would have to fire for a hit on this vector.

    Matched on ATT&CK technique, which is the only thing a rule and a vector
    genuinely share. A rule tagged with a technique this vector exercises is
    a rule that claims this hit.
    """
    coverage = VECTORS.get((vector or "").lower())
    if coverage is None:
        return []
    wanted = set(coverage.technique_ids)
    return [rule for rule in generate_rules(cfg)
            if wanted & set(rule.technique_ids)]


@dataclass(frozen=True)
class InertRule:
    """A rule that was shipped and may not be able to fire."""
    filename: str
    title: str
    source: str
    reason: str
    demonstrated: bool      # measured, rather than inferred from default_on


def inert_rules(data: dict | None = None, cfg=None) -> list[InertRule]:
    """Rules we shipped that cannot fire, or may not be able to.

    A tool that counts its own deliverables as value is grading its own
    homework, and four Sigma rules in a directory look like four detections
    whether or not the telemetry beneath them exists. Two strengths of
    claim, kept apart because they are different sentences:

      * PRESUMED -- the rule needs a source declared `default_on=False`. We
        have not measured anything; we know Windows ships with it off.
      * DEMONSTRATED -- a hit on this rule's vector came back
        `no_telemetry`, so for that hit nothing recorded anything at all.

    The demonstrated case deliberately does NOT name which source was
    missing. A `no_telemetry` answer says the chain produced nothing; it
    does not say which link broke, and picking one would be inventing a
    finding. The vector's sources are listed for the reader to work through.
    """
    sources = all_data_sources()
    out: list[InertRule] = []

    for rule in generate_rules(cfg):
        for name in rule.requires:
            source = sources.get(name)
            if source is not None and not source.default_on:
                out.append(InertRule(
                    filename=rule.filename, title=rule.title, source=name,
                    reason=f"{name} is off by default on Windows; enable it "
                           f"or this rule cannot fire",
                    demonstrated=False))

    if data:
        # The whole vector blind, not merely one hit of it. One host among
        # twelve recording nothing is a problem with that host; every
        # answered hit recording nothing is a collection gap. This is the
        # same threshold control_verdicts uses, deliberately -- two
        # different answers to "is the telemetry there" would be a
        # contradiction inside one report.
        blind = {v for v, outcome in by_vector(data).items()
                 if outcome.answered and outcome.blind == outcome.answered}
        for vector in sorted(blind):
            coverage = VECTORS.get(vector)
            for rule in rules_for_vector(vector, cfg):
                out.append(InertRule(
                    filename=rule.filename, title=rule.title,
                    source=(", ".join(s.source for s in coverage.telemetry)
                            if coverage else ""),
                    reason=f"every answered {vector} hit came back 'no "
                           f"telemetry', so nothing recorded any of them; "
                           f"which of this vector's sources is missing is "
                           f"not established",
                    demonstrated=True))
    return out


@dataclass(frozen=True)
class Unfired:
    """Rules that claim a vector whose hits were logged and never alerted."""
    vector: str
    label: str
    hits: int
    # Rules whose telemetry is on by default, so deploying them should work.
    deployable: tuple[str, ...]
    # Rules that match but need a source enabled first. Kept apart because
    # telling somebody to deploy a rule that cannot fire is worse advice
    # than saying nothing at all.
    needs_telemetry: tuple[str, ...]


def unfired_rules(data: dict, cfg=None) -> list[Unfired]:
    """The highest-value gap in the worksheet, grouped per vector.

    This is the one place the tool can close the loop all the way to a fix:
    the telemetry existed, no alert fired, and the rule that would have
    fired is one we already shipped. Naming it turns a finding into a
    deployment step.

    Grouped per vector rather than per hit, because the rules that claim a
    hit are a property of its vector -- one line per vector says the same
    thing as twenty identical lines per hit, and the twenty teach a reader
    to skim.
    """
    sources = all_data_sources()
    counts: dict[str, int] = {}
    for row in data.get("rows") or []:
        if _answer_of(row) != OUTCOME_LOGGED:
            continue
        vector = str(row.get("vector") or "unknown").lower()
        counts[vector] = counts.get(vector, 0) + 1

    out: list[Unfired] = []
    for vector, hits in sorted(counts.items()):
        coverage = VECTORS.get(vector)
        deployable: list[str] = []
        blocked: list[str] = []
        for rule in rules_for_vector(vector, cfg):
            off = [name for name in rule.requires
                   if name in sources and not sources[name].default_on]
            (blocked if off else deployable).append(rule.filename)
        out.append(Unfired(
            vector=vector, label=coverage.label if coverage else vector,
            hits=hits, deployable=tuple(deployable),
            needs_telemetry=tuple(blocked)))
    return out


# ---------------------------------------------------------------------------
# The negative control: is the pipeline working at all?
# ---------------------------------------------------------------------------
#
# An exercise that detects nothing is ambiguous. Either the blue team is
# blind, or the exercise never really ran, or the telemetry never reached
# the SIEM -- three findings with three different owners, and reporting the
# first when it was the third is how a purple team loses its welcome.
#
# The control is NOT a new action. ColdLight executes nothing extra for
# this: it names which of the things the awareness test already did was
# unmissable on a managed host, and asks whether THAT was seen. If the
# unmissable thing was not seen, the finding is instrumentation, not
# detection.
#
# Crucially, not every vector has one. A link or a QR code can be opened on
# a personal phone over cellular, where no corporate telemetry exists by
# construction and silence is the expected result rather than a failure --
# which is what the qr gap text has always said. Those vectors get no
# control, and this says so rather than inventing one.

VERDICT_WORKING = "pipeline_confirmed"
VERDICT_BROKEN = "pipeline_suspect"
VERDICT_NO_CONTROL = "no_control_for_this_vector"
VERDICT_UNANSWERED = "not_established"


@dataclass(frozen=True)
class ControlVerdict:
    vector: str
    verdict: str
    control: str
    detail: str


def control_verdicts(data: dict) -> list[ControlVerdict]:
    """Per vector: can silence here be read as a detection failure at all?"""
    out: list[ControlVerdict] = []
    for vector, outcome in sorted(by_vector(data).items()):
        coverage = VECTORS.get(vector)
        control = coverage.control if coverage else ""
        if not control:
            out.append(ControlVerdict(
                vector, VERDICT_NO_CONTROL, "",
                f"{vector} has no source that must see a hit: it can be "
                f"opened off the corporate network entirely, so silence "
                f"here is not evidence of a detection gap"))
            continue
        if not outcome.answered:
            out.append(ControlVerdict(
                vector, VERDICT_UNANSWERED, control,
                "no outcome recorded for this vector yet"))
            continue
        if outcome.blind == outcome.answered:
            out.append(ControlVerdict(
                vector, VERDICT_BROKEN, control,
                f"every answered {vector} hit recorded no telemetry at all, "
                f"including {control}, which is on by default and sees a "
                f"hit on any managed host. Treat this as an instrumentation "
                f"failure to rule out before reading it as a detection gap"))
            continue
        out.append(ControlVerdict(
            vector, VERDICT_WORKING, control,
            f"at least one {vector} hit produced telemetry, so the chain "
            f"works and a miss on another hit is a detection gap rather "
            f"than a collection one"))
    return out


# ---------------------------------------------------------------------------
# Purple-team analysis over recorded outcomes
# ---------------------------------------------------------------------------
#
# Everything below is a pure function over (sheet, hits). Each figure carries
# the denominator it was computed over, and a figure that cannot be computed
# honestly is left out rather than estimated. A detection metric with a
# flattering denominator is worse than no metric: it survives into a slide.

# Below this many answered hits a rate is not reported as a rate. Not a
# confidence interval -- just the point under which a percentage misleads
# more than it informs. Three of four is 75% and means almost nothing.
MIN_RATE_SAMPLE = 5

# How a clock skew between the hit and the alert is treated. An alert
# timestamped BEFORE the thing it alerted on is a data error, not a negative
# latency, and silently clamping it to zero would turn a broken clock into a
# flattering MTTD.
MAX_PLAUSIBLE_LATENCY_HOURS = 168


def _answer_of(row) -> str | None:
    """The normalised answer in a row, or None if it carries none.

    summarise_outcomes is the strict reader and raises on an answer it does
    not know. The analysis functions run after it, over a sheet it accepted,
    so here an unknown value can only mean the caller skipped validation --
    in which case it is not an answer and must not be counted as one.
    """
    outcome = row.get("outcome") if isinstance(row, dict) else None
    if not isinstance(outcome, str) or not outcome.strip():
        return None
    key = outcome.strip().lower().replace(" ", "_").replace("-", "_")
    return key if key in ANSWERS else None


def _parse_utc(text):
    """An ISO-8601 instant, or None. Never raises: this runs over a file a
    human edited by hand."""
    value = (text or "").strip() if isinstance(text, str) else ""
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return (parsed.replace(tzinfo=timezone.utc)
            if parsed.tzinfo is None else parsed)


@dataclass
class VectorOutcome:
    """What was established for one vector."""
    vector: str
    label: str = ""
    total: int = 0
    counts: dict[str, int] = field(default_factory=dict)
    unanswered: int = 0

    @property
    def answered(self) -> int:
        return sum(self.counts.get(a, 0) for a in ANSWERS)

    @property
    def alerted(self) -> int:
        return self.counts.get(OUTCOME_ALERTED, 0)

    @property
    def missed(self) -> int:
        return sum(self.counts.get(a, 0) for a in MISSES)

    @property
    def blind(self) -> int:
        """Hits nothing recorded at all -- a collection gap, not a rule gap."""
        return self.counts.get(OUTCOME_NO_TELEMETRY, 0)

    @property
    def alerted_rate(self) -> float | None:
        """None below MIN_RATE_SAMPLE, and None with nothing answered.

        A rate over four hits is a number people quote and nobody qualifies,
        so it is not offered. `alerted` and `answered` are always available
        for a reader who wants to do the division knowing the n.
        """
        if self.answered < MIN_RATE_SAMPLE:
            return None
        return self.alerted / self.answered

    def to_dict(self) -> dict:
        return {"vector": self.vector, "label": self.label,
                "total": self.total, "answered": self.answered,
                "unanswered": self.unanswered, "alerted": self.alerted,
                "missed": self.missed, "blind": self.blind,
                "counts": dict(self.counts),
                "alerted_rate": (round(self.alerted_rate, 3)
                                 if self.alerted_rate is not None else None)}


def by_vector(data: dict, hits: list[dict] | None = None
              ) -> dict[str, VectorOutcome]:
    """Recorded outcomes grouped by the vector that produced the hit.

    The vector is read from the sheet's own row, which outcome_skeleton
    copied off the hit. Falling back to the hits database would make this
    disagree with itself when the two have drifted, and the sheet is the
    artifact somebody answered against.
    """
    out: dict[str, VectorOutcome] = {}
    for row in data.get("rows") or []:
        if not isinstance(row, dict):
            continue
        vector = str(row.get("vector") or "unknown").lower()
        coverage = VECTORS.get(vector)
        entry = out.setdefault(vector, VectorOutcome(
            vector=vector, label=coverage.label if coverage else vector))
        entry.total += 1
        answer = _answer_of(row)
        if answer is None:
            entry.unanswered += 1
        else:
            entry.counts[answer] = entry.counts.get(answer, 0) + 1
    return out


@dataclass
class Latency:
    """Measured time-to-alert, over the hits that alerted at all."""
    samples: list[tuple[str, int]] = field(default_factory=list)
    # alerted rows carrying no alerted_at: the reason the denominator below
    # is not simply "the hits that alerted".
    untimed: int = 0
    implausible: list[str] = field(default_factory=list)

    @property
    def count(self) -> int:
        return len(self.samples)

    @property
    def mean_seconds(self) -> int | None:
        if not self.samples:
            return None
        return round(sum(s for _k, s in self.samples) / len(self.samples))

    @property
    def median_seconds(self) -> int | None:
        if not self.samples:
            return None
        ordered = sorted(s for _k, s in self.samples)
        middle = len(ordered) // 2
        if len(ordered) % 2:
            return ordered[middle]
        return round((ordered[middle - 1] + ordered[middle]) / 2)

    @property
    def worst_seconds(self) -> int | None:
        return max((s for _k, s in self.samples), default=None)

    def to_dict(self) -> dict:
        return {"timed": self.count, "untimed": self.untimed,
                "mean_seconds": self.mean_seconds,
                "median_seconds": self.median_seconds,
                "worst_seconds": self.worst_seconds,
                "implausible": list(self.implausible)}


def detection_latency(data: dict) -> Latency:
    """Time from the hit to the alert, for rows that recorded both.

    Computable ONLY for rows answered `alerted` and carrying an alerted_at,
    so the denominator is "of the hits we detected and timed" -- never "of
    all hits". That distinction is the whole value of the number: a mean
    time to detect over a set that excludes everything undetected is the
    figure every vendor quotes, and quoting it without its denominator is
    how an organisation that catches one attack in five reports a healthy
    four-minute MTTD.

    An alert timestamped before its hit is reported, not clamped. A negative
    latency is a broken clock or a mistyped date, and silently treating it
    as zero would launder a data error into a flattering number.
    """
    result = Latency()
    for row in data.get("rows") or []:
        if _answer_of(row) != OUTCOME_ALERTED:
            continue
        when = _parse_utc(row.get("when_utc"))
        alerted = _parse_utc(row.get("alerted_at"))
        run_id = str(row.get("run_id") or "?")
        if when is None or alerted is None:
            result.untimed += 1
            continue
        delta = int((alerted - when).total_seconds())
        if delta < 0 or delta > MAX_PLAUSIBLE_LATENCY_HOURS * 3600:
            result.implausible.append(run_id)
            continue
        result.samples.append((run_id, delta))
    return result


# Hours treated as inside a normal working day, in the hit's own recorded
# time. Deliberately crude and deliberately stated: the point is not to
# model a shift rota but to notice when every miss is at 03:00, and a
# reader has to be able to see which hours were counted.
BUSINESS_HOURS = range(8, 19)


@dataclass
class ShiftCoverage:
    """Outcomes split by when the hit happened."""
    buckets: dict[str, VectorOutcome] = field(default_factory=dict)
    undated: int = 0

    @property
    def comparable(self) -> bool:
        """Whether both buckets hold enough answered hits to be contrasted.

        Two buckets of three hits each will always differ, and the
        difference will always be noise. Below the floor this reports
        nothing rather than a finding somebody will act on.
        """
        inside = self.buckets.get("business_hours")
        outside = self.buckets.get("out_of_hours")
        return bool(inside and outside
                    and inside.answered >= MIN_RATE_SAMPLE
                    and outside.answered >= MIN_RATE_SAMPLE)

    def to_dict(self) -> dict:
        return {"comparable": self.comparable, "undated": self.undated,
                "buckets": {k: v.to_dict() for k, v in self.buckets.items()}}


def shift_coverage(data: dict) -> ShiftCoverage:
    """Detection inside and outside working hours.

    A different KIND of finding from the rest of this module: when misses
    cluster out of hours, the gap is a rota, not a rule, and no amount of
    detection engineering fixes it. Computed from timestamps already
    collected, and reported only when both buckets carry enough answered
    hits to contrast -- see ShiftCoverage.comparable.
    """
    result = ShiftCoverage()
    for row in data.get("rows") or []:
        if not isinstance(row, dict):
            continue
        when = _parse_utc(row.get("when_utc"))
        if when is None:
            result.undated += 1
            continue
        weekend = when.weekday() >= 5
        name = ("business_hours"
                if (not weekend and when.hour in BUSINESS_HOURS)
                else "out_of_hours")
        entry = result.buckets.setdefault(name, VectorOutcome(
            vector=name,
            label=("Mon-Fri " f"{BUSINESS_HOURS.start:02d}:00-"
                   f"{BUSINESS_HOURS.stop - 1:02d}:59 UTC"
                   if name == "business_hours"
                   else "evenings, nights and weekends, UTC")))
        entry.total += 1
        answer = _answer_of(row)
        if answer is None:
            entry.unanswered += 1
        else:
            entry.counts[answer] = entry.counts.get(answer, 0) + 1
    return result


def _fmt_seconds(value) -> str:
    if value is None:
        return "-"
    if value < 90:
        return f"{value}s"
    if value < 5400:
        return f"{value // 60}m {value % 60:02d}s"
    return f"{value // 3600}h {(value % 3600) // 60:02d}m"


def purple_report(data: dict, *, predictions: dict | None = None,
                  previous: dict | None = None, cfg=None,
                  hits: list[dict] | None = None) -> str:
    """Everything the recorded outcomes support, and nothing they do not.

    Each section omits itself when the data cannot carry it. A purple-team
    report that prints an empty "mean time to detect: -" teaches the reader
    to skim past the sections that do have numbers.
    """
    out: list[str] = [outcome_report(summarise_outcomes(data, hits))]

    vectors = by_vector(data)
    if vectors:
        out.append("")
        out.append("Per vector")
        for vector, outcome in sorted(vectors.items()):
            rate = ("" if outcome.alerted_rate is None
                    else f"  ({100 * outcome.alerted_rate:.0f}% alerted)")
            out.append(f"   {outcome.label or vector}: {outcome.alerted} "
                       f"alerted, {outcome.missed} missed, "
                       f"{outcome.unanswered} unchecked{rate}")
        if any(o.alerted_rate is None and o.answered for o in vectors.values()):
            out.append(f"   (a rate is only shown at {MIN_RATE_SAMPLE}+ "
                       f"answered hits -- below that it misleads)")

    verdicts = control_verdicts(data)
    suspect = [v for v in verdicts if v.verdict == VERDICT_BROKEN]
    nocontrol = [v for v in verdicts if v.verdict == VERDICT_NO_CONTROL]
    if suspect:
        out.append("")
        out.append("!! Is the pipeline working at all?")
        for verdict in suspect:
            out.append(f"   {verdict.vector}: {verdict.detail}")
    if nocontrol:
        out.append("")
        out.append("Vectors where silence is NOT evidence of a gap:")
        for verdict in nocontrol:
            out.append(f"   {verdict.vector}: {verdict.detail}")

    latency = detection_latency(data)
    if latency.count or latency.untimed or latency.implausible:
        out.append("")
        out.append("Time to alert")
        if latency.count:
            out.append(f"   median {_fmt_seconds(latency.median_seconds)}, "
                       f"mean {_fmt_seconds(latency.mean_seconds)}, "
                       f"worst {_fmt_seconds(latency.worst_seconds)}")
            out.append(f"   over the {latency.count} hit(s) that alerted AND "
                       f"recorded a time -- not over all hits, and not over "
                       f"all that alerted")
        if latency.untimed:
            out.append(f"   {latency.untimed} alerted hit(s) recorded no "
                       f"alert time, so they are not in the figures above")
        if latency.implausible:
            out.append(f"   !! {len(latency.implausible)} hit(s) alerted "
                       f"before they happened, which is a clock or a typo: "
                       f"{', '.join(latency.implausible[:4])}")

    shift = shift_coverage(data)
    if shift.comparable:
        out.append("")
        out.append("By time of day")
        for name in ("business_hours", "out_of_hours"):
            bucket = shift.buckets.get(name)
            if bucket:
                out.append(f"   {bucket.label}: {bucket.alerted} of "
                           f"{bucket.answered} answered hit(s) alerted")
        out.append("   A gap that is only out of hours is a rota, not a rule.")
    elif shift.buckets:
        out.append("")
        out.append(f"By time of day: not compared -- both buckets need "
                   f"{MIN_RATE_SAMPLE}+ answered hits and one does not have "
                   f"them.")

    unfired = unfired_rules(data, cfg)
    if unfired:
        out.append("")
        out.append("Logged but never alerted -- the telemetry was there and "
                   "the rule is already written:")
        for item in unfired:
            out.append(f"   {item.label or item.vector}, {item.hits} hit(s):")
            if item.deployable:
                out.append(f"      deploy {', '.join(item.deployable)}")
            if item.needs_telemetry:
                out.append(
                    f"      {', '.join(item.needs_telemetry)} also "
                    f"{'match' if len(item.needs_telemetry) > 1 else 'matches'}"
                    f", but need{'' if len(item.needs_telemetry) > 1 else 's'} "
                    f"a source enabled first -- see below")
            if not item.deployable and not item.needs_telemetry:
                out.append("      no rule we ship claims this vector")

    inert = inert_rules(data, cfg)
    if inert:
        out.append("")
        out.append("Rules we shipped that may not be able to fire:")
        for item in sorted(inert, key=lambda i: (i.demonstrated, i.filename)):
            mark = "measured " if item.demonstrated else "presumed  "
            out.append(f"   [{mark.strip()}] {item.filename}: {item.reason}")

    if predictions is not None:
        out.append("")
        out.append("Predicted against measured")
        late = prediction_was_late(predictions, data)
        if late:
            out.append(f"   !! {late}")
        for delta in overconfidence(predictions, data):
            out.append(f"   {delta.label or delta.vector}: {delta.detail}")

    if previous is not None:
        out.append("")
        out.append("Against the last exercise")
        drifts = compare_outcomes(data, previous)
        worse = [d for d in drifts if d.verdict == DECAY_REGRESSED]
        if worse:
            out.append(f"   !! {len(worse)} vector(s) detect LESS than they "
                       f"did:")
        for drift in drifts:
            out.append(f"   {drift.vector}: {drift.verdict} -- {drift.detail}")

    return "\n".join(out)


def navigator_json(name: str | None = None,
                   outcomes: dict | None = None) -> str:
    return json.dumps(navigator_layer(name, outcomes), indent=2)
