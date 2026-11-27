"""Tests for coldlight_vulnintel. Fully offline: the HTTP layer is stubbed."""

import json
from pathlib import Path

import pytest

import coldlight_vulnintel as vi


# ---------------------------------------------------------------------------
# Manifest parsers
# ---------------------------------------------------------------------------

def test_parse_requirements_takes_pins_only():
    text = """
    # a comment
    requests==2.25.1
    jinja2[i18n]==2.4.1
    flask>=1.0            # not pinned -> skipped
    -r other-requirements.txt
    -e .
    urllib3==1.26.5 ; python_version >= "3.7"
    """
    assert vi.parse_requirements(text) == [
        ("requests", "2.25.1"),
        ("jinja2", "2.4.1"),
        ("urllib3", "1.26.5"),
    ]


def test_parse_package_lock_v3():
    text = json.dumps({
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "my-app", "version": "1.0.0"},
            "node_modules/lodash": {"version": "4.17.11"},
            "node_modules/minimist": {"version": "1.2.0"},
        },
    })
    assert sorted(vi.parse_package_lock(text)) == [
        ("lodash", "4.17.11"),
        ("minimist", "1.2.0"),
    ]


def test_parse_package_lock_v1_walks_nested_deps():
    text = json.dumps({
        "lockfileVersion": 1,
        "dependencies": {
            "lodash": {"version": "4.17.11"},
            "express": {
                "version": "4.16.0",
                "dependencies": {"qs": {"version": "6.5.1"}},
            },
        },
    })
    assert sorted(vi.parse_package_lock(text)) == [
        ("express", "4.16.0"),
        ("lodash", "4.17.11"),
        ("qs", "6.5.1"),
    ]


def test_parse_package_json_strips_range_prefixes():
    text = json.dumps({
        "dependencies": {"lodash": "^4.17.11", "axios": "~0.21.0"},
        "devDependencies": {"jest": ">=26.0.0"},
        "optionalDependencies": {"fsevents": "*"},   # no base version -> skipped
    })
    got = dict(vi.parse_package_json(text))
    assert got == {"lodash": "4.17.11", "axios": "0.21.0", "jest": "26.0.0"}


def test_parse_go_mod_block_and_single_line():
    text = """
    module example.com/app

    go 1.21

    require github.com/single/dep v1.0.0

    require (
        github.com/gogo/protobuf v1.3.1
        golang.org/x/text v0.3.2 // indirect
    )
    """
    got = dict(vi.parse_go_mod(text))
    assert got["github.com/gogo/protobuf"] == "1.3.1"   # 'v' stripped for OSV
    assert got["golang.org/x/text"] == "0.3.2"
    assert got["github.com/single/dep"] == "1.0.0"


def test_parse_cargo_lock():
    text = """
version = 3

[[package]]
name = "smallvec"
version = "0.6.13"

[[package]]
name = "serde"
version = "1.0.136"
"""
    assert sorted(vi.parse_cargo_lock(text)) == [
        ("serde", "1.0.136"),
        ("smallvec", "0.6.13"),
    ]


# ---------------------------------------------------------------------------
# Manifest discovery
# ---------------------------------------------------------------------------

def test_discover_manifests_finds_and_skips(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.25.1")
    (tmp_path / "go.mod").write_text("module x\nrequire a/b v1.0.0\n")

    vendored = tmp_path / "node_modules" / "evil"
    vendored.mkdir(parents=True)
    (vendored / "package.json").write_text("{}")

    found = {p.name for p, _eco, _parser in
             vi.discover_manifests(tmp_path).found}
    assert found == {"requirements.txt", "go.mod"}


def test_lockfile_wins_over_package_json(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"a": "1.0.0"}}))
    (tmp_path / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 3,
        "packages": {"node_modules/a": {"version": "1.0.0"}},
    }))
    found = {p.name for p, _eco, _parser in
             vi.discover_manifests(tmp_path).found}
    assert found == {"package-lock.json"}


# ---------------------------------------------------------------------------
# Saying what was NOT read
#
# A scan that drops what it cannot read reports "0 not checked" without ever
# having looked -- the one claim in the report that is about its own blind
# spots. These cover both halves of that: files no parser covers, and
# components inside a file that was read but whose version it could not
# resolve.
# ---------------------------------------------------------------------------

def test_a_file_no_parser_covers_is_reported_not_dropped(tmp_path):
    # bun.lockb: still unparsed, and still npm, which is what this
    # test needs. yarn.lock is read now.
    (tmp_path / "bun.lockb").write_bytes(b"\x00bun\x00")
    scan = vi.discover_manifests(tmp_path)
    assert scan.found == []
    assert [(p.name, eco) for p, eco in scan.not_read] == [("bun.lockb", "npm")]


def test_an_unread_file_is_reported_beside_a_readable_one(tmp_path):
    """The measured case, which was npm-shrinkwrap.json: a package.json gave
    twelve direct dependencies at approximate versions while the shrinkwrap
    beside it resolved four hundred and forty-three, and letting the readable
    file stand as cover for the unreadable one is how the first came to be
    reported in place of the second.

    That file is parsed now, so the example here is a pnpm lockfile, which is
    not. Keeping the original example would leave this passing while
    asserting something about data the scanner can no longer produce."""
    (tmp_path / "package.json").write_text(
        json.dumps({"dependencies": {"a": "1.0.0"}}))
    (tmp_path / "bun.lockb").write_bytes(b"\x00bun\x00")
    scan = vi.discover_manifests(tmp_path)
    assert [p.name for p, _e, _pa in scan.found] == ["package.json"]
    assert [p.name for p, _e in scan.not_read] == ["bun.lockb"]


def test_a_tree_of_only_unreadable_files_is_not_an_empty_scan(tmp_path):
    """No readable manifest, so the scan returns early -- but it has to carry
    the unread file out with it, or an unscannable repository reads exactly
    like a clean one."""
    # Gemfile.lock: one of the four formats still without a parser.
    (tmp_path / "Gemfile.lock").write_text("GEM\n  specs:\n")
    result = vi.scan_dependencies(tmp_path)  # no network: nothing to look up
    assert result.packages_checked == 0
    assert result.manifests == []
    assert [Path(p).name for p, _e in result.manifests_not_read] == [
        "Gemfile.lock"]


def test_a_file_that_is_not_a_dependency_file_is_not_reported(tmp_path):
    """The NOT READ line is the one warning a reader is meant to trust. Files
    that often hold no dependencies at all -- pyproject.toml, Cargo.toml,
    build.gradle -- are left off the list for that reason, and go.sum is left
    off because the go.mod it belongs to was read."""
    for name in ("README.md", "pyproject.toml", "Cargo.toml",
                 "build.gradle", "go.sum", "tsconfig.json"):
        (tmp_path / name).write_text("")
    scan = vi.discover_manifests(tmp_path)
    assert scan.not_read == []


def test_an_unreadable_file_named_directly_is_reported(tmp_path):
    path = tmp_path / "Gemfile.lock"
    path.write_text("GEM\n")
    scan = vi.discover_manifests(path)
    assert scan.found == []
    assert [p.name for p, _e in scan.not_read] == ["Gemfile.lock"]


def test_no_format_is_both_parsed_and_unparsed():
    """A file on both lists would be read and then reported as unread. The
    two tables have to stay disjoint, and nothing else enforces it."""
    for name in vi.UNPARSED_MANIFESTS:
        assert vi._manifest_for(Path(name)) is None, name


@pytest.mark.parametrize("table", ["MANIFESTS", "UNPARSED_MANIFESTS"])
def test_every_ecosystem_name_is_one_osv_accepts(table):
    """Checked per entry, not as a set. An earlier version of this asserted
    that npm and PyPI appeared somewhere in both tables, which stayed true
    with one entry misspelt -- and OSV answers an unrecognised ecosystem with
    HTTP 400, so one wrong name costs every lookup in it."""
    for name, value in getattr(vi, table).items():
        eco = value[0] if isinstance(value, tuple) else value
        assert eco in vi.OSV_ECOSYSTEMS, (name, eco)


def test_the_parsers_cover_the_ecosystems_they_claim():
    """requirements*.txt is handled outside MANIFESTS, so its ecosystem is
    spelled in a third place and this is the only thing that compares it."""
    assert vi._manifest_for(Path("requirements.txt"))[0] in vi.OSV_ECOSYSTEMS
    assert vi._manifest_for(Path("requirements-dev.txt"))[0] == "PyPI"


# ---- components inside a file that WAS read --------------------------------

def test_a_requirements_range_is_reported_not_dropped():
    skipped = []
    got = vi.parse_requirements(
        "pinned==1.0\nranged>=2.0\nloose\n", skipped)
    assert got == [("pinned", "1.0")]
    assert sorted(n for n, _r in skipped) == ["loose", "ranged"]
    assert {r for _n, r in skipped} == {vi.NO_PINNED_VERSION}


def test_a_pip_flag_is_not_reported_as_a_dependency():
    """Only lines that name a package count. A flag or an include is not a
    dependency nobody checked, and reporting it would spend the warning."""
    skipped = []
    vi.parse_requirements(
        "# a comment\n\n-r other.txt\n--index-url https://x.invalid\n",
        skipped)
    assert skipped == []


def test_a_bare_major_in_package_json_is_reported():
    """Eight of twenty dependencies on the first repository measured were
    bare majors, and all eight left no trace."""
    skipped = []
    got = vi.parse_package_json(json.dumps({"dependencies": {
        "exact": "1.2.3", "caret": "^18", "tag": "latest",
        "workspace": "workspace:*", "git": "github:o/r",
    }}), skipped)
    assert got == [("exact", "1.2.3")]
    assert sorted(n for n, _r in skipped) == [
        "caret", "git", "tag", "workspace"]


def test_a_non_string_package_json_spec_is_reported():
    skipped = []
    vi.parse_package_json(
        json.dumps({"dependencies": {"odd": {"version": "1.0.0"}}}), skipped)
    assert [n for n, _r in skipped] == ["odd"]


def test_a_lockfile_entry_with_no_version_is_reported():
    skipped = []
    got = vi.parse_package_lock(json.dumps({
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "root"},
            "node_modules/a": {"version": "1.0.0"},
            "node_modules/b": {"link": True, "resolved": "../b"},
        },
    }), skipped)
    assert got == [("a", "1.0.0")]
    assert [n for n, _r in skipped] == ["b"]


def test_a_go_require_without_a_version_is_reported():
    skipped = []
    got = vi.parse_go_mod(
        "module x\nrequire (\n  a/b v1.0.0\n  c/d\n)\n", skipped)
    assert got == [("a/b", "1.0.0")]
    assert [n for n, _r in skipped] == ["c/d"]


def test_a_cargo_package_without_a_version_is_reported():
    skipped = []
    got = vi.parse_cargo_lock(
        '[[package]]\nname = "a"\nversion = "1.0.0"\n\n'
        '[[package]]\nname = "b"\n', skipped)
    assert got == [("a", "1.0.0")]
    assert [n for n, _r in skipped] == ["b"]


@pytest.mark.parametrize("parser, text, expected", [
    ("parse_requirements", "a==1.0", [("a", "1.0")]),
    ("parse_package_json", '{"dependencies": {"a": "1.0.0"}}',
     [("a", "1.0.0")]),
    ("parse_package_lock",
     '{"lockfileVersion": 3, "packages": {"node_modules/a": '
     '{"version": "1.0.0"}}}', [("a", "1.0.0")]),
    ("parse_go_mod", "require a/b v1.0.0", [("a/b", "1.0.0")]),
    ("parse_cargo_lock", '[[package]]\nname = "a"\nversion = "1.0.0"',
     [("a", "1.0.0")]),
])
def test_every_parser_still_works_without_the_skip_list(parser, text, expected):
    """The list is optional, so a caller that does not care what was dropped
    -- which is every caller outside scan_dependencies -- keeps working."""
    assert getattr(vi, parser)(text) == expected


# ---- what the scan and the reports do with it -----------------------------

def _unpinned_tree(tmp_path, **specs):
    """A package.json nothing in it can be looked up, so scan_dependencies
    reaches no network: there are no jobs to run."""
    (tmp_path / "package.json").write_text(
        json.dumps({"dependencies": specs or {"react": "^18"}}))
    return vi.scan_dependencies(tmp_path)


def test_an_unpinned_component_reaches_not_checked(tmp_path):
    result = _unpinned_tree(tmp_path)
    assert result.packages_checked == 0
    assert result.not_checked == 1
    assert result.not_checked_reasons == {vi.NO_PINNED_VERSION: 1}


def test_the_same_unpinned_package_twice_counts_once(tmp_path):
    """Checked packages are de-duplicated by identity, so the unknowns beside
    them have to be too, or the two halves of "N of M" are counted on
    different bases."""
    for folder in ("one", "two"):
        sub = tmp_path / folder
        sub.mkdir()
        (sub / "package.json").write_text(
            json.dumps({"dependencies": {"react": "^18"}}))
    result = vi.scan_dependencies(tmp_path)
    assert result.not_checked == 1


def test_the_report_says_which_files_were_not_read(tmp_path):
    (tmp_path / "mix.lock").write_text("%{}\n")
    out = vi.text_report(vi.scan_dependencies(tmp_path))
    assert "NOT READ" in out
    assert "mix.lock" in out
    assert "UNKNOWN, not clean" in out


def test_nothing_found_is_not_claimed_beside_an_unread_file(tmp_path):
    """"No dependency manifests found" printed next to a NOT READ list says
    two opposite things in one report."""
    (tmp_path / "composer.lock").write_text("{}")
    out = vi.text_report(vi.scan_dependencies(tmp_path))
    assert "No dependency manifests found" not in out


def test_nothing_found_is_still_said_when_nothing_was_found(tmp_path):
    (tmp_path / "README.md").write_text("hi")
    out = vi.text_report(vi.scan_dependencies(tmp_path))
    assert "No dependency manifests found" in out


def test_the_json_report_carries_the_unread_files(tmp_path):
    (tmp_path / "bun.lockb").write_bytes(b"\x00bun\x00")
    payload = vi.json_report(vi.scan_dependencies(tmp_path))
    assert payload["manifests_not_read"] == [
        {"path": str(tmp_path / "bun.lockb"), "ecosystem": "npm"}]


def test_an_unpinned_component_is_not_folded_into_the_file_count(tmp_path):
    """Files and components are different units. Counting an unread file as a
    component would make "N of M components" false in a new way."""
    (tmp_path / "package.json").write_text(
        json.dumps({"dependencies": {"react": "^18"}}))
    (tmp_path / "bun.lockb").write_bytes(b"\x00bun\x00")
    result = vi.scan_dependencies(tmp_path)
    assert result.not_checked == 1               # the component
    assert len(result.manifests_not_read) == 1   # the file, counted apart


# ---------------------------------------------------------------------------
# NVD parsing
# ---------------------------------------------------------------------------

NVD_FIXTURE = {
    "cve": {
        "id": "CVE-2021-44228",
        "published": "2021-12-10T10:15:09.143",
        "descriptions": [
            {"lang": "es", "value": "ignorar"},
            {"lang": "en", "value": "JNDI features do not protect against attacker "
                                    "controlled LDAP endpoints."},
        ],
        "metrics": {
            "cvssMetricV31": [{
                "type": "Primary",
                "cvssData": {
                    "baseScore": 10.0,
                    "baseSeverity": "CRITICAL",
                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                },
            }],
        },
        "weaknesses": [{"description": [{"lang": "en", "value": "CWE-502"}]}],
        "references": [
            {"url": "https://logging.apache.org/log4j/2.x/security.html"},
            {"url": "https://www.exploit-db.com/exploits/50592"},
        ],
    }
}


def test_parse_nvd_cve_extracts_everything():
    f = vi.parse_nvd_cve(NVD_FIXTURE)
    assert f.identifier == "CVE-2021-44228"
    assert f.severity == "CRITICAL"
    assert f.cvss_score == 10.0
    assert f.cvss_vector.startswith("CVSS:3.1/")
    assert f.cwe == "CWE-502"
    assert "JNDI" in f.summary
    assert f.published == "2021-12-10"
    assert f.exploitdb_refs == ["https://www.exploit-db.com/exploits/50592"]
    assert len(f.references) == 2


def test_pick_cvss_prefers_newest_version():
    metrics = {
        "cvssMetricV2": [{"cvssData": {"baseScore": 5.0, "vectorString": "AV:N"}}],
        "cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL",
                                        "vectorString": "CVSS:3.1/AV:N"}}],
    }
    score, vector, severity = vi._pick_cvss(metrics)
    assert (score, severity) == (9.8, "CRITICAL")
    assert vector.startswith("CVSS:3.1")


def test_is_cve_id():
    assert vi.is_cve_id("CVE-2021-44228")
    assert vi.is_cve_id("cve-1999-0001")
    assert not vi.is_cve_id("GHSA-xxxx")
    assert not vi.is_cve_id("")


def test_nvd_lookup_rejects_non_cve():
    with pytest.raises(ValueError):
        vi.nvd_lookup("not-a-cve")


def test_nvd_lookup_uses_stubbed_http(monkeypatch):
    monkeypatch.setattr(vi, "_http_json",
                        lambda *a, **k: {"vulnerabilities": [NVD_FIXTURE]})
    monkeypatch.setattr(vi, "_nvd_throttle", lambda: None)
    f = vi.nvd_lookup("CVE-2021-44228")
    assert f is not None and f.cvss_score == 10.0


def test_nvd_lookup_returns_none_when_unknown(monkeypatch):
    monkeypatch.setattr(vi, "_http_json", lambda *a, **k: {"vulnerabilities": []})
    monkeypatch.setattr(vi, "_nvd_throttle", lambda: None)
    assert vi.nvd_lookup("CVE-1999-0001") is None


# ---------------------------------------------------------------------------
# OSV parsing
# ---------------------------------------------------------------------------

OSV_FIXTURE = {
    "id": "GHSA-462w-v97r-4m45",
    "aliases": ["CVE-2019-10906", "PYSEC-2019-217"],
    "summary": "Jinja2 sandbox escape via str.format_map",
    "published": "2019-04-10T00:00:00Z",
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}],
    "database_specific": {"severity": "HIGH"},
    "affected": [{
        "package": {"name": "jinja2", "ecosystem": "PyPI"},
        "ranges": [{"type": "ECOSYSTEM",
                    "events": [{"introduced": "0"}, {"fixed": "2.10.1"}]}],
    }],
    "references": [
        {"type": "ADVISORY", "url": "https://nvd.nist.gov/vuln/detail/CVE-2019-10906"},
        {"type": "EVIDENCE", "url": "https://www.exploit-db.com/exploits/99999"},
    ],
}


def test_parse_osv_vuln_prefers_cve_identifier():
    f = vi.parse_osv_vuln(OSV_FIXTURE, package="jinja2", ecosystem="PyPI",
                          version="2.4.1", location="requirements.txt")
    assert f.identifier == "CVE-2019-10906"          # CVE preferred over GHSA
    assert "GHSA-462w-v97r-4m45" in f.aliases
    assert "PYSEC-2019-217" in f.aliases
    assert f.severity == "HIGH"
    assert f.fixed_versions == ["2.10.1"]
    assert f.package == "jinja2"
    assert f.installed_version == "2.4.1"
    assert f.location == "requirements.txt"
    assert f.cvss_vector.startswith("CVSS:3.1/")
    assert f.exploitdb_refs == ["https://www.exploit-db.com/exploits/99999"]


def test_parse_osv_falls_back_to_osv_id_without_cve():
    vuln = dict(OSV_FIXTURE, aliases=[])
    f = vi.parse_osv_vuln(vuln, package="jinja2", ecosystem="PyPI", version="2.4.1")
    assert f.identifier == "GHSA-462w-v97r-4m45"


def test_parse_osv_skips_git_commit_hashes_as_fix_versions():
    """OSV GIT ranges carry commit SHAs. "Upgrade to 9b53045c34e6..." is
    useless remediation advice, so only ecosystem versions are kept."""
    vuln = dict(OSV_FIXTURE)
    vuln["affected"] = [{
        "package": {"name": "jinja2", "ecosystem": "PyPI"},
        "ranges": [
            {"type": "GIT", "repo": "https://github.com/pallets/jinja",
             "events": [{"introduced": "0"},
                        {"fixed": "9b53045c34e61013dc8f09b7e52a555fa16bed16"}]},
            {"type": "ECOSYSTEM",
             "events": [{"introduced": "0"}, {"fixed": "2.8.1"}]},
        ],
    }]
    finding = vi.parse_osv_vuln(vuln, package="jinja2", ecosystem="PyPI",
                                version="2.4.1")
    assert finding.fixed_versions == ["2.8.1"]


def test_parse_osv_ignores_other_packages_fixed_versions():
    vuln = dict(OSV_FIXTURE)
    vuln["affected"] = [
        {"package": {"name": "somethingelse", "ecosystem": "PyPI"},
         "ranges": [{"events": [{"fixed": "9.9.9"}]}]},
        OSV_FIXTURE["affected"][0],
    ]
    f = vi.parse_osv_vuln(vuln, package="jinja2", ecosystem="PyPI", version="2.4.1")
    assert f.fixed_versions == ["2.10.1"]


# ---------------------------------------------------------------------------
# CISA KEV
# ---------------------------------------------------------------------------

KEV_FIXTURE = {
    "dateReleased": "2026-01-01T00:00:00.000Z",
    "vulnerabilities": [
        {"cveID": "CVE-2021-44228", "vendorProject": "Apache", "product": "Log4j2",
         "vulnerabilityName": "Apache Log4j2 RCE", "dateAdded": "2021-12-10",
         "dueDate": "2021-12-24", "requiredAction": "Patch.",
         "knownRansomwareCampaignUse": "Known"},
        {"cveID": "CVE-2019-10906", "vendorProject": "Palletsprojects",
         "product": "Jinja2", "dueDate": "2022-05-03",
         "knownRansomwareCampaignUse": "Unknown"},
    ],
}


def test_kev_index_keys_on_cve():
    index = vi.kev_index(KEV_FIXTURE)
    assert set(index) == {"CVE-2021-44228", "CVE-2019-10906"}


def test_apply_kev_flags_and_promotes_severity():
    index = vi.kev_index(KEV_FIXTURE)
    findings = [
        vi.Finding(identifier="CVE-2021-44228", severity="UNKNOWN"),
        vi.Finding(identifier="CVE-2020-0000", severity="LOW"),
    ]
    vi.apply_kev(findings, index)

    assert findings[0].kev is True
    assert findings[0].ransomware is True
    assert findings[0].kev_due_date == "2021-12-24"
    assert findings[0].severity == "CRITICAL"   # exploited -> treat as critical

    assert findings[1].kev is False
    assert findings[1].severity == "LOW"         # untouched


def test_apply_kev_matches_via_alias():
    index = vi.kev_index(KEV_FIXTURE)
    f = vi.Finding(identifier="GHSA-xxxx", aliases=["CVE-2019-10906"], severity="HIGH")
    vi.apply_kev([f], index)
    assert f.kev is True
    assert f.ransomware is False
    assert f.severity == "HIGH"   # already known, not overwritten


# ---------------------------------------------------------------------------
# Merging duplicate advisories for one CVE
# ---------------------------------------------------------------------------

def test_merge_collapses_duplicate_advisories_for_one_cve():
    """OSV returns a GHSA record AND a PYSEC record for the same CVE. Without
    merging, every such CVE is counted twice and the thin record invents an
    'unknown severity' entry beside the real one."""
    rich = vi.Finding(
        identifier="CVE-2019-10906", severity="HIGH", package="jinja2",
        installed_version="2.4.1", ecosystem="PyPI",
        summary="Sandbox escape", cvss_score=8.6, cwe="CWE-74",
        fixed_versions=["2.10.1"], aliases=["GHSA-462w-v97r-4m45"],
        references=["https://a.invalid"], published="2019-04-10",
    )
    thin = vi.Finding(
        identifier="CVE-2019-10906", severity="UNKNOWN", package="jinja2",
        installed_version="2.4.1", ecosystem="PyPI",
        summary="A much longer description of the very same issue, as OSV's "
                "details field tends to be",
        fixed_versions=["2.10.1"], aliases=["PYSEC-2019-217"],
        references=["https://b.invalid"],
    )

    merged = vi.merge_findings([rich, thin])
    assert len(merged) == 1

    finding = merged[0]
    assert finding.severity == "HIGH"              # best severity wins
    assert finding.cvss_score == 8.6
    assert finding.cwe == "CWE-74"
    assert finding.summary == "Sandbox escape"     # the concise one
    assert finding.aliases == ["GHSA-462w-v97r-4m45", "PYSEC-2019-217"]
    assert finding.fixed_versions == ["2.10.1"]    # unioned, not duplicated
    assert sorted(finding.references) == ["https://a.invalid",
                                          "https://b.invalid"]
    assert finding.published == "2019-04-10"


def test_merge_is_order_independent():
    def pair():
        return [
            vi.Finding(identifier="CVE-1", severity="UNKNOWN", package="p",
                       installed_version="1", ecosystem="PyPI",
                       summary="a longer summary here"),
            vi.Finding(identifier="CVE-1", severity="CRITICAL", package="p",
                       installed_version="1", ecosystem="PyPI", summary="short"),
        ]

    forward = vi.merge_findings(pair())
    backward = vi.merge_findings(list(reversed(pair())))
    assert forward[0].severity == backward[0].severity == "CRITICAL"
    assert forward[0].summary == backward[0].summary == "short"


def test_merge_preserves_kev_from_either_record():
    findings = [
        vi.Finding(identifier="CVE-1", package="p", installed_version="1",
                   ecosystem="PyPI", kev=False),
        vi.Finding(identifier="CVE-1", package="p", installed_version="1",
                   ecosystem="PyPI", kev=True),
    ]
    assert vi.merge_findings(findings)[0].kev is True


def test_merge_keeps_distinct_packages_and_versions_apart():
    findings = [
        vi.Finding(identifier="CVE-1", package="a", installed_version="1",
                   ecosystem="PyPI"),
        vi.Finding(identifier="CVE-1", package="b", installed_version="1",
                   ecosystem="PyPI"),
        vi.Finding(identifier="CVE-1", package="a", installed_version="2",
                   ecosystem="PyPI"),
        vi.Finding(identifier="CVE-2", package="a", installed_version="1",
                   ecosystem="PyPI"),
    ]
    assert len(vi.merge_findings(findings)) == 4


def test_scan_merges_duplicate_advisories(monkeypatch, tmp_path):
    (tmp_path / "requirements.txt").write_text("jinja2==2.4.1\n")

    ghsa = dict(OSV_FIXTURE)
    pysec = {
        "id": "PYSEC-2019-217",
        "aliases": ["CVE-2019-10906"],
        "details": "The same issue, described at length by a second database.",
        "affected": [{
            "package": {"name": "jinja2", "ecosystem": "PyPI"},
            "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.10.1"}]}],
        }],
        "references": [],
    }
    monkeypatch.setattr(vi, "osv_query", lambda n, v, e: [ghsa, pysec])

    result = vi.scan_dependencies(tmp_path, workers=1)
    assert len(result.findings) == 1               # not 2
    assert result.findings[0].identifier == "CVE-2019-10906"
    assert result.findings[0].severity == "HIGH"   # not UNKNOWN


# ---------------------------------------------------------------------------
# Prioritisation / gating
# ---------------------------------------------------------------------------

def test_sort_puts_kev_first_then_severity():
    findings = [
        vi.Finding(identifier="C", severity="LOW"),
        vi.Finding(identifier="A", severity="CRITICAL"),
        vi.Finding(identifier="B", severity="MEDIUM", kev=True),
        vi.Finding(identifier="D", severity="HIGH"),
    ]
    order = [f.identifier for f in vi.sort_findings(findings)]
    assert order == ["B", "A", "D", "C"]   # KEV wins even at MEDIUM


def test_sort_breaks_severity_ties_on_cvss():
    findings = [
        vi.Finding(identifier="low-score", severity="HIGH", cvss_score=7.1),
        vi.Finding(identifier="high-score", severity="HIGH", cvss_score=8.9),
    ]
    assert [f.identifier for f in vi.sort_findings(findings)] == [
        "high-score", "low-score",
    ]


def test_meets_threshold():
    findings = [vi.Finding(identifier="x", severity="MEDIUM")]
    assert vi.meets_threshold(findings, "medium")
    assert vi.meets_threshold(findings, "low")
    assert not vi.meets_threshold(findings, "high")
    with pytest.raises(ValueError):
        vi.meets_threshold(findings, "bogus")


def test_severity_counts_normalises_case():
    findings = [
        vi.Finding(identifier="a", severity="high"),
        vi.Finding(identifier="b", severity="HIGH"),
        vi.Finding(identifier="c", severity=""),
    ]
    counts = vi.severity_counts(findings)
    assert counts["HIGH"] == 2
    assert counts["UNKNOWN"] == 1


# ---------------------------------------------------------------------------
# Full dependency scan (OSV stubbed)
# ---------------------------------------------------------------------------

def test_scan_dependencies_end_to_end(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text(
        "jinja2==2.4.1\nrequests==2.31.0\nflask>=1.0\n"
    )

    calls = []

    def fake_osv_query(name, version, ecosystem):
        calls.append((name, version, ecosystem))
        return [OSV_FIXTURE] if name == "jinja2" else []

    monkeypatch.setattr(vi, "osv_query", fake_osv_query)

    result = vi.scan_dependencies(tmp_path, workers=2)

    assert result.packages_checked == 2          # unpinned flask excluded
    assert ("jinja2", "2.4.1", "PyPI") in calls
    assert len(result.findings) == 1
    assert result.findings[0].identifier == "CVE-2019-10906"
    assert result.errors == []
    assert len(result.manifests) == 1


def test_scan_dependencies_dedupes_across_manifests(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("jinja2==2.4.1\n")
    sub = tmp_path / "service"
    sub.mkdir()
    (sub / "requirements.txt").write_text("jinja2==2.4.1\n")

    seen = []
    monkeypatch.setattr(vi, "osv_query",
                        lambda n, v, e: seen.append((n, v, e)) or [])

    result = vi.scan_dependencies(tmp_path, workers=1)
    assert len(seen) == 1                   # same package+version queried once
    assert len(result.manifests) == 2


def test_scan_dependencies_survives_lookup_errors(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("jinja2==2.4.1\nrequests==2.31.0\n")

    def flaky(name, version, ecosystem):
        if name == "jinja2":
            raise vi.VulnIntelError("network down")
        return []

    monkeypatch.setattr(vi, "osv_query", flaky)
    result = vi.scan_dependencies(tmp_path, workers=1)

    assert len(result.errors) == 1
    assert "network down" in result.errors[0]
    assert result.packages_checked == 2     # scan still completed


def test_scan_dependencies_reports_bad_manifest(tmp_path, monkeypatch):
    (tmp_path / "package-lock.json").write_text("{ not json")
    monkeypatch.setattr(vi, "osv_query", lambda n, v, e: [])
    result = vi.scan_dependencies(tmp_path)
    assert result.errors and "package-lock.json" in result.errors[0]


def test_scan_dependencies_on_empty_tree(tmp_path):
    result = vi.scan_dependencies(tmp_path)
    assert result.findings == []
    assert result.manifests == []
    assert "No dependency manifests found" in vi.text_report(result)


# ---------------------------------------------------------------------------
# SBOM scanning (shares the OSV lookup path with manifest scanning)
# ---------------------------------------------------------------------------

CYCLONEDX_DOC = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "metadata": {
        "component": {"name": "vendor-appliance"},
        "tools": {"components": [{"name": "syft", "version": "1.4.1"}]},
    },
    "components": [
        {"name": "jinja2", "version": "2.4.1", "purl": "pkg:pypi/jinja2@2.4.1"},
        {"name": "lodash", "version": "4.17.11",
         "purl": "pkg:npm/lodash@4.17.11"},
        # Not checkable: no purl, so the ecosystem is unknown.
        {"name": "mystery-blob", "version": "1.0"},
        # Not checkable: OS package with no distro version.
        {"name": "bash", "version": "5.1", "purl": "pkg:deb/debian/bash@5.1"},
    ],
}


def _write_bom(tmp_path, doc=None):
    path = tmp_path / "bom.json"
    path.write_text(json.dumps(doc or CYCLONEDX_DOC), encoding="utf-8")
    return path


def test_scan_sbom_checks_only_mappable_components(tmp_path, monkeypatch):
    queried = []

    def fake_osv_query(name, version, ecosystem):
        queried.append((name, version, ecosystem))
        return [OSV_FIXTURE] if name == "jinja2" else []

    monkeypatch.setattr(vi, "osv_query", fake_osv_query)

    result, sbom = vi.scan_sbom(_write_bom(tmp_path), workers=2)

    assert sorted(queried) == [
        ("jinja2", "2.4.1", "PyPI"),
        ("lodash", "4.17.11", "npm"),
    ]
    assert result.packages_checked == 2
    assert len(result.findings) == 1
    assert sbom.fmt == "CycloneDX"


def test_scan_sbom_reports_what_it_could_not_check(tmp_path, monkeypatch):
    """The safety property: unmappable components surface as NOT CHECKED
    rather than being silently dropped and implied clean."""
    monkeypatch.setattr(vi, "osv_query", lambda n, v, e: [])

    result, _ = vi.scan_sbom(_write_bom(tmp_path), workers=1)

    assert result.not_checked == 2
    assert sum(result.not_checked_reasons.values()) == 2

    report = vi.text_report(result)
    assert "NOT CHECKED" in report
    assert "UNKNOWN, not as clean" in report


def test_scan_sbom_labels_its_source(tmp_path, monkeypatch):
    monkeypatch.setattr(vi, "osv_query", lambda n, v, e: [])
    result, _ = vi.scan_sbom(_write_bom(tmp_path), workers=1)

    assert result.source_label.startswith("SBOM: CycloneDX 1.5")
    assert "syft" in result.source_label

    report = vi.text_report(result)
    assert "source" in report
    assert "manifests scanned" not in report   # it's an SBOM, not a tree


def test_scan_sbom_json_report_carries_the_gap(tmp_path, monkeypatch):
    monkeypatch.setattr(vi, "osv_query", lambda n, v, e: [])
    result, _ = vi.scan_sbom(_write_bom(tmp_path), workers=1)

    report = vi.json_report(result)
    assert report["not_checked"] == 2
    assert report["not_checked_reasons"]
    assert report["inventory_source"].startswith("SBOM:")
    json.dumps(report)


def test_scan_sbom_propagates_a_bad_file(tmp_path):
    import coldlight_sbom

    path = tmp_path / "junk.json"
    path.write_text("not an sbom at all", encoding="utf-8")
    with pytest.raises(coldlight_sbom.SbomError):
        vi.scan_sbom(path)


def test_scan_components_dedupes_and_counts(monkeypatch):
    seen = []
    monkeypatch.setattr(vi, "osv_query",
                        lambda n, v, e: seen.append((n, v, e)) or [])

    jobs = [
        ("jinja2", "2.4.1", "PyPI", "a"),
        ("Jinja2", "2.4.1", "PyPI", "b"),   # same package, different case
        ("lodash", "4.17.11", "npm", "a"),
    ]
    result = vi.scan_components(jobs, workers=1)
    assert result.packages_checked == 2
    assert len(seen) == 2


def test_scan_components_handles_an_empty_inventory():
    result = vi.scan_components([], workers=1)
    assert result.packages_checked == 0
    assert result.findings == []


# ---------------------------------------------------------------------------
# Enrichment and reporting
# ---------------------------------------------------------------------------

def test_enrich_with_nvd_fills_missing_scores(monkeypatch):
    findings = [
        vi.Finding(identifier="CVE-2021-44228", severity="UNKNOWN"),
        vi.Finding(identifier="GHSA-nope", severity="HIGH"),      # not a CVE: skipped
        vi.Finding(identifier="CVE-2020-1", severity="HIGH", cvss_score=5.0),  # has one
    ]
    monkeypatch.setattr(vi, "nvd_lookup", lambda cid: vi.parse_nvd_cve(NVD_FIXTURE))

    assert vi.enrich_with_nvd(findings) == 1
    assert findings[0].cvss_score == 10.0
    assert findings[0].cwe == "CWE-502"
    assert findings[0].severity == "CRITICAL"
    assert findings[2].cvss_score == 5.0      # untouched


def test_enrich_respects_limit(monkeypatch):
    findings = [vi.Finding(identifier=f"CVE-2021-{i:05d}") for i in range(10)]
    monkeypatch.setattr(vi, "nvd_lookup", lambda cid: vi.parse_nvd_cve(NVD_FIXTURE))
    assert vi.enrich_with_nvd(findings, limit=3) == 3


def test_format_finding_surfaces_kev_and_exploit_reference():
    f = vi.Finding(
        identifier="CVE-2021-44228", severity="CRITICAL", cvss_score=10.0,
        cwe="CWE-502", package="log4j-core", installed_version="2.14.1",
        ecosystem="Maven", fixed_versions=["2.15.0"], kev=True,
        kev_due_date="2021-12-24", ransomware=True,
        exploitdb_refs=["https://www.exploit-db.com/exploits/50592"],
    )
    text = vi.format_finding(f)
    assert "[KEV]" in text
    assert "KNOWN EXPLOITED" in text
    assert "2021-12-24" in text
    assert "ransomware" in text
    assert "fixed in 2.15.0" in text
    assert ("public exploit referenced: "
            "https://www.exploit-db.com/exploits/50592") in text


def test_json_report_shape():
    result = vi.ScanResult(
        findings=[vi.Finding(identifier="CVE-1", severity="HIGH", kev=True)],
        manifests=["requirements.txt"],
        packages_checked=1,
    )
    report = vi.json_report(result)
    assert report["known_exploited"] == 1
    assert report["severity_counts"] == {"HIGH": 1}
    assert report["findings"][0]["identifier"] == "CVE-1"
    assert "osv.dev" in report["sources"]
    json.dumps(report)   # must be serialisable


def test_http_errors_become_vulnintel_errors(monkeypatch):
    import urllib.error

    def boom(*a, **k):
        raise urllib.error.URLError("no route to host")

    monkeypatch.setattr(vi.urllib.request, "urlopen", boom)
    monkeypatch.setattr(vi.time, "sleep", lambda s: None)
    with pytest.raises(vi.VulnIntelError):
        vi._http_json("https://example.invalid/x")


# ---------------------------------------------------------------------------
# TLS trust (verification must never be weakened)
# ---------------------------------------------------------------------------

def test_ssl_context_always_verifies():
    import ssl

    ctx = vi.ssl_context()
    assert ctx.check_hostname is True
    assert ctx.verify_mode == ssl.CERT_REQUIRED


def test_ca_bundle_prefers_explicit_env(tmp_path, monkeypatch):
    bundle = tmp_path / "cacert.pem"
    bundle.write_text("# not a real bundle, just a path check")
    monkeypatch.setenv("COLDLIGHT_CA_BUNDLE", str(bundle))
    assert vi.ca_bundle() == str(bundle)


def test_ca_bundle_ignores_missing_path(tmp_path, monkeypatch):
    monkeypatch.setenv("COLDLIGHT_CA_BUNDLE", str(tmp_path / "nope.pem"))
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    # Falls through to certifi or the system default -- never to "no bundle
    # because the configured one was bad".
    assert vi.ca_bundle() != str(tmp_path / "nope.pem")


def test_cert_verification_failure_is_actionable_and_not_retried(monkeypatch):
    import ssl
    import urllib.error

    attempts = []

    def boom(*a, **k):
        attempts.append(1)
        raise urllib.error.URLError(
            ssl.SSLCertVerificationError("certificate has expired")
        )

    monkeypatch.setattr(vi.urllib.request, "urlopen", boom)
    monkeypatch.setattr(vi.time, "sleep", lambda s: None)

    with pytest.raises(vi.VulnIntelError) as excinfo:
        vi._http_json("https://services.nvd.nist.gov/x")

    message = str(excinfo.value)
    assert "TLS verification failed" in message
    assert "COLDLIGHT_CA_BUNDLE" in message          # tells the operator the fix
    assert "Do not disable certificate verification" in message
    assert len(attempts) == 1                      # no pointless retries


# ---------------------------------------------------------------------------
# Recognising the advisory page
#
# GHSA records in OSV type every reference WEB or PACKAGE and never ADVISORY,
# so on a real Next.js scan 11 of 33 findings listed their own GitHub advisory
# among the unlabelled links. Five more advisory-shaped URLs on that same scan
# belonged to OTHER projects, which is why the shape alone is not enough.
# ---------------------------------------------------------------------------

NEXT_ADVISORY = ("https://github.com/vercel/next.js"
                 "/security/advisories/GHSA-2xp9-vwfh-vxw4")
OTHER_ADVISORY = ("https://github.com/strukturag/libheif"
                  "/security/advisories/GHSA-g89c-p67h-r497")


def _osv(refs, *, vid="GHSA-2xp9-vwfh-vxw4", aliases=()):
    """One OSV record whose references carry only the types OSV really uses."""
    return {
        "id": vid,
        "aliases": list(aliases),
        "summary": "Something in Middleware",
        "references": [{"type": t, "url": u} for u, t in refs],
    }


def _kind_of(finding, url):
    for kind, urls in finding.reference_kinds.items():
        if url in urls:
            return kind
    return None


def test_a_repo_advisory_page_naming_this_finding_is_recognised():
    finding = vi.parse_osv_vuln(
        _osv([(NEXT_ADVISORY, "WEB")]),
        package="next", ecosystem="npm", version="14.2.21")

    assert _kind_of(finding, NEXT_ADVISORY) == vi.KIND_ADVISORY_LIKELY


def test_an_advisory_page_for_another_project_is_left_alone():
    """The shape matches but the identifier does not. Labelling this
    "Advisory" would send the reader to a different component's write-up --
    the single worst outcome for a link in a report."""
    finding = vi.parse_osv_vuln(
        _osv([(OTHER_ADVISORY, "WEB")]),
        package="next", ecosystem="npm", version="14.2.21")

    assert _kind_of(finding, OTHER_ADVISORY) == vi.KIND_OTHER


def test_the_right_advisory_is_picked_out_of_a_mixed_list():
    """Both URLs are advisory-shaped; only one is this finding's."""
    finding = vi.parse_osv_vuln(
        _osv([(OTHER_ADVISORY, "WEB"), (NEXT_ADVISORY, "WEB")]),
        package="next", ecosystem="npm", version="14.2.21")

    assert finding.reference_kinds[vi.KIND_ADVISORY_LIKELY] == [NEXT_ADVISORY]
    assert finding.reference_kinds[vi.KIND_OTHER] == [OTHER_ADVISORY]


def test_an_alias_names_the_advisory_too():
    """A CVE-numbered finding links its GHSA page: the GHSA id is the alias,
    not the identifier, so matching only the identifier would miss it."""
    url = ("https://github.com/vercel/next.js"
           "/security/advisories/GHSA-m99w-x7hq-7vfj")
    finding = vi.parse_osv_vuln(
        _osv([(url, "WEB")], vid="GHSA-m99w-x7hq-7vfj",
             aliases=["CVE-2026-64641"]),
        package="next", ecosystem="npm", version="14.2.21")

    assert finding.identifier == "CVE-2026-64641"       # display id is the CVE
    assert _kind_of(finding, url) == vi.KIND_ADVISORY_LIKELY


def test_the_central_advisory_database_page_is_recognised():
    url = "https://github.com/advisories/GHSA-2xp9-vwfh-vxw4"
    finding = vi.parse_osv_vuln(
        _osv([(url, "WEB")]),
        package="next", ecosystem="npm", version="14.2.21")

    assert _kind_of(finding, url) == vi.KIND_ADVISORY_LIKELY


def test_a_stated_advisory_is_not_downgraded_to_the_inference():
    """When the database typed it ADVISORY, that is what the report says --
    the inference never overwrites a statement."""
    finding = vi.parse_osv_vuln(
        _osv([(NEXT_ADVISORY, "ADVISORY")]),
        package="next", ecosystem="npm", version="14.2.21")

    assert _kind_of(finding, NEXT_ADVISORY) == vi.KIND_ADVISORY


def test_an_nvd_reference_is_matched_on_the_cve_id():
    url = ("https://github.com/vercel/next.js"
           "/security/advisories/GHSA-2xp9-vwfh-vxw4")
    own = "https://github.com/acme/widget/security/advisories/CVE-2026-64641"
    finding = vi.parse_nvd_cve({"cve": {
        "id": "CVE-2026-64641",
        "descriptions": [{"lang": "en", "value": "x"}],
        "references": [{"url": url}, {"url": own}],
    }})

    assert _kind_of(finding, own) == vi.KIND_ADVISORY_LIKELY
    assert _kind_of(finding, url) == vi.KIND_OTHER


def test_a_commit_url_is_still_read_as_the_patch():
    """The advisory check must not have displaced the patch inference."""
    url = "https://github.com/vercel/next.js/commit/abc123def456"
    finding = vi.parse_osv_vuln(
        _osv([(url, "WEB")]),
        package="next", ecosystem="npm", version="14.2.21")

    assert _kind_of(finding, url) == vi.KIND_PATCH_LIKELY


@pytest.mark.parametrize("identifiers", [(), ("",), ("GHSA",), ("CVE-1",)])
def test_nothing_is_promoted_without_a_usable_identifier(identifiers):
    """No identifiers, or ones too short to be a vulnerability id. A string of
    four characters would match far too much of any URL."""
    assert not vi.infer_advisory_reference(NEXT_ADVISORY, identifiers)


@pytest.mark.parametrize("url", [
    "https://mirror.invalid/vuln/GHSA-2xp9-vwfh-vxw4",
    "https://nvd.nist.gov/vuln/detail/GHSA-2xp9-vwfh-vxw4",
    "https://github.com/vercel/next.js/issues/GHSA-2xp9-vwfh-vxw4",
    "https://github.com/vercel/next.js/releases/GHSA-2xp9-vwfh-vxw4",
])
def test_naming_the_finding_does_not_make_a_page_the_advisory(url):
    """Each of these carries the identifier, so the identifier check alone
    would accept it. Only the URL shape separates the advisory page from a
    mirror, a database record or an issue that merely cites the id."""
    assert not vi.infer_advisory_reference(url, ["GHSA-2xp9-vwfh-vxw4"])


def test_the_advisory_kind_has_a_place_in_the_priority_order():
    """Every kind must be orderable or _group_references silently drops it."""
    assert vi.KIND_ADVISORY_LIKELY in vi.KIND_PRIORITY
    assert (vi.KIND_PRIORITY.index(vi.KIND_ADVISORY)
            < vi.KIND_PRIORITY.index(vi.KIND_ADVISORY_LIKELY)
            < vi.KIND_PRIORITY.index(vi.KIND_OTHER))
# ---------------------------------------------------------------------------
# npm-shrinkwrap.json, and the precedence column finally doing its job
#
# The int in MANIFESTS was declared with the table and read nowhere:
# _manifest_for unpacks it as `_`. The real rule was one hardcoded line
# dropping a package.json beside a package-lock.json, which is why the
# ecosystem grouping below never had to exist until now.
#
# npm's own rule, quoted from npm's documentation rather than remembered:
# "If both package-lock.json and npm-shrinkwrap.json are present in a package
# root, npm-shrinkwrap.json will be preferred over the package-lock.json
# file." The same page: shrinkwrap "is identical to package-lock.json".
# ---------------------------------------------------------------------------

def test_shrinkwrap_is_read_with_the_lockfile_parser():
    """One parser for both, because npm documents the formats as identical.
    A second parser would be a second thing to keep in step with npm."""
    assert vi.MANIFESTS["npm-shrinkwrap.json"][1] is vi.parse_package_lock
    assert vi.MANIFESTS["package-lock.json"][1] is vi.parse_package_lock


def test_shrinkwrap_is_no_longer_reported_as_unread():
    assert "npm-shrinkwrap.json" not in vi.UNPARSED_MANIFESTS
    assert "npm-shrinkwrap.json" in vi.MANIFESTS


@pytest.mark.parametrize("present,reads", [
    (["npm-shrinkwrap.json", "package-lock.json", "package.json"],
     ["npm-shrinkwrap.json"]),
    (["npm-shrinkwrap.json", "package-lock.json"], ["npm-shrinkwrap.json"]),
    (["npm-shrinkwrap.json", "package.json"], ["npm-shrinkwrap.json"]),
    (["package-lock.json", "package.json"], ["package-lock.json"]),
    (["package-lock.json"], ["package-lock.json"]),
    (["package.json"], ["package.json"]),
])
def test_the_highest_npm_spelling_in_a_folder_wins(present, reads):
    """A repository carrying two of these must not count every package
    twice, and npm's preference decides which one is the answer."""
    assert vi._superseded(present) == set(reads)


def test_precedence_is_grouped_by_ecosystem_not_taken_globally():
    """The case the hardcoded line never had to think about, and the one a
    careless generalisation breaks: go.mod sits at precedence 2 and a
    package.json at 1, so a single global maximum would read the go.mod in a
    polyglot folder and silently drop the package.json. Precedence only ever
    orders alternative spellings of the SAME answer."""
    assert vi._superseded(["go.mod", "package.json"]) == {
        "go.mod", "package.json"}
    assert vi._superseded(
        ["go.mod", "Cargo.lock", "package-lock.json", "package.json"]) == {
        "go.mod", "Cargo.lock", "package-lock.json"}


def test_requirements_files_are_additive_not_alternatives():
    """requirements.txt and requirements-dev.txt are different dependency
    sets, not two spellings of one. They are outside MANIFESTS and so never
    candidates for suppression -- which is right for a different reason than
    npm's: dropping one would lose real dependencies, not duplicates."""
    folder = ["requirements.txt", "requirements-dev.txt", "package.json",
              "package-lock.json"]
    kept = vi._superseded(folder)
    assert "requirements.txt" in kept and "requirements-dev.txt" in kept
    assert "package.json" not in kept


def test_a_file_the_table_does_not_know_is_never_superseded():
    """A bun project gets its package.json read for direct dependencies AND
    its bun.lockb reported unread. Suppressing the readable file because an
    unreadable one outranks it in principle would lose the only dependency
    data available.

    bun.lockb rather than yarn.lock, which is parsed now and does supersede
    a package.json -- correctly, since it resolves the same tree."""
    assert vi._superseded(["bun.lockb", "package.json"]) == {
        "bun.lockb", "package.json"}


def test_no_two_manifests_in_one_ecosystem_share_a_precedence():
    """A tie inside one ecosystem would keep both files and count every
    package in them twice, which is the failure this column exists to stop.
    Asserted over the table so a new format cannot be added at a level that
    is already taken."""
    seen: dict[tuple[str, int], str] = {}
    for name, (eco, _parser, precedence) in vi.MANIFESTS.items():
        key = (eco, precedence)
        assert key not in seen, (name, seen.get(key), eco, precedence)
        seen[key] = name


def test_the_rule_reads_the_table_rather_than_naming_files():
    """The column was dead data for as long as the rule was a hardcoded
    filename. Adding a format to MANIFESTS has to change the behaviour on its
    own, or the next format gets another hardcoded line."""
    import inspect

    source = inspect.getsource(vi._superseded)
    assert "MANIFESTS" in source
    for name in vi.MANIFESTS:
        assert f'"{name}"' not in source, name


def test_a_superseded_file_is_not_reported_as_unread(tmp_path):
    """A package.json dropped because a lockfile beside it was read is not
    an unread file: nothing was lost. A NOT READ line for it would spend the
    one warning a reader is meant to trust."""
    (tmp_path / "package.json").write_text(
        json.dumps({"dependencies": {"a": "1.0.0"}}))
    (tmp_path / "npm-shrinkwrap.json").write_text(json.dumps(
        {"lockfileVersion": 3, "packages": {
            "node_modules/a": {"version": "1.0.0"}}}))
    scan = vi.discover_manifests(tmp_path)
    assert [p.name for p, _e, _pa in scan.found] == ["npm-shrinkwrap.json"]
    assert scan.not_read == []


def test_a_shrinkwrap_resolves_the_whole_tree_not_the_direct_names(tmp_path):
    """The measured point of the whole change. A package.json names the
    direct dependencies at approximate versions; the shrinkwrap beside it
    resolves every transitive one at an exact version. On a real repository
    that was twelve against four hundred and forty-three."""
    (tmp_path / "package.json").write_text(json.dumps(
        {"dependencies": {"react": "^18"}}))
    (tmp_path / "npm-shrinkwrap.json").write_text(json.dumps(
        {"lockfileVersion": 3, "packages": {
            "": {"name": "app"},
            "node_modules/react": {"version": "18.3.1"},
            "node_modules/loose-envify": {"version": "1.4.0"},
            "node_modules/js-tokens": {"version": "4.0.0"}}}))
    scan = vi.discover_manifests(tmp_path)
    path, _eco, parser = scan.found[0]
    skipped = []
    packages = parser(path.read_text(encoding="utf-8"), skipped)
    assert sorted(n for n, _v in packages) == [
        "js-tokens", "loose-envify", "react"]
    assert ("react", "18.3.1") in packages
    assert skipped == []


def test_a_v1_shrinkwrap_is_parsed_too(tmp_path):
    """lockfileVersion 1 nests under "dependencies" instead of "packages".
    parse_package_lock already handled both for package-lock.json, and the
    formats being identical is exactly why it needs no second code path."""
    (tmp_path / "npm-shrinkwrap.json").write_text(json.dumps(
        {"lockfileVersion": 1, "dependencies": {
            "react": {"version": "18.3.1"},
            "js-tokens": {"version": "4.0.0"}}}))
    scan = vi.discover_manifests(tmp_path)
    path, eco, parser = scan.found[0]
    assert eco == "npm"
    packages = parser(path.read_text(encoding="utf-8"), [])
    assert ("react", "18.3.1") in packages
    assert len(packages) == 2


def test_a_shrinkwrap_in_a_subfolder_is_found(tmp_path):
    """The walk, not just the single-file path."""
    (tmp_path / "web").mkdir()
    (tmp_path / "web" / "npm-shrinkwrap.json").write_text(json.dumps(
        {"lockfileVersion": 3,
         "packages": {"node_modules/a": {"version": "1.0.0"}}}))
    scan = vi.discover_manifests(tmp_path)
    assert [p.name for p, _e, _pa in scan.found] == ["npm-shrinkwrap.json"]


def test_a_shrinkwrap_named_directly_is_read(tmp_path):
    """discover_manifests takes a file as well as a tree, and that branch
    has its own lookup."""
    path = tmp_path / "npm-shrinkwrap.json"
    path.write_text(json.dumps(
        {"lockfileVersion": 3,
         "packages": {"node_modules/a": {"version": "1.0.0"}}}))
    scan = vi.discover_manifests(path)
    assert [p.name for p, _e, _pa in scan.found] == ["npm-shrinkwrap.json"]
    assert scan.not_read == []


# ---------------------------------------------------------------------------
# The Python lockfiles
#
# ColdLight is a Python tool whose dependency scan could not read a modern
# Python project: a repository managed by uv or Poetry got a NOT READ line and
# a PARTIAL coverage row. These four are the formats that ecosystem actually
# uses, and the point of parsing them is the denominator, not the findings.
# ---------------------------------------------------------------------------

UV_LOCK = """
version = 1

[[package]]
name = "anyio"
version = "4.3.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "Flask_SQLAlchemy"
version = "3.1.1"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "myproject"
version = "0.1.0"
source = { virtual = "." }

[[package]]
name = "forked-lib"
version = "2.0.0"
source = { git = "https://example.invalid/x.git?rev=abc" }

[[package]]
name = "no-version-here"
"""

POETRY_LOCK = """
[[package]]
name = "certifi"
version = "2024.2.2"
optional = false

[[package]]
name = "from-our-mirror"
version = "1.4.0"

[package.source]
type = "legacy"
url = "https://pypi.internal.invalid/simple"

[[package]]
name = "vendored"
version = "9.9.9"

[package.source]
type = "git"
url = "https://example.invalid/v.git"
"""


def test_uv_lock_reads_index_packages_and_normalises_their_names():
    got = vi.parse_uv_lock(UV_LOCK)
    assert ("anyio", "4.3.0") in got
    # PEP 503: OSV answers on the normalised spelling, so a lockfile writing
    # `Flask_SQLAlchemy` must not be asked about verbatim.
    assert ("flask-sqlalchemy", "3.1.1") in got
    assert [n for n, _v in got] == ["anyio", "flask-sqlalchemy"]


def test_uv_lock_does_not_look_up_the_project_itself():
    """uv lists the root project as `virtual` or `editable`. Its version is a
    local one, and asking PyPI about it would either miss or match somebody
    else's release of the same name."""
    collected = []
    got = vi.parse_uv_lock(UV_LOCK, collected)
    assert "myproject" not in [n for n, _v in got]
    assert ("myproject", vi.NO_PINNED_VERSION) in collected


def test_uv_lock_reports_a_git_dependency_rather_than_guessing():
    collected = []
    got = vi.parse_uv_lock(UV_LOCK, collected)
    assert "forked-lib" not in [n for n, _v in got]
    assert ("forked-lib", vi.NO_PINNED_VERSION) in collected
    # And an entry with no version at all is reported the same way.
    assert ("no-version-here", vi.NO_PINNED_VERSION) in collected


def test_poetry_lock_reads_packages_and_keeps_an_alternate_index():
    """`type = "legacy"` is a company mirror, not a local source: the release
    on it is a real PyPI-named version OSV can answer about. Treating it as
    off-index would drop every dependency of a company that runs a mirror."""
    got = vi.parse_poetry_lock(POETRY_LOCK)
    assert ("certifi", "2024.2.2") in got
    assert ("from-our-mirror", "1.4.0") in got


def test_poetry_lock_skips_a_git_source():
    collected = []
    got = vi.parse_poetry_lock(POETRY_LOCK, collected)
    assert "vendored" not in [n for n, _v in got]
    assert ("vendored", vi.NO_PINNED_VERSION) in collected


def test_pdm_lock_reads_packages_and_skips_a_vcs_entry():
    text = """
[[package]]
name = "anyio"
version = "4.3.0"

[[package]]
name = "from-git"
version = "1.0.0"
git = "https://example.invalid/g.git"
revision = "deadbeef"
"""
    collected = []
    got = vi.parse_pdm_lock(text, collected)
    assert got == [("anyio", "4.3.0")]
    assert ("from-git", vi.NO_PINNED_VERSION) in collected


def test_pipfile_lock_strips_the_operator_and_reads_both_sections():
    text = """{
      "_meta": {"hash": {"sha256": "x"}},
      "default":  {"Requests": {"version": "==2.25.1"}},
      "develop":  {"pytest":   {"version": "==7.0.0"}}
    }"""
    got = vi.parse_pipfile_lock(text)
    assert ("requests", "2.25.1") in got
    assert ("pytest", "7.0.0") in got


def test_pipfile_lock_reports_an_entry_with_no_pin():
    """A git entry carries a `ref` and no version, and a range is not a pin.
    Both are nothing to look up, and silence would read as clean."""
    text = """{
      "default": {
        "fromgit": {"git": "https://example.invalid/g.git", "ref": "abc"},
        "ranged":  {"version": ">=2.0"}
      }
    }"""
    collected = []
    got = vi.parse_pipfile_lock(text, collected)
    assert got == []
    assert sorted(n for n, _r in collected) == ["fromgit", "ranged"]
    assert {r for _n, r in collected} == {vi.NO_PINNED_VERSION}


def test_requirements_names_are_normalised_too():
    """The two PyPI readers must agree about names. One normalising and the
    other not would make the same dependency look like two packages, and one
    of them like a package with no advisories."""
    assert vi.parse_requirements("Flask_SQLAlchemy==3.1.1\n") == [
        ("flask-sqlalchemy", "3.1.1")]
    skipped = []
    vi.parse_requirements("Flask.SQLAlchemy>=3\n", skipped)
    assert skipped == [("flask-sqlalchemy", vi.NO_PINNED_VERSION)]


def test_a_python_lockfile_is_discovered_and_no_longer_unread(tmp_path):
    (tmp_path / "uv.lock").write_text(UV_LOCK, encoding="utf-8")
    scan = vi.discover_manifests(tmp_path)
    assert [p.name for p, _e, _parser in scan.found] == ["uv.lock"]
    assert scan.not_read == []
    assert [eco for _p, eco, _parser in scan.found] == ["PyPI"]


def test_two_python_lockfiles_are_both_read_rather_than_one_being_dropped(
        tmp_path):
    """uv.lock does not resolve the tree more precisely than poetry.lock, so
    neither may supersede the other -- during a migration the dropped one is
    as likely to be the authoritative file. They stay out of MANIFESTS for
    that reason, and scan_components de-duplicates the overlap."""
    (tmp_path / "uv.lock").write_text(UV_LOCK, encoding="utf-8")
    (tmp_path / "poetry.lock").write_text(POETRY_LOCK, encoding="utf-8")
    scan = vi.discover_manifests(tmp_path)
    assert sorted(p.name for p, _e, _parser in scan.found) == [
        "poetry.lock", "uv.lock"]
    assert scan.not_read == []


def test_a_lockfile_beside_requirements_does_not_supersede_it(tmp_path):
    """An exported requirements.txt and a resolved lockfile are different
    readings, and requirements files are additive. Dropping either would lose
    real dependencies."""
    (tmp_path / "uv.lock").write_text(UV_LOCK, encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("extra==1.0\n",
                                               encoding="utf-8")
    scan = vi.discover_manifests(tmp_path)
    assert sorted(p.name for p, _e, _parser in scan.found) == [
        "requirements.txt", "uv.lock"]


def test_the_python_lockfiles_stay_out_of_the_precedence_table():
    """In MANIFESTS they would share an ecosystem and a precedence, which
    keeps both files and double-counts; distinct precedences would silently
    drop one. Neither is acceptable, so they are recognised elsewhere."""
    for name in vi.PYPI_LOCKFILES:
        assert name not in vi.MANIFESTS
        assert name not in vi.UNPARSED_MANIFESTS


def test_every_still_unparsed_format_maps_to_a_real_osv_ecosystem():
    """A NOT READ line names the ecosystem the file would have belonged to.
    A misspelt one there would be quoted in a report nobody could act on."""
    for name, eco in vi.UNPARSED_MANIFESTS.items():
        assert eco in vi.OSV_ECOSYSTEMS, (name, eco)


# ---------------------------------------------------------------------------
# composer.lock, packages.lock.json, Package.resolved, gradle.lockfile
# ---------------------------------------------------------------------------

def test_composer_lock_reads_both_sections_verbatim():
    """Versions are passed through as written. `v6.5.0` and `6.5.0` both
    resolve at OSV -- checked, 14 advisories either way -- so rewriting them
    would only add a way to be wrong."""
    got = vi.parse_composer_lock("""{
      "packages":     [{"name": "guzzlehttp/guzzle", "version": "v6.5.0"}],
      "packages-dev": [{"name": "phpunit/phpunit",   "version": "9.5.0"}]
    }""")
    assert got == [("guzzlehttp/guzzle", "v6.5.0"),
                   ("phpunit/phpunit", "9.5.0")]


def test_composer_branch_alias_is_reported_not_looked_up():
    """`dev-main` is a branch, not a release. There is no such version on
    Packagist, so a lookup would come back empty and read as clean."""
    collected = []
    got = vi.parse_composer_lock(
        '{"packages": [{"name": "x/y", "version": "dev-main"}]}', collected)
    assert got == []
    assert collected == [("x/y", vi.NO_PINNED_VERSION)]


def test_nuget_lock_uses_the_resolved_version_not_the_requested_range():
    got = vi.parse_nuget_lock("""{
      "version": 1,
      "dependencies": {".NETCoreApp,Version=v6.0": {
        "Newtonsoft.Json": {"type": "Direct",
                            "requested": "[12.0.1, )",
                            "resolved": "12.0.1"}}}
    }""")
    assert got == [("Newtonsoft.Json", "12.0.1")]


def test_a_nuget_project_reference_is_not_a_package():
    """`type: Project` points at a sibling project in the same solution.
    Nothing on nuget.org could ever match it, so reporting it as an unchecked
    package would spend the warning a reader is meant to trust."""
    collected = []
    got = vi.parse_nuget_lock("""{
      "dependencies": {"net6.0": {"MyLib": {"type": "Project"}}}
    }""", collected)
    assert got == []
    assert collected == []


def test_swift_package_names_match_what_osv_keys_on():
    """Checked against the live API: github.com/apple/swift-nio answers with
    three advisories, while the same URL with its scheme or with .git answers
    with none. Two of three plausible spellings would have reported every
    Swift dependency as carrying nothing known."""
    assert vi._swift_package_name(
        "https://github.com/apple/swift-nio.git") == "github.com/apple/swift-nio"
    assert vi._swift_package_name(
        "git@github.com:apple/swift-nio.git") == "github.com/apple/swift-nio"
    assert vi._swift_package_name(
        "https://github.com/apple/swift-nio/") == "github.com/apple/swift-nio"


def test_package_resolved_v2_and_v3_layout():
    got = vi.parse_swift_resolved("""{
      "pins": [{"identity": "swift-nio",
                "location": "https://github.com/apple/swift-nio.git",
                "state": {"version": "2.40.0"}}]
    }""")
    assert got == [("github.com/apple/swift-nio", "2.40.0")]


def test_package_resolved_v1_layout_is_read_too():
    """Which layout a project has depends on which Xcode last touched it, so
    reading only one would silently skip half of them."""
    got = vi.parse_swift_resolved("""{
      "object": {"pins": [{"package": "Alamofire",
                           "repositoryURL": "https://github.com/Alamofire/Alamofire.git",
                           "state": {"version": "5.6.1"}}]}
    }""")
    assert got == [("github.com/Alamofire/Alamofire", "5.6.1")]


def test_a_swift_branch_pin_has_no_version_to_look_up():
    collected = []
    got = vi.parse_swift_resolved("""{
      "pins": [{"identity": "x",
                "location": "https://github.com/a/b",
                "state": {"branch": "main", "revision": "abc123"}}]
    }""", collected)
    assert got == []
    assert collected == [("github.com/a/b", vi.NO_PINNED_VERSION)]


def test_gradle_lockfile_keys_on_group_and_artifact():
    got = vi.parse_gradle_lockfile(
        "# This is a Gradle generated file\n"
        "org.apache.logging.log4j:log4j-core:2.14.1=compileClasspath\n"
        "com.google.guava:guava:31.0-jre=compileClasspath,runtimeClasspath\n"
        "empty=annotationProcessor\n")
    assert got == [("org.apache.logging.log4j:log4j-core", "2.14.1"),
                   ("com.google.guava:guava", "31.0-jre")]


def test_the_gradle_empty_line_is_not_a_dependency():
    """`empty=` lists configurations that resolved to nothing. It names no
    package, so it is neither a dependency nor an unchecked one."""
    collected = []
    assert vi.parse_gradle_lockfile("empty=conf1,conf2\n", collected) == []
    assert collected == []


def test_a_commented_out_gradle_dependency_is_not_read():
    """The fixture that matters for the `#` check. Gradle's own header
    comments carry no colons and would be dropped by the field count anyway,
    so only a commented-out dependency line distinguishes a parser that
    honours comments from one that does not -- and reporting a line somebody
    deliberately disabled would be a finding against code that is not there.
    """
    collected = []
    got = vi.parse_gradle_lockfile(
        "# org.apache.logging.log4j:log4j-core:2.14.1=compileClasspath\n"
        "#com.google.guava:guava:31.0-jre=runtimeClasspath\n", collected)
    assert got == []
    assert collected == []


def test_a_malformed_gradle_line_is_skipped_rather_than_raising():
    """A line with two fields instead of three is not a dependency this
    parser can read. The field count has to reject it before the unpack: a
    ValueError there is caught by scan_dependencies and costs the whole
    manifest, so one stray line would take the real dependencies with it."""
    collected = []
    got = vi.parse_gradle_lockfile(
        "group:artifact=compileClasspath\n"
        "org.ok:lib:1.0=compileClasspath\n"
        "one-field\n"
        "a:b:c:d=conf\n", collected)
    assert got == [("org.ok:lib", "1.0")]
    assert collected == []


def test_the_new_formats_are_discovered_rather_than_reported_unread(tmp_path):
    for name, body in (
            ("composer.lock", '{"packages": []}'),
            ("packages.lock.json", '{"dependencies": {}}'),
            ("Package.resolved", '{"pins": []}'),
            ("gradle.lockfile", "empty=x\n")):
        folder = tmp_path / name.replace(".", "_")
        folder.mkdir()
        (folder / name).write_text(body, encoding="utf-8")
    scan = vi.discover_manifests(tmp_path)
    assert sorted(p.name for p, _e, _parser in scan.found) == [
        "Package.resolved", "composer.lock", "gradle.lockfile",
        "packages.lock.json"]
    assert scan.not_read == []


def test_every_parsed_format_names_an_ecosystem_osv_recognises():
    """OSV validates the ecosystem string and returns HTTP 400 for one it
    does not know, so a single misspelling turns every package in that
    ecosystem into an error rather than a result."""
    for name, (eco, _parser, _prec) in vi.MANIFESTS.items():
        assert eco in vi.OSV_ECOSYSTEMS, (name, eco)


# ---------------------------------------------------------------------------
# pnpm-lock.yaml and yarn.lock -- read without a YAML parser
#
# The runtime is stdlib-only, and pyyaml would be this project's first
# dependency, so both are read line-wise over the narrow part of the format
# that carries the inventory. Every layout those tools have shipped is a
# separate case here, because there is no library absorbing the differences.
# ---------------------------------------------------------------------------

def test_pnpm_lockfile_version_9_keys():
    got = vi.parse_pnpm_lock("""
lockfileVersion: '9.0'
packages:
  react@18.2.0:
    resolution: {integrity: sha512-x}
  '@babel/core@7.23.0':
    resolution: {integrity: sha512-y}
""")
    assert got == [("react", "18.2.0"), ("@babel/core", "7.23.0")]


def test_pnpm_lockfile_version_5_used_slashes():
    """v5 wrote `/name/version` and v6 `/name@version`. A reader that knew
    only one would return nothing for half the pnpm projects in existence."""
    got = vi.parse_pnpm_lock("""
lockfileVersion: 5.4
packages:
  /react/17.0.2:
    resolution: {integrity: sha512-a}
  /@babel/core/7.12.0:
    resolution: {integrity: sha512-b}
""")
    assert got == [("react", "17.0.2"), ("@babel/core", "7.12.0")]


def test_a_pnpm_peer_suffix_is_not_a_different_version():
    """`react-dom@18.2.0(react@18.2.0)` and `/react-dom/18.2.0_react@17.0.2`
    name a build of one release. Carried through, the suffix would be asked
    about as if it were the version."""
    assert vi.parse_pnpm_lock("""
packages:
  react-dom@18.2.0(react@18.2.0):
    resolution: {integrity: sha512-z}
""") == [("react-dom", "18.2.0")]
    assert vi.parse_pnpm_lock("""
packages:
  /react-dom/17.0.2_react@17.0.2:
    resolution: {integrity: sha512-c}
""") == [("react-dom", "17.0.2")]


def test_pnpm_only_reads_the_packages_block():
    """`importers` and `dependencies` hold ranges and workspace links, not
    the resolved inventory.

    The skip list is asserted as well as the output, and that is the half
    that bites. A reader that took every block would pick up `.`,
    `dependencies`, `react` and `specifier`; none carries a version, so none
    reaches the output -- they all land in `skipped` instead, where each
    becomes a "dependency nobody checked" in the scan's own count. The ledger
    row goes PARTIAL and the report names `dependencies` and `.` as unchecked
    components, which spends the one warning a reader is meant to trust."""
    collected = []
    got = vi.parse_pnpm_lock("""
lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      react:
        specifier: ^18.0.0
        version: 18.2.0
packages:
  react@18.2.0:
    resolution: {integrity: sha512-x}
""", collected)
    assert got == [("react", "18.2.0")]
    assert collected == []


def test_a_pnpm_local_link_has_no_registry_release():
    collected = []
    got = vi.parse_pnpm_lock("""
packages:
  mylib@file:../mylib:
    resolution: {directory: ../mylib}
""", collected)
    assert got == []
    assert collected == [("mylib", vi.NO_PINNED_VERSION)]


def test_yarn_classic_entries():
    got = vi.parse_yarn_lock("""# yarn lockfile v1

"@babel/code-frame@^7.0.0":
  version "7.12.11"
  resolved "https://registry.yarnpkg.com/x"

react@^17.0.0:
  version "17.0.2"
""")
    assert got == [("@babel/code-frame", "7.12.11"), ("react", "17.0.2")]


def test_yarn_berry_spells_version_with_a_colon():
    """Classic writes `version "7.0.0"` and berry `version: 7.0.0`. A reader
    that knew one spelling would silently find nothing in the other."""
    got = vi.parse_yarn_lock(
        '\n"@babel/core@npm:^7.0.0":\n  version: 7.23.0\n')
    assert got == [("@babel/core", "7.23.0")]


def test_a_yarn_berry_workspace_is_not_a_registry_package():
    """`workspace:`, `patch:`, `file:` and `portal:` have no release on the
    registry. A patched package is among them deliberately: its version is
    the upstream one, but what is installed is not that release, and
    attaching upstream advisories to patched code is a claim about code
    nobody read."""
    collected = []
    got = vi.parse_yarn_lock(
        '\n"myapp@workspace:.":\n  version: 0.0.0-use.local\n'
        '\n"left-pad@patch:left-pad@1.3.0#./p.patch":\n  version: 1.3.0\n',
        collected)
    assert got == []
    assert sorted(n for n, _r in collected) == ["left-pad", "myapp"]


def test_a_yarn_lockfile_supersedes_package_json(tmp_path):
    """Both in MANIFESTS so this works: outside it, every pinned dependency
    would be checked from the lockfile AND reported unchecked from
    package.json's ranges -- a PARTIAL row for a fully read tree."""
    (tmp_path / "package.json").write_text(
        '{"dependencies": {"react": "^17.0.0"}}', encoding="utf-8")
    (tmp_path / "yarn.lock").write_text(
        '# yarn lockfile v1\nreact@^17.0.0:\n  version "17.0.2"\n',
        encoding="utf-8")
    scan = vi.discover_manifests(tmp_path)
    assert [p.name for p, _e, _parser in scan.found] == ["yarn.lock"]
    assert scan.not_read == []


# ---------------------------------------------------------------------------
# pom.xml
# ---------------------------------------------------------------------------

POM = """<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>org.managed</groupId><artifactId>mgd</artifactId>
        <version>9.9</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId><version>2.14.1</version>
    </dependency>
    <dependency>
      <groupId>org.prop</groupId><artifactId>p</artifactId>
      <version>${spring.version}</version>
    </dependency>
    <dependency>
      <groupId>org.inherited</groupId><artifactId>i</artifactId>
    </dependency>
  </dependencies>
</project>"""


def test_pom_reads_a_pinned_dependency_despite_the_namespace():
    """Every element in a pom carries the Maven namespace, so matching on a
    bare tag name finds nothing at all."""
    assert vi.parse_pom_xml(POM) == [
        ("org.apache.logging.log4j:log4j-core", "2.14.1")]


def test_pom_reports_every_version_it_cannot_resolve():
    """Three ways a Maven version is absent from the file in front of you: a
    dependencyManagement declaration, a ${property}, and inheritance from a
    parent POM. All three are unchecked, and a Spring Boot module is almost
    entirely made of the third -- so this is the common case, not an edge."""
    collected = []
    vi.parse_pom_xml(POM, collected)
    assert sorted(n for n, _r in collected) == [
        "org.inherited:i", "org.managed:mgd", "org.prop:p"]
    assert {r for _n, r in collected} == {vi.NO_PINNED_VERSION}


def test_a_pom_with_a_doctype_is_refused():
    """This stands in for defusedxml, which is a third-party package and so
    unavailable. Every entity attack on xml.etree needs <!ENTITY>, and those
    live only inside a DOCTYPE -- so refusing the declaration removes the
    surface rather than hardening against it. The file comes out of the tree
    under assessment, and a scanner that can be hung by a file it was pointed
    at is a scanner that will be pointed at that file."""
    bomb = ('<?xml version="1.0"?>'
            '<!DOCTYPE lolz [<!ENTITY lol "lol">]>'
            '<project><dependencies/></project>')
    with pytest.raises(vi.VulnIntelError) as exc:
        vi.parse_pom_xml(bomb)
    assert "DOCTYPE" in str(exc.value)
    assert "entity expansion" in str(exc.value)


def test_malformed_xml_is_an_error_not_an_empty_inventory():
    """Returning [] would make an unreadable pom indistinguishable from one
    with no dependencies."""
    with pytest.raises(vi.VulnIntelError):
        vi.parse_pom_xml("<project><unclosed>")


def test_deeply_nested_xml_does_not_exhaust_the_stack():
    """The walk is recursive, so depth is capped. A RecursionError here would
    be caught upstream as a manifest error, but it would cost the scan this
    file for no good reason."""
    deep = "<project>" + "<a>" * 5000 + "</a>" * 5000 + "</project>"
    assert vi.parse_pom_xml(deep) == []


def test_a_gradle_lockfile_outranks_a_pom_in_the_same_folder(tmp_path):
    """The one Maven precedence that means something: the lockfile states
    resolved versions, while the pom inherits most of its own from a parent
    that is not in the folder."""
    (tmp_path / "pom.xml").write_text(POM, encoding="utf-8")
    (tmp_path / "gradle.lockfile").write_text(
        "org.ok:lib:1.0=compileClasspath\n", encoding="utf-8")
    scan = vi.discover_manifests(tmp_path)
    assert [p.name for p, _e, _parser in scan.found] == ["gradle.lockfile"]
