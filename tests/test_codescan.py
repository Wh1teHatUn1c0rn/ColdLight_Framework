"""Tests for coldlight_codescan (static analysis). No network, no execution."""

import json
from pathlib import Path

import pytest

import coldlight_codescan as cs


def _scan(tmp_path, name, content):
    path = tmp_path / name
    path.write_text(content, encoding="utf-8")
    return cs.scan_file(path)


def _rule_ids(findings):
    return {f.rule_id for f in findings}


# ---------------------------------------------------------------------------
# Secrets
# ---------------------------------------------------------------------------

def test_detects_aws_access_key(tmp_path):
    findings = _scan(tmp_path, "conf.py", 'KEY = "AKIAIOSFODNN7EXAMPLE"\n')
    assert "SECRET-AWS-AKID" in _rule_ids(findings)
    assert findings[0].severity == "CRITICAL"
    assert findings[0].cwe == "CWE-798"


def test_detects_hardcoded_password(tmp_path):
    findings = _scan(tmp_path, "db.py", 'password = "SuperSecret123!"\n')
    assert "SECRET-PRIVATE-TOKEN" in _rule_ids(findings)


def test_detects_private_key_block(tmp_path):
    findings = _scan(tmp_path, "id_rsa", "-----BEGIN RSA PRIVATE KEY-----\n")
    # .pem/no-extension files still scan when passed directly
    assert "SECRET-PRIVATE-KEY" in _rule_ids(findings)


def test_detects_github_token(tmp_path):
    findings = _scan(
        tmp_path, "ci.yml", "token: ghp_abcdefghij0123456789ABCDEFGHIJKLMNOP\n"
    )
    assert "SECRET-GITHUB-PAT" in _rule_ids(findings)


def test_detects_credentials_in_connection_uri(tmp_path):
    findings = _scan(
        tmp_path, "settings.py",
        'DB = "postgresql://admin:hunter2@db.internal:5432/app"\n',
    )
    assert "SECRET-CONN-STRING" in _rule_ids(findings)


def test_secret_value_is_redacted_in_the_report(tmp_path):
    secret = "SuperSecret123!"
    findings = _scan(tmp_path, "db.py", f'password = "{secret}"\n')
    assert findings, "expected a finding"
    for f in findings:
        assert secret not in f.snippet, "the raw secret leaked into the report"
        assert "***REDACTED***" in f.snippet


def test_aws_key_redacted_even_unquoted(tmp_path):
    findings = _scan(tmp_path, ".env", "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n")
    assert findings
    assert "AKIAIOSFODNN7EXAMPLE" not in findings[0].snippet


def test_redact_masks_uri_password_only():
    out = cs.redact("url = postgresql://admin:hunter2@host/db")
    assert "hunter2" not in out
    assert "admin" in out


def test_placeholders_are_not_flagged(tmp_path):
    findings = _scan(tmp_path, "example.py", 'password = "${DB_PASSWORD}"\n')
    assert "SECRET-PRIVATE-TOKEN" not in _rule_ids(findings)


# ---------------------------------------------------------------------------
# Injection sinks
# ---------------------------------------------------------------------------

def test_detects_shell_true(tmp_path):
    findings = _scan(
        tmp_path, "run.py", "subprocess.run(cmd, shell=True)\n"
    )
    ids = _rule_ids(findings)
    assert "CMD-SHELL-TRUE" in ids
    assert next(f for f in findings if f.rule_id == "CMD-SHELL-TRUE").cwe == "CWE-78"


def test_detects_os_system(tmp_path):
    findings = _scan(tmp_path, "run.py", 'os.system("ls " + target)\n')
    assert "CMD-OS-SYSTEM" in _rule_ids(findings)


def test_detects_eval(tmp_path):
    findings = _scan(tmp_path, "calc.py", "result = eval(user_input)\n")
    assert "CODE-EVAL" in _rule_ids(findings)


def test_eval_not_flagged_on_attribute_access(tmp_path):
    findings = _scan(tmp_path, "safe.py", "model.eval()\n")
    assert "CODE-EVAL" not in _rule_ids(findings)


def test_detects_pickle_loads(tmp_path):
    findings = _scan(tmp_path, "cache.py", "obj = pickle.loads(blob)\n")
    assert "DESER-PICKLE" in _rule_ids(findings)
    assert next(f for f in findings if f.rule_id == "DESER-PICKLE").cwe == "CWE-502"


def test_detects_unsafe_yaml_load(tmp_path):
    findings = _scan(tmp_path, "conf.py", "cfg = yaml.load(stream)\n")
    assert "DESER-YAML-LOAD" in _rule_ids(findings)


def test_safe_yaml_load_is_clean(tmp_path):
    findings = _scan(tmp_path, "conf.py", "cfg = yaml.load(stream, Loader=yaml.SafeLoader)\n")
    assert "DESER-YAML-LOAD" not in _rule_ids(findings)
    findings = _scan(tmp_path, "conf2.py", "cfg = yaml.safe_load(stream)\n")
    assert "DESER-YAML-LOAD" not in _rule_ids(findings)


def test_detects_sql_string_interpolation(tmp_path):
    findings = _scan(
        tmp_path, "dao.py",
        'cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")\n',
    )
    assert "SQLI-FSTRING" in _rule_ids(findings)


def test_non_sql_fstring_call_is_not_flagged(tmp_path):
    """A function named `query` taking an f-string is not SQL injection --
    this fired on coldlight_mail's DNS lookups before the rule was tightened."""
    findings = _scan(tmp_path, "dns.py",
                     'answer = query(f"_dmarc.{domain}", "TXT")\n')
    assert "SQLI-FSTRING" not in _rule_ids(findings)

    findings = _scan(tmp_path, "dns2.py",
                     'resp = execute(f"/api/{path}", timeout=5)\n')
    assert "SQLI-FSTRING" not in _rule_ids(findings)


def test_sql_fstring_is_still_flagged(tmp_path):
    for line in (
        'cursor.execute(f"SELECT * FROM t WHERE id={x}")\n',
        'conn.execute(f"DELETE FROM t WHERE id={x}")\n',
        'db.query(f"insert into t values ({x})")\n',
    ):
        assert "SQLI-FSTRING" in _rule_ids(_scan(tmp_path, "dao.py", line)), line


def test_parameterised_query_is_clean(tmp_path):
    findings = _scan(
        tmp_path, "dao.py",
        'cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))\n',
    )
    assert "SQLI-FSTRING" not in _rule_ids(findings)


# ---------------------------------------------------------------------------
# Transport / crypto / config
# ---------------------------------------------------------------------------

def test_detects_tls_verification_disabled(tmp_path):
    findings = _scan(tmp_path, "client.py", "requests.get(url, verify=False)\n")
    assert "TLS-VERIFY-OFF" in _rule_ids(findings)
    assert next(f for f in findings if f.rule_id == "TLS-VERIFY-OFF").cwe == "CWE-295"


def test_detects_reject_unauthorized_false(tmp_path):
    findings = _scan(tmp_path, "client.js", "const o = { rejectUnauthorized: false };\n")
    assert "TLS-VERIFY-OFF" in _rule_ids(findings)


def test_detects_weak_hash(tmp_path):
    findings = _scan(tmp_path, "hash.py", "digest = hashlib.md5(pw).hexdigest()\n")
    assert "CRYPTO-WEAK-HASH" in _rule_ids(findings)
    assert next(f for f in findings if f.rule_id == "CRYPTO-WEAK-HASH").cwe == "CWE-327"


def test_weak_random_only_flags_security_context(tmp_path):
    flagged = _scan(tmp_path, "a.py", "token = random.randint(0, 999999)\n")
    assert "CRYPTO-WEAK-RANDOM" in _rule_ids(flagged)

    clean = _scan(tmp_path, "b.py", "pick = random.choice(colours)\n")
    assert "CRYPTO-WEAK-RANDOM" not in _rule_ids(clean)


def test_detects_debug_enabled(tmp_path):
    findings = _scan(tmp_path, "app.py", "app.run(debug=True)\n")
    assert "CONF-DEBUG-ON" in _rule_ids(findings)


def test_detects_wildcard_allowed_hosts(tmp_path):
    findings = _scan(tmp_path, "settings.py", 'ALLOWED_HOSTS = ["*"]\n')
    assert "CONF-WILDCARD-HOSTS" in _rule_ids(findings)


def test_detects_assert_for_auth(tmp_path):
    findings = _scan(tmp_path, "views.py", "assert user.is_staff, 'nope'\n")
    assert "CONF-ASSERT-AUTH" in _rule_ids(findings)


# ---------------------------------------------------------------------------
# Language scoping, suppression, traversal
# ---------------------------------------------------------------------------

def test_python_only_rule_does_not_fire_on_js(tmp_path):
    findings = _scan(tmp_path, "thing.js", "obj = pickle.loads(blob)\n")
    assert "DESER-PICKLE" not in _rule_ids(findings)


def test_a_js_only_rule_does_not_fire_on_python(tmp_path):
    """Language scoping works -- shown on a rule where scoping is the right
    answer and stays right. `child_process.exec` is a Node API: it means
    nothing in a browser page and nothing in a Python string, so there is no
    version of this codebase where widening it would help.

    This example has moved once already. It was `new Function(src)`, which
    turned out NOT to be safely JS-only -- a Python file that emits script
    and an inline <script> in a page both mean exactly what it says -- so
    that rule was widened and the scoping proof came here. A rule picked to
    demonstrate scoping has to be one whose scoping is load-bearing, not one
    that merely happens to be narrow today."""
    findings = _scan(tmp_path, "thing.py", "child_process.exec(cmd)\n")
    assert "CMD-NODE-EXEC" not in _rule_ids(findings)


def test_that_same_js_only_rule_fires_on_js(tmp_path):
    findings = _scan(tmp_path, "thing.js", "child_process.exec(cmd);\n")
    assert "CMD-NODE-EXEC" in _rule_ids(findings)


def test_new_function_is_not_js_only(tmp_path):
    """The rule that used to be this file's example of correct scoping. A
    Python file emitting script compiles a string just as surely as a .js
    file does."""
    findings = _scan(tmp_path, "server.py", 'JS = "new Function(src)"\n')
    assert "CODE-NEW-FUNCTION" in _rule_ids(findings)


def test_js_rule_fires_on_js(tmp_path):
    findings = _scan(tmp_path, "thing.js", "el.innerHTML = value;\n")
    assert "XSS-INNERHTML" in _rule_ids(findings)


def test_a_dom_sink_is_found_in_python_too(tmp_path):
    """This assertion used to be its own inverse, and the inversion had a
    cost. A server that renders its own dashboard ships the script inside a
    string, so scoping the DOM sinks to .js left the scanner blind to the only
    JavaScript this project ships -- and a stored XSS in the collector's
    dashboard survived a clean `scan code` because of it.

    What makes it a scoping bug rather than a missing rule: the same bytes,
    saved with a .js suffix, were flagged by this very rule."""
    findings = _scan(tmp_path, "server.py", 'JS = "el.innerHTML = value"\n')
    assert "XSS-INNERHTML" in _rule_ids(findings)


@pytest.mark.parametrize("comment", ["# nosec", "# coldlight:ignore"])
def test_suppression_comments(tmp_path, comment):
    findings = _scan(tmp_path, "run.py", f"subprocess.run(c, shell=True)  {comment}\n")
    assert findings == []


def test_commented_out_code_is_not_flagged(tmp_path):
    findings = _scan(tmp_path, "run.py", "# subprocess.run(cmd, shell=True)\n")
    assert findings == []


def test_line_numbers_are_reported(tmp_path):
    content = "import os\n\n\nos.system(cmd)\n"
    findings = _scan(tmp_path, "run.py", content)
    assert findings[0].line == 4


def test_minified_bundle_lines_are_skipped(tmp_path):
    findings = _scan(tmp_path, "bundle.js", "x=1;" * 2000 + "eval(a)\n")
    assert findings == []


# ---------------------------------------------------------------------------
# Tree walking
# ---------------------------------------------------------------------------

def test_scan_code_skips_vendored_trees(tmp_path):
    (tmp_path / "app.py").write_text("os.system(cmd)\n")

    vendored = tmp_path / "node_modules" / "pkg"
    vendored.mkdir(parents=True)
    (vendored / "index.js").write_text("eval(x)\n")

    cached = tmp_path / "__pycache__"
    cached.mkdir()
    (cached / "junk.py").write_text("eval(x)\n")

    result = cs.scan_code(tmp_path)
    assert result.files_scanned == 1
    assert len(result.findings) == 1
    assert result.findings[0].file.endswith("app.py")


def test_scan_code_ignores_unknown_extensions(tmp_path):
    (tmp_path / "notes.md").write_text("os.system(cmd)\n")
    (tmp_path / "data.bin").write_text("eval(x)\n")
    result = cs.scan_code(tmp_path)
    assert result.files_scanned == 0
    assert result.findings == []


def test_scan_code_accepts_a_single_file(tmp_path):
    target = tmp_path / "app.py"
    target.write_text("eval(x)\n")
    result = cs.scan_code(target)
    assert result.files_scanned == 1
    assert len(result.findings) == 1


def test_exclude_skips_a_subtree(tmp_path):
    (tmp_path / "app.py").write_text("eval(x)\n")
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_thing.py").write_text("eval(x)\n")

    assert cs.scan_code(tmp_path).files_scanned == 2

    result = cs.scan_code(tmp_path, exclude=["tests/*"])
    assert result.files_scanned == 1
    assert result.findings[0].file.endswith("app.py")

    # a bare directory name means the whole subtree too
    assert cs.scan_code(tmp_path, exclude=["tests"]).files_scanned == 1


def test_exclude_matches_a_single_file_glob(tmp_path):
    (tmp_path / "app.py").write_text("eval(x)\n")
    (tmp_path / "rules.py").write_text("eval(x)\n")
    result = cs.scan_code(tmp_path, exclude=["rules.py"])
    assert result.files_scanned == 1
    assert result.findings[0].file.endswith("app.py")


def test_exclude_accepts_several_patterns(tmp_path):
    (tmp_path / "app.py").write_text("eval(x)\n")
    (tmp_path / "a.py").write_text("eval(x)\n")
    (tmp_path / "b.py").write_text("eval(x)\n")
    result = cs.scan_code(tmp_path, exclude=["a.py", "b.py"])
    assert result.files_scanned == 1


def test_no_exclude_scans_everything(tmp_path):
    (tmp_path / "app.py").write_text("eval(x)\n")
    assert cs.scan_code(tmp_path, exclude=None).files_scanned == 1
    assert cs.scan_code(tmp_path, exclude=[]).files_scanned == 1


def test_findings_sorted_by_severity(tmp_path):
    (tmp_path / "app.py").write_text(
        'host = "0.0.0.0"\n'            # LOW
        'key = "AKIAIOSFODNN7EXAMPLE"\n'  # CRITICAL
        "requests.get(u, verify=False)\n"  # HIGH
    )
    result = cs.scan_code(tmp_path)
    severities = [f.severity for f in result.findings]
    assert severities == sorted(
        severities, key=lambda s: -cs.SEVERITY_ORDER[s.upper()]
    )
    assert result.findings[0].severity == "CRITICAL"


# ---------------------------------------------------------------------------
# Reporting / gating
# ---------------------------------------------------------------------------

def test_meets_threshold():
    findings = [cs.CodeFinding("R", "MEDIUM", "CWE-1", "t", "f.py", 1, "x")]
    assert cs.meets_threshold(findings, "medium")
    assert not cs.meets_threshold(findings, "critical")
    with pytest.raises(ValueError):
        cs.meets_threshold(findings, "nonsense")


def test_counts_helpers():
    findings = [
        cs.CodeFinding("A", "HIGH", "CWE-78", "t", "f.py", 1, "x"),
        cs.CodeFinding("B", "HIGH", "CWE-78", "t", "f.py", 2, "x"),
        cs.CodeFinding("C", "LOW", "CWE-16", "t", "f.py", 3, "x"),
    ]
    assert cs.severity_counts(findings) == {"HIGH": 2, "LOW": 1}
    assert cs.cwe_counts(findings) == {"CWE-78": 2, "CWE-16": 1}


def test_text_report_includes_remediation_when_asked(tmp_path):
    (tmp_path / "app.py").write_text("subprocess.run(c, shell=True)\n")
    result = cs.scan_code(tmp_path)

    with_fix = cs.text_report(result, show_remediation=True)
    assert "fix:" in with_fix
    assert "CWE-78" in with_fix

    without = cs.text_report(result, show_remediation=False)
    assert "fix:" not in without


def test_json_report_is_serialisable(tmp_path):
    (tmp_path / "app.py").write_text("eval(x)\n")
    result = cs.scan_code(tmp_path)
    report = cs.json_report(result)
    assert report["tool"] == "coldlight codescan"
    assert report["files_scanned"] == 1
    assert report["findings"][0]["cwe"] == "CWE-95"
    json.dumps(report)


def test_empty_scan_reports_cleanly(tmp_path):
    result = cs.scan_code(tmp_path)
    text = cs.text_report(result)
    assert "findings      : 0" in text


# ---------------------------------------------------------------------------
# CI secret handling
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("step", [
    'echo "${{ secrets.DEPLOY_KEY }}" | base64',
    'printf %s "$NPM_TOKEN" | base64 -w0',
    'base64 <<< "${{ secrets.AWS_SECRET_ACCESS_KEY }}"',
    'echo "$CI_JOB_TOKEN" | gzip | base64',
    'echo "$DB_PASSWORD" | xxd',
    'echo "${{ secrets.TOKEN }}" | rev',
    'openssl base64 -in /dev/stdin <<< "$SIGNING_SECRET"',
])
def test_a_secret_encoded_in_a_build_step_is_a_finding(tmp_path, step):
    """A CI platform masks a secret by matching its literal value in the
    output, so an encoded copy prints in full. This is the shape the Barracuda
    intrusion used and the one masking cannot catch."""
    findings = _scan(tmp_path, "ci.yml", f"      - run: {step}\n")
    assert "CI-SECRET-ENCODED" in _rule_ids(findings)
    finding = next(f for f in findings if f.rule_id == "CI-SECRET-ENCODED")
    assert (finding.severity, finding.cwe) == ("HIGH", "CWE-532")


@pytest.mark.parametrize("step", [
    'echo "${{ secrets.GPG_KEY }}" | base64 -d > key.gpg',
    'echo "${{ secrets.KEYSTORE }}" | base64 --decode > ks.jks',
    'echo "$SIGNING_CERT" | base64 -D > cert.p12',
    'openssl enc -d -aes-256-cbc -in blob -pass env:PASSWORD',
    'echo "$ARCHIVE_TOKEN" | gzip -d > out.tar',
    'xxd -r -p <<< "$HEX_SECRET" > blob',
])
def test_decoding_a_secret_into_the_job_is_not_a_finding(tmp_path, step):
    """The distinction the rule lives or dies by. `base64 -d` pulls a stored
    binary secret INTO the build -- the ordinary way to carry a GPG key or a
    keystore -- and is the opposite of hiding one on the way out. Without the
    decode exclusion this rule would fire on half the release workflows in
    existence and be turned off within a day."""
    findings = _scan(tmp_path, "ci.yml", f"      - run: {step}\n")
    assert "CI-SECRET-ENCODED" not in _rule_ids(findings)


@pytest.mark.parametrize("step", [
    'curl -H "Authorization: Bearer ${{ secrets.TOKEN }}" "$URL"',
    'docker login -u u -p "${{ secrets.REGISTRY_PASSWORD }}"',
    'cat payload.bin | base64 > payload.b64',
    'aws s3 cp build.zip s3://bucket --sse',
])
def test_ordinary_secret_use_and_ordinary_encoding_stay_quiet(tmp_path, step):
    """Using a secret is the point of having one, and encoding something that
    is not a secret is routine. Only the two together are the finding."""
    findings = _scan(tmp_path, "ci.yml", f"      - run: {step}\n")
    assert "CI-SECRET-ENCODED" not in _rule_ids(findings)


def test_the_encoded_value_is_redacted_in_the_finding(tmp_path):
    """The snippet goes into a report someone shares, and a build step can
    carry the value inline rather than by reference. The command shape is
    what makes the finding, so masking the quoted value costs nothing: the
    file and line still name the step exactly."""
    findings = _scan(
        tmp_path, "ci.yml",
        '      - run: echo "${{ secrets.DEPLOY_KEY }}" | base64\n')
    snippet = next(f.snippet for f in findings
                   if f.rule_id == "CI-SECRET-ENCODED")
    assert "REDACTED" in snippet
    assert "base64" in snippet, "the shape of the command has to survive"


def test_a_literal_secret_in_a_build_step_is_still_caught(tmp_path):
    """By the secret rules, not this one. CI-SECRET-ENCODED is about a secret
    REFERENCE being transformed; a key pasted into a workflow is a different
    weakness with a different fix, and SECRET-AWS-AKID already names it."""
    findings = _scan(tmp_path, "ci.yml",
                     '      - run: echo "AKIAIOSFODNN7EXAMPLE" | base64\n')
    assert "SECRET-AWS-AKID" in _rule_ids(findings)
    assert "AKIAIOSFODNN7EXAMPLE" not in findings[0].snippet


@pytest.mark.parametrize("step", ["env | base64", "printenv | gzip",
                                  "env | xxd"])
def test_encoding_the_whole_environment_is_a_finding(tmp_path, step):
    """A CI job's environment holds every secret injected into it, so this
    prints all of them at once in a form masking will not catch."""
    findings = _scan(tmp_path, "ci.yml", f"      - run: {step}\n")
    assert "CI-ENV-DUMP" in _rule_ids(findings)


@pytest.mark.parametrize("step", ["env", "env | sort", "printenv PATH",
                                  "env | grep -c NODE"])
def test_reading_the_environment_without_encoding_it_stays_quiet(tmp_path,
                                                                 step):
    findings = _scan(tmp_path, "ci.yml", f"      - run: {step}\n")
    assert "CI-ENV-DUMP" not in _rule_ids(findings)


def test_the_ci_rules_do_not_fire_on_application_code(tmp_path):
    """`extensions` keeps these two to config and shell.

    The lines below are ones the patterns DO match -- they build exactly the
    shell command the rules look for -- so what stops the findings is the
    extension gate and nothing else. A rule whose title says "build step"
    must not fire outside a build; application code that shells out is a
    different weakness, and CMD-SHELL-TRUE is the rule for it."""
    findings = _scan(tmp_path, "util.py",
                     'CMD = "echo $DEPLOY_TOKEN | base64"\n'
                     'DUMP = "env | gzip"\n')
    assert not {"CI-SECRET-ENCODED", "CI-ENV-DUMP"} & _rule_ids(findings)


def test_a_shell_script_is_a_build_step_too(tmp_path):
    findings = _scan(tmp_path, "release.sh",
                     'echo "$GITHUB_TOKEN" | base64 > /tmp/t\n')
    assert "CI-SECRET-ENCODED" in _rule_ids(findings)


# ---------------------------------------------------------------------------
# Container privilege and host mounts
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("line", [
    "        privileged: true",
    '        "privileged": true',
    "      - privileged: True",
])
def test_a_privileged_container_is_a_finding(tmp_path, line):
    findings = _scan(tmp_path, "pod.yaml", line + "\n")
    assert "CONTAINER-PRIVILEGED" in _rule_ids(findings)
    finding = next(f for f in findings
                   if f.rule_id == "CONTAINER-PRIVILEGED")
    assert (finding.severity, finding.cwe) == ("HIGH", "CWE-250")


@pytest.mark.parametrize("line", [
    "        privileged: false",
    "    # privileged: true",
])
def test_an_unprivileged_or_commented_container_stays_quiet(tmp_path, line):
    findings = _scan(tmp_path, "pod.yaml", line + "\n")
    assert "CONTAINER-PRIVILEGED" not in _rule_ids(findings)


@pytest.mark.parametrize("path", [
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/var/run/containerd/containerd.sock",
    "/run/podman/podman.sock",
])
def test_mounting_the_runtime_socket_is_a_finding(tmp_path, path):
    """Anything holding this socket can start a privileged container on the
    node, which is root on the node."""
    findings = _scan(tmp_path, "compose.yml", f'      - "{path}:{path}"\n')
    assert "CONTAINER-RUNTIME-SOCKET" in _rule_ids(findings)
    finding = next(f for f in findings
                   if f.rule_id == "CONTAINER-RUNTIME-SOCKET")
    assert (finding.severity, finding.cwe) == ("HIGH", "CWE-250")


def test_the_runtime_socket_is_a_finding_in_a_shell_script(tmp_path):
    findings = _scan(tmp_path, "build.sh",
                     "docker run -v /var/run/docker.sock:/var/run/docker.sock b\n")
    assert "CONTAINER-RUNTIME-SOCKET" in _rule_ids(findings)


@pytest.mark.parametrize("line", [
    "          - hostPath:",
    '        "hostPath":',
    "      - /:/host",
    "      - /etc:/host-etc",
    "      - /root:/r",
])
def test_a_host_mount_is_a_finding(tmp_path, line):
    """The credential-harvest shape: a container reading the node's
    filesystem. Line-based, so the key itself is what is matched -- the
    `path:` under it is on the next line and out of reach."""
    findings = _scan(tmp_path, "pod.yaml", line + "\n")
    assert "CONTAINER-HOST-MOUNT" in _rule_ids(findings)
    finding = next(f for f in findings
                   if f.rule_id == "CONTAINER-HOST-MOUNT")
    assert (finding.severity, finding.cwe) == ("MEDIUM", "CWE-668")


@pytest.mark.parametrize("line", [
    "      - ./src:/app/src",
    "      - app-data:/var/lib/app",
    "      - /home/app/config:/config",
    "      - /opt/project/data:/data",
])
def test_an_ordinary_volume_is_not_a_host_mount_finding(tmp_path, line):
    """A compose file mounting a project directory is the normal case. Only a
    sensitive host root earns the finding, or the `hostPath` key itself."""
    findings = _scan(tmp_path, "compose.yml", line + "\n")
    assert "CONTAINER-HOST-MOUNT" not in _rule_ids(findings)


def test_a_manifest_that_documents_the_risk_is_not_a_finding(tmp_path):
    """A line that talks about the setting is not the setting. Both rules are
    anchored to the key position, so prose inside a manifest -- an annotation,
    a description field, a help string -- does not fire them."""
    findings = _scan(
        tmp_path, "pod.yaml",
        '        description: "never set privileged: true in a workload"\n'
        '        notes: "a hostPath: mount needs review"\n')
    assert not {"CONTAINER-PRIVILEGED",
                "CONTAINER-HOST-MOUNT"} & _rule_ids(findings)


def test_the_container_rules_do_not_fire_on_application_code(tmp_path):
    """Same gate, same reasoning. A Python dict declaring a container spec
    matches the manifest patterns exactly -- quoted key, colon, value -- so
    only the extension list keeps a rule about manifests inside manifests.

    Declaring a privileged container from application code is therefore not
    covered. That is a deliberate boundary, not an oversight: the fix for a
    manifest is a manifest change, and these rules exist to point at the file
    a reviewer edits."""
    findings = _scan(tmp_path, "deploy.py",
                     '    spec = {\n'
                     '        "privileged": True,\n'
                     '        "hostPath": {"path": "/"},\n'
                     '    }\n')
    assert not {"CONTAINER-PRIVILEGED",
                "CONTAINER-HOST-MOUNT"} & _rule_ids(findings)


# ---------------------------------------------------------------------------
# Structural: a rule's CWE has to be one the report can describe
# ---------------------------------------------------------------------------

def test_every_rule_cites_a_weakness_the_catalogue_knows():
    """A rule citing a CWE the bundled catalogue has never heard of still
    produces findings -- with no description and no mitigations behind them.
    That degradation is silent, which is why it needs a test rather than a
    convention. CWE-532 and CWE-250 were added to the catalogue with the CI
    and container rules for exactly this reason."""
    import coldlight_cwe as cwe

    unknown = sorted({r.cwe for r in (*cs.RULES, *cs.FILE_RULES)}
                     - cwe.known())
    assert not unknown, f"rules cite CWEs with no catalogue entry: {unknown}"


def test_every_aisec_rule_cites_a_weakness_the_catalogue_knows():
    import coldlight_aisec as ai
    import coldlight_cwe as cwe

    cited = {r.cwe for r in ai.RULES if getattr(r, "cwe", "")}
    unknown = sorted(cited - cwe.known())
    assert not unknown, f"AI rules cite CWEs with no catalogue entry: {unknown}"


def test_rule_ids_are_unique():
    """Across both tables. Two rules sharing an id would make a baseline
    entry, and a suppression, ambiguous."""
    ids = [r.rule_id for r in (*cs.RULES, *cs.FILE_RULES)]
    assert len(ids) == len(set(ids))


def test_every_rule_carries_a_remediation():
    """A finding without a fix is a complaint."""
    missing = [r.rule_id for r in (*cs.RULES, *cs.FILE_RULES)
               if not r.remediation.strip()]
    assert not missing, missing

# ---------------------------------------------------------------------------
# The three classes the collector audit turned up (see CHANGELOG)
# ---------------------------------------------------------------------------

def test_an_equality_test_is_not_a_dom_write(tmp_path):
    """Reading innerHTML injects nothing, so a comparison is not a sink. The
    pattern requires a single `=` for that reason."""
    findings = _scan(tmp_path, "a.js", "if (el.innerHTML == want) return;\n")
    assert "XSS-INNERHTML" not in _rule_ids(findings)


def test_insertadjacenthtml_is_the_same_sink(tmp_path):
    findings = _scan(tmp_path, "a.js", "el.insertAdjacentHTML('beforeend', r);\n")
    assert "XSS-INNERHTML" in _rule_ids(findings)


@pytest.mark.parametrize("policy", [
    "default-src 'none'; script-src 'unsafe-inline'",
    # Other keywords come FIRST in every real policy, which is what the
    # original pattern could not get past.
    "script-src 'self' 'unsafe-inline'",
    "script-src 'self' 'unsafe-eval'",
    "style-src 'unsafe-inline'",
])
def test_a_csp_that_permits_what_it_exists_to_forbid(tmp_path, policy):
    findings = _scan(tmp_path, "srv.py", f'csp = "{policy}"\n')
    assert "WEB-CSP-UNSAFE-INLINE" in _rule_ids(findings)


def test_a_nonce_policy_is_not_flagged(tmp_path):
    findings = _scan(
        tmp_path, "srv.py",
        """csp = "default-src 'none'; script-src 'nonce-r4nd0m'"\n""")
    assert "WEB-CSP-UNSAFE-INLINE" not in _rule_ids(findings)


def test_prose_about_unsafe_inline_is_not_a_policy(tmp_path):
    """The false positive this rule was shaped around. coldlight_collector
    carries several lines explaining why it does NOT use 'unsafe-inline', and
    firing on them would repeat the mistake the CodeQL work had just finished
    removing: that a string occurring somewhere in the text is not the same as
    it occurring in the role that matters. A directive name is required on the
    same line, so prose is not a policy.

    The blind spot bought with that: a policy concatenated across source
    lines, directive on one and keyword on the next, is not matched."""
    text = (
        "    The CSP is nonce-based, not 'unsafe-inline'. That is the whole\n"
        "    point: 'unsafe-inline' permits inline event handlers, so it would\n"
        "    have allowed the onerror= payload the policy exists to stop.\n"
    )
    assert "WEB-CSP-UNSAFE-INLINE" not in _rule_ids(_scan(tmp_path, "s.py", text))


_HTML_RESPONSE = (
    "def page(self, body):\n"
    "    self.send_response(200)\n"
    '    self.send_header("Content-Type", "text/html; charset=utf-8")\n'
    "    self.end_headers()\n"
    "    self.wfile.write(body)\n"
)


def test_html_served_with_no_csp(tmp_path):
    findings = _scan(tmp_path, "srv.py", _HTML_RESPONSE)
    assert "WEB-NO-CSP" in _rule_ids(findings)
    hit = [f for f in findings if f.rule_id == "WEB-NO-CSP"][0]
    assert "text/html" in hit.snippet, "report the line that serves the HTML"


def test_a_csp_anywhere_in_the_file_absolves_it(tmp_path):
    """Why this is a file rule and not a line rule. The header is set in a
    helper, nowhere near the response that needs it -- which is how it is
    actually written -- and no regex over one line can see the two together."""
    text = _HTML_RESPONSE + (
        "\n\ndef headers():\n"
        """    return {"Content-Security-Policy": "default-src 'none'"}\n"""
    )
    assert "WEB-NO-CSP" not in _rule_ids(_scan(tmp_path, "srv.py", text))


def test_accepting_html_is_not_serving_it(tmp_path):
    """A Content-Type context is required, so a client asking for HTML is not
    mistaken for a server producing it."""
    findings = _scan(tmp_path, "client.py",
                     'r = get(url, headers={"Accept": "text/html"})\n')
    assert "WEB-NO-CSP" not in _rule_ids(findings)


def test_a_server_config_that_serves_html_is_in_scope(tmp_path):
    """The rule has no extension filter on purpose. A server told to serve
    HTML and send no policy is the same finding whether the instruction is in
    Python or in an nginx block, and the fix is in the file that says it."""
    text = "location / {\n  add_header Content-Type text/html;\n}\n"
    assert "WEB-NO-CSP" in _rule_ids(_scan(tmp_path, "nginx.conf", text))


def test_an_api_spec_declaring_html_is_not_serving_it(tmp_path):
    """The risk that no extension filter buys: a spec that merely DECLARES a
    text/html response. It is not reported, and not by luck -- in YAML the
    content type sits on its own line, so the same-line Content-Type
    requirement that keeps this rule off prose keeps it off specs too."""
    text = (
        "paths:\n"
        "  /page:\n"
        "    get:\n"
        "      responses:\n"
        '        "200":\n'
        "          content:\n"
        "            text/html:\n"
        "              schema: {type: string}\n"
    )
    assert "WEB-NO-CSP" not in _rule_ids(_scan(tmp_path, "openapi.yml", text))


def test_nosec_on_the_trigger_line_suppresses_a_file_rule(tmp_path):
    """Named in the remediation, so it has to work. When the header genuinely
    comes from a wrapper this check cannot see, the way out has to be one line
    wide -- otherwise the rule gets switched off everywhere instead."""
    text = _HTML_RESPONSE.replace('charset=utf-8")', 'charset=utf-8")  # nosec')
    assert "WEB-NO-CSP" not in _rule_ids(_scan(tmp_path, "srv.py", text))


_CSV_EXPORT = (
    "import csv\n"
    "\n"
    "def export(path, rows):\n"
    '    with open(path, "w", newline="") as fh:\n'
    "        writer = csv.DictWriter(fh, fieldnames=FIELDS)\n"
    "        writer.writeheader()\n"
    "        writer.writerows(rows)\n"
)


def test_csv_written_with_no_formula_guard(tmp_path):
    findings = _scan(tmp_path, "report.py", _CSV_EXPORT)
    assert "DATA-CSV-FORMULA" in _rule_ids(findings)
    assert [f for f in findings if f.rule_id == "DATA-CSV-FORMULA"][0].cwe == (
        "CWE-1236")


@pytest.mark.parametrize("guard", [
    '_LEAD = ("=", "+", "-", "@")\n',           # the characters enumerated
    '_LEAD = "=+-@"\n',                         # the same, as a class
    "def _csv_safe(v):\n    return v\n",        # a helper named for the job
])
def test_evidence_of_a_formula_guard_absolves_the_file(tmp_path, guard):
    """Evidence, not proof -- and the difference is deliberate. A function
    named _csv_safe that returns its argument unchanged would absolve a file
    it should not. That is why this rule is MEDIUM and why its title says the
    neutralisation is not *in sight* rather than that the bug is present: it
    reports a missing control, and a human confirms."""
    findings = _scan(tmp_path, "report.py", guard + _CSV_EXPORT)
    assert "DATA-CSV-FORMULA" not in _rule_ids(findings)


def test_a_lone_formula_character_is_not_evidence_of_a_guard(tmp_path):
    """Why the absolution pattern is narrow. `"="` appears in plenty of files
    for plenty of reasons, and treating one as a guard would excuse almost
    every CSV writer there is. Two of them adjacent, or a class of them, is
    the signature of somebody having enumerated the leads on purpose."""
    text = 'def op(a):\n    return a == "="\n' + _CSV_EXPORT
    assert "DATA-CSV-FORMULA" in _rule_ids(_scan(tmp_path, "report.py", text))


def test_a_comment_claiming_the_bug_is_handled_does_not_absolve(tmp_path):
    """The FileRule decision that matters most. If a comment could absolve a
    file, the cheapest way to clear this finding would be to write a line
    saying it was handled and change nothing -- which is the exact shape of
    the problem this whole audit was about. Comments are stripped before
    either half of a file rule is judged."""
    text = '# formula leads ("=", "+") are neutralised in the caller\n' + _CSV_EXPORT
    assert "DATA-CSV-FORMULA" in _rule_ids(_scan(tmp_path, "report.py", text))


def test_a_commented_out_writer_does_not_trigger_a_file_rule(tmp_path):
    findings = _scan(tmp_path, "report.py", "# writer.writerows(rows)\n")
    assert "DATA-CSV-FORMULA" not in _rule_ids(findings)


# ---------------------------------------------------------------------------
# The scanner, pointed at the code it was written for
# ---------------------------------------------------------------------------

_SELF = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize("module,rule", [
    ("coldlight_collector.py", "XSS-INNERHTML"),
    ("coldlight_collector.py", "WEB-NO-CSP"),
    ("coldlight_collector.py", "WEB-CSP-UNSAFE-INLINE"),
    ("coldlight_report.py", "DATA-CSV-FORMULA"),
])
def test_the_scanner_is_quiet_on_the_code_it_was_derived_from(module, rule):
    """Every one of these four was a real finding, in these two files, and
    `scan code` reported none of them. Now each rule watches the module it
    came from, so a reintroduction fails the build instead of waiting for
    somebody to read the file by hand again."""
    ids = {f.rule_id for f in cs.scan_file(_SELF / module)}
    assert rule not in ids, f"{module} has regressed on {rule}"

# ---------------------------------------------------------------------------
# A web page, which this scanner could not open until now
# ---------------------------------------------------------------------------

_PAGE = (
    "<!doctype html>\n"
    "<html><head>\n"
    '<meta http-equiv="Content-Security-Policy" '
    """content="script-src 'self' 'unsafe-inline'">\n"""
    '</head><body><div id="out"></div>\n'
    "<script>\n"
    '  document.getElementById("out").innerHTML = location.hash.slice(1);\n'
    "  const f = new Function(location.search);\n"
    "  eval(location.hash);\n"
    "</script>\n"
    "</body></html>\n"
)


def test_the_walker_opens_an_html_file_at_all(tmp_path):
    """Through scan_code, not scan_file: the extension filter lives in the
    walker, so scan_file would have passed this test before .html was a file
    this scanner would read. Every web rule was unreachable on a web page,
    and a scanner that cannot open the file reports nothing wrong with it --
    which reads exactly like nothing being wrong with it."""
    (tmp_path / "index.html").write_text(_PAGE, encoding="utf-8")
    result = cs.scan_code(tmp_path)
    assert result.files_scanned == 1, "the .html file was not read"
    assert result.findings


@pytest.mark.parametrize("rule,line", [
    ("WEB-CSP-UNSAFE-INLINE", 3),   # the policy, in a meta tag
    ("XSS-INNERHTML", 6),           # the sink, in an inline script
    ("CODE-NEW-FUNCTION", 7),
    ("CODE-EVAL", 8),
])
def test_rules_reach_inside_an_inline_script(tmp_path, rule, line):
    """Reading the file is half of it. Every browser-sink rule was scoped to
    .js or to JS|PY, so an inline <script> would have been read and not
    checked -- the same gap as the one that hid the collector's sink, wearing
    coverage as a disguise."""
    (tmp_path / "index.html").write_text(_PAGE, encoding="utf-8")
    hits = {(f.rule_id, f.line) for f in cs.scan_code(tmp_path).findings}
    assert (rule, line) in hits, sorted(hits)


def test_htm_is_the_same_file(tmp_path):
    (tmp_path / "legacy.htm").write_text(_PAGE, encoding="utf-8")
    assert cs.scan_code(tmp_path).files_scanned == 1


def test_a_nonce_policy_in_a_meta_tag_is_not_flagged(tmp_path):
    page = (
        "<!doctype html>\n<html><head>\n"
        '<meta http-equiv="Content-Security-Policy" '
        """content="default-src 'none'; script-src 'nonce-r4nd0m'">\n"""
        "</head><body></body></html>\n"
    )
    (tmp_path / "ok.html").write_text(page, encoding="utf-8")
    ids = {f.rule_id for f in cs.scan_code(tmp_path).findings}
    assert "WEB-CSP-UNSAFE-INLINE" not in ids


def test_a_legacy_content_type_meta_without_a_policy_is_reported(tmp_path):
    page = (
        "<!doctype html>\n<html><head>\n"
        '<meta http-equiv="Content-Type" content="text/html; charset=utf-8">\n'
        "</head><body></body></html>\n"
    )
    (tmp_path / "old.html").write_text(page, encoding="utf-8")
    ids = {f.rule_id for f in cs.scan_code(tmp_path).findings}
    assert "WEB-NO-CSP" in ids


def test_a_page_that_declares_no_content_type_is_not_reported(tmp_path):
    """The limit of WEB-NO-CSP on markup, stated rather than discovered later.
    The same-line Content-Type requirement that keeps the rule off prose and
    off API specs also means a modern page -- which declares its charset and
    nothing else -- is quiet here even with no policy at all.

    Triggering on `<!doctype html>` instead would flag every fragment,
    partial and email template in a repository, and an email cannot carry a
    CSP at all. That is the rule that gets switched off within a day and then
    protects nothing, which is the same reasoning the CI rules use to exclude
    a decode flag."""
    page = (
        "<!doctype html>\n<html><head>\n"
        '<meta charset="utf-8">\n<title>Hello</title>\n'
        "</head><body></body></html>\n"
    )
    (tmp_path / "modern.html").write_text(page, encoding="utf-8")
    ids = {f.rule_id for f in cs.scan_code(tmp_path).findings}
    assert "WEB-NO-CSP" not in ids


def test_the_page_this_project_ships_is_clean():
    """awareness_message.html is the page a target sees after a run, and it
    goes out inside the payload. Until .html was readable this assertion was
    not possible to make at all; now anything that lands in that file fails
    the build."""
    page = _SELF / "awareness_message.html"
    assert page.exists(), "the shipped page moved -- this test is now vacuous"
    findings = cs.scan_code(page)
    assert findings.files_scanned == 1, "the page was not read"
    assert findings.findings == [], [
        (f.rule_id, f.line) for f in findings.findings]


# ---------------------------------------------------------------------------
# Path traversal: request DATA, not a variable called request
#
# This rule had no test, and it accepted any method named `open` with a
# variable named `request` in the call. It then flagged this project's own
# source -- `self.opener.open(request, timeout=...)`, a urllib HTTP opener
# -- as a filesystem path built from request data, and failed the dogfood
# job that scans ColdLight with ColdLight.
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("line", [
    'open(request.args["f"])',
    'open(os.path.join(UPLOADS, request.form["name"]))',
    'send_file(request.args.get("p"))',
])
def test_a_path_built_from_request_data_is_still_a_finding(line, tmp_path):
    """The rule's actual job, kept intact by the narrowing."""
    findings = _scan(tmp_path, "views.py", line + "\n")
    assert "PATH-TRAVERSAL" in _rule_ids(findings), line


@pytest.mark.parametrize("line", [
    "fs.readFileSync(req.query.path)",
    "res.sendFile(req.params.file)",
])
def test_the_node_shapes_still_fire(line, tmp_path):
    findings = _scan(tmp_path, "server.js", line + "\n")
    assert "PATH-TRAVERSAL" in _rule_ids(findings), line


@pytest.mark.parametrize("line", [
    "with self.opener.open(request, timeout=self.config.timeout) as resp:",
    "reply = self.opener.open(request)",
])
def test_an_http_opener_is_not_a_filesystem_path(line, tmp_path):
    """The false positive, named after what it actually was.

    A urllib opener takes a Request object; nothing here touches a path.
    The giveaway is that `request` is passed whole rather than indexed, so
    the rule now asks for the dereference that a traversal needs.
    """
    findings = _scan(tmp_path, "client.py", line + "\n")
    assert "PATH-TRAVERSAL" not in _rule_ids(findings), line


def test_the_scanner_does_not_flag_its_own_http_client(tmp_path):
    """Dogfood, as a unit test.

    The real line from coldlight_webscan.py that failed CI. Checked here so
    the next person to widen this rule finds out before a push does.
    """
    from pathlib import Path as _P
    root = _P(__file__).resolve().parent.parent
    source = (root / "coldlight_webscan.py").read_text(encoding="utf-8")
    assert "self.opener.open(request" in source, (
        "the line this test is about has moved; re-point it")

    findings = _scan(tmp_path, "webscan_excerpt.py", source)
    traversal = [f for f in findings if f.rule_id == "PATH-TRAVERSAL"]
    assert not traversal, [f.line for f in traversal]
