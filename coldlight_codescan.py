#!/usr/bin/env python3
"""
ColdLight static code analysis: flag insecure patterns and leaked secrets in a
codebase, each mapped to its CWE class.

This is a lightweight, dependency-free first pass -- it is NOT a replacement
for a full SAST engine (semgrep, CodeQL, bandit). It's tuned for the things a
red team actually finds and a blue team can actually fix: hardcoded
credentials, command injection sinks, unsafe deserialisation, disabled TLS
verification, weak hashing, and debug surfaces left enabled.

SCOPE BOUNDARY: read-only. It reports locations and CWE classes. It does not
exploit anything, and it redacts the secret values it discovers so the report
can be shared without leaking the credential.

Suppress a line with a trailing `# nosec` or `# coldlight:ignore` comment.
"""

from __future__ import annotations

import fnmatch
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}

SUPPRESS_RE = re.compile(r"#\s*(nosec|coldlight:ignore)\b|//\s*coldlight:ignore\b", re.I)

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "venv", ".venv", "env",
    "__pycache__", "dist", "build", ".tox", ".nox", ".mypy_cache",
    ".pytest_cache", "site-packages", ".idea", ".vscode", "vendor",
    "migrations", ".next", "coverage", "htmlcov",
}

# Extensions we bother reading at all.
TEXT_EXTENSIONS = {
    ".py", ".pyw", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".java",
    ".go", ".rb", ".php", ".cs", ".sh", ".bash", ".ps1", ".yml", ".yaml",
    ".json", ".ini", ".cfg", ".conf", ".toml", ".env", ".tf", ".tfvars",
    ".properties", ".xml", ".sql", ".c", ".cpp", ".h", ".swift", ".kt",
    # A scanner with four web rules could not open a web page. Without these
    # a sink in an inline <script> was unreachable however the rules were
    # scoped, so `scan code` was quiet about HTML by construction -- which
    # reads exactly like HTML having nothing wrong with it.
    ".html", ".htm",
}

MAX_FILE_BYTES = 2_000_000  # skip anything bigger; it's data, not source
MAX_LINE_LEN = 4000         # minified bundles produce useless findings


@dataclass
class Rule:
    rule_id: str
    severity: str
    cwe: str
    title: str
    pattern: re.Pattern
    remediation: str
    extensions: frozenset[str] | None = None   # None == all
    redact: bool = False


@dataclass
class FileRule:
    """A rule about what a file does NOT contain.

    Some controls are only visible as an absence. A handler that serves HTML
    and sets no Content-Security-Policy, an export that writes CSV cells and
    neutralises no formula leads -- neither has a line you can point at. The
    evidence is the whole file, so these rules pair the dangerous thing
    (`trigger`) with the mitigation that excuses it (`absolves`) and report
    only when the first appears and the second does not.

    Both are judged over the same filtered lines a line rule sees, which
    settles two things: a commented-out writerow does not trigger one, and a
    comment CLAIMING the bug is handled does not absolve one. The finding is
    reported at the first triggering line.

    The scope is one file, and that is a real limit rather than a tidy one. A
    mitigation applied in a helper module is a genuine fix this rule cannot
    see, which is why both of these are MEDIUM and why their remediations say
    so: `# nosec` on the trigger line is the honest answer when the fix lives
    elsewhere. Reporting a file that is actually safe is the failure mode to
    expect here, so the wording never asserts the bug is present -- only that
    the mitigation is not in sight.
    """
    rule_id: str
    severity: str
    cwe: str
    title: str
    trigger: re.Pattern
    absolves: re.Pattern
    remediation: str
    extensions: frozenset[str] | None = None
    # Carried so a FileRule can sit in any list that filters Rule.redact --
    # coldlight_history builds its scanner that way. No file rule redacts:
    # these report a missing control, not a value worth masking.
    redact: bool = False


def _rx(pattern: str, flags=0) -> re.Pattern:
    return re.compile(pattern, flags)


PY = frozenset({".py", ".pyw"})
SHELL = frozenset({".sh", ".bash", ".ps1"})
JS = frozenset({".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"})
CONFIGISH = frozenset({".yml", ".yaml", ".json", ".ini", ".cfg", ".conf",
                       ".toml", ".env", ".properties", ".tf", ".tfvars", ".xml"})

MARKUP = frozenset({".html", ".htm"})

# Browser script arrives three ways, and a sink rule has to see all three: the
# file IS JavaScript, the file HOSTS it in an inline <script>, or the file
# EMITS it as a string. Only the first was ever covered.
#
# The third is where this project's own DOM-XSS sink lived. The collector
# renders its dashboard from a Python string, so a rule scoped to .js could
# not see the sink -- and the same bytes, saved with a .js suffix, were
# flagged by the rule that already existed. The second was unreachable for a
# plainer reason: .html was not a file this scanner would open.
#
# The cost is a false positive on a file that only mentions `.innerHTML` in
# prose; the benefit is seeing the sink where it actually is. That trade is
# worth taking for a DOM write and not for every JS idiom, so this set is
# applied deliberately per rule rather than to the whole JS group.
CARRIES_JS = JS | PY | MARKUP


# --- shared fragments for the CI and container rules ----------------------
# A secret, in the forms the common CI systems write one.
_CI_SECRET = (
    r"(?:"
    r"\$\{\{\s*secrets\.[A-Za-z0-9_]+"
    r"|\$\{?[A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|TOKEN|API[_-]?KEY|CREDENTIAL)"
    r"[A-Z0-9_]*\b"
    r")"
)

# Transformations that turn a secret into something a log mask cannot match.
#
# A DECODE flag excludes the line, and that exclusion is the whole difference
# between a finding and a false positive: `base64 -d` pulls a stored binary
# secret INTO the job, which is the ordinary way to carry a GPG key or a
# keystore, and is the opposite of hiding one on the way out.
_ENCODER = (
    r"(?:"
    r"base64(?!\s*(?:-d\b|-D\b|--decode\b))"
    r"|xxd(?!\s*-r\b)"
    r"|uuencode|hexdump"
    r"|openssl\s+(?:enc|base64)(?![^\n]*-d\b)"
    r"|gzip(?!\s*-d\b)"
    r"|\brev\b"
    r")"
)


RULES: list[Rule] = [
    # ---------------- secrets / credentials (CWE-798, CWE-312) -------------
    Rule(
        "SECRET-AWS-AKID", "CRITICAL", "CWE-798",
        "AWS access key id committed to source",
        _rx(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
        "Revoke the key immediately, then load credentials from the "
        "environment or an instance role.",
        redact=True,
    ),
    Rule(
        "SECRET-PRIVATE-KEY", "CRITICAL", "CWE-312",
        "Private key material in source",
        _rx(r"-----BEGIN\s+(?:RSA|EC|DSA|OPENSSH|PGP)?\s*PRIVATE KEY(?: BLOCK)?-----"),
        "Rotate the key pair and move the private key to a secrets manager.",
        redact=True,
    ),
    Rule(
        "SECRET-GITHUB-PAT", "CRITICAL", "CWE-798",
        "GitHub token committed to source",
        _rx(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b"),
        "Revoke the token in GitHub settings and use a short-lived one.",
        redact=True,
    ),
    Rule(
        "SECRET-SLACK-TOKEN", "HIGH", "CWE-798",
        "Slack token committed to source",
        _rx(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
        "Revoke in the Slack app config; store in a secrets manager.",
        redact=True,
    ),
    Rule(
        "SECRET-PRIVATE-TOKEN", "HIGH", "CWE-798",
        "Hardcoded credential assignment",
        _rx(
            r"(?i)\b(?:api[_-]?key|api[_-]?secret|secret[_-]?key|access[_-]?token|"
            r"auth[_-]?token|client[_-]?secret|password|passwd|pwd|private[_-]?key)\b"
            r"\s*[:=]\s*(['\"])(?![\s{<$])[^'\"\n]{8,}\1"
        ),
        "Read it from an environment variable or secrets manager. Rotate the "
        "value -- assume it is compromised once committed.",
        redact=True,
    ),
    Rule(
        "SECRET-CONN-STRING", "HIGH", "CWE-798",
        "Credentials embedded in a connection URI",
        _rx(
            r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|ftp|"
            r"https?)://[^\s:/@'\"]+:[^\s:/@'\"]+@"
        ),
        "Split the credential out of the URI and inject it at runtime.",
        redact=True,
    ),

    # ---------------- command injection (CWE-78) --------------------------
    Rule(
        "CMD-SHELL-TRUE", "HIGH", "CWE-78",
        "subprocess called with shell=True",
        _rx(r"\bshell\s*=\s*True\b"),
        "Pass a list of arguments and leave shell=False, so the shell never "
        "parses attacker-controlled text.",
        extensions=PY,
    ),
    Rule(
        "CMD-OS-SYSTEM", "HIGH", "CWE-78",
        "os.system / os.popen invokes a shell",
        _rx(r"\bos\.(?:system|popen)\s*\("),
        "Use subprocess.run([...]) with an argument list.",
        extensions=PY,
    ),
    Rule(
        "CMD-NODE-EXEC", "HIGH", "CWE-78",
        "child_process.exec invokes a shell",
        _rx(r"\bchild_process\s*\.\s*exec(?:Sync)?\s*\(|\bexec(?:Sync)?\s*\(\s*`"),
        "Use execFile/spawn with an argument array instead of exec.",
        extensions=JS,
    ),

    # ---------------- code injection (CWE-95) -----------------------------
    Rule(
        "CODE-EVAL", "HIGH", "CWE-95",
        "Dynamic code evaluation (eval/exec)",
        _rx(r"(?<![\w.])(?:eval|exec)\s*\("),
        "Remove it. If you need dynamic dispatch, use an explicit allow-list "
        "mapping of names to callables.",
        extensions=CARRIES_JS,
    ),
    Rule(
        "CODE-NEW-FUNCTION", "MEDIUM", "CWE-95",
        "new Function() compiles a string as code",
        _rx(r"\bnew\s+Function\s*\("),
        "Replace with a static function or an allow-listed lookup table.",
        extensions=CARRIES_JS,
    ),

    # ---------------- unsafe deserialisation (CWE-502) --------------------
    Rule(
        "DESER-PICKLE", "HIGH", "CWE-502",
        "Unsafe deserialisation via pickle/marshal/shelve",
        _rx(r"\b(?:pickle|cPickle|_pickle|marshal)\s*\.\s*loads?\s*\("),
        "Never unpickle untrusted data -- it is arbitrary code execution. Use "
        "JSON, or sign the payload and verify before loading.",
        extensions=PY,
    ),
    Rule(
        "DESER-YAML-LOAD", "HIGH", "CWE-502",
        "yaml.load without a safe loader",
        _rx(r"\byaml\s*\.\s*load\s*\((?![^)]*Safe(?:Loader)?)"),
        "Use yaml.safe_load(), or pass Loader=yaml.SafeLoader.",
        extensions=PY,
    ),

    # ---------------- SQL injection (CWE-89) ------------------------------
    Rule(
        "SQLI-FSTRING", "HIGH", "CWE-89",
        "SQL query built by string interpolation",
        # Both branches require actual SQL in the string. Without that, any
        # f-string passed to a function called `query` matched -- a DNS lookup
        # like query(f"_dmarc.{domain}") is not SQL injection.
        _rx(
            r"(?i)\b(?:execute|executemany|executescript|raw|query)\s*\(\s*"
            r"(?:"
            r"f['\"][^'\"]*?\b(?:select|insert|update|delete|drop)\b"
            r"|"
            r"['\"][^'\"]*?\b(?:select|insert|update|delete|drop)\b"
            r"[^'\"]*?['\"]\s*(?:%|\+|\.format\b)"
            r")"
        ),
        "Use parameterised queries: cursor.execute(sql, params). Never "
        "concatenate user input into SQL.",
    ),

    # ---------------- transport security (CWE-295) ------------------------
    Rule(
        "TLS-VERIFY-OFF", "HIGH", "CWE-295",
        "TLS certificate verification disabled",
        _rx(r"\bverify\s*=\s*False\b|\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|"
            r"\brejectUnauthorized\s*:\s*false\b|_create_unverified_context\s*\("),
        "Leave verification on. For a private CA, pass its bundle via "
        "verify='/path/ca.pem' instead of disabling the check.",
    ),
    Rule(
        "TLS-INSECURE-CURL", "MEDIUM", "CWE-295",
        "curl/wget invoked with certificate checks disabled",
        _rx(r"\b(?:curl\b[^\n]*\s(?:-k|--insecure)\b|wget\b[^\n]*--no-check-certificate\b)"),
        "Remove -k/--insecure; trust the proper CA bundle instead.",
    ),

    # ---------------- weak crypto (CWE-327, CWE-338) ----------------------
    Rule(
        "CRYPTO-WEAK-HASH", "MEDIUM", "CWE-327",
        "Weak hash algorithm (MD5/SHA1)",
        _rx(r"\bhashlib\s*\.\s*(?:md5|sha1)\s*\(|\bcreateHash\s*\(\s*['\"](?:md5|sha1)['\"]"),
        "Use SHA-256+ for integrity. For passwords use bcrypt, scrypt or "
        "Argon2 -- never a bare hash.",
    ),
    Rule(
        "CRYPTO-WEAK-RANDOM", "MEDIUM", "CWE-338",
        "Non-cryptographic RNG used for a security value",
        # The security keyword may sit on either side of the call, so match
        # both orders: `token = random.randint(..)` and `random.choice(key_chars)`.
        _rx(
            r"(?i)(?:"
            r"\b(?:token|secret|password|passwd|nonce|salt|key|otp|session|csrf)\b"
            r"[^\n]{0,80}?"
            r"\b(?:random\s*\.\s*(?:random|randint|choice|randrange|sample|shuffle)"
            r"|Math\s*\.\s*random)\s*\("
            r"|"
            r"\b(?:random\s*\.\s*(?:random|randint|choice|randrange|sample|shuffle)"
            r"|Math\s*\.\s*random)\s*\("
            r"[^\n]{0,80}?"
            r"\b(?:token|secret|password|passwd|nonce|salt|key|otp|session|csrf)\b"
            r")"
        ),
        "Use the secrets module (Python) or crypto.randomBytes (Node).",
    ),
    Rule(
        "CRYPTO-ECB-MODE", "MEDIUM", "CWE-327",
        "Block cipher in ECB mode",
        _rx(r"\bMODE_ECB\b|['\"][a-z0-9-]+-ecb['\"]"),
        "Use an authenticated mode such as AES-GCM.",
    ),

    # ---------------- XSS / templating (CWE-79) ---------------------------
    Rule(
        "XSS-INNERHTML", "MEDIUM", "CWE-79",
        "Markup assembled into innerHTML / outerHTML / insertAdjacentHTML",
        # `=(?!=)` so an equality test is not read as a write: `if (el.innerHTML
        # == want)` reads the property and injects nothing.
        _rx(r"\.(?:inner|outer)HTML\s*=(?!=)|\.insertAdjacentHTML\s*\("),
        "Build the node and set textContent, which cannot execute. Sanitising "
        "with DOMPurify is second best. A Content-Security-Policy belongs here "
        "too, but as the thing that catches the next one -- not as the fix.",
        extensions=CARRIES_JS,
    ),
    Rule(
        "XSS-DANGEROUS-HTML", "MEDIUM", "CWE-79",
        "React dangerouslySetInnerHTML",
        _rx(r"\bdangerouslySetInnerHTML\b"),
        "Sanitise the value first, or render it as text.",
        extensions=JS,
    ),
    Rule(
        "XSS-AUTOESCAPE-OFF", "HIGH", "CWE-79",
        "Template auto-escaping disabled",
        _rx(r"\bautoescape\s*=\s*False\b"),
        "Leave autoescape on and mark only vetted values as safe.",
        extensions=PY,
    ),
    Rule(
        "WEB-CSP-UNSAFE-INLINE", "MEDIUM", "CWE-693",
        "Content-Security-Policy grants 'unsafe-inline' or 'unsafe-eval'",
        # The directive name is required on the same line, which is what keeps
        # this off prose. Several lines of this project's own source discuss
        # 'unsafe-inline' in order to explain why it is not used, and a rule
        # that fired on them would be the same mistake as asserting a hostname
        # appears "somewhere in the text".
        #
        # The blind spot that buys: a policy concatenated across several source
        # lines, with the directive on one and the keyword on the next, is not
        # matched. A header written as one string is, which is how they are
        # almost always written.
        # `[^;\n]*` and not `[^;'\"\n]*`: the bound that matters is the
        # DIRECTIVE, which ends at a semicolon. Excluding quotes as well meant
        # the match could not get past an earlier keyword, so
        # `script-src 'self' 'unsafe-inline'` -- the commonest broken policy
        # there is -- went unreported. Caught by a test, not by reading it.
        _rx(r"(?i)(?:default|script|style|worker|child|frame)-src"
            r"[^;\n]*'unsafe-(?:inline|eval)'"),
        "In script-src this re-permits the inline handlers the policy exists to "
        "block: an injected onerror= runs under a CSP that reads like a control "
        "and is not one. Serve a per-response nonce and put it on the tags you "
        "mean to allow. In style-src it is weaker but still defeats the "
        "directive -- and note a nonce authorises a <style> tag, never a "
        "style= attribute, so inline styles have to leave the markup too.",
    ),

    # ---------------- path traversal (CWE-22) -----------------------------
    Rule(
        "PATH-TRAVERSAL", "MEDIUM", "CWE-22",
        "Filesystem path built from request data",
        # The request has to be USED, not merely present: request.args[..]
        # or req.query.path, never a bare `request` passed as an object.
        #
        # Accepting the bare name cost a false positive on this project's
        # own source -- `self.opener.open(request, timeout=...)`, a urllib
        # HTTP opener, reported as a filesystem path built from request
        # data, which failed the dogfood job. A scanner that cries wolf
        # about its own codebase is the worst advertisement it can write.
        _rx(
            r"(?i)\b(?:open|send_file|sendFile|readFile(?:Sync)?|createReadStream)\s*\("
            r"[^)\n]*\b(?:request|req)\s*[.\[][^)\n]*\)"
        ),
        "Resolve the path and confirm it stays inside the intended directory "
        "(os.path.realpath + prefix check) before opening it.",
    ),

    # ---------------- CI secret handling (CWE-532) ------------------------
    Rule(
        "CI-SECRET-ENCODED", "HIGH", "CWE-532",
        "Build step encodes a secret, defeating log masking",
        # Both orders, because the pipe can run either way round:
        #   echo "${{ secrets.X }}" | base64
        #   base64 <<< "$DEPLOY_TOKEN"
        _rx(_CI_SECRET + r"[^\n]{0,160}?" + _ENCODER
            + r"|" + _ENCODER + r"[^\n]{0,160}?" + _CI_SECRET),
        "A CI platform masks secrets by matching their literal value in the "
        "output, so an encoded copy prints in full. Remove the step. If a "
        "build genuinely needs the value, pass it to the tool that needs it "
        "rather than through the log, and rotate anything that has already "
        "been printed.",
        extensions=CONFIGISH | SHELL,
        redact=True,
    ),
    Rule(
        "CI-ENV-DUMP", "MEDIUM", "CWE-532",
        "Build step encodes the whole environment",
        _rx(r"\b(?:env|printenv)\b\s*\|\s*[^\n]{0,40}?" + _ENCODER),
        "The environment of a CI job holds every secret injected into it, so "
        "this prints all of them at once in a form masking will not catch. "
        "Print the one variable you are debugging, unencoded, or nothing.",
        extensions=CONFIGISH | SHELL,
    ),

    # ---------------- container privilege (CWE-250, CWE-668) --------------
    Rule(
        "CONTAINER-PRIVILEGED", "HIGH", "CWE-250",
        "Container declared privileged",
        _rx(r"""(?i)^\s*-?\s*["']?privileged["']?\s*:\s*["']?true\b"""),
        "A privileged container holds every capability and can reach the "
        "host's devices, so a flaw in it is a flaw on the node. Grant the "
        "specific capabilities the workload needs instead.",
        extensions=CONFIGISH,
    ),
    Rule(
        "CONTAINER-RUNTIME-SOCKET", "HIGH", "CWE-250",
        "Container runtime socket mounted into a workload",
        _rx(r"/(?:var/)?run/(?:docker\.sock"
            r"|containerd/containerd\.sock"
            r"|crio/crio\.sock"
            r"|podman/podman\.sock)"),
        "Anything holding this socket can start a privileged container on the "
        "node, which is root on the node. Use the platform's API with a "
        "scoped service account, or a rootless builder.",
        extensions=CONFIGISH | SHELL,
    ),
    Rule(
        "CONTAINER-HOST-MOUNT", "MEDIUM", "CWE-668",
        "Workload mounts a path from the host filesystem",
        # `hostPath:` in a manifest, or a compose volume whose host side is a
        # sensitive root. Line-based, so the key itself is what is matched:
        # the `path:` under it is on the next line and out of reach here.
        _rx(r"""(?i)^\s*-?\s*["']?hostPath["']?\s*:"""
            r"""|^\s*-\s*["']?(?:/|/etc|/root|/proc|/sys"""
            r"""|/var/lib/kubelet)["']?\s*:"""),
        "A host mount is how a container reads the node's credentials and "
        "how it escapes its own filesystem. Confirm this one is intended, "
        "scope it to the narrowest subdirectory, and mark it readOnly. "
        "Mounting /, /etc or /root is rarely intended.",
        extensions=CONFIGISH,
    ),

    # ---------------- debug / exposure surfaces (CWE-489, CWE-16) ---------
    Rule(
        "CONF-DEBUG-ON", "MEDIUM", "CWE-489",
        "Debug mode enabled",
        # The key may be quoted (JSON/YAML/dict): "debug": true
        _rx(r"(?i)\bdebug['\"]?\s*[:=]\s*(?:True|['\"]?true['\"]?)\b"),
        "Debug mode leaks stack traces and can expose an interactive console. "
        "Drive it from an environment variable, defaulting to off.",
    ),
    Rule(
        "CONF-WILDCARD-HOSTS", "MEDIUM", "CWE-16",
        "Wildcard host / CORS origin allow-list",
        _rx(r"ALLOWED_HOSTS\s*=\s*\[\s*['\"]\*['\"]|"
            r"Access-Control-Allow-Origin['\"]?\s*[:,]\s*['\"]\*['\"]|"
            r"\borigin\s*:\s*['\"]\*['\"]", re.I),
        "Pin the allow-list to the hostnames you actually serve.",
    ),
    Rule(
        "CONF-BIND-ALL", "LOW", "CWE-668",
        "Service bound to all interfaces",
        _rx(r"['\"]0\.0\.0\.0['\"]|\bhost\s*=\s*['\"]0\.0\.0\.0['\"]"),
        "Bind to 127.0.0.1 unless the service is meant to be reachable, and "
        "put it behind a firewall or reverse proxy if it is.",
    ),
    Rule(
        "CONF-ASSERT-AUTH", "LOW", "CWE-617",
        "assert used for a security check",
        _rx(r"\bassert\b[^\n]*\b(?:auth|admin|permission|is_staff|role|token)\b"),
        "asserts are stripped under python -O. Raise a real exception.",
        extensions=PY,
    ),
]


# Rules whose evidence is a whole file rather than a line. See FileRule.
FILE_RULES: list[FileRule] = [
    FileRule(
        "WEB-NO-CSP", "MEDIUM", "CWE-693",
        "Serves HTML and sets no Content-Security-Policy",
        # A Content-Type context is required, so a client sending
        # `Accept: text/html` is not mistaken for a server producing it.
        # The same-line requirement has a consequence for markup worth
        # stating plainly: an HTML document only triggers this if it declares
        # its own content type, which modern pages do not. So a page served
        # with no policy at all can still be quiet here. Triggering on
        # `<!doctype html>` instead would flag every fragment, partial and
        # email template in a repository -- and an email cannot carry a CSP at
        # all -- which is the kind of rule that gets switched off within a day
        # and then protects nothing.
        _rx(r"(?i)(?:content[_-]?type|send_?header)[^\n]*text/html"),
        _rx(r"(?i)Content-Security-Policy"),
        "Send a Content-Security-Policy with the HTML. Start from "
        "`default-src 'none'` and add only what the page needs; prefer a "
        "per-response nonce to 'unsafe-inline', which would permit the inline "
        "handler an injection relies on. If the header is added by a wrapper "
        "or middleware this check cannot see, mark the line # nosec.",
    ),
    FileRule(
        "DATA-CSV-FORMULA", "MEDIUM", "CWE-1236",
        "Writes CSV cells with no formula-lead neutralisation in sight",
        _rx(r"\bcsv\s*\.\s*(?:writer|DictWriter)\s*\(|\.\s*writerows?\s*\("),
        # Absolved by the signature of somebody having enumerated the lead
        # characters -- a tuple of them, a class of them, or a helper named for
        # the job. Narrow on purpose: a lone "=" elsewhere in the file is not
        # evidence of a guard, and treating it as evidence would excuse files
        # that do nothing.
        _rx(r"""(?i)['"][=+\-@]['"]\s*,\s*['"][=+\-@]['"]"""
            r"""|['"][=+\-@]{2,}['"]"""
            r"""|csv[_-]?(?:safe|saniti[sz]|neutrali[sz])"""),
        "A cell opening with = + - @ tab or CR is a formula to Excel, Sheets "
        "and LibreOffice, and an exported report is the artefact that gets "
        "mailed onward. Prefix such values with an apostrophe. Do not strip "
        "them: an export that silently altered what was recorded would be a "
        "worse bug than the one being fixed.",
    ),
]


# Every severity in this module comes from the rule table below -- our
# judgement, not a published rating. Declared so a report can distinguish it
# from an NVD CVSS score. The literal is checked against
# coldlight_vulnintel.SEVERITY_SOURCES by a test, so the two cannot drift.
SEVERITY_SOURCE = "coldlight-rule"


@dataclass
class CodeFinding:
    rule_id: str
    severity: str
    cwe: str
    title: str
    file: str
    line: int
    snippet: str
    remediation: str = ""
    severity_source: str = SEVERITY_SOURCE

    def to_dict(self) -> dict:
        return asdict(self)

    @property
    def rank(self) -> tuple:
        return (-SEVERITY_ORDER.get(self.severity.upper(), 0), self.file, self.line)


@dataclass
class CodeScanResult:
    findings: list[CodeFinding] = field(default_factory=list)
    files_scanned: int = 0
    files_skipped: int = 0
    errors: list[str] = field(default_factory=list)


_QUOTED = re.compile(r"""(['"])([^'"\n]{4,})\1""")


def redact(line: str) -> str:
    """Mask quoted values and long opaque tokens so a report can be shared."""
    out = _QUOTED.sub(lambda m: f"{m.group(1)}***REDACTED***{m.group(1)}", line)
    # Catch unquoted high-entropy-looking tokens too (env files, YAML).
    out = re.sub(
        r"(?<=[:=]\s)([A-Za-z0-9/+_\-]{16,})(?=\s*$)", "***REDACTED***", out
    )
    out = re.sub(
        r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b", "***REDACTED***", out
    )
    out = re.sub(
        r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b",
        "***REDACTED***", out,
    )
    out = re.sub(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b", "***REDACTED***", out)
    out = re.sub(r"(://[^\s:/@'\"]+):([^\s:/@'\"]+)(?=@)", r"\1:***REDACTED***", out)
    return out


def is_excluded(path: Path, root: Path, patterns: list[str] | None) -> bool:
    """True if `path` matches any caller-supplied exclude glob.

    Patterns match the path relative to the scan root (posix separators), so
    `--exclude "tests/*"` works the same on Windows. A bare directory name is
    treated as that whole subtree.
    """
    if not patterns:
        return False
    try:
        rel = path.resolve().relative_to(root.resolve()).as_posix()
    except (ValueError, OSError):
        rel = path.as_posix()
    full = path.as_posix()

    for raw in patterns:
        pattern = raw.replace("\\", "/").rstrip("/")
        if fnmatch.fnmatch(rel, pattern) or fnmatch.fnmatch(full, pattern):
            return True
        # "tests" should also mean everything under tests/
        if rel == pattern or rel.startswith(pattern + "/"):
            return True
        if fnmatch.fnmatch(rel, pattern + "/*"):
            return True
    return False


def iter_source_files(root: str | Path, exclude: list[str] | None = None):
    """Yield candidate source files under `root`, skipping vendored trees."""
    root = Path(root)
    if root.is_file():
        if not is_excluded(root, root.parent, exclude):
            yield root
        return

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            d for d in dirnames
            if d not in SKIP_DIRS and not (d.startswith(".") and d != ".")
            and not is_excluded(Path(dirpath) / d, root, exclude)
        ]
        for name in filenames:
            path = Path(dirpath) / name
            if path.suffix.lower() not in TEXT_EXTENSIONS and name not in (
                ".env", "Dockerfile"
            ):
                continue
            if is_excluded(path, root, exclude):
                continue
            yield path


def scan_file(path: Path, rules: list[Rule] | None = None,
              file_rules: list[FileRule] | None = None) -> list[CodeFinding]:
    """Apply every applicable rule to one file."""
    rules = rules if rules is not None else RULES
    file_rules = file_rules if file_rules is not None else FILE_RULES
    ext = path.suffix.lower()
    applicable = [
        r for r in rules if r.extensions is None or ext in r.extensions
    ]
    applicable_file = [
        r for r in file_rules if r.extensions is None or ext in r.extensions
    ]
    if not applicable and not applicable_file:
        return []

    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []

    findings: list[CodeFinding] = []
    # The lines a rule is allowed to judge, kept so the file rules see exactly
    # what the line rules saw: suppressed and comment-only lines are already
    # gone, so a comment can neither trigger a file rule nor absolve one.
    considered: list[tuple[int, str]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if len(line) > MAX_LINE_LEN or SUPPRESS_RE.search(line):
            continue
        stripped = line.strip()
        # Skip obvious comment-only lines for code rules to cut false positives.
        if stripped.startswith(("#", "//", "*")) and "BEGIN" not in stripped:
            continue

        considered.append((lineno, line))
        for rule in applicable:
            if not rule.pattern.search(line):
                continue
            snippet = redact(line) if rule.redact else line
            snippet = snippet.strip()[:200]
            findings.append(CodeFinding(
                rule_id=rule.rule_id,
                severity=rule.severity,
                cwe=rule.cwe,
                title=rule.title,
                file=str(path),
                line=lineno,
                snippet=snippet,
                remediation=rule.remediation,
            ))

    for rule in applicable_file:
        if any(rule.absolves.search(line) for _, line in considered):
            continue
        hit = next(
            ((no, line) for no, line in considered if rule.trigger.search(line)),
            None,
        )
        if hit is None:
            continue
        lineno, line = hit
        snippet = redact(line) if rule.redact else line
        findings.append(CodeFinding(
            rule_id=rule.rule_id,
            severity=rule.severity,
            cwe=rule.cwe,
            title=rule.title,
            file=str(path),
            line=lineno,
            snippet=snippet.strip()[:200],
            remediation=rule.remediation,
        ))
    return findings


def scan_code(root: str | Path, rules: list[Rule] | None = None,
              exclude: list[str] | None = None) -> CodeScanResult:
    """Walk a tree and report insecure patterns. Read-only."""
    result = CodeScanResult()
    for path in iter_source_files(root, exclude):
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                result.files_skipped += 1
                continue
        except OSError:
            result.files_skipped += 1
            continue

        result.files_scanned += 1
        try:
            result.findings.extend(scan_file(path, rules))
        except Exception as exc:  # noqa: BLE001 - never let one file kill the scan
            result.errors.append(f"{path}: {exc}")

    result.findings.sort(key=lambda f: f.rank)
    return result


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def severity_counts(findings: list[CodeFinding]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity.upper()] = counts.get(f.severity.upper(), 0) + 1
    return counts


def cwe_counts(findings: list[CodeFinding]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.cwe] = counts.get(f.cwe, 0) + 1
    return counts


def meets_threshold(findings: list[CodeFinding], threshold: str) -> bool:
    floor = SEVERITY_ORDER.get((threshold or "").upper())
    if floor is None:
        raise ValueError(f"unknown severity threshold: {threshold!r}")
    return any(
        SEVERITY_ORDER.get(f.severity.upper(), 0) >= floor for f in findings
    )


def text_report(result: CodeScanResult, *, show_remediation: bool = True) -> str:
    out: list[str] = []
    counts = severity_counts(result.findings)

    out.append("=" * 68)
    out.append("ColdLight static code analysis")
    out.append("=" * 68)
    out.append(f"files scanned : {result.files_scanned}")
    out.append(f"findings      : {len(result.findings)}")
    if counts:
        ordered = sorted(counts.items(), key=lambda kv: -SEVERITY_ORDER.get(kv[0], 0))
        out.append("  by severity : " +
                   ", ".join(f"{k.lower()}={v}" for k, v in ordered))
    cwes = cwe_counts(result.findings)
    if cwes:
        top = sorted(cwes.items(), key=lambda kv: -kv[1])[:6]
        out.append("  top CWEs    : " + ", ".join(f"{k}({v})" for k, v in top))

    if result.findings:
        out.append("")
        current_rule = None
        for f in result.findings:
            if f.rule_id != current_rule:
                current_rule = f.rule_id
                out.append(f"{f.severity.upper():<8} {f.cwe:<9} {f.title}  [{f.rule_id}]")
                if show_remediation and f.remediation:
                    out.append(f"         fix: {f.remediation}")
            out.append(f"         {f.file}:{f.line}")
            out.append(f"             | {f.snippet}")
        out.append("")

    if result.errors:
        out.append(f"{len(result.errors)} error(s):")
        for err in result.errors[:10]:
            out.append(f"  - {err}")

    out.append("Note: pattern-based first pass. Confirm each finding in context; "
               "pair with semgrep/CodeQL for depth.")
    return "\n".join(out)


def json_report(result: CodeScanResult) -> dict:
    return {
        "tool": "coldlight codescan",
        "files_scanned": result.files_scanned,
        "severity_counts": severity_counts(result.findings),
        "cwe_counts": cwe_counts(result.findings),
        "findings": [f.to_dict() for f in result.findings],
        "errors": result.errors,
    }
