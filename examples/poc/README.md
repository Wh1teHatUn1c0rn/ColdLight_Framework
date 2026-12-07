# Proof of concept

One command builds a small, deliberately flawed project and assesses it twice:

- **Full clone.** Every planted flaw must be found, including an AWS key that was committed and
  then deleted. Only the git history still holds it.
- **Shallow clone**, which is what CI checks out by default. The history is not there, so ColdLight
  must mark that stage **FAILED / NOT ASSESSED** and exit 2. Reporting one finding fewer would make
  the weaker evidence look cleaner. That is the failure ColdLight exists to prevent.

```bash
python examples/poc/run_poc.py                # offline: source code, AI/ML, git history (~5 s)
python examples/poc/run_poc.py --live         # also dependencies, via OSV.dev and NVD
python examples/poc/run_poc.py --out poc-out  # keep the project, both reports and the logs
```

Needs Python 3.11+ and git. Everything is built in a temporary folder, and the script exits 0 only
when every claim below holds. [`tests/test_poc.py`](../../tests/test_poc.py) runs the offline part
in CI, so this page cannot drift from what the code does.

## The planted project

`acme-helpdesk` is fictional. Its files are generated from [`project/`](project). The fake AWS key
is assembled at runtime, so no credential-shaped string is committed to this repository.

| File | What is planted |
|---|---|
| `helpdesk/app.py` | password in a database URL, `yaml.load`, f-string SQL, `shell=True`, `verify=False`, MD5 |
| `helpdesk/triage.py` | `pickle.load`, `torch.load` without `weights_only`, `trust_remote_code=True`, model output run in a shell |
| `helpdesk/settings.py` | clean today; its first commit hardcoded an AWS key |
| `models/classifier.pkl` | a pickle model file (harmless content, but a code-executing format) |
| `requirements.txt` | six old pins with published advisories (PyYAML, Jinja2, requests, urllib3, torch, transformers) |
| `helpdesk/safe.py`, `models/router.safetensors` | **controls**: the same jobs done safely. Any finding here is a false positive. |

## Result

From `run_poc.py --live` on 2026-12-07:

| Planted flaw | Rule | Full clone | Shallow clone |
|---|---|---|---|
| database password in a connection URL | `SECRET-CONN-STRING` | found | found |
| yaml.load on a settings file | `DESER-YAML-LOAD` | found | found |
| SQL query built with an f-string | `SQLI-FSTRING` | found | found |
| shell command built from a file name | `CMD-SHELL-TRUE` | found | found |
| TLS certificate checks switched off | `TLS-VERIFY-OFF` | found | found |
| MD5 used for passwords | `CRYPTO-WEAK-HASH` | found | found |
| pickle.load on a model file | `DESER-PICKLE` | found | found |
| model output run in a shell | `CMD-SHELL-TRUE` | found | found |
| model output run in a shell (LLM05) | `AI-OUTPUT-TO-SHELL` | found | found |
| model loaded through pickle | `AI-PICKLE-MODEL-LOAD` | found | found |
| torch.load without weights_only | `AI-TORCH-LOAD-UNSAFE` | found | found |
| model repo code run on load | `AI-TRUST-REMOTE-CODE` | found | found |
| pickle model file in the repo | `AI-PICKLE-ARTIFACT` | found | found |
| AWS key committed, then deleted | `SECRET-AWS-AKID` | found | **NOT ASSESSED** |
| the connection URL, in history too | `SECRET-CONN-STRING` | found | **NOT ASSESSED** |
| outdated dependency pins | OSV.dev / NVD | 74 advisories | 74 advisories |
| **Run result** | | 89 findings, every stage ran, **exit 0** | 87 findings, git history **FAILED**, **exit 2** |

The safe controls produced no findings in either run. The AWS key is reported as gone from HEAD but
still recoverable from history, which is why rotating it is the fix and deleting the line is not.

Both reports: [sample report](../../docs/sample-report/README.md). Advisory counts reflect OSV.dev and
NVD on the day of the run.
