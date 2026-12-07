"""The proof of concept in examples/poc, run as a test.

run_poc.py plants a throwaway project with known flaws, assesses a full clone
and a shallow clone of it, and checks every claim the PoC makes. This runs the
same code, so the README's results table cannot drift from what ColdLight does.

The dependency stage needs the network (OSV.dev, NVD), so it is left out here;
`python examples/poc/run_poc.py --live` covers it by hand.
"""

import importlib.util
import shutil
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")

RUN_POC = Path(__file__).resolve().parent.parent / "examples" / "poc" / "run_poc.py"


def _load_run_poc():
    spec = importlib.util.spec_from_file_location("run_poc", RUN_POC)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def poc(tmp_path_factory):
    # `examples/` is documentation, not a module, so the single-file bundle does
    # not embed it, and build_bundle.py --verify runs this suite without it.
    if not RUN_POC.is_file():
        pytest.skip("no examples/: not running from a checkout")
    module = _load_run_poc()
    work = tmp_path_factory.mktemp("poc")
    return module, work, module.build(work, live=False)


def test_every_claim_holds(poc):
    module, _, result = poc
    failed = [claim for held, claim in module.check(result) if not held]
    assert not failed, "\n".join(failed) + "\n\n" + result["run1"]["log"] + result["run2"]["log"]


def test_table_shows_history_as_not_assessed_on_the_shallow_clone(poc):
    module, _, result = poc
    rows = module.summarise(result).splitlines()
    history_rows = sum(stage == "history" for stage, *_ in module.PLANTED)
    assert not any(row.rstrip().endswith("MISSED") or "  MISSED  " in row for row in rows)
    assert sum(row.rstrip().endswith("NOT ASSESSED") for row in rows) == history_rows


def test_reports_carry_no_local_paths(poc):
    _, work, result = poc
    forms = {str(work), str(work).replace("\\", "\\\\"), work.as_posix()}
    for run in ("run1", "run2"):
        for path in sorted(result[run]["out"].iterdir()):
            text = path.read_text(encoding="utf-8", errors="replace")
            leaked = [form for form in forms if form in text]
            assert not leaked, f"{path.name} contains the local path {leaked[0]}"
